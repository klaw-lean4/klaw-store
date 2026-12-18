-- klaw-lean4 법령 데이터베이스 스키마 (PostgreSQL 17+, #147, #695)
-- 원본 XML과 개정 이력(시행 구간)의 유일한 원본. Elasticsearch는 이 DB에서 재생성하는 사본이다.
--
-- 적용 규칙 (#695)
--   1. 이 파일은 여러 번 적용해도 되지만, 적용 결과가 버전 2 구조와 다르면 조용히 넘어가지 않고
--      오류로 끝난다. 옛 구조의 DB 를 그대로 둔 채 "성공"하는 경로를 없애기 위해서다.
--   2. 표·색인·함수 이름은 모두 public 스키마로 한정한다. 적용 세션의 search_path 가 달라도
--      같은 표를 만들고 본다.
--   3. psql 은 -v ON_ERROR_STOP=1 로 적용한다. 검사 블록의 RAISE EXCEPTION 이 곧 실패다.

SET search_path = public, pg_catalog;

CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public;

-- 스키마 버전 표는 검사 뒤에 만든다. 검사 시점에 표가 없으면 새 DB 이고,
-- 있으면 이미 적용된 DB 이므로 비어 있는지·버전이 맞는지 먼저 본다 (#695).
-- 적용 전 검사: 더 새 버전이거나, 버전 표가 없는 기존 DB 면 여기서 멈춘다 (#695).
DO $guard$
DECLARE
  cur_ver int;
BEGIN
  IF to_regclass('public.schema_meta') IS NOT NULL THEN
    SELECT version INTO cur_ver FROM public.schema_meta WHERE id = 1;
    IF cur_ver IS NULL THEN
      RAISE EXCEPTION 'schema_meta 가 비어 있습니다. 상태를 확인한 뒤 다시 적용하세요.';
    ELSIF cur_ver > 2 THEN
      RAISE EXCEPTION 'DB 스키마 버전 % 가 이 스크립트(2)보다 최신입니다. 더 새 schema.sql 로 적용하세요.', cur_ver;
    ELSIF cur_ver < 2 THEN
      RAISE EXCEPTION 'DB 스키마 버전 % 는 이 스크립트(2)보다 오래되었습니다. 버전 2 로 옮기는 마이그레이션(db/README.md) 없이 재적용할 수 없습니다.', cur_ver;
    END IF;
  ELSIF to_regclass('public.law_version') IS NOT NULL
     OR to_regclass('public.article') IS NOT NULL
     OR to_regclass('public.raw_doc') IS NOT NULL
     OR to_regclass('public.load_log') IS NOT NULL
     OR to_regclass('public.es_outbox') IS NOT NULL
     OR to_regclass('public.sync_state') IS NOT NULL
     OR to_regclass('public.law') IS NOT NULL THEN
    RAISE EXCEPTION '버전 표가 없는 기존 DB 입니다. 버전 2 구조로 단정할 수 없으므로 재적용을 거부합니다. db/README.md 의 마이그레이션을 먼저 적용하세요.';
  END IF;
END
$guard$;

-- 스키마 버전. 재적용 시 이 값과 구조를 함께 대조한다 (#695).
CREATE TABLE IF NOT EXISTS public.schema_meta (
  id          int PRIMARY KEY,
  version     int NOT NULL,
  applied_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT schema_meta_single_row CHECK (id = 1),
  CONSTRAINT schema_meta_version_positive CHECK (version > 0)
);

-- 적재 이력(시점 복구 PITR 목표 시각 기록용)
-- 시작 행은 적재 본문과 다른 트랜잭션에서 먼저 기록하고, 실패하면 failed 로 닫는다 (#695).
CREATE TABLE IF NOT EXISTS public.load_log (
  id              bigserial PRIMARY KEY,
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  snap_date       date NOT NULL,
  kinds           text[] NOT NULL,
  files_loaded    int NOT NULL DEFAULT 0,
  laws_loaded     int NOT NULL DEFAULT 0,
  articles_loaded int NOT NULL DEFAULT 0,
  dup_articles    int NOT NULL DEFAULT 0,
  status          text NOT NULL DEFAULT 'running',
  note            text NOT NULL DEFAULT '',
  CONSTRAINT load_log_status_valid CHECK (status IN ('running', 'ok', 'failed')),
  CONSTRAINT load_log_kinds_nonempty CHECK (cardinality(kinds) >= 1),
  CONSTRAINT load_log_counts_nonneg
    CHECK (files_loaded >= 0 AND laws_loaded >= 0 AND articles_loaded >= 0 AND dup_articles >= 0),
  CONSTRAINT load_log_finished_after_started CHECK (finished_at IS NULL OR finished_at >= started_at),
  -- running 은 끝난 시각이 없고, ok·failed 는 반드시 끝난 시각이 있다.
  CONSTRAINT load_log_status_matches_finish
    CHECK ((status = 'running' AND finished_at IS NULL) OR (status <> 'running' AND finished_at IS NOT NULL))
);

-- 받은 원문 XML 그대로. 같은 바이트라도 적재 종류(kind)가 다르면 다른 원문이다 (#695).
-- hash 하나만 키로 두면 같은 XML 이 law·ordin 양쪽에 쓰일 때 두 번째 종류와 받은 날짜가 사라진다.
CREATE TABLE IF NOT EXISTS public.raw_doc (
  hash        text NOT NULL,             -- sha256(원문 바이트) 16진 64자
  kind        text NOT NULL,
  fetched_on  date NOT NULL,             -- 받은 날(스냅샷 날짜)
  xml         bytea NOT NULL,            -- TOAST 압축(lz4)
  PRIMARY KEY (hash, kind),
  CONSTRAINT raw_doc_hash_sha256 CHECK (hash ~ '^[0-9a-f]{64}$'),
  CONSTRAINT raw_doc_kind_valid CHECK (kind IN ('law', 'admrul', 'ordin'))
);
ALTER TABLE public.raw_doc ALTER COLUMN xml SET COMPRESSION lz4;

-- 법령 하나(kind:법령ID)
CREATE TABLE IF NOT EXISTS public.law (
  law_id  text NOT NULL,
  kind    text NOT NULL,
  level   text NOT NULL,                 -- 헌법 | 법률 | 대통령령 | 총리령·부령 | 행정규칙 | 조례 | 규칙
  PRIMARY KEY (law_id),
  -- law_version.raw_kind 복합 외래 키의 대상
  CONSTRAINT law_law_id_kind_uniq UNIQUE (law_id, kind),
  CONSTRAINT law_kind_valid CHECK (kind IN ('law', 'admrul', 'ordin')),
  CONSTRAINT law_law_id_len CHECK (octet_length(law_id) BETWEEN 1 AND 512),
  CONSTRAINT law_level_len CHECK (octet_length(level) BETWEEN 1 AND 512)
);

-- 법령의 판(MST 하나). 공포일과 시행일을 따로 둔다.
-- valid 는 [시행일, 다음 판 시행일) 이다. 비어 있는 구간과 하한 없는 구간은 저장하지 않는다 (#695).
CREATE TABLE IF NOT EXISTS public.law_version (
  mst          text NOT NULL,            -- kind:일련번호
  law_id       text NOT NULL,
  name         text NOT NULL,
  promulgated  date,                     -- 공포일자/발령일자
  promul_no    text NOT NULL DEFAULT '', -- 공포번호/발령번호
  effective    date NOT NULL,            -- 시행일자
  valid        daterange NOT NULL,       -- [시행일, 다음 판 시행일)
  raw_hash     text NOT NULL,
  raw_kind     text NOT NULL,            -- raw_doc.kind. 판본이 가리키는 원문의 종류를 함께 둔다
  PRIMARY KEY (mst),
  -- article 의 (mst, law_id) 복합 외래 키가 참조하는 유니크 키
  CONSTRAINT law_version_mst_law_id_uniq UNIQUE (mst, law_id),
  CONSTRAINT law_version_law_id_fkey FOREIGN KEY (law_id) REFERENCES public.law(law_id),
  CONSTRAINT law_version_raw_hash_fkey FOREIGN KEY (raw_hash, raw_kind) REFERENCES public.raw_doc(hash, kind),
  -- 판본의 law_id 와 원문의 kind 가 서로 다른 법령 종류를 가리키지 않게 막는다
  CONSTRAINT law_version_law_kind_fkey FOREIGN KEY (law_id, raw_kind) REFERENCES public.law(law_id, kind),
  CONSTRAINT law_version_mst_len CHECK (octet_length(mst) BETWEEN 1 AND 512),
  CONSTRAINT law_version_law_id_len CHECK (octet_length(law_id) BETWEEN 1 AND 512),
  CONSTRAINT law_version_valid_bounded CHECK (NOT isempty(valid) AND NOT lower_inf(valid)),
  CONSTRAINT law_version_valid_matches_effective CHECK (lower(valid) = effective),
  CONSTRAINT law_version_no_overlap EXCLUDE USING gist (law_id WITH =, valid WITH &&)
);
CREATE INDEX IF NOT EXISTS idx_law_version_law_valid ON public.law_version USING gist (law_id, valid);
CREATE INDEX IF NOT EXISTS idx_law_version_raw_hash ON public.law_version (raw_hash);

-- 조문 단위. 부칙 조문별 시행일 때문에 구간을 판과 따로 둔다.
-- 원문 대조(#147): 행정규칙 장별·약관별 번호 재시작 및 자치법규 원문 중복 조문 유실 방지를 위해
-- 같은 (mst, part, jo, jo_br) 내 출현 순번 ord(0부터)를 키에 포함한다.
CREATE TABLE IF NOT EXISTS public.article (
  mst      text NOT NULL,
  law_id   text NOT NULL,
  part     text NOT NULL,                -- 본칙 | 부칙:<공포일자/번호>
  jo       int  NOT NULL,                -- 조
  jo_br    int  NOT NULL DEFAULT 0,      -- 조의 가지번호(제3조의2 -> 2)
  ord      int  NOT NULL DEFAULT 0,      -- 같은 (mst, part, jo, jo_br) 내 출현 순번
  valid    daterange NOT NULL,           -- 조문시행일자가 있으면 그것, 없으면 판의 구간
  title    text NOT NULL DEFAULT '',     -- 조문제목
  body     jsonb NOT NULL,               -- 항·호·목 트리(klawc 파싱 결과 그대로)
  text     text NOT NULL,                -- 검색용 평문
  PRIMARY KEY (mst, part, jo, jo_br, ord),
  -- 조문의 law_id 가 소속 판의 law_id 와 어긋나지 않게 막는다
  CONSTRAINT article_mst_fkey FOREIGN KEY (mst) REFERENCES public.law_version(mst) ON DELETE CASCADE,
  CONSTRAINT article_mst_law_id_fkey FOREIGN KEY (mst, law_id) REFERENCES public.law_version (mst, law_id),
  CONSTRAINT article_part_len CHECK (octet_length(part) BETWEEN 1 AND 512),
  CONSTRAINT article_jo_nonneg CHECK (jo >= 0),
  CONSTRAINT article_jo_br_nonneg CHECK (jo_br >= 0),
  CONSTRAINT article_ord_nonneg CHECK (ord >= 0),
  CONSTRAINT article_valid_bounded CHECK (NOT isempty(valid) AND NOT lower_inf(valid)),
  CONSTRAINT article_no_overlap EXCLUDE USING gist (
    law_id WITH =,
    part   WITH =,
    jo     WITH =,
    jo_br  WITH =,
    ord    WITH =,
    valid  WITH &&
  )
);
CREATE INDEX IF NOT EXISTS idx_article_law_valid ON public.article USING gist (law_id, valid);
CREATE INDEX IF NOT EXISTS idx_article_mst ON public.article (mst);

-- PG -> ES 한쪽 동기화용 outbox.
-- seq 는 삽입 시점에 배정되고 행은 커밋 시점에 보이므로, 쓰는 쪽은 반드시
-- public.klaw_outbox_write_lock() 을 트랜잭션 안에서 먼저 잡아 seq 순서와 커밋 순서를 같게 만든다 (#695).
CREATE TABLE IF NOT EXISTS public.es_outbox (
  seq         bigserial PRIMARY KEY,
  mst         text NOT NULL,
  op          text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT es_outbox_op_valid CHECK (op IN ('upsert', 'delete')),
  CONSTRAINT es_outbox_mst_len CHECK (octet_length(mst) BETWEEN 1 AND 512)
);
CREATE INDEX IF NOT EXISTS idx_es_outbox_mst ON public.es_outbox (mst);

-- 동기화기 진행 상태. last_seq 는 뒤로 가지 않는다 (#695).
CREATE TABLE IF NOT EXISTS public.sync_state (
  consumer    text PRIMARY KEY,
  last_seq    bigint NOT NULL DEFAULT 0,
  index_name  text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT sync_state_last_seq_nonneg CHECK (last_seq >= 0)
);

-- outbox 쓰기 직렬화 잠금. 적재 트랜잭션은 첫 문장에서 이 함수를 부른 뒤 outbox 에 쓴다.
-- 잠금은 트랜잭션이 끝날 때 풀린다(pg_advisory_xact_lock).
CREATE OR REPLACE FUNCTION public.klaw_outbox_write_lock() RETURNS void
LANGUAGE sql
AS $fn$
  SELECT pg_advisory_xact_lock(6950001);
$fn$;

-- 전체 재색인의 시작 워터마크. 쓰기 잠금을 먼저 잡고 새 스냅샷으로 max(seq) 를 읽는다.
-- 잠금을 기다리는 동안 커밋된 낮은 seq 이벤트도 이 값에 들어간다 (#695).
CREATE OR REPLACE FUNCTION public.klaw_outbox_start_seq() RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
  v bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(6950001);
  SELECT COALESCE(max(seq), 0) INTO v FROM public.es_outbox;
  RETURN v;
END
$fn$;

-- 처리된 outbox 정리. 모든 consumer 가 지나간 지점(min(last_seq))까지만 지운다.
-- keep_seq 를 줘도 그 상한을 넘지 않는다. 재색인 따라잡기 구간처럼 아직
-- 새 색인에 적용되지 않은 이벤트를 지우면 워터마크만 뒤로 가고 내용이 사라진다.
-- 새 consumer 는 이 지점부터 따라잡을 수 없으므로 먼저 전체 재색인으로 시작해야 한다 (#695).
CREATE OR REPLACE FUNCTION public.klaw_outbox_prune(keep_seq bigint DEFAULT NULL) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
  v_up_to  bigint;
  v_deleted bigint;
BEGIN
  SELECT min(last_seq) INTO v_up_to FROM public.sync_state;
  IF keep_seq IS NOT NULL THEN
    v_up_to := LEAST(keep_seq, v_up_to);
  END IF;
  IF v_up_to IS NULL OR v_up_to <= 0 THEN
    RETURN 0;
  END IF;
  DELETE FROM public.es_outbox WHERE seq <= v_up_to;
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END
$fn$;

-- 판본의 소속(law_id)은 바뀌지 않는다. 같은 mst 가 다른 law_id 로 오면 조용히 덮지 않고 오류로 끝낸다 (#695).
CREATE OR REPLACE FUNCTION public.law_version_mst_guard() RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  cur_law_id text;
BEGIN
  SELECT law_id INTO cur_law_id FROM public.law_version WHERE mst = NEW.mst;
  IF cur_law_id IS NOT NULL AND cur_law_id <> NEW.law_id THEN
    RAISE EXCEPTION '판본 % 의 소속이 % 에서 % 로 바뀔 수 없습니다', NEW.mst, cur_law_id, NEW.law_id;
  END IF;
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS law_version_mst_guard ON public.law_version;
CREATE TRIGGER law_version_mst_guard
  BEFORE INSERT OR UPDATE ON public.law_version
  FOR EACH ROW EXECUTE FUNCTION public.law_version_mst_guard();

-- 적용 후 검사: 버전 2 구조와 다른 부분이 있으면 오류로 끝내고, 맞으면 버전을 기록한다 (#695).
DO $verify$
DECLARE
  missing text;
BEGIN
  SELECT string_agg(e.what, '; ' ORDER BY e.what) INTO missing
  FROM (
    SELECT format('열 %s.%s(%s) 없음', c.tbl, c.col, c.udt) AS what
    FROM (VALUES
      ('schema_meta', 'id', 'int4'),
      ('schema_meta', 'version', 'int4'),
      ('schema_meta', 'applied_at', 'timestamptz'),
      ('load_log', 'id', 'int8'),
      ('load_log', 'started_at', 'timestamptz'),
      ('load_log', 'finished_at', 'timestamptz'),
      ('load_log', 'snap_date', 'date'),
      ('load_log', 'kinds', '_text'),
      ('load_log', 'files_loaded', 'int4'),
      ('load_log', 'laws_loaded', 'int4'),
      ('load_log', 'articles_loaded', 'int4'),
      ('load_log', 'dup_articles', 'int4'),
      ('load_log', 'status', 'text'),
      ('load_log', 'note', 'text'),
      ('raw_doc', 'hash', 'text'),
      ('raw_doc', 'kind', 'text'),
      ('raw_doc', 'fetched_on', 'date'),
      ('raw_doc', 'xml', 'bytea'),
      ('law', 'law_id', 'text'),
      ('law', 'kind', 'text'),
      ('law', 'level', 'text'),
      ('law_version', 'mst', 'text'),
      ('law_version', 'law_id', 'text'),
      ('law_version', 'name', 'text'),
      ('law_version', 'promulgated', 'date'),
      ('law_version', 'promul_no', 'text'),
      ('law_version', 'effective', 'date'),
      ('law_version', 'valid', 'daterange'),
      ('law_version', 'raw_hash', 'text'),
      ('law_version', 'raw_kind', 'text'),
      ('article', 'mst', 'text'),
      ('article', 'law_id', 'text'),
      ('article', 'part', 'text'),
      ('article', 'jo', 'int4'),
      ('article', 'jo_br', 'int4'),
      ('article', 'ord', 'int4'),
      ('article', 'valid', 'daterange'),
      ('article', 'title', 'text'),
      ('article', 'body', 'jsonb'),
      ('article', 'text', 'text'),
      ('es_outbox', 'seq', 'int8'),
      ('es_outbox', 'mst', 'text'),
      ('es_outbox', 'op', 'text'),
      ('es_outbox', 'created_at', 'timestamptz'),
      ('sync_state', 'consumer', 'text'),
      ('sync_state', 'last_seq', 'int8'),
      ('sync_state', 'index_name', 'text'),
      ('sync_state', 'updated_at', 'timestamptz')
    ) AS c(tbl, col, udt)
    WHERE NOT EXISTS (
      SELECT 1
      FROM information_schema.columns ic
      WHERE ic.table_schema = 'public'
        AND ic.table_name = c.tbl
        AND ic.column_name = c.col
        AND ic.udt_name = c.udt
    )
    UNION ALL
    SELECT format('제약 %s/%s 없음', k.tbl, k.name)
    FROM (VALUES
      ('load_log', 'load_log_status_valid'),
      ('load_log', 'load_log_kinds_nonempty'),
      ('load_log', 'load_log_counts_nonneg'),
      ('load_log', 'load_log_finished_after_started'),
      ('load_log', 'load_log_status_matches_finish'),
      ('raw_doc', 'raw_doc_pkey'),
      ('raw_doc', 'raw_doc_hash_sha256'),
      ('raw_doc', 'raw_doc_kind_valid'),
      ('law', 'law_law_id_kind_uniq'),
      ('law', 'law_kind_valid'),
      ('law_version', 'law_version_mst_law_id_uniq'),
      ('law_version', 'law_version_raw_hash_fkey'),
      ('law_version', 'law_version_law_kind_fkey'),
      ('law_version', 'law_version_valid_bounded'),
      ('law_version', 'law_version_valid_matches_effective'),
      ('law_version', 'law_version_no_overlap'),
      ('article', 'article_mst_law_id_fkey'),
      ('article', 'article_jo_nonneg'),
      ('article', 'article_jo_br_nonneg'),
      ('article', 'article_ord_nonneg'),
      ('article', 'article_valid_bounded'),
      ('article', 'article_no_overlap'),
      ('es_outbox', 'es_outbox_op_valid'),
      ('sync_state', 'sync_state_last_seq_nonneg')
    ) AS k(tbl, name)
    WHERE NOT EXISTS (
      SELECT 1
      FROM pg_constraint pc
      JOIN pg_class cl ON cl.oid = pc.conrelid
      JOIN pg_namespace n ON n.oid = cl.relnamespace
      WHERE n.nspname = 'public'
        AND cl.relname = k.tbl
        AND pc.conname = k.name
    )
    UNION ALL
    SELECT format('함수 %s 없음', f.name)
    FROM (VALUES
      ('klaw_outbox_write_lock'),
      ('klaw_outbox_start_seq'),
      ('klaw_outbox_prune'),
      ('law_version_mst_guard')
    ) AS f(name)
    WHERE NOT EXISTS (
      SELECT 1
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public' AND p.proname = f.name
    )
    UNION ALL
    SELECT '트리거 law_version_mst_guard 없음'
    WHERE NOT EXISTS (
      SELECT 1
      FROM pg_trigger t
      JOIN pg_class cl ON cl.oid = t.tgrelid
      JOIN pg_namespace n ON n.oid = cl.relnamespace
      WHERE n.nspname = 'public' AND cl.relname = 'law_version' AND t.tgname = 'law_version_mst_guard'
    )
  ) e;

  IF missing IS NOT NULL THEN
    RAISE EXCEPTION '스키마 구조가 버전 2 와 다릅니다: %', missing;
  END IF;

  INSERT INTO public.schema_meta (id, version) VALUES (1, 2)
  ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, applied_at = now();
END
$verify$;
