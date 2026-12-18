-- 001_core.sql — klaw-lean4 법령 코어 스키마 (PostgreSQL 17+, #147, #388 Part 5 Plane 2)
-- 원본 XML과 개정 이력(시행 구간)의 유일한 원본. Elasticsearch는 이 DB에서 재생성하는 사본이다.

CREATE EXTENSION IF NOT EXISTS btree_gist;

-- 적재 이력(시점 복구 PITR 목표 시각 기록용)
CREATE TABLE IF NOT EXISTS load_log (
  id              bigserial PRIMARY KEY,
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  snap_date       date NOT NULL,
  kinds           text[] NOT NULL,
  files_loaded    int NOT NULL DEFAULT 0,
  laws_loaded     int NOT NULL DEFAULT 0,
  articles_loaded int NOT NULL DEFAULT 0,
  dup_articles    int NOT NULL DEFAULT 0,
  status          text NOT NULL DEFAULT 'running'
                  CHECK (status IN ('running', 'ok', 'failed')),
  note            text NOT NULL DEFAULT ''
);

-- 받은 원문 XML 그대로. 같은 내용은 한 번만 저장(내용 해시가 키)
CREATE TABLE IF NOT EXISTS raw_doc (
  hash        text PRIMARY KEY,          -- sha256(원문 바이트)
  kind        text NOT NULL
              CHECK (kind IN ('law', 'admrul', 'ordin')),
  fetched_on  date NOT NULL,             -- 받은 날(스냅샷 날짜)
  xml         bytea NOT NULL             -- TOAST 압축(lz4)
);
ALTER TABLE raw_doc ALTER COLUMN xml SET COMPRESSION lz4;

-- 법령 하나(kind:법령ID)
CREATE TABLE IF NOT EXISTS law (
  law_id  text PRIMARY KEY,              -- kind:법령ID
  kind    text NOT NULL
          CHECK (kind IN ('law', 'admrul', 'ordin')),
  level   text NOT NULL                  -- 헌법 | 법률 | 대통령령 | 총리령·부령 | 행정규칙 | 조례 | 규칙
);

-- 법령의 판(MST 하나). 공포일과 시행일을 따로 둔다.
CREATE TABLE IF NOT EXISTS law_version (
  mst          text PRIMARY KEY,         -- kind:일련번호
  law_id       text NOT NULL REFERENCES law(law_id),
  name         text NOT NULL,
  promulgated  date,                     -- 공포일자/발령일자
  promul_no    text NOT NULL DEFAULT '', -- 공포번호/발령번호
  effective    date NOT NULL,            -- 시행일자
  valid        daterange NOT NULL,       -- [시행일, 다음 판 시행일)
  raw_hash     text NOT NULL REFERENCES raw_doc(hash),
  UNIQUE (mst, law_id),
  CONSTRAINT excl_law_version_valid EXCLUDE USING gist (law_id WITH =, valid WITH &&)
);
DROP INDEX IF EXISTS idx_law_version_law_valid;
CREATE INDEX IF NOT EXISTS idx_law_version_raw_hash ON law_version (raw_hash);
CREATE INDEX IF NOT EXISTS idx_law_version_law_eff ON law_version (law_id, effective);

-- 조문 단위. 부칙 조문별 시행일 및 중복 조문 순번(ord) 보존.
CREATE TABLE IF NOT EXISTS article (
  mst      text NOT NULL,
  law_id   text NOT NULL,
  part     text NOT NULL,                -- 본칙 | 부칙:<공포일자/번호>
  jo       int  NOT NULL,                -- 조
  jo_br    int  NOT NULL DEFAULT 0,      -- 조의 가지번호(제3조의2 -> 2)
  ord      int  NOT NULL DEFAULT 0,      -- 같은 (mst, part, jo, jo_br) 내 출현 순번
  valid    daterange NOT NULL,           -- 조문시행일자가 있으면 그것, 없으면 판의 구간
  title    text NOT NULL DEFAULT '',     -- 조문제목
  body     jsonb NOT NULL,               -- 항·호·목 트리(klaw-xml 파싱 결과 그대로)
  text     text NOT NULL,                -- 검색용 평문
  PRIMARY KEY (mst, part, jo, jo_br, ord),
  CONSTRAINT fk_article_version FOREIGN KEY (mst, law_id)
    REFERENCES law_version (mst, law_id) ON DELETE CASCADE,
  CONSTRAINT excl_article_valid EXCLUDE USING gist (
    law_id WITH =,
    part   WITH =,
    jo     WITH =,
    jo_br  WITH =,
    ord    WITH =,
    valid  WITH &&
  )
);
CREATE INDEX IF NOT EXISTS idx_article_law_valid ON article USING gist (law_id, valid);
DROP INDEX IF EXISTS idx_article_mst;

-- PG -> ES 한쪽 동기화용 outbox
CREATE TABLE IF NOT EXISTS es_outbox (
  seq         bigserial PRIMARY KEY,
  mst         text NOT NULL,
  op          text NOT NULL CHECK (op IN ('upsert', 'delete')),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_es_outbox_mst ON es_outbox (mst);

-- 동기화기 진행 상태
CREATE TABLE IF NOT EXISTS sync_state (
  consumer    text PRIMARY KEY,
  last_seq    bigint NOT NULL DEFAULT 0,
  index_name  text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now()
);
