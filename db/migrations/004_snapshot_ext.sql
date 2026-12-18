-- 004_snapshot_ext.sql — 93종 풀 OpenAPI 스냅샷 확장 메타·약칭·삭제연혁·카탈로그 스키마 (#388 Part 5)
-- PostgreSQL 17+ / 멱등 마이그레이션 (001_core.sql 이후 실행)

-- ============================================================
-- 1. 공식 법령 약칭 (lsAbrv, 예: '10ㆍ27법난법' -> 'law:010719')
-- ============================================================
CREATE TABLE IF NOT EXISTS law_abrv (
  law_id     text PRIMARY KEY,
  mst        text NOT NULL DEFAULT '',
  name       text NOT NULL,
  abrv       text NOT NULL,
  effective  date,
  snap_date  date NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_law_abrv_abrv
  ON law_abrv (abrv);

-- ============================================================
-- 2. 법령·행정규칙·자치법규 삭제 이력 (delHst)
-- ============================================================
CREATE TABLE IF NOT EXISTS del_history (
  serial_key  text PRIMARY KEY,
  item_id     text NOT NULL,
  category    text NOT NULL,
  deleted_on  date,
  snap_date   date NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_del_history_cat_date
  ON del_history (category, deleted_on);

CREATE INDEX IF NOT EXISTS idx_del_history_item
  ON del_history (item_id);

-- ============================================================
-- 3. 93개 스냅샷 타깃별 수집 상태 요약 (status.json)
-- ============================================================
CREATE TABLE IF NOT EXISTS snap_target_status (
  snap_date   date NOT NULL,
  target_dir  text NOT NULL,
  phase       text NOT NULL,
  total_cnt   int  NOT NULL DEFAULT 0,
  cached_cnt  int  NOT NULL DEFAULT 0,
  failed_cnt  int  NOT NULL DEFAULT 0,
  PRIMARY KEY (snap_date, target_dir)
);

-- ============================================================
-- 4. 93개 타깃 통합 카탈로그 색인 (*/catalog.jsonl: 별표·위원회·해석례·용어 등 전수)
-- ============================================================
CREATE TABLE IF NOT EXISTS snap_catalog (
  snap_date   date NOT NULL,
  target_dir  text NOT NULL,
  serial_key  text NOT NULL,
  serial      text NOT NULL,
  item_id     text NOT NULL DEFAULT '',
  name        text NOT NULL DEFAULT '',
  sub_kind    text NOT NULL DEFAULT '',
  eff_raw     text NOT NULL DEFAULT '',
  PRIMARY KEY (snap_date, target_dir, serial_key)
);

-- 기존 DB 마이그레이션 호환성 유지: serial_key 컬럼이 없으면 무손실 백필 후 PK 전환
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = current_schema()
      AND table_name = 'snap_catalog'
      AND column_name = 'serial_key'
  ) THEN
    ALTER TABLE snap_catalog ADD COLUMN serial_key text;
    UPDATE snap_catalog
    SET serial_key = CASE
      WHEN octet_length(serial) <= 256 THEN serial
      ELSE left(serial, 32) || '#sha256:' || encode(sha256(convert_to(serial, 'UTF8')), 'hex')
    END;
    ALTER TABLE snap_catalog ALTER COLUMN serial_key SET NOT NULL;
    ALTER TABLE snap_catalog DROP CONSTRAINT IF EXISTS snap_catalog_pkey;
    ALTER TABLE snap_catalog ADD PRIMARY KEY (snap_date, target_dir, serial_key);
  END IF;
END $$;

DO $$
DECLARE
  idx_def text;
BEGIN
  SELECT indexdef INTO idx_def
  FROM pg_indexes
  WHERE schemaname = current_schema()
    AND tablename = 'snap_catalog'
    AND indexname = 'idx_snap_catalog_target_item';
  IF idx_def IS NOT NULL AND position('left(' in idx_def) = 0 THEN
    DROP INDEX IF EXISTS idx_snap_catalog_target_item;
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_snap_catalog_target_item
  ON snap_catalog (target_dir, (left(item_id, 256)));
