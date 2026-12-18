-- 003_ir_verify.sql — #388 Part 5 Plane 2: IR 정규 레코드 및 Lean 4 검증 결과 스키마
-- PostgreSQL 17+ / 멱등 마이그레이션

-- ============================================================
-- norm_ir: 13축 정규 키 기반 규범·수치·정의·기한 레코드
-- ============================================================
CREATE TABLE IF NOT EXISTS norm_ir (
  norm_key   bytea NOT NULL            -- 16바이트 128-bit NormKey
             CHECK (octet_length(norm_key) = 16),
  mst        text NOT NULL REFERENCES law_version(mst) ON DELETE CASCADE,
  law_id     text NOT NULL REFERENCES law(law_id),
  part       text NOT NULL DEFAULT '본칙',
  jo         int  NOT NULL,
  jo_br      int  NOT NULL DEFAULT 0,
  ord        int  NOT NULL DEFAULT 0,
  para       int  NOT NULL DEFAULT 0,
  item       int  NOT NULL DEFAULT 0,
  mok        int  NOT NULL DEFAULT 0,
  unit_kind  text NOT NULL
             CHECK (unit_kind IN ('article', 'para', 'item', 'mok')),
  sent       int  NOT NULL DEFAULT 0,
  clause     int  NOT NULL DEFAULT 0,
  rec_kind   text NOT NULL
             CHECK (rec_kind IN ('norm', 'qty', 'def', 'dl', 'typing')),
  modality   text NOT NULL DEFAULT '',
  subj       text NOT NULL DEFAULT '',
  act        text NOT NULL DEFAULT '',
  payload    jsonb NOT NULL,
  valid      daterange NOT NULL,
  PRIMARY KEY (mst, norm_key, rec_kind)
);

-- 조문 위치 조회용 인덱스
CREATE INDEX IF NOT EXISTS idx_norm_ir_law_jo
  ON norm_ir (law_id, jo, jo_br);

-- 규범 유형·수단 조회용 인덱스
CREATE INDEX IF NOT EXISTS idx_norm_ir_kind_modality
  ON norm_ir (rec_kind, modality);

-- 시점 범위 질의용 GiST 인덱스
CREATE INDEX IF NOT EXISTS idx_norm_ir_law_valid
  ON norm_ir USING gist (law_id, valid);

-- ============================================================
-- verify_finding: Lean 4 검증 결과 및 결함 등급 (A/B/C/M)
-- ============================================================
CREATE TABLE IF NOT EXISTS verify_finding (
  id            bigserial PRIMARY KEY,
  snap_date     date NOT NULL,
  mst           text REFERENCES law_version(mst) ON DELETE CASCADE,
  law_id        text NOT NULL REFERENCES law(law_id),
  peer_law_id   text REFERENCES law(law_id),
  finding_kind  text NOT NULL
                CHECK (finding_kind IN (
                  'conflict', 'qty_conflict', 'def_conflict',
                  'typing', 'deleg', 'cap', 'bracket', 'fault'
                )),
  grade         text NOT NULL
                CHECK (grade IN ('A', 'B', 'C', 'M')),
  lean_theorem  text NOT NULL DEFAULT '',
  summary       text NOT NULL DEFAULT '',
  detail        jsonb NOT NULL
);

-- 스냅샷·등급별 조회용 인덱스
CREATE INDEX IF NOT EXISTS idx_verify_finding_snap_grade
  ON verify_finding (snap_date, grade);

-- 법령·등급별 조회용 인덱스
CREATE INDEX IF NOT EXISTS idx_verify_finding_law_grade
  ON verify_finding (law_id, grade);

-- 결함 유형별 조회용 인덱스
CREATE INDEX IF NOT EXISTS idx_verify_finding_kind
  ON verify_finding (finding_kind);
