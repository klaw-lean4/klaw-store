-- 005_verify_finding_kind_domain.sql — verify_finding.finding_kind CHECK 도메인 확장 (M2 교차 검증·구조 결함 kind 보존)
-- PostgreSQL 17+ / 멱등 마이그레이션 (003_ir_verify.sql 이후 실행)
--
-- 003_ir_verify.sql 은 verify_finding.finding_kind 를 레거시 8종
-- (conflict, qty_conflict, def_conflict, typing, deleg, cap, bracket, fault)만 허용하도록 만들었다.
-- 그 뒤 소비자(klaw-serve normalize_finding_kind)는 구조 결함 kind 와 M2 교차 검증
-- kind(헌재 위헌 결정 unconstitutional*, 대법원 위임입법 무효 ultraVires*,
-- 유권해석↔현행 행정규칙 충돌 expcConflict*)를 이름 그대로 보존하며, DB 적재
-- (klaw-db-load db_finding_kind)도 같은 허용 목록으로 정규화한다. CHECK 제약이
-- 레거시 8종에 머물면 정규화된 kind 를 적재할 수 없으므로 도메인을 같은 36종으로
-- 맞춘다. 003_ir_verify.sql 은 이미 적용된 마이그레이션이라 수정하지 않는다.

DO $$
DECLARE
  c record;
BEGIN
  IF to_regclass('verify_finding') IS NULL THEN
    RAISE EXCEPTION '005_verify_finding_kind_domain: verify_finding 테이블이 없다 (003_ir_verify.sql 먼저 적용)';
  END IF;

  -- 기존 finding_kind CHECK 제약(003 의 인라인 제약 이름은 서버가 정한다)을 이름과 무관하게 찾아 제거한다.
  FOR c IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'verify_finding'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%finding_kind%'
  LOOP
    EXECUTE format('ALTER TABLE verify_finding DROP CONSTRAINT %I', c.conname);
  END LOOP;

  -- 레거시 8종 + 구조 결함 23종 + M2 교차 검증 5종 = 36종.
  -- klaw-serve normalize_finding_kind 허용 목록 및 klaw-db-load db_finding_kind 와 1:1 로 같아야 한다.
  ALTER TABLE verify_finding ADD CONSTRAINT verify_finding_finding_kind_check
    CHECK (finding_kind IN (
      'conflict', 'qty_conflict', 'def_conflict',
      'typing', 'deleg', 'cap', 'bracket', 'fault',
      'unconstitutionalInForce', 'unconstitutionalAmendedAfter',
      'ultraViresInForce', 'ultraViresAmendedAfter',
      'expcConflictInForce', 'expcConflictAmendedAfter', 'expcConflictDateUnknown',
      'danglingArticle', 'danglingPara', 'danglingItem', 'danglingMok', 'danglingAnnex',
      'deletedArticle', 'deletedPara', 'deletedItem', 'deletedMok',
      'duplicateArticle', 'addendumDangling', 'addendumDateClash',
      'paraJump', 'itemJump', 'delegationUnreceived', 'citeOrder',
      'invalidDate', 'repeatedWord', 'junyongCycle',
      'provisionExpired', 'effectiveDate'
    ));
END $$;
