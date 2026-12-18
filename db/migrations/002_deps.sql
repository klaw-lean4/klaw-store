-- 002_deps.sql — 법령 의존성 간선 테이블 및 역영향 분석 함수 (#147, #388 Part 5 Plane 2)
-- 001_core.sql(law, law_version, article) 위에서 동작하며 모든 DDL·함수는 멱등(idempotent)하다.

-- ============================================================
-- 1. 의존성 간선 테이블 (인용·위임·준용·개정 + 외부 미해석 센티넬)
-- ============================================================
CREATE TABLE IF NOT EXISTS law_dep_edge (
  id            bigserial   PRIMARY KEY,
  mst           text        NOT NULL REFERENCES law_version(mst) ON DELETE CASCADE,
  src_law_id    text        NOT NULL REFERENCES law(law_id),
  src_part      text        NOT NULL DEFAULT '본칙',
  src_jo        int         NOT NULL DEFAULT 0,
  src_jo_br     int         NOT NULL DEFAULT 0,
  src_ord       int         NOT NULL DEFAULT 0,
  dst_law_id    text        REFERENCES law(law_id),   -- 미해석 외부 인용은 NULL
  dst_ext_name  text        NOT NULL DEFAULT '',      -- 미해석 외부 법령명 센티넬
  dst_jo        int         NOT NULL DEFAULT 0,
  dst_jo_br     int         NOT NULL DEFAULT 0,
  edge_kind     text        NOT NULL
                CHECK (edge_kind IN ('cite', 'delegate', 'junyong', 'amend')),
  valid         daterange   NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dep_edge_src_kind
  ON law_dep_edge (src_law_id, edge_kind);

CREATE INDEX IF NOT EXISTS idx_dep_edge_dst_kind
  ON law_dep_edge (dst_law_id, edge_kind);

CREATE INDEX IF NOT EXISTS idx_dep_edge_mst
  ON law_dep_edge (mst);

CREATE INDEX IF NOT EXISTS idx_dep_edge_dst_valid
  ON law_dep_edge USING gist (dst_law_id, valid);

-- ============================================================
-- 2. 역방향 전체 도달 폐포 — 1-컬럼 UNION 재귀 CTE
--    경로 배열·홉 카운터를 재귀 컬럼에 넣지 않고 오직 law_id 1컬럼만
--    UNION(중복 즉시 제거)으로 역방향 피인용을 따라가므로
--    다중 경로 그래프에서의 지수 경로 폭발을 원천 차단한다. O(|V| + |E|)
-- ============================================================
CREATE OR REPLACE FUNCTION impact_law_closure(
  p_target_law_id text,
  p_as_of         date DEFAULT CURRENT_DATE
)
RETURNS TABLE (impacted_law_id text)
LANGUAGE sql
STABLE
AS $$
  WITH RECURSIVE reach(law_id) AS (
    SELECT p_target_law_id
    UNION
    SELECT e.src_law_id
    FROM   law_dep_edge e
    JOIN   reach r ON e.dst_law_id = r.law_id
    WHERE  e.valid @> p_as_of
  )
  SELECT law_id FROM reach;
$$;

-- ============================================================
-- 3. 최단 역영향 경로 전용 PL/pgSQL BFS (부모 인덱스 배열 역추적)
--    p_target_law_id에서 역방향(dst_law_id -> src_law_id)으로 레벨별 BFS를
--    수행해 p_from_law_id까지의 최단 경로를 결정적으로 복원한다.
-- ============================================================
CREATE OR REPLACE FUNCTION shortest_impact_path(
  p_target_law_id text,
  p_from_law_id   text,
  p_as_of         date DEFAULT CURRENT_DATE,
  p_max_hops      int  DEFAULT 6
)
RETURNS TABLE (hop int, law_id text, via_kind text)
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  v_visited    text[] := ARRAY[p_target_law_id];
  v_parent_idx int[]  := ARRAY[0];
  v_via_kind   text[] := ARRAY[''];
  v_frontier   text[] := ARRAY[p_target_law_id];
  v_next       text[];
  v_hop        int    := 0;
  v_row        RECORD;
  v_parent_pos int;
  v_found_idx  int    := 0;
  v_cur_idx    int;
  v_out_laws   text[] := ARRAY[]::text[];
  v_out_kinds  text[] := ARRAY[]::text[];
  v_k          int;
BEGIN
  IF p_target_law_id IS NULL OR p_from_law_id IS NULL OR p_target_law_id = p_from_law_id THEN
    RETURN;
  END IF;

  WHILE v_hop < p_max_hops AND coalesce(array_length(v_frontier, 1), 0) > 0 AND v_found_idx = 0 LOOP
    v_hop  := v_hop + 1;
    v_next := ARRAY[]::text[];

    FOR v_row IN
      SELECT e.src_law_id, e.dst_law_id, e.edge_kind
      FROM   law_dep_edge e
      WHERE  e.dst_law_id = ANY(v_frontier)
        AND  e.valid @> p_as_of
      ORDER BY e.src_law_id ASC, e.dst_law_id ASC, e.edge_kind ASC
    LOOP
      IF v_row.src_law_id = ANY(v_visited) THEN
        CONTINUE;
      END IF;

      v_parent_pos := array_position(v_visited, v_row.dst_law_id);
      v_visited    := array_append(v_visited, v_row.src_law_id);
      v_parent_idx := array_append(v_parent_idx, coalesce(v_parent_pos, 1));
      v_via_kind   := array_append(v_via_kind, v_row.edge_kind);
      v_next       := array_append(v_next, v_row.src_law_id);

      IF v_row.src_law_id = p_from_law_id THEN
        v_found_idx := array_length(v_visited, 1);
        EXIT;
      END IF;
    END LOOP;

    v_frontier := v_next;
  END LOOP;

  IF v_found_idx > 1 THEN
    v_cur_idx := v_found_idx;
    WHILE v_cur_idx > 1 LOOP
      v_out_laws  := array_prepend(v_visited[v_cur_idx], v_out_laws);
      v_out_kinds := array_prepend(v_via_kind[v_cur_idx], v_out_kinds);
      v_cur_idx   := v_parent_idx[v_cur_idx];
    END LOOP;

    FOR v_k IN 1..array_length(v_out_laws, 1) LOOP
      hop      := v_k;
      law_id   := v_out_laws[v_k];
      via_kind := v_out_kinds[v_k];
      RETURN NEXT;
    END LOOP;
  END IF;
END;
$$;
