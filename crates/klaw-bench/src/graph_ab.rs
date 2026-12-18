//! `#388` Part 1 (M0) 3번 스파이크: 2-해상도 CSR/CSC 인메모리 그래프 vs SQLite `WITH RECURSIVE` A/B 벤치마크.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphAbReport {
    pub nodes: usize,
    pub edges: usize,
    pub csr_ram_bytes: usize,
    pub csr_1hop_p50_us: f64,
    pub csr_1hop_p95_us: f64,
    pub csr_3hop_p95_us: f64,
    pub csr_tarjan_scc_ms: f64,
    pub scc_count: usize,
    pub sqlite_1hop_p95_us: f64,
    pub sqlite_3hop_p95_us: f64,
    pub oracle_closure_zero_diff: bool,
}

pub struct BenchCsrGraph {
    pub num_nodes: usize,
    pub fwd_offsets: Vec<u32>,
    pub fwd_targets: Vec<u32>,
    pub edge_kinds: Vec<u8>,
    pub rev_offsets: Vec<u32>,
    pub rev_sources: Vec<u32>,
}

impl BenchCsrGraph {
    pub fn build(num_nodes: usize, mut edges: Vec<(u32, u32, u8)>) -> Self {
        edges.sort_unstable();
        edges.dedup();
        let mut fwd_adj = vec![Vec::new(); num_nodes];
        let mut rev_adj = vec![Vec::new(); num_nodes];
        for (u, v, k) in edges {
            if (u as usize) < num_nodes && (v as usize) < num_nodes {
                fwd_adj[u as usize].push((v, k));
                rev_adj[v as usize].push(u);
            }
        }
        let mut fwd_offsets = Vec::with_capacity(num_nodes + 1);
        let mut fwd_targets = Vec::new();
        let mut edge_kinds = Vec::new();
        for list in fwd_adj {
            fwd_offsets.push(fwd_targets.len() as u32);
            for (v, k) in list {
                fwd_targets.push(v);
                edge_kinds.push(k);
            }
        }
        fwd_offsets.push(fwd_targets.len() as u32);

        let mut rev_offsets = Vec::with_capacity(num_nodes + 1);
        let mut rev_sources = Vec::new();
        for mut list in rev_adj {
            list.sort_unstable();
            list.dedup();
            rev_offsets.push(rev_sources.len() as u32);
            rev_sources.extend(list);
        }
        rev_offsets.push(rev_sources.len() as u32);

        Self {
            num_nodes,
            fwd_offsets,
            fwd_targets,
            edge_kinds,
            rev_offsets,
            rev_sources,
        }
    }

    pub fn ram_bytes(&self) -> usize {
        (self.fwd_offsets.len()
            + self.fwd_targets.len()
            + self.rev_offsets.len()
            + self.rev_sources.len())
            * std::mem::size_of::<u32>()
            + self.edge_kinds.len()
    }

    pub fn cited_by_1hop(&self, dst: u32) -> &[u32] {
        let s = self.rev_offsets[dst as usize] as usize;
        let e = self.rev_offsets[dst as usize + 1] as usize;
        &self.rev_sources[s..e]
    }

    /// 역방향 k-hop 도달 집합 (목표 자신 포함, 지수 경로 폭발 없는 `O(|V|+|E|)` 방문 배열).
    pub fn reverse_closure_khop(&self, target: u32, max_hops: usize) -> BTreeSet<u32> {
        let mut visited = vec![false; self.num_nodes];
        let mut out = BTreeSet::new();
        visited[target as usize] = true;
        out.insert(target);
        let mut frontier = vec![target];
        for _ in 0..max_hops {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for u in frontier {
                for &src in self.cited_by_1hop(u) {
                    if !visited[src as usize] {
                        visited[src as usize] = true;
                        out.insert(src);
                        next.push(src);
                    }
                }
            }
            frontier = next;
        }
        out
    }

    /// 비재귀 Tarjan 강연결요소(크기 >= 2 또는 자기루프).
    pub fn tarjan_scc(&self) -> Vec<Vec<u32>> {
        let n = self.num_nodes;
        let mut idx = 0u32;
        let mut indices = vec![u32::MAX; n];
        let mut low = vec![0u32; n];
        let mut on_stack = vec![false; n];
        let mut stack = Vec::new();
        let mut sccs = Vec::new();

        for start in 0..n {
            if indices[start] != u32::MAX {
                continue;
            }
            indices[start] = idx;
            low[start] = idx;
            idx += 1;
            stack.push(start as u32);
            on_stack[start] = true;
            let mut call = vec![(start, self.fwd_offsets[start] as usize)];

            while let Some((v, next_e)) = call.last_mut() {
                let v_id = *v;
                let end_e = self.fwd_offsets[v_id + 1] as usize;
                if *next_e < end_e {
                    let w = self.fwd_targets[*next_e] as usize;
                    *next_e += 1;
                    if indices[w] == u32::MAX {
                        indices[w] = idx;
                        low[w] = idx;
                        idx += 1;
                        stack.push(w as u32);
                        on_stack[w] = true;
                        call.push((w, self.fwd_offsets[w] as usize));
                    } else if on_stack[w] {
                        low[v_id] = low[v_id].min(indices[w]);
                    }
                } else {
                    if low[v_id] == indices[v_id] {
                        let mut comp = Vec::new();
                        while let Some(w) = stack.pop() {
                            on_stack[w as usize] = false;
                            comp.push(w);
                            if w as usize == v_id {
                                break;
                            }
                        }
                        comp.sort_unstable();
                        let self_loop = comp.len() == 1 && {
                            let s = self.fwd_offsets[v_id] as usize;
                            let e = self.fwd_offsets[v_id + 1] as usize;
                            self.fwd_targets[s..e].contains(&(v_id as u32))
                        };
                        if comp.len() > 1 || self_loop {
                            sccs.push(comp);
                        }
                    }
                    call.pop();
                    if let Some((p, _)) = call.last() {
                        low[*p] = low[*p].min(low[v_id]);
                    }
                }
            }
        }
        sccs.sort();
        sccs
    }
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((v.len() - 1) as f64) * p).round() as usize;
    v[idx.min(v.len() - 1)]
}

/// 합성 법령 인용 그래프(위계 DAG + 준용 순환 고리 포함)에서 CSR/CSC 와 SQLite CTE 를 비교 검증한다.
pub fn run_graph_ab(num_nodes: usize, edges_per_node: usize, sample_queries: usize) -> Result<GraphAbReport, String> {
    let mut edges = Vec::with_capacity(num_nodes * edges_per_node);
    for u in 0..num_nodes {
        for j in 0..edges_per_node {
            // 상위법 방향 인용 + 일부 상호 준용 순환 간선
            let v = if j == 0 && u >= 2 {
                (u / 3) % num_nodes
            } else {
                (u.wrapping_mul(31).wrapping_add(j * 17 + 1)) % num_nodes
            };
            if u != v {
                edges.push((u as u32, v as u32, (j % 3) as u8));
            }
        }
    }
    // 명시적 2-노드 순환 추가 (SCC 검증용)
    if num_nodes >= 4 {
        edges.push((1, 2, 1));
        edges.push((2, 1, 1));
    }

    let csr = BenchCsrGraph::build(num_nodes, edges.clone());

    let mut conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
    conn.execute_batch(
        "CREATE TABLE dep_edge (src INTEGER NOT NULL, dst INTEGER NOT NULL, kind INTEGER NOT NULL);
         CREATE INDEX idx_dep_dst ON dep_edge (dst);
         CREATE INDEX idx_dep_src ON dep_edge (src);",
    )
    .map_err(|e| e.to_string())?;
    {
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        {
            let mut st = tx
                .prepare("INSERT INTO dep_edge (src, dst, kind) VALUES (?1, ?2, ?3)")
                .map_err(|e| e.to_string())?;
            let mut deduped = edges;
            deduped.sort_unstable();
            deduped.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
            for (u, v, k) in deduped {
                st.execute(params![u, v, k]).map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
    }

    let q_n = sample_queries.min(num_nodes.max(1));
    let targets: Vec<u32> = (0..q_n).map(|i| ((i * 97) % num_nodes) as u32).collect();

    let mut csr_1hop_us = Vec::with_capacity(q_n);
    let mut csr_3hop_us = Vec::with_capacity(q_n);
    let mut sql_1hop_us = Vec::with_capacity(q_n);
    let mut sql_3hop_us = Vec::with_capacity(q_n);

    let mut st_1hop = conn
        .prepare("SELECT DISTINCT src FROM dep_edge WHERE dst = ?1")
        .map_err(|e| e.to_string())?;
    let mut st_3hop = conn
        .prepare(
            "WITH RECURSIVE
               h0(n) AS (VALUES(?1)),
               h1(n) AS (SELECT n FROM h0 UNION SELECT e.src FROM dep_edge e JOIN h0 ON e.dst = h0.n),
               h2(n) AS (SELECT n FROM h1 UNION SELECT e.src FROM dep_edge e JOIN h1 ON e.dst = h1.n),
               h3(n) AS (SELECT n FROM h2 UNION SELECT e.src FROM dep_edge e JOIN h2 ON e.dst = h2.n)
             SELECT n FROM h3",
        )
        .map_err(|e| e.to_string())?;

    let mut oracle_ok = true;
    for &t in &targets {
        let t0 = Instant::now();
        let c1: BTreeSet<u32> = csr.cited_by_1hop(t).iter().copied().collect();
        csr_1hop_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);

        let t1 = Instant::now();
        let c3 = csr.reverse_closure_khop(t, 3);
        csr_3hop_us.push(t1.elapsed().as_secs_f64() * 1_000_000.0);

        let s0 = Instant::now();
        let mut r1 = st_1hop.query(params![t]).map_err(|e| e.to_string())?;
        let mut s1_set = BTreeSet::new();
        while let Some(row) = r1.next().map_err(|e| e.to_string())? {
            s1_set.insert(row.get::<_, u32>(0).map_err(|e| e.to_string())?);
        }
        sql_1hop_us.push(s0.elapsed().as_secs_f64() * 1_000_000.0);

        let s1 = Instant::now();
        let mut r3 = st_3hop.query(params![t]).map_err(|e| e.to_string())?;
        let mut s3_set = BTreeSet::new();
        while let Some(row) = r3.next().map_err(|e| e.to_string())? {
            s3_set.insert(row.get::<_, u32>(0).map_err(|e| e.to_string())?);
        }
        sql_3hop_us.push(s1.elapsed().as_secs_f64() * 1_000_000.0);

        if c1 != s1_set || c3 != s3_set {
            oracle_ok = false;
        }
    }

    let ts = Instant::now();
    let sccs = csr.tarjan_scc();
    let scc_ms = ts.elapsed().as_secs_f64() * 1000.0;

    if !oracle_ok {
        return Err("CSR 역추적 결과가 SQLite 오라클과 일치하지 않습니다".into());
    }

    Ok(GraphAbReport {
        nodes: num_nodes,
        edges: csr.fwd_targets.len(),
        csr_ram_bytes: csr.ram_bytes(),
        csr_1hop_p50_us: pct(&mut csr_1hop_us.clone(), 0.50),
        csr_1hop_p95_us: pct(&mut csr_1hop_us, 0.95),
        csr_3hop_p95_us: pct(&mut csr_3hop_us, 0.95),
        csr_tarjan_scc_ms: scc_ms,
        scc_count: sccs.len(),
        sqlite_1hop_p95_us: pct(&mut sql_1hop_us, 0.95),
        sqlite_3hop_p95_us: pct(&mut sql_3hop_us, 0.95),
        oracle_closure_zero_diff: oracle_ok,
    })
}
