//! 2-해상도 `klaw.graph` 바이너리 포맷 + CSR/CSC + Tarjan SCC + Dominators (`#388` 6절 계약 3).
//!
//! 바이너리 섹션 순서:
//! `header(magic="KLWG", version=1, snap_date)` → `law_table` → `art_table` → `ext_sentinel_table`
//! → `fwd_csr` → `rev_csc` → `edge_meta`

use memmap2::{Mmap, MmapOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::Arc;

pub const GRAPH_MAGIC: &[u8; 4] = b"KLWG";
pub const GRAPH_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EdgeKind {
    Cite = 0,
    Junyong = 1,
    Delegate = 2,
    Amend = 3,
}

impl EdgeKind {
    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Cite),
            1 => Ok(Self::Junyong),
            2 => Ok(Self::Delegate),
            3 => Ok(Self::Amend),
            other => Err(format!("알 수 없는 EdgeKind: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawNode {
    pub law_id: String, // "kind:id"
    pub name: String,
    pub kind: String,
    pub mst: String,
    pub effective: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtNode {
    pub law_idx: u32,
    pub jo: u32,
    pub jo_br: u16,
    pub ord: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EdgeInput {
    pub src_law: String,
    pub dst_law: String,
    pub kind: EdgeKind,
    pub src_art_jo: u32,
    pub dst_art_jo: u32,
    /// true 이면 `dst_law` 는 외부 미해석 센티넬 테이블에 등록한다.
    pub is_external: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeMeta {
    pub kind: EdgeKind,
    pub src_art_jo: u32,
    pub dst_art_jo: u32,
}

/// 2-해상도 불변 그래프 (법령 노드 `0..laws.len()`, 외부 센티넬 `laws.len()..total_nodes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KlawGraph {
    pub snap_date: String,
    pub laws: Vec<LawNode>,
    pub arts: Vec<ArtNode>,
    pub ext_sentinels: Vec<String>,
    pub fwd_offsets: Vec<u32>,
    pub fwd_targets: Vec<u32>,
    pub fwd_meta: Vec<EdgeMeta>,
    pub rev_offsets: Vec<u32>,
    pub rev_sources: Vec<u32>,
    pub rev_edge_ids: Vec<u32>,
}

impl KlawGraph {
    /// 입력 노드·간선을 결정적으로 정렬해 CSR/CSC 그래프를 구축한다.
    /// `laws` 재정렬·중복 제거 시 `arts` 의 `law_idx`(입력 `laws` 기준 인덱스)를 정렬 뒤 인덱스로 안전하게 재매핑한다.
    pub fn build(snap_date: &str, mut laws: Vec<LawNode>, arts: Vec<ArtNode>, mut edges: Vec<EdgeInput>) -> Self {
        let old_law_ids: Vec<String> = laws.iter().map(|l| l.law_id.clone()).collect();
        laws.sort_by(|a, b| a.law_id.cmp(&b.law_id));
        laws.dedup_by(|a, b| a.law_id == b.law_id);
        let law_idx: HashMap<String, u32> = laws
            .iter()
            .enumerate()
            .map(|(i, l)| (l.law_id.clone(), i as u32))
            .collect();

        let mut ext_set: BTreeSet<String> = BTreeSet::new();
        for e in &edges {
            if e.is_external || !law_idx.contains_key(&e.dst_law) {
                ext_set.insert(e.dst_law.clone());
            }
        }
        let ext_sentinels: Vec<String> = ext_set.into_iter().collect();
        let base_ext = laws.len() as u32;
        let ext_idx: HashMap<String, u32> = ext_sentinels
            .iter()
            .enumerate()
            .map(|(i, s)| (s.clone(), base_ext + i as u32))
            .collect();

        let total_nodes = laws.len() + ext_sentinels.len();
        edges.sort();
        edges.dedup();

        let mut adj: Vec<Vec<(u32, EdgeMeta)>> = vec![Vec::new(); total_nodes];
        for e in edges {
            let Some(&u) = law_idx.get(&e.src_law) else { continue };
            let v = if e.is_external {
                *ext_idx.get(&e.dst_law).unwrap()
            } else if let Some(&id) = law_idx.get(&e.dst_law) {
                id
            } else {
                *ext_idx.get(&e.dst_law).unwrap()
            };
            adj[u as usize].push((
                v,
                EdgeMeta {
                    kind: e.kind,
                    src_art_jo: e.src_art_jo,
                    dst_art_jo: e.dst_art_jo,
                },
            ));
        }

        let mut fwd_offsets = Vec::with_capacity(total_nodes + 1);
        let mut fwd_targets = Vec::new();
        let mut fwd_meta = Vec::new();
        let mut rev_buckets: Vec<Vec<(u32, u32)>> = vec![Vec::new(); total_nodes];

        for (u, list) in adj.into_iter().enumerate() {
            fwd_offsets.push(fwd_targets.len() as u32);
            for (v, meta) in list {
                let eid = fwd_targets.len() as u32;
                fwd_targets.push(v);
                fwd_meta.push(meta);
                rev_buckets[v as usize].push((u as u32, eid));
            }
        }
        fwd_offsets.push(fwd_targets.len() as u32);

        let mut rev_offsets = Vec::with_capacity(total_nodes + 1);
        let mut rev_sources = Vec::new();
        let mut rev_edge_ids = Vec::new();
        for mut list in rev_buckets {
            list.sort_unstable();
            rev_offsets.push(rev_sources.len() as u32);
            for (u, eid) in list {
                rev_sources.push(u);
                rev_edge_ids.push(eid);
            }
        }
        rev_offsets.push(rev_sources.len() as u32);

        let mut remapped_arts = Vec::with_capacity(arts.len());
        for mut a in arts {
            if let Some(new_idx) = old_law_ids
                .get(a.law_idx as usize)
                .and_then(|lid| law_idx.get(lid))
                .copied()
            {
                a.law_idx = new_idx;
                remapped_arts.push(a);
            }
        }
        remapped_arts.sort_by_key(|a| (a.law_idx, a.jo, a.jo_br, a.ord));
        remapped_arts.dedup_by_key(|a| (a.law_idx, a.jo, a.jo_br, a.ord));
        Self {
            snap_date: snap_date.to_string(),
            laws,
            arts: remapped_arts,
            ext_sentinels,
            fwd_offsets,
            fwd_targets,
            fwd_meta,
            rev_offsets,
            rev_sources,
            rev_edge_ids,
        }
    }

    pub fn node_count(&self) -> usize {
        self.laws.len() + self.ext_sentinels.len()
    }

    pub fn edge_count(&self) -> usize {
        self.fwd_targets.len()
    }

    pub fn find_law_idx(&self, law_id: &str) -> Option<u32> {
        self.laws.binary_search_by(|l| l.law_id.as_str().cmp(law_id)).ok().map(|i| i as u32)
    }

    pub fn node_label(&self, idx: u32) -> String {
        let i = idx as usize;
        if i < self.laws.len() {
            self.laws[i].law_id.clone()
        } else {
            let ei = i - self.laws.len();
            format!("ext:{}", self.ext_sentinels[ei])
        }
    }

    /// 1-hop 정방향 인접 `(targets, metas)` 슬라이스. 호출당 할당이 없다.
    ///
    /// `cites` 는 `Vec` 을 만들기 때문에 대규모 그래프를 훑는 BFS·도달성 계산에서
    /// 노드마다 할당이 생긴다. 순회만 필요한 경로는 이 슬라이스를 쓴다.
    pub fn out_edges(&self, u: u32) -> (&[u32], &[EdgeMeta]) {
        let idx = u as usize;
        let s = self.fwd_offsets[idx] as usize;
        let e = self.fwd_offsets[idx + 1] as usize;
        (&self.fwd_targets[s..e], &self.fwd_meta[s..e])
    }

    /// 1-hop 역방향 피인용 원천 인덱스 슬라이스. 호출당 할당이 없다.
    pub fn in_sources(&self, v: u32) -> &[u32] {
        let idx = v as usize;
        let s = self.rev_offsets[idx] as usize;
        let e = self.rev_offsets[idx + 1] as usize;
        &self.rev_sources[s..e]
    }

    /// 1-hop 정방향 인용 목록 `(dst_idx, &EdgeMeta)`.
    pub fn cites(&self, u: u32) -> Vec<(u32, &EdgeMeta)> {
        let s = self.fwd_offsets[u as usize] as usize;
        let e = self.fwd_offsets[u as usize + 1] as usize;
        (s..e).map(|i| (self.fwd_targets[i], &self.fwd_meta[i])).collect()
    }

    /// 1-hop 역방향 피인용 목록 `(src_idx, &EdgeMeta)`.
    pub fn cited_by(&self, v: u32) -> Vec<(u32, &EdgeMeta)> {
        let s = self.rev_offsets[v as usize] as usize;
        let e = self.rev_offsets[v as usize + 1] as usize;
        (s..e).map(|i| (self.rev_sources[i], &self.fwd_meta[self.rev_edge_ids[i] as usize])).collect()
    }

    /// Tarjan 강연결요소(SCC). 크기 >= 2 인 순환 SCC 와 단일 자기루프 SCC 를 결정적 순서로 반환.
    pub fn tarjan_scc(&self) -> Vec<Vec<u32>> {
        let n = self.node_count();
        let mut index = 0u32;
        let mut indices = vec![u32::MAX; n];
        let mut lowlink = vec![0u32; n];
        let mut on_stack = vec![false; n];
        let mut stack: Vec<u32> = Vec::new();
        let mut sccs: Vec<Vec<u32>> = Vec::new();

        // 비재귀 Tarjan (대규모 그래프에서 스택 오버플로 방지)
        for start in 0..n {
            if indices[start] != u32::MAX {
                continue;
            }
            let mut call_stack: Vec<(usize, usize)> = vec![(start, self.fwd_offsets[start] as usize)];
            indices[start] = index;
            lowlink[start] = index;
            index += 1;
            stack.push(start as u32);
            on_stack[start] = true;

            while let Some((v, next_e)) = call_stack.last_mut() {
                let v_id = *v;
                let end_e = self.fwd_offsets[v_id + 1] as usize;
                if *next_e < end_e {
                    let w = self.fwd_targets[*next_e] as usize;
                    *next_e += 1;
                    if indices[w] == u32::MAX {
                        indices[w] = index;
                        lowlink[w] = index;
                        index += 1;
                        stack.push(w as u32);
                        on_stack[w] = true;
                        call_stack.push((w, self.fwd_offsets[w] as usize));
                    } else if on_stack[w] {
                        lowlink[v_id] = lowlink[v_id].min(indices[w]);
                    }
                } else {
                    if lowlink[v_id] == indices[v_id] {
                        let mut comp = Vec::new();
                        while let Some(w) = stack.pop() {
                            on_stack[w as usize] = false;
                            comp.push(w);
                            if w as usize == v_id {
                                break;
                            }
                        }
                        comp.sort_unstable();
                        let has_self_loop = comp.len() == 1 && {
                            let s = self.fwd_offsets[v_id] as usize;
                            let e = self.fwd_offsets[v_id + 1] as usize;
                            self.fwd_targets[s..e].contains(&(v_id as u32))
                        };
                        if comp.len() > 1 || has_self_loop {
                            sccs.push(comp);
                        }
                    }
                    call_stack.pop();
                    if let Some((parent, _)) = call_stack.last() {
                        lowlink[*parent] = lowlink[*parent].min(lowlink[v_id]);
                    }
                }
            }
        }
        sccs.sort();
        sccs
    }

    /// 주어진 루트에서 도달 가능한 노드의 지배자(immediate dominator) 맵을 계산한다.
    pub fn dominators(&self, root: u32) -> BTreeMap<u32, u32> {
        let n = self.node_count();
        let mut reachable = vec![false; n];
        let mut order = Vec::new();
        let mut q = VecDeque::new();
        reachable[root as usize] = true;
        q.push_back(root);
        while let Some(u) = q.pop_front() {
            order.push(u);
            let s = self.fwd_offsets[u as usize] as usize;
            let e = self.fwd_offsets[u as usize + 1] as usize;
            for &v in &self.fwd_targets[s..e] {
                if !reachable[v as usize] {
                    reachable[v as usize] = true;
                    q.push_back(v);
                }
            }
        }
        let mut dom: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        let all: BTreeSet<u32> = order.iter().copied().collect();
        for &u in &order {
            if u == root {
                dom.insert(u, [root].into_iter().collect());
            } else {
                dom.insert(u, all.clone());
            }
        }
        let mut preds_by_node: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for &u in &order {
            if u == root { continue; }
            let s = self.rev_offsets[u as usize] as usize;
            let e = self.rev_offsets[u as usize + 1] as usize;
            let preds: Vec<u32> = self.rev_sources[s..e]
                .iter()
                .copied()
                .filter(|p| reachable[*p as usize])
                .collect();
            preds_by_node.insert(u, preds);
        }
        let mut changed = true;
        while changed {
            changed = false;
            for &u in &order {
                if u == root { continue; }
                let Some(preds) = preds_by_node.get(&u) else { continue; };
                if preds.is_empty() { continue; }
                let mut inter = dom[&preds[0]].clone();
                for p in &preds[1..] {
                    inter.retain(|x| dom[p].contains(x));
                }
                inter.insert(u);
                if inter != dom[&u] {
                    dom.insert(u, inter);
                    changed = true;
                }
            }
        }
        let mut idom = BTreeMap::new();
        for &u in &order {
            if u == root { continue; }
            let mut strict: Vec<u32> = dom[&u].iter().copied().filter(|&x| x != u).collect();
            strict.sort_by_key(|x| std::cmp::Reverse(dom[x].len()));
            if let Some(&d) = strict.first() {
                idom.insert(u, d);
            }
        }
        idom
    }

    /// 결정적 바이너리 직렬화.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(GRAPH_MAGIC);
        buf.extend_from_slice(&GRAPH_VERSION.to_le_bytes());
        write_str(&mut buf, &self.snap_date);

        buf.extend_from_slice(&(self.laws.len() as u32).to_le_bytes());
        for l in &self.laws {
            write_str(&mut buf, &l.law_id);
            write_str(&mut buf, &l.name);
            write_str(&mut buf, &l.kind);
            write_str(&mut buf, &l.mst);
            write_str(&mut buf, &l.effective);
        }

        buf.extend_from_slice(&(self.arts.len() as u32).to_le_bytes());
        for a in &self.arts {
            buf.extend_from_slice(&a.law_idx.to_le_bytes());
            buf.extend_from_slice(&a.jo.to_le_bytes());
            buf.extend_from_slice(&a.jo_br.to_le_bytes());
            buf.extend_from_slice(&a.ord.to_le_bytes());
        }

        buf.extend_from_slice(&(self.ext_sentinels.len() as u32).to_le_bytes());
        for s in &self.ext_sentinels {
            write_str(&mut buf, s);
        }

        write_u32_vec(&mut buf, &self.fwd_offsets);
        write_u32_vec(&mut buf, &self.fwd_targets);
        buf.extend_from_slice(&(self.fwd_meta.len() as u32).to_le_bytes());
        for m in &self.fwd_meta {
            buf.push(m.kind as u8);
            buf.extend_from_slice(&m.src_art_jo.to_le_bytes());
            buf.extend_from_slice(&m.dst_art_jo.to_le_bytes());
        }

        write_u32_vec(&mut buf, &self.rev_offsets);
        write_u32_vec(&mut buf, &self.rev_sources);
        write_u32_vec(&mut buf, &self.rev_edge_ids);
        buf
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut cur = 0usize;
        if data.len() < 4 || &data[0..4] != GRAPH_MAGIC {
            return Err("klaw.graph 매직 헤더 불일치".into());
        }
        cur += 4;
        let ver = read_u32(data, &mut cur)?;
        if ver != GRAPH_VERSION {
            return Err(format!("지원하지 않는 klaw.graph 버전: {ver}"));
        }
        let snap_date = read_str(data, &mut cur)?;

        let n_laws = read_u32(data, &mut cur)? as usize;
        check_remaining(data, cur, n_laws, 20, "laws table")?;
        let mut laws = Vec::with_capacity(n_laws);
        for _ in 0..n_laws {
            laws.push(LawNode {
                law_id: read_str(data, &mut cur)?,
                name: read_str(data, &mut cur)?,
                kind: read_str(data, &mut cur)?,
                mst: read_str(data, &mut cur)?,
                effective: read_str(data, &mut cur)?,
            });
        }

        let n_arts = read_u32(data, &mut cur)? as usize;
        check_remaining(data, cur, n_arts, 12, "arts table")?;
        let mut arts = Vec::with_capacity(n_arts);
        for _ in 0..n_arts {
            arts.push(ArtNode {
                law_idx: read_u32(data, &mut cur)?,
                jo: read_u32(data, &mut cur)?,
                jo_br: read_u16(data, &mut cur)?,
                ord: read_u16(data, &mut cur)?,
            });
        }

        let n_ext = read_u32(data, &mut cur)? as usize;
        check_remaining(data, cur, n_ext, 4, "ext_sentinels table")?;
        let mut ext_sentinels = Vec::with_capacity(n_ext);
        for _ in 0..n_ext {
            ext_sentinels.push(read_str(data, &mut cur)?);
        }

        let fwd_offsets = read_u32_vec(data, &mut cur)?;
        let fwd_targets = read_u32_vec(data, &mut cur)?;
        let n_meta = read_u32(data, &mut cur)? as usize;
        check_remaining(data, cur, n_meta, 9, "fwd_meta table")?;
        let mut fwd_meta = Vec::with_capacity(n_meta);
        for _ in 0..n_meta {
            let k = read_u8(data, &mut cur)?;
            let src_art_jo = read_u32(data, &mut cur)?;
            let dst_art_jo = read_u32(data, &mut cur)?;
            fwd_meta.push(EdgeMeta {
                kind: EdgeKind::from_u8(k)?,
                src_art_jo,
                dst_art_jo,
            });
        }

        let rev_offsets = read_u32_vec(data, &mut cur)?;
        let rev_sources = read_u32_vec(data, &mut cur)?;
        let rev_edge_ids = read_u32_vec(data, &mut cur)?;
        if cur != data.len() {
            return Err(format!("klaw.graph 트레일링 바이트: {cur} != {}", data.len()));
        }
        let g = Self {
            snap_date,
            laws,
            arts,
            ext_sentinels,
            fwd_offsets,
            fwd_targets,
            fwd_meta,
            rev_offsets,
            rev_sources,
            rev_edge_ids,
        };
        g.validate_invariants()?;
        Ok(g)
    }

    /// 역직렬화된 CSR/CSC 그래프의 모든 인덱스·오프셋 불변식을 검증해 손상 파일에서의 슬라이스 패닉을 차단한다.
    pub fn validate_invariants(&self) -> Result<(), String> {
        let total_nodes = self
            .laws
            .len()
            .checked_add(self.ext_sentinels.len())
            .ok_or_else(|| String::from("klaw.graph 노드 수 오버플로"))?;
        if self.laws.windows(2).any(|w| w[0].law_id >= w[1].law_id) {
            return Err("laws 가 law_id 오름차순이 아니거나 중복이 있습니다".into());
        }
        let want_offsets = total_nodes
            .checked_add(1)
            .ok_or_else(|| String::from("klaw.graph 오프셋 길이 오버플로"))?;
        if self.fwd_offsets.len() != want_offsets {
            return Err(format!(
                "fwd_offsets 길이 불일치: {} != {}",
                self.fwd_offsets.len(),
                want_offsets
            ));
        }
        if self.rev_offsets.len() != want_offsets {
            return Err(format!(
                "rev_offsets 길이 불일치: {} != {}",
                self.rev_offsets.len(),
                want_offsets
            ));
        }
        if self.fwd_offsets.first().copied() != Some(0) || self.rev_offsets.first().copied() != Some(0) {
            return Err("CSR/CSC 시작 오프셋이 0이 아닙니다".into());
        }
        if self.fwd_offsets.windows(2).any(|w| w[0] > w[1]) {
            return Err("fwd_offsets 가 단조 비감소가 아닙니다".into());
        }
        if self.rev_offsets.windows(2).any(|w| w[0] > w[1]) {
            return Err("rev_offsets 가 단조 비감소가 아닙니다".into());
        }
        let n_edges = self.fwd_targets.len();
        let fwd_last = *self
            .fwd_offsets
            .last()
            .ok_or_else(|| String::from("fwd_offsets 가 비어 있습니다"))?;
        if fwd_last as usize != n_edges || self.fwd_meta.len() != n_edges {
            return Err("fwd_offsets 끝값 또는 fwd_meta 길이가 간선 수와 불일치".into());
        }
        let n_rev = self.rev_sources.len();
        let rev_last = *self
            .rev_offsets
            .last()
            .ok_or_else(|| String::from("rev_offsets 가 비어 있습니다"))?;
        if rev_last as usize != n_rev || self.rev_edge_ids.len() != n_rev {
            return Err("rev_offsets 끝값 또는 rev_edge_ids 길이가 역간선 수와 불일치".into());
        }
        if self.fwd_targets.iter().any(|&v| v as usize >= total_nodes) {
            return Err("fwd_targets 에 범위를 벗어난 노드 인덱스가 있습니다".into());
        }
        if self.rev_sources.iter().any(|&u| u as usize >= total_nodes) {
            return Err("rev_sources 에 범위를 벗어난 노드 인덱스가 있습니다".into());
        }
        if self.rev_edge_ids.iter().any(|&eid| eid as usize >= n_edges) {
            return Err("rev_edge_ids 에 범위를 벗어난 간선 인덱스가 있습니다".into());
        }
        if self.arts.iter().any(|a| a.law_idx as usize >= self.laws.len()) {
            return Err("arts 에 범위를 벗어난 law_idx 가 있습니다".into());
        }
        Ok(())
    }

    pub fn sha256_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.to_bytes());
        let d = h.finalize();
        let mut s = String::with_capacity(64);
        for b in d {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

fn write_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_u32_vec(buf: &mut Vec<u8>, v: &[u32]) {
    buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
    for &x in v {
        buf.extend_from_slice(&x.to_le_bytes());
    }
}

fn checked_end(len: usize, cur: usize, add: usize, what: &str) -> Result<usize, String> {
    let end = cur
        .checked_add(add)
        .ok_or_else(|| format!("klaw.graph {what} 오프셋 오버플로"))?;
    if end > len {
        return Err(format!("EOF reading {what}"));
    }
    Ok(end)
}

fn read_u8(data: &[u8], cur: &mut usize) -> Result<u8, String> {
    let end = checked_end(data.len(), *cur, 1, "u8")?;
    let v = data[*cur];
    *cur = end;
    Ok(v)
}

fn read_u16(data: &[u8], cur: &mut usize) -> Result<u16, String> {
    let end = checked_end(data.len(), *cur, 2, "u16")?;
    let v = u16::from_le_bytes([data[*cur], data[*cur + 1]]);
    *cur = end;
    Ok(v)
}

fn read_u32(data: &[u8], cur: &mut usize) -> Result<u32, String> {
    let end = checked_end(data.len(), *cur, 4, "u32")?;
    let v = u32::from_le_bytes([data[*cur], data[*cur + 1], data[*cur + 2], data[*cur + 3]]);
    *cur = end;
    Ok(v)
}

fn read_str_slice<'a>(data: &'a [u8], cur: &mut usize) -> Result<&'a str, String> {
    let n = read_u32(data, cur)? as usize;
    let end = checked_end(data.len(), *cur, n, "string")?;
    let s = std::str::from_utf8(&data[*cur..end]).map_err(|e| e.to_string())?;
    *cur = end;
    Ok(s)
}

fn read_str(data: &[u8], cur: &mut usize) -> Result<String, String> {
    read_str_slice(data, cur).map(str::to_string)
}

fn check_remaining(data: &[u8], cur: usize, count: usize, min_elem_bytes: usize, what: &str) -> Result<(), String> {
    let need = count
        .checked_mul(min_elem_bytes)
        .ok_or_else(|| format!("size overflow reading {what}"))?;
    let _ = checked_end(data.len(), cur, need, what)?;
    Ok(())
}

fn read_u32_vec(data: &[u8], cur: &mut usize) -> Result<Vec<u32>, String> {
    let n = read_u32(data, cur)? as usize;
    let byte_len = n
        .checked_mul(4)
        .ok_or_else(|| String::from("size overflow reading u32 vec"))?;
    let end = checked_end(data.len(), *cur, byte_len, "u32 vec")?;
    let slice = &data[*cur..end];
    *cur = end;
    let mut out = Vec::with_capacity(n);
    for chunk in slice.chunks_exact(4) {
        out.push(u32::from_le_bytes(chunk.try_into().unwrap()));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LawNodeView<'a> {
    pub law_id: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub mst: &'a str,
    pub effective: &'a str,
}

/// 그래프 뷰의 바이트 백킹 추상화.
///
/// 뷰 코드는 백킹 종류를 알지 못하고 [`GraphBacking::as_bytes`] 가 돌려주는 `&[u8]`
/// 슬라이스만 조회한다. 이후 유닉스 `mmap` 같은 파일 백킹을 추가해도
/// [`GraphLayout`] 검증과 조회 경로를 그대로 재사용할 수 있다.
#[derive(Debug, Clone)]
pub enum GraphBacking {
    /// 힙 백킹. 파일에서 읽은 `Vec<u8>` 을 `Arc` 로 감싸 한 벌만 상주시킨다.
    ///
    /// `Arc<[u8]>` 대신 `Arc<Vec<u8>>` 을 쓰는 이유는 `fs::read` 가 돌려준 버퍼를
    /// 복사 없이 그대로 백킹으로 넘기기 위해서다(`Arc::<[u8]>::from(Vec)` 은 복사한다).
    Heap(Arc<Vec<u8>>),
    /// 읽기 전용 `mmap` 백킹(로드맵 N7). 파일 페이지를 커널이 공유·회수하므로
    /// 프로세스가 파일 전체를 익명 메모리로 들고 있지 않는다.
    ///
    /// 매핑한 파일을 자르거나 줄이면 잘린 구간을 만질 때 SIGBUS 가 난다. 세대 파일은
    /// 불변이고 교체는 새 파일 + 매니페스트 `CURRENT` 원자 교체로만 하므로,
    /// 이 백킹은 "세대 파일은 불변" 불변식에 기대고 있다. 그래서 열 때 파일 길이를
    /// 매핑 길이와 대조하고, 짧아졌거나 매핑이 실패하면 호출자가 다른 백킹으로 폴백한다.
    Mmap(Arc<Mmap>),
}

impl GraphBacking {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Heap(data) => data.as_slice(),
            Self::Mmap(map) => map.as_ref(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Heap(_) => "heap",
            Self::Mmap(_) => "mmap",
        }
    }
}

/// `&[u8]` 슬라이스에서 검증한 `KLWG` v1 레이아웃(오프셋·개수).
///
/// [`GraphLayout::parse`] 는 매직 바이트·버전·문자열 UTF-8·파일 크기 대비 모든
/// 오프셋/길이 바운드·CSR/CSC 불변식을 슬라이스만으로 검증한다. 이 검증을 통과한
/// 레이아웃만 [`KlawGraphView`] 에 들어가므로, 손상 입력은 조회 경로에 도달하지 못한다.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GraphLayout {
    snap_date: (usize, usize),
    law_offsets: Vec<usize>,
    arts_off: usize,
    n_arts: usize,
    ext_offsets: Vec<usize>,
    total_nodes: usize,
    fwd_offsets_off: usize,
    fwd_targets_off: usize,
    fwd_meta_off: usize,
    n_edges: usize,
    rev_offsets_off: usize,
    rev_sources_off: usize,
    rev_edge_ids_off: usize,
    n_rev: usize,
}

impl GraphLayout {
    fn parse(buf: &[u8]) -> Result<Self, String> {
        Self::parse_inner(buf, true)
    }

    /// 빠른 검증 전용 얕은 레이아웃 파싱(로드맵 S1).
    ///
    /// 매직·버전·섹션 길이·오프셋 구조·전체 길이 불변식과 쿼리에 필요한 테이블 경계는
    /// 모두 확인하지만, 요소별 값(조문 `law_idx`, 간선 `EdgeKind`/대상 인덱스, 오프셋
    /// 단조 증가)을 전수 순회하지 않는다. 호출자는 **세대 검증 지문이 전체 SHA-256 으로
    /// 한 번 깊게 검증된 파일과 같은 바이트임을 이미 고정한 뒤**(`manifest.rs` 의 지문
    /// 대조: 크기·dev·ino·mtime·ctime·헤더·표본 해시)에만 이 파서를 써야 한다.
    fn parse_shallow(buf: &[u8]) -> Result<Self, String> {
        Self::parse_inner(buf, false)
    }

    fn parse_inner(buf: &[u8], deep: bool) -> Result<Self, String> {
        let mut cur = 0usize;
        if buf.len() < 4 || &buf[0..4] != GRAPH_MAGIC {
            return Err("klaw.graph 매직 헤더 불일치".into());
        }
        cur += 4;
        let ver = read_u32(buf, &mut cur)?;
        if ver != GRAPH_VERSION {
            return Err(format!("지원하지 않는 klaw.graph 버전: {ver}"));
        }

        let sd_len = read_u32(buf, &mut cur)? as usize;
        let snap_start = cur;
        let snap_end = checked_end(buf.len(), cur, sd_len, "snap_date")?;
        std::str::from_utf8(&buf[snap_start..snap_end])
            .map_err(|e| format!("klaw.graph snap_date UTF-8 오류: {e}"))?;
        let snap_date = (snap_start, snap_end);
        cur = snap_end;

        let n_laws = read_u32(buf, &mut cur)? as usize;
        check_remaining(buf, cur, n_laws, 20, "laws table")?;
        let mut law_offsets = Vec::with_capacity(n_laws);
        let mut prev_law_id: Option<&str> = None;
        for _ in 0..n_laws {
            law_offsets.push(cur);
            let law_id = read_str_slice(buf, &mut cur)?;
            if prev_law_id.is_some_and(|prev| prev >= law_id) {
                return Err("laws 가 law_id 오름차순이 아니거나 중복이 있습니다".into());
            }
            prev_law_id = Some(law_id);
            for _ in 0..4 {
                let _ = read_str_slice(buf, &mut cur)?;
            }
        }

        Self::parse_tail(buf, cur, n_laws, law_offsets, snap_date, deep)
    }

    /// mmap 백킹의 빠른 기동용 얕은 파싱(로드맵 S1).
    ///
    /// 법령 테이블(수 MB)을 mmap 페이지 폴트로 한 페이지씩 읽으면 콜드 오픈에서 수십 ms 가
    /// 들므로, 헤더·법령 테이블은 버퍼 읽기(`BufReader`)로 순차 읽어 오프셋만 모으고,
    /// 나머지 고정 크기 구간의 경계는 mmap 슬라이스에서 값 읽기 없이 계산한다.
    /// 깊은 검증(요소별 값)은 하지 않는다는 점은 [`Self::parse_shallow`] 와 같다.
    fn parse_shallow_mmap(file: &File, buf: &[u8]) -> Result<Self, String> {
        let file_len = buf.len() as u64;
        let mut r = BufReader::with_capacity(1 << 20, file);
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)
            .map_err(|e| format!("klaw.graph 헤더 읽기 실패: {e}"))?;
        if &magic != GRAPH_MAGIC {
            return Err("klaw.graph 매직 헤더 불일치".into());
        }
        let ver = read_u32_buffered(&mut r, "버전")?;
        if ver != GRAPH_VERSION {
            return Err(format!("지원하지 않는 klaw.graph 버전: {ver}"));
        }
        let sd_len = read_u32_buffered(&mut r, "snap_date 길이")? as usize;
        let snap_start = 12usize;
        let snap_end = snap_start
            .checked_add(sd_len)
            .ok_or_else(|| String::from("klaw.graph snap_date 길이 넘침"))?;
        if snap_end as u64 > file_len {
            return Err("klaw.graph snap_date 가 파일을 넘습니다".into());
        }
        let mut sd_buf = vec![0u8; sd_len];
        r.read_exact(&mut sd_buf)
            .map_err(|e| format!("klaw.graph snap_date 읽기 실패: {e}"))?;
        std::str::from_utf8(&sd_buf)
            .map_err(|e| format!("klaw.graph snap_date UTF-8 오류: {e}"))?;
        let mut pos = snap_end as u64;
        let n_laws = read_u32_buffered(&mut r, "법령 수")? as usize;
        pos += 4;
        let min_need = (n_laws as u64)
            .checked_mul(20)
            .ok_or_else(|| String::from("klaw.graph laws table 크기 넘침"))?;
        if pos
            .checked_add(min_need)
            .map_or(true, |end| end > file_len)
        {
            return Err("klaw.graph laws table 이 파일을 넘습니다".into());
        }
        let mut law_offsets = Vec::with_capacity(n_laws);
        let mut prev_law_id: Option<String> = None;
        let mut scratch: Vec<u8> = Vec::new();
        for _ in 0..n_laws {
            law_offsets.push(pos as usize);
            for k in 0..5 {
                let len = read_u32_buffered(&mut r, "문자열 길이")? as usize;
                pos += 4;
                let end = pos
                    .checked_add(len as u64)
                    .ok_or_else(|| String::from("klaw.graph 문자열 길이 넘침"))?;
                if end > file_len {
                    return Err("klaw.graph 문자열 길이가 파일을 넘습니다".into());
                }
                scratch.resize(len, 0);
                r.read_exact(&mut scratch)
                    .map_err(|e| format!("klaw.graph 문자열 읽기 실패: {e}"))?;
                if k == 0 {
                    let law_id = std::str::from_utf8(&scratch)
                        .map_err(|e| format!("klaw.graph law_id UTF-8 오류: {e}"))?;
                    if let Some(prev) = &prev_law_id {
                        if prev.as_str() >= law_id {
                            return Err("laws 가 law_id 오름차순이 아니거나 중복이 있습니다".into());
                        }
                    }
                    prev_law_id = Some(law_id.to_string());
                } else {
                    std::str::from_utf8(&scratch)
                        .map_err(|e| format!("klaw.graph 문자열 UTF-8 오류: {e}"))?;
                }
                pos = end;
            }
        }
        Self::parse_tail(
            buf,
            pos as usize,
            n_laws,
            law_offsets,
            (snap_start, snap_end),
            false,
        )
    }

    fn parse_tail(
        buf: &[u8],
        mut cur: usize,
        n_laws: usize,
        law_offsets: Vec<usize>,
        snap_date: (usize, usize),
        deep: bool,
    ) -> Result<Self, String> {
        let n_arts = read_u32(buf, &mut cur)? as usize;
        check_remaining(buf, cur, n_arts, 12, "arts table")?;
        let arts_off = cur;
        let arts_len = n_arts
            .checked_mul(12)
            .ok_or_else(|| String::from("size overflow reading arts table"))?;
        let arts_end = checked_end(buf.len(), arts_off, arts_len, "arts table")?;
        if deep {
            for chunk in buf[arts_off..arts_end].chunks_exact(12) {
                let law_idx = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if law_idx as usize >= n_laws {
                    return Err("arts 에 범위를 벗어난 law_idx 가 있습니다".into());
                }
            }
        }
        cur = arts_end;

        let n_ext = read_u32(buf, &mut cur)? as usize;
        check_remaining(buf, cur, n_ext, 4, "ext_sentinels table")?;
        let mut ext_offsets = Vec::with_capacity(n_ext);
        for _ in 0..n_ext {
            ext_offsets.push(cur);
            let _ = read_str_slice(buf, &mut cur)?;
        }

        let (fwd_offsets_off, n_fwd_off) = skip_u32_vec(buf, &mut cur)?;
        let (fwd_targets_off, n_edges) = skip_u32_vec(buf, &mut cur)?;
        let n_meta = read_u32(buf, &mut cur)? as usize;
        check_remaining(buf, cur, n_meta, 9, "fwd_meta table")?;
        let fwd_meta_off = cur;
        let meta_len = n_meta
            .checked_mul(9)
            .ok_or_else(|| String::from("size overflow reading fwd_meta table"))?;
        let meta_end = checked_end(buf.len(), fwd_meta_off, meta_len, "fwd_meta table")?;
        if deep {
            for chunk in buf[fwd_meta_off..meta_end].chunks_exact(9) {
                let _ = EdgeKind::from_u8(chunk[0])?;
            }
        }
        cur = meta_end;

        let (rev_offsets_off, n_rev_off) = skip_u32_vec(buf, &mut cur)?;
        let (rev_sources_off, n_rev) = skip_u32_vec(buf, &mut cur)?;
        let (rev_edge_ids_off, n_rev_eids) = skip_u32_vec(buf, &mut cur)?;
        if cur != buf.len() {
            return Err(format!("klaw.graph 트레일링 바이트: {cur} != {}", buf.len()));
        }

        let total_nodes = n_laws
            .checked_add(n_ext)
            .ok_or_else(|| String::from("klaw.graph 노드 수 오버플로"))?;
        let want_offsets = total_nodes
            .checked_add(1)
            .ok_or_else(|| String::from("klaw.graph 오프셋 길이 오버플로"))?;
        if n_fwd_off != want_offsets || n_rev_off != want_offsets {
            return Err("CSR/CSC 오프셋 길이 불일치".into());
        }
        if n_meta != n_edges {
            return Err("fwd_meta 길이가 간선 수와 불일치".into());
        }
        if n_rev_eids != n_rev {
            return Err("rev_edge_ids 길이가 역간선 수와 불일치".into());
        }

        let fwd_off_bytes = buf_slice(buf, fwd_offsets_off, n_fwd_off, "fwd_offsets")?;
        let rev_off_bytes = buf_slice(buf, rev_offsets_off, n_rev_off, "rev_offsets")?;
        if fwd_off_bytes[0..4] != [0, 0, 0, 0] || rev_off_bytes[0..4] != [0, 0, 0, 0] {
            return Err("CSR/CSC 시작 오프셋이 0이 아닙니다".into());
        }
        let last_u32 = |bytes: &[u8]| -> u32 {
            let n = bytes.len();
            u32::from_le_bytes(bytes[n - 4..n].try_into().unwrap())
        };
        if deep {
            let mut prev = 0u32;
            for chunk in fwd_off_bytes[4..].chunks_exact(4) {
                let v = u32::from_le_bytes(chunk.try_into().unwrap());
                if v < prev {
                    return Err("fwd_offsets 가 단조 비감소가 아닙니다".into());
                }
                prev = v;
            }
            if prev as usize != n_edges {
                return Err("fwd_offsets 끝값 또는 fwd_meta 길이가 간선 수와 불일치".into());
            }
            let mut prev_r = 0u32;
            for chunk in rev_off_bytes[4..].chunks_exact(4) {
                let v = u32::from_le_bytes(chunk.try_into().unwrap());
                if v < prev_r {
                    return Err("rev_offsets 가 단조 비감소가 아닙니다".into());
                }
                prev_r = v;
            }
            if prev_r as usize != n_rev {
                return Err("rev_offsets 끝값 또는 rev_edge_ids 길이가 역간선 수와 불일치".into());
            }
        } else {
            // 얕은 경로: 단조성 전수 검사 대신 끝값만 확인한다(시작·끝 값은 구조 불변식).
            if last_u32(fwd_off_bytes) as usize != n_edges {
                return Err("fwd_offsets 끝값 또는 fwd_meta 길이가 간선 수와 불일치".into());
            }
            if last_u32(rev_off_bytes) as usize != n_rev {
                return Err("rev_offsets 끝값 또는 rev_edge_ids 길이가 역간선 수와 불일치".into());
            }
        }

        let fwd_targets_bytes = buf_slice(buf, fwd_targets_off, n_edges, "fwd_targets")?;
        let rev_sources_bytes = buf_slice(buf, rev_sources_off, n_rev, "rev_sources")?;
        let rev_edge_ids_bytes = buf_slice(buf, rev_edge_ids_off, n_rev, "rev_edge_ids")?;
        if deep {
            for chunk in fwd_targets_bytes.chunks_exact(4) {
                let v = u32::from_le_bytes(chunk.try_into().unwrap());
                if v as usize >= total_nodes {
                    return Err("fwd_targets 에 범위를 벗어난 노드 인덱스가 있습니다".into());
                }
            }
            for (src_chunk, eid_chunk) in rev_sources_bytes
                .chunks_exact(4)
                .zip(rev_edge_ids_bytes.chunks_exact(4))
            {
                let src = u32::from_le_bytes(src_chunk.try_into().unwrap());
                if src as usize >= total_nodes {
                    return Err("rev_sources 에 범위를 벗어난 노드 인덱스가 있습니다".into());
                }
                let eid = u32::from_le_bytes(eid_chunk.try_into().unwrap());
                if eid as usize >= n_edges {
                    return Err("rev_edge_ids 에 범위를 벗어난 간선 인덱스가 있습니다".into());
                }
            }
        }

        Ok(Self {
            snap_date,
            law_offsets,
            arts_off,
            n_arts,
            ext_offsets,
            total_nodes,
            fwd_offsets_off,
            fwd_targets_off,
            fwd_meta_off,
            n_edges,
            rev_offsets_off,
            rev_sources_off,
            rev_edge_ids_off,
            n_rev,
        })
    }
}

#[inline]
fn view_str<'a>(data: &'a [u8], cur: &mut usize) -> Result<&'a str, String> {
    read_str_slice(data, cur)
}

#[inline]
fn read_u32_buffered<R: Read>(r: &mut R, what: &str) -> Result<u32, String> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)
        .map_err(|e| format!("klaw.graph {what} 읽기 실패: {e}"))?;
    Ok(u32::from_le_bytes(b))
}

#[inline]
fn skip_u32_vec(data: &[u8], cur: &mut usize) -> Result<(usize, usize), String> {
    let n = read_u32(data, cur)? as usize;
    let byte_len = n
        .checked_mul(4)
        .ok_or_else(|| String::from("size overflow reading u32 vec"))?;
    let end = checked_end(data.len(), *cur, byte_len, "u32 vec")?;
    let off = *cur;
    *cur = end;
    Ok((off, n))
}

#[inline]
fn buf_slice<'a>(
    data: &'a [u8],
    off: usize,
    count_u32: usize,
    what: &str,
) -> Result<&'a [u8], String> {
    let byte_len = count_u32
        .checked_mul(4)
        .ok_or_else(|| format!("size overflow reading {what}"))?;
    let end = checked_end(data.len(), off, byte_len, what)?;
    Ok(&data[off..end])
}

#[inline]
fn read_u32_at(data: &[u8], base_off: usize, idx: usize) -> u32 {
    let p = base_off + idx * 4;
    u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]])
}

#[inline]
fn edge_meta_at(buf: &[u8], meta_off: usize, eid: usize) -> EdgeMeta {
    let p = meta_off + eid * 9;
    let mb = &buf[p..p + 9];
    EdgeMeta {
        kind: EdgeKind::from_u8(mb[0]).unwrap_or(EdgeKind::Cite),
        src_art_jo: u32::from_le_bytes(mb[1..5].try_into().unwrap()),
        dst_art_jo: u32::from_le_bytes(mb[5..9].try_into().unwrap()),
    }
}

/// Zero-copy `KLWG` v1 그래프 뷰.
///
/// 백킹은 [`GraphBacking`] 으로 분리되어 있고, 이 구조체의 조회 코드는
/// `backing.as_bytes()` 가 돌려주는 `&[u8]` 슬라이스만 사용한다. 문자열·CSR/CSC
/// 배열을 힙으로 복사하지 않으며, 레이아웃 검증(`GraphLayout::parse`)을 통과한
/// 바이트만 조회에 사용한다.
#[derive(Debug, Clone)]
pub struct KlawGraphView {
    backing: GraphBacking,
    layout: GraphLayout,
}

impl KlawGraphView {
    /// 파일을 읽어 힙 백킹 뷰를 만든다. 손상 입력은 [`GraphLayout::parse`] 에서 거부한다.
    ///
    /// 읽은 버퍼를 복사하지 않고 그대로 백킹으로 넘긴다.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        Self::from_file_with(path, true)
    }

    /// `deep_check` 가 false 이면 얕은 레이아웃 파싱([`GraphLayout::parse_shallow`])만 한다.
    /// 세대 검증 지문이 파일 동일성을 이미 고정한 빠른 기동 전용이다.
    pub fn from_file_with(path: &Path, deep_check: bool) -> Result<Self, String> {
        let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_shared_with(Arc::new(raw), deep_check)
    }

    /// 소형 파일·테스트용 바이트 입력 경로. 입력을 힙으로 복사해 뷰를 만든다.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        Self::from_shared(Arc::new(data.to_vec()))
    }

    /// 호출자가 소유한 `Arc<[u8]>` 을 백킹으로 사용한다(불가피하게 한 번 복사한다).
    pub fn from_arc(data: Arc<[u8]>) -> Result<Self, String> {
        Self::from_shared(Arc::new(data.to_vec()))
    }

    /// 파일을 읽기 전용으로 매핑해 `mmap` 백킹 뷰를 만든다(로드맵 N7).
    ///
    /// 파일을 읽어 오지 않고 페이지를 그때그때 매핑하므로 콜드 오픈에서 150MB 읽기(1.4~1.7초)가
    /// 사라지고, 만진 페이지만 RSS 에 잡힌다(파일 백킹이라 회수 가능). 레이아웃 검증은
    /// 매핑한 바이트에 그대로 한다(손상 파일은 여기서 거부된다).
    pub fn from_file_mmap(path: &Path) -> Result<Self, String> {
        Self::from_file_mmap_with(path, true)
    }

    /// `deep_check` 가 false 이면 매핑한 뒤 얕은 레이아웃 파싱만 한다(로드맵 S1 빠른 기동).
    pub fn from_file_mmap_with(path: &Path, deep_check: bool) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if len == 0 {
            return Err(format!("{}: 빈 파일은 매핑할 수 없습니다", path.display()));
        }
        // SAFETY: 세대 그래프 파일은 불변이다(교체는 새 파일 + CURRENT 원자 교체). 매핑 구간을
        // 자르는 경로는 저장소에 없고, 열 때 길이를 확인한다. 이 불변식이 깨지면 잘린 구간
        // 접근이 SIGBUS 가 되므로 문서와 시험(`mmap_backing_survives_generation_replacement`)이
        // 그 계약을 고정한다.
        let map = unsafe {
            MmapOptions::new()
                .len(len as usize)
                .map(&file)
                .map_err(|e| format!("{}: mmap 실패: {e}", path.display()))?
        };
        let backing = GraphBacking::Mmap(Arc::new(map));
        let layout = if deep_check {
            GraphLayout::parse(backing.as_bytes())?
        } else {
            GraphLayout::parse_shallow_mmap(&file, backing.as_bytes())?
        };
        Ok(Self { backing, layout })
    }

    /// 호출자가 소유한 버퍼를 복사 없이 백킹으로 쓴다.
    pub fn from_shared(data: Arc<Vec<u8>>) -> Result<Self, String> {
        Self::from_shared_with(data, true)
    }

    /// `deep_check` 가 false 이면 얕은 레이아웃 파싱만 한다(로드맵 S1 빠른 기동).
    pub fn from_shared_with(data: Arc<Vec<u8>>, deep_check: bool) -> Result<Self, String> {
        let backing = GraphBacking::Heap(data);
        let layout = if deep_check {
            GraphLayout::parse(backing.as_bytes())?
        } else {
            GraphLayout::parse_shallow(backing.as_bytes())?
        };
        Ok(Self { backing, layout })
    }

    /// 백킹 바이트 전체(검증용). 조회 경로는 이 슬라이스를 쓰지 않는다.
    pub fn raw_bytes(&self) -> &[u8] {
        self.backing.as_bytes()
    }

    /// 현재 백킹 종류(`"heap"`/`"mmap"`). 측정·로그용.
    pub fn backing_kind(&self) -> &'static str {
        self.backing.kind()
    }

    #[inline]
    fn bytes(&self) -> &[u8] {
        self.backing.as_bytes()
    }

    pub fn snap_date(&self) -> &str {
        let (s, e) = self.layout.snap_date;
        std::str::from_utf8(&self.bytes()[s..e]).unwrap_or("")
    }

    pub fn laws_len(&self) -> usize {
        self.layout.law_offsets.len()
    }

    pub fn arts_len(&self) -> usize {
        self.layout.n_arts
    }

    pub fn ext_sentinels_len(&self) -> usize {
        self.layout.ext_offsets.len()
    }

    pub fn node_count(&self) -> usize {
        self.layout.total_nodes
    }

    pub fn edge_count(&self) -> usize {
        self.layout.n_edges
    }

    pub fn rev_edge_count(&self) -> usize {
        self.layout.n_rev
    }

    pub fn law(&self, idx: usize) -> Option<LawNodeView<'_>> {
        let off = *self.layout.law_offsets.get(idx)?;
        let mut cur = off;
        let buf = self.bytes();
        let law_id = view_str(buf, &mut cur).ok()?;
        let name = view_str(buf, &mut cur).ok()?;
        let kind = view_str(buf, &mut cur).ok()?;
        let mst = view_str(buf, &mut cur).ok()?;
        let effective = view_str(buf, &mut cur).ok()?;
        Some(LawNodeView {
            law_id,
            name,
            kind,
            mst,
            effective,
        })
    }

    #[inline]
    fn law_id_at(&self, idx: usize) -> &str {
        let mut cur = self.layout.law_offsets[idx];
        view_str(self.bytes(), &mut cur).unwrap_or("")
    }

    /// `idx` 번째 법령의 `law_id` 만 돌려준다. 법령이 `law_id` 오름차순이라는
    /// 레이아웃 불변식 위에서 정렬 순회(검색 색인 구축 등)가 쓴다.
    pub fn law_id(&self, idx: usize) -> Option<&str> {
        if idx < self.layout.law_offsets.len() {
            Some(self.law_id_at(idx))
        } else {
            None
        }
    }

    pub fn find_law_idx(&self, law_id: &str) -> Option<u32> {
        let mut lo = 0usize;
        let mut hi = self.layout.law_offsets.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.law_id_at(mid).cmp(law_id) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid as u32),
            }
        }
        None
    }

    pub fn art(&self, idx: usize) -> Option<ArtNode> {
        if idx >= self.layout.n_arts {
            return None;
        }
        let p = self.layout.arts_off + idx * 12;
        let buf = &self.bytes()[p..p + 12];
        Some(ArtNode {
            law_idx: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            jo: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            jo_br: u16::from_le_bytes(buf[8..10].try_into().unwrap()),
            ord: u16::from_le_bytes(buf[10..12].try_into().unwrap()),
        })
    }

    pub fn ext_sentinel(&self, idx: usize) -> Option<&str> {
        let mut cur = *self.layout.ext_offsets.get(idx)?;
        view_str(self.bytes(), &mut cur).ok()
    }

    pub fn cites_iter(&self, u: u32) -> impl Iterator<Item = (u32, EdgeMeta)> + '_ {
        let buf = self.bytes();
        let (s, e) = if (u as usize) < self.layout.total_nodes {
            (
                read_u32_at(buf, self.layout.fwd_offsets_off, u as usize) as usize,
                read_u32_at(buf, self.layout.fwd_offsets_off, u as usize + 1) as usize,
            )
        } else {
            (0, 0)
        };
        let targets_off = self.layout.fwd_targets_off;
        let meta_off = self.layout.fwd_meta_off;
        (s..e).map(move |i| {
            let target = read_u32_at(buf, targets_off, i);
            let meta = edge_meta_at(buf, meta_off, i);
            (target, meta)
        })
    }

    pub fn cited_by_iter(&self, v: u32) -> impl Iterator<Item = (u32, EdgeMeta)> + '_ {
        let buf = self.bytes();
        let (s, e) = if (v as usize) < self.layout.total_nodes {
            (
                read_u32_at(buf, self.layout.rev_offsets_off, v as usize) as usize,
                read_u32_at(buf, self.layout.rev_offsets_off, v as usize + 1) as usize,
            )
        } else {
            (0, 0)
        };
        let sources_off = self.layout.rev_sources_off;
        let edge_ids_off = self.layout.rev_edge_ids_off;
        let meta_off = self.layout.fwd_meta_off;
        (s..e).map(move |i| {
            let src = read_u32_at(buf, sources_off, i);
            let eid = read_u32_at(buf, edge_ids_off, i);
            let meta = edge_meta_at(buf, meta_off, eid as usize);
            (src, meta)
        })
    }

    /// 정방향 인접 간선 구간 `[s, e)` (간선 인덱스).
    #[inline]
    fn fwd_range(&self, u: u32) -> (usize, usize) {
        if (u as usize) < self.layout.total_nodes {
            (
                read_u32_at(self.bytes(), self.layout.fwd_offsets_off, u as usize) as usize,
                read_u32_at(self.bytes(), self.layout.fwd_offsets_off, u as usize + 1) as usize,
            )
        } else {
            (0, 0)
        }
    }

    /// 역방향 인접 구간 `[s, e)` (역간선 인덱스).
    #[inline]
    fn rev_range(&self, v: u32) -> (usize, usize) {
        if (v as usize) < self.layout.total_nodes {
            (
                read_u32_at(self.bytes(), self.layout.rev_offsets_off, v as usize) as usize,
                read_u32_at(self.bytes(), self.layout.rev_offsets_off, v as usize + 1) as usize,
            )
        } else {
            (0, 0)
        }
    }

    #[inline]
    fn art_law_idx(&self, idx: usize) -> u32 {
        let p = self.layout.arts_off + idx * 12;
        let buf = &self.bytes()[p..p + 12];
        u32::from_le_bytes(buf[0..4].try_into().unwrap())
    }

    /// `law_idx` 에 속한 조문 구간 `[s, e)` (조문 테이블 인덱스).
    ///
    /// `arts` 테이블은 `(law_idx, jo, jo_br, ord)` 오름차순 불변식(`KlawGraph::build` 와
    /// 직렬화 순서)을 따르므로 이진 탐색으로 경계를 찾는다. 전 조문을 훑던
    /// `arts.iter().filter(...)` 와 결과가 같다.
    pub fn arts_range(&self, law_idx: u32) -> (usize, usize) {
        let n = self.layout.n_arts;
        let mut lo = 0usize;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.art_law_idx(mid) < law_idx {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let start = lo;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.art_law_idx(mid) <= law_idx {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        (start, lo)
    }
}

/// 소유 그래프 노드의 차용 뷰. `KlawGraph` 와 `KlawGraphView` 가 같은 필드 집합을
/// 돌려주게 하는 공통 타입이다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LawRef<'a> {
    pub law_id: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub mst: &'a str,
    pub effective: &'a str,
}

impl<'a> From<&'a LawNode> for LawRef<'a> {
    fn from(n: &'a LawNode) -> Self {
        Self {
            law_id: &n.law_id,
            name: &n.name,
            kind: &n.kind,
            mst: &n.mst,
            effective: &n.effective,
        }
    }
}

impl<'a> From<LawNodeView<'a>> for LawRef<'a> {
    fn from(n: LawNodeView<'a>) -> Self {
        Self {
            law_id: n.law_id,
            name: n.name,
            kind: n.kind,
            mst: n.mst,
            effective: n.effective,
        }
    }
}

/// 정방향 1-hop 간선 순회자. 소유 그래프는 슬라이스 둘을 zip 하고,
/// 뷰는 바이트 슬라이스에서 레코드를 읽는다. 호출당 할당이 없다.
pub enum OutEdgeIter<'a> {
    Owned {
        targets: std::slice::Iter<'a, u32>,
        metas: std::slice::Iter<'a, EdgeMeta>,
    },
    View {
        buf: &'a [u8],
        targets_off: usize,
        meta_off: usize,
        idx: usize,
        end: usize,
    },
}

impl Iterator for OutEdgeIter<'_> {
    type Item = (u32, EdgeMeta);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Owned { targets, metas } => Some((*targets.next()?, metas.next()?.clone())),
            Self::View {
                buf,
                targets_off,
                meta_off,
                idx,
                end,
            } => {
                if *idx >= *end {
                    return None;
                }
                let target = read_u32_at(buf, *targets_off, *idx);
                let meta = edge_meta_at(buf, *meta_off, *idx);
                *idx += 1;
                Some((target, meta))
            }
        }
    }
}

/// 역방향 1-hop 원천 순회자.
pub enum InSourceIter<'a> {
    Owned(std::slice::Iter<'a, u32>),
    View {
        buf: &'a [u8],
        sources_off: usize,
        idx: usize,
        end: usize,
    },
}

impl Iterator for InSourceIter<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Owned(it) => it.next().copied(),
            Self::View {
                buf,
                sources_off,
                idx,
                end,
            } => {
                if *idx >= *end {
                    return None;
                }
                let src = read_u32_at(buf, *sources_off, *idx);
                *idx += 1;
                Some(src)
            }
        }
    }
}

/// 한 법령의 조문 순회자. 두 백킹 모두 `(law_idx, jo, jo_br, ord)` 오름차순을 유지한다.
pub enum LawArtsIter<'a> {
    Owned(std::slice::Iter<'a, ArtNode>),
    View {
        buf: &'a [u8],
        arts_off: usize,
        idx: usize,
        end: usize,
    },
}

impl Iterator for LawArtsIter<'_> {
    type Item = ArtNode;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Owned(it) => it.next().cloned(),
            Self::View {
                buf,
                arts_off,
                idx,
                end,
            } => {
                if *idx >= *end {
                    return None;
                }
                let p = *arts_off + *idx * 12;
                let rec = &buf[p..p + 12];
                *idx += 1;
                Some(ArtNode {
                    law_idx: u32::from_le_bytes(rec[0..4].try_into().unwrap()),
                    jo: u32::from_le_bytes(rec[4..8].try_into().unwrap()),
                    jo_br: u16::from_le_bytes(rec[8..10].try_into().unwrap()),
                    ord: u16::from_le_bytes(rec[10..12].try_into().unwrap()),
                })
            }
        }
    }
}

/// Plane 1 그래프 읽기 경로가 쓰는 공통 접근자.
///
/// 소유 `KlawGraph`(파싱된 `Vec`/CSR)와 제로카피 `KlawGraphView`(파일 바이트 백킹)를
/// 같은 메서드 집합으로 다룬다. 서빙 코드는 백킹을 알지 못하므로 두 경로의 조회·순회
/// 규칙이 한 곳에 모이고, 응답 동치는 [`GraphStore`] 수준에서 시험한다.
#[derive(Debug, Clone)]
pub enum GraphStore {
    Owned(KlawGraph),
    View(KlawGraphView),
}

impl GraphStore {
    pub fn owned(graph: KlawGraph) -> Self {
        Self::Owned(graph)
    }

    pub fn view(view: KlawGraphView) -> Self {
        Self::View(view)
    }

    /// 실제 백킹 종류. `"owned"`(파싱된 소유 구조) 또는 `"view"`(제로카피 바이트 뷰).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Owned(_) => "owned",
            Self::View(_) => "view",
        }
    }

    /// 백킹 구현 세부 이름(`"heap_owned"` / `"heap"`). 진단·로그용.
    pub fn backing_detail(&self) -> &'static str {
        match self {
            Self::Owned(_) => "heap_owned",
            Self::View(v) => v.backing_kind(),
        }
    }

    pub fn snap_date(&self) -> &str {
        match self {
            Self::Owned(g) => &g.snap_date,
            Self::View(v) => v.snap_date(),
        }
    }

    pub fn laws_len(&self) -> usize {
        match self {
            Self::Owned(g) => g.laws.len(),
            Self::View(v) => v.laws_len(),
        }
    }

    pub fn arts_len(&self) -> usize {
        match self {
            Self::Owned(g) => g.arts.len(),
            Self::View(v) => v.arts_len(),
        }
    }

    pub fn ext_sentinels_len(&self) -> usize {
        match self {
            Self::Owned(g) => g.ext_sentinels.len(),
            Self::View(v) => v.ext_sentinels_len(),
        }
    }

    pub fn node_count(&self) -> usize {
        match self {
            Self::Owned(g) => g.node_count(),
            Self::View(v) => v.node_count(),
        }
    }

    pub fn edge_count(&self) -> usize {
        match self {
            Self::Owned(g) => g.edge_count(),
            Self::View(v) => v.edge_count(),
        }
    }

    pub fn find_law_idx(&self, law_id: &str) -> Option<u32> {
        match self {
            Self::Owned(g) => g.find_law_idx(law_id),
            Self::View(v) => v.find_law_idx(law_id),
        }
    }

    pub fn law(&self, idx: usize) -> Option<LawRef<'_>> {
        match self {
            Self::Owned(g) => g.laws.get(idx).map(LawRef::from),
            Self::View(v) => v.law(idx).map(LawRef::from),
        }
    }

    /// `idx` 번째 법령의 `law_id` 만 읽는다(법령이 `law_id` 오름차순임을 이용해
    /// 이분 탐색 없이 두 정렬을 맞추며 훑을 때 쓴다).
    pub fn law_id(&self, idx: usize) -> Option<&str> {
        match self {
            Self::Owned(g) => g.laws.get(idx).map(|l| l.law_id.as_str()),
            Self::View(v) => v.law_id(idx),
        }
    }

    pub fn ext_sentinel(&self, idx: usize) -> Option<&str> {
        match self {
            Self::Owned(g) => g.ext_sentinels.get(idx).map(|s| s.as_str()),
            Self::View(v) => v.ext_sentinel(idx),
        }
    }

    /// 1-hop 정방향 간선. 소유 그래프에서도 할당이 없다(슬라이스 zip).
    pub fn out_edges(&self, u: u32) -> OutEdgeIter<'_> {
        match self {
            Self::Owned(g) => {
                let idx = u as usize;
                if idx + 1 < g.fwd_offsets.len() {
                    let s = g.fwd_offsets[idx] as usize;
                    let e = g.fwd_offsets[idx + 1] as usize;
                    OutEdgeIter::Owned {
                        targets: g.fwd_targets[s..e].iter(),
                        metas: g.fwd_meta[s..e].iter(),
                    }
                } else {
                    OutEdgeIter::Owned {
                        targets: [].iter(),
                        metas: [].iter(),
                    }
                }
            }
            Self::View(v) => {
                let (s, e) = v.fwd_range(u);
                OutEdgeIter::View {
                    buf: v.bytes(),
                    targets_off: v.layout.fwd_targets_off,
                    meta_off: v.layout.fwd_meta_off,
                    idx: s,
                    end: e,
                }
            }
        }
    }

    /// 1-hop 역방향 원천.
    pub fn in_sources(&self, v_id: u32) -> InSourceIter<'_> {
        match self {
            Self::Owned(g) => {
                let idx = v_id as usize;
                if idx + 1 < g.rev_offsets.len() {
                    let s = g.rev_offsets[idx] as usize;
                    let e = g.rev_offsets[idx + 1] as usize;
                    InSourceIter::Owned(g.rev_sources[s..e].iter())
                } else {
                    InSourceIter::Owned([].iter())
                }
            }
            Self::View(v) => {
                let (s, e) = v.rev_range(v_id);
                InSourceIter::View {
                    buf: v.bytes(),
                    sources_off: v.layout.rev_sources_off,
                    idx: s,
                    end: e,
                }
            }
        }
    }

    /// 1-hop 역방향 원천을 [`Self::in_sources`] 와 같은 순서로 방문한다(콜백).
    ///
    /// 순회자와 값은 같지만 백킹 분기를 루프 밖으로 빼므로, 영향 폐포처럼 역간선을
    /// 수백만 번 도는 경로에서 항목당 enum match 가 사라진다(로드맵 S3-후속 1).
    pub fn for_each_in_source(&self, v_id: u32, mut f: impl FnMut(u32)) {
        match self {
            Self::Owned(g) => {
                let idx = v_id as usize;
                if idx + 1 < g.rev_offsets.len() {
                    let s = g.rev_offsets[idx] as usize;
                    let e = g.rev_offsets[idx + 1] as usize;
                    for &src in &g.rev_sources[s..e] {
                        f(src);
                    }
                }
            }
            Self::View(v) => {
                let (s, e) = v.rev_range(v_id);
                // `e <= s` 는 빈 구간이다(종전 순회자도 아무것도 내지 않았다).
                if e <= s {
                    return;
                }
                let buf = v.bytes();
                let base = v.layout.rev_sources_off + s * 4;
                let end = base + (e - s) * 4;
                for chunk in buf[base..end].chunks_exact(4) {
                    f(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
        }
    }

    /// 한 법령의 조문들. `(law_idx, jo, jo_br, ord)` 오름차순이며, 전 조문을 훑는
    /// `arts.iter().filter(...)` 와 결과가 같다.
    pub fn law_arts(&self, law_idx: u32) -> LawArtsIter<'_> {
        match self {
            Self::Owned(g) => {
                let lo = g.arts.partition_point(|a| a.law_idx < law_idx);
                let hi = g.arts.partition_point(|a| a.law_idx <= law_idx);
                LawArtsIter::Owned(g.arts[lo..hi].iter())
            }
            Self::View(v) => {
                let (s, e) = v.arts_range(law_idx);
                LawArtsIter::View {
                    buf: v.bytes(),
                    arts_off: v.layout.arts_off,
                    idx: s,
                    end: e,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_graph() -> KlawGraph {
        let laws = vec![
            LawNode { law_id: "법률:001".into(), name: "A법".into(), kind: "법률".into(), mst: "100".into(), effective: "20260101".into() },
            LawNode { law_id: "법률:002".into(), name: "B법".into(), kind: "법률".into(), mst: "101".into(), effective: "20260101".into() },
            LawNode { law_id: "대통령령:003".into(), name: "A법 시행령".into(), kind: "대통령령".into(), mst: "102".into(), effective: "20260101".into() },
        ];
        let edges = vec![
            EdgeInput { src_law: "법률:001".into(), dst_law: "법률:002".into(), kind: EdgeKind::Cite, src_art_jo: 1, dst_art_jo: 2, is_external: false },
            EdgeInput { src_law: "법률:002".into(), dst_law: "법률:001".into(), kind: EdgeKind::Junyong, src_art_jo: 2, dst_art_jo: 1, is_external: false },
            EdgeInput { src_law: "법률:001".into(), dst_law: "대통령령:003".into(), kind: EdgeKind::Delegate, src_art_jo: 3, dst_art_jo: 1, is_external: false },
            EdgeInput { src_law: "대통령령:003".into(), dst_law: "미수집법령".into(), kind: EdgeKind::Cite, src_art_jo: 1, dst_art_jo: 0, is_external: true },
        ];
        let arts = vec![
            ArtNode { law_idx: 0, jo: 1, jo_br: 0, ord: 0 },
            ArtNode { law_idx: 1, jo: 2, jo_br: 0, ord: 0 },
            ArtNode { law_idx: 2, jo: 1, jo_br: 2, ord: 0 },
        ];
        KlawGraph::build("2026-12-14", laws, arts, edges)
    }

    /// N7: mmap 뷰는 힙 뷰와 같은 값을 주고, 세대 파일이 다른 파일로 교체돼도(rename)
    /// 이미 열린 매핑은 이전 세대를 그대로 읽는다. 잘린·손상 파일은 열 때 거부한다.
    #[test]
    fn mmap_view_matches_heap_and_survives_generation_replacement() {
        let dir = std::env::temp_dir().join(format!("klaw_graph_mmap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("klaw.graph");
        let bytes = sample_graph().to_bytes();
        std::fs::write(&path, &bytes).unwrap();

        let heap = KlawGraphView::from_file(&path).unwrap();
        let mmap = KlawGraphView::from_file_mmap(&path).unwrap();
        let first_law = heap.law(0).unwrap().law_id.to_string();
        assert_eq!(heap.backing_kind(), "heap");
        assert_eq!(mmap.backing_kind(), "mmap");
        assert_eq!(heap.laws_len(), mmap.laws_len());
        assert_eq!(heap.arts_len(), mmap.arts_len());
        assert_eq!(heap.edge_count(), mmap.edge_count());
        for i in 0..mmap.laws_len() {
            assert_eq!(
                heap.law(i).map(|l| (l.law_id.to_string(), l.name.to_string())),
                mmap.law(i).map(|l| (l.law_id.to_string(), l.name.to_string()))
            );
        }
        let (lo, hi) = mmap.arts_range(0);
        assert_eq!(hi - lo, 1, "법률:001 의 조문 수");
        assert_eq!(mmap.art(lo), heap.art(lo));

        // 다른 세대 파일로 교체(rename)한 뒤에도 이미 열린 매핑은 이전 세대를 준다.
        let replacement = dir.join("klaw.graph.new");
        let mut other = KlawGraph::build(
            "2026-12-15",
            vec![LawNode {
                law_id: "법률:999".into(),
                name: "새법".into(),
                kind: "법률".into(),
                mst: "999".into(),
                effective: "20261231".into(),
            }],
            vec![],
            vec![],
        )
        .to_bytes();
        std::fs::write(&replacement, &other).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_eq!(mmap.snap_date(), "2026-12-14");
        assert_eq!(mmap.law(0).unwrap().law_id, first_law);
        let reopened = KlawGraphView::from_file_mmap(&path).unwrap();
        assert_eq!(reopened.snap_date(), "2026-12-15");
        assert_eq!(reopened.law(0).unwrap().law_id, "법률:999");

        // 잘린 파일과 손상된 파일은 열리지 않는다(매핑 뒤 레이아웃 검증에서 거부).
        let short = dir.join("short.graph");
        std::fs::write(&short, &bytes[..bytes.len() / 2]).unwrap();
        assert!(KlawGraphView::from_file_mmap(&short).is_err(), "잘린 파일을 받아들였다");
        let mut corrupt = bytes.clone();
        corrupt[0] = b'X';
        let bad = dir.join("bad.graph");
        std::fs::write(&bad, &corrupt).unwrap();
        assert!(KlawGraphView::from_file_mmap(&bad).is_err(), "매직이 틀린 파일을 받아들였다");
        let empty = dir.join("empty.graph");
        std::fs::write(&empty, b"").unwrap();
        assert!(KlawGraphView::from_file_mmap(&empty).is_err(), "빈 파일을 받아들였다");
        other.clear();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn graph_roundtrip_is_deterministic_and_supports_scc_and_dominators() {
        let g1 = sample_graph();
        let g2 = sample_graph();
        assert_eq!(g1.to_bytes(), g2.to_bytes());
        assert_eq!(g1.sha256_hex(), g2.sha256_hex());

        let dec = KlawGraph::from_bytes(&g1.to_bytes()).unwrap();
        assert_eq!(dec, g1);
        assert_eq!(dec.ext_sentinels, vec!["미수집법령".to_string()]);

        let a = dec.find_law_idx("법률:001").unwrap();
        let b = dec.find_law_idx("법률:002").unwrap();
        let c = dec.find_law_idx("대통령령:003").unwrap();
        assert_eq!(dec.cites(a).len(), 2);
        assert_eq!(dec.cited_by(b).len(), 1);

        let sccs = dec.tarjan_scc();
        assert_eq!(sccs, vec![vec![a, b]]);

        let doms = dec.dominators(a);
        assert_eq!(doms.get(&c), Some(&a));
    }

    #[test]
    fn build_remaps_art_law_idx_across_unsorted_and_duplicate_laws() {
        let laws = vec![
            LawNode { law_id: "법률:900".into(), name: "후순위법".into(), kind: "법률".into(), mst: "1".into(), effective: "20260101".into() },
            LawNode { law_id: "법률:100".into(), name: "선순위법".into(), kind: "법률".into(), mst: "2".into(), effective: "20260101".into() },
            LawNode { law_id: "법률:900".into(), name: "후순위법중복".into(), kind: "법률".into(), mst: "1".into(), effective: "20260101".into() },
        ];
        // 입력 시점 인덱스: 0 -> 법률:900 (제9조), 1 -> 법률:100 (제1조), 2 -> 법률:900 중복 (제9조의2)
        let arts = vec![
            ArtNode { law_idx: 0, jo: 9, jo_br: 0, ord: 0 },
            ArtNode { law_idx: 1, jo: 1, jo_br: 0, ord: 0 },
            ArtNode { law_idx: 2, jo: 9, jo_br: 2, ord: 0 },
        ];
        let g = KlawGraph::build("2026-12-14", laws, arts, vec![]);
        assert_eq!(g.laws.len(), 2);
        let idx_100 = g.find_law_idx("법률:100").unwrap();
        let idx_900 = g.find_law_idx("법률:900").unwrap();
        assert_eq!(idx_100, 0);
        assert_eq!(idx_900, 1);
        assert_eq!(
            g.arts,
            vec![
                ArtNode { law_idx: idx_100, jo: 1, jo_br: 0, ord: 0 },
                ArtNode { law_idx: idx_900, jo: 9, jo_br: 0, ord: 0 },
                ArtNode { law_idx: idx_900, jo: 9, jo_br: 2, ord: 0 },
            ]
        );
    }

    #[test]
    fn from_bytes_rejects_corrupted_csr_invariants() {
        let mut bad = sample_graph();
        bad.fwd_targets[0] = 9999;
        let bytes = bad.to_bytes();
        assert!(KlawGraph::from_bytes(&bytes).is_err());

        let mut bad_off = sample_graph();
        bad_off.fwd_offsets.pop();
        assert!(KlawGraph::from_bytes(&bad_off.to_bytes()).is_err());
    }

    fn temp_graph_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "klaw_graph_phase5b_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("klaw.graph")
    }

    fn assert_all_views_reject(bytes: &[u8]) {
        assert!(
            KlawGraph::from_bytes(bytes).is_err(),
            "KlawGraph::from_bytes accepted corrupt input"
        );
        assert!(
            KlawGraphView::from_bytes(bytes).is_err(),
            "KlawGraphView::from_bytes accepted corrupt input"
        );
        assert!(
            KlawGraphView::from_arc(Arc::from(bytes)).is_err(),
            "KlawGraphView::from_arc accepted corrupt input"
        );
    }

    fn assert_view_matches_owned(view: &KlawGraphView, g: &KlawGraph) {
        assert_eq!(view.backing_kind(), "heap");
        assert_eq!(view.snap_date(), g.snap_date);
        assert_eq!(view.laws_len(), g.laws.len());
        assert_eq!(view.arts_len(), g.arts.len());
        assert_eq!(view.ext_sentinels_len(), g.ext_sentinels.len());
        assert_eq!(view.node_count(), g.node_count());
        assert_eq!(view.edge_count(), g.edge_count());
        assert_eq!(view.rev_edge_count(), g.rev_sources.len());

        for (i, l) in g.laws.iter().enumerate() {
            let lv = view.law(i).unwrap();
            assert_eq!(lv.law_id, l.law_id);
            assert_eq!(lv.name, l.name);
            assert_eq!(lv.kind, l.kind);
            assert_eq!(lv.mst, l.mst);
            assert_eq!(lv.effective, l.effective);
            assert_eq!(view.find_law_idx(&l.law_id), g.find_law_idx(&l.law_id));
        }
        assert!(view.law(g.laws.len()).is_none());
        assert!(view.find_law_idx("법률:999").is_none());

        for (i, a) in g.arts.iter().enumerate() {
            assert_eq!(view.art(i), Some(a.clone()));
        }
        assert!(view.art(g.arts.len()).is_none());

        for (i, s) in g.ext_sentinels.iter().enumerate() {
            assert_eq!(view.ext_sentinel(i), Some(s.as_str()));
        }
        assert!(view.ext_sentinel(g.ext_sentinels.len()).is_none());

        for u in 0..g.node_count() as u32 {
            let owned_cites: Vec<(u32, EdgeMeta)> = g
                .cites(u)
                .into_iter()
                .map(|(v, m)| (v, m.clone()))
                .collect();
            let view_cites: Vec<(u32, EdgeMeta)> = view.cites_iter(u).collect();
            assert_eq!(view_cites, owned_cites);

            let owned_cited_by: Vec<(u32, EdgeMeta)> = g
                .cited_by(u)
                .into_iter()
                .map(|(v, m)| (v, m.clone()))
                .collect();
            let view_cited_by: Vec<(u32, EdgeMeta)> = view.cited_by_iter(u).collect();
            assert_eq!(view_cited_by, owned_cited_by);
        }
        assert_eq!(view.cites_iter(view.node_count() as u32).count(), 0);
        assert_eq!(view.cited_by_iter(view.node_count() as u32).count(), 0);
    }

    #[test]
    fn graph_view_backings_match_owned_graph_byte_for_byte() {
        let g = sample_graph();
        let bytes = g.to_bytes();
        let path = temp_graph_path("roundtrip");
        std::fs::write(&path, &bytes).unwrap();

        let views = vec![
            KlawGraphView::from_bytes(&bytes).unwrap(),
            KlawGraphView::from_arc(Arc::from(bytes.clone())).unwrap(),
            KlawGraphView::from_file(&path).unwrap(),
            KlawGraphView::from_bytes(&bytes).unwrap().clone(),
        ];
        for view in &views {
            assert_view_matches_owned(view, &g);
        }
        assert_eq!(g.to_bytes(), bytes);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn truncated_inputs_at_every_boundary_return_error_without_panicking() {
        let bytes = sample_graph().to_bytes();
        for len in 0..bytes.len() {
            assert_all_views_reject(&bytes[..len]);
        }
    }

    #[test]
    fn invalid_magic_version_and_trailing_bytes_are_rejected() {
        let valid = sample_graph().to_bytes();
        for magic in [b"XXXX", b"KLW\0", b"klwg"] {
            let mut bad = valid.clone();
            bad[0..4].copy_from_slice(magic);
            assert_all_views_reject(&bad);
        }
        for ver in [0u32, 2, u32::MAX] {
            let mut bad = valid.clone();
            bad[4..8].copy_from_slice(&ver.to_le_bytes());
            assert_all_views_reject(&bad);
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_all_views_reject(&trailing);
        assert_all_views_reject(&[]);
    }

    #[test]
    fn out_of_range_offsets_and_invariants_are_rejected() {
        let mut g = sample_graph();
        g.arts[0].law_idx = g.laws.len() as u32;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.fwd_targets[0] = g.node_count() as u32;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.rev_sources[0] = g.node_count() as u32;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.rev_edge_ids[0] = g.edge_count() as u32;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.fwd_offsets[0] = 1;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        *g.fwd_offsets.last_mut().unwrap() += 1;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        if let Some(idx) = g.fwd_offsets.iter().position(|&v| v > 0) {
            if idx + 1 < g.fwd_offsets.len() {
                g.fwd_offsets[idx + 1] = 0;
                assert_all_views_reject(&g.to_bytes());
            }
        }

        let mut g = sample_graph();
        g.rev_offsets[0] = 1;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        *g.rev_offsets.last_mut().unwrap() += 1;
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        if let Some(idx) = g.rev_offsets.iter().position(|&v| v > 0) {
            if idx + 1 < g.rev_offsets.len() {
                g.rev_offsets[idx + 1] = 0;
                assert_all_views_reject(&g.to_bytes());
            }
        }

        let mut g = sample_graph();
        g.fwd_offsets.pop();
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.rev_offsets.pop();
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.fwd_meta.pop();
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.rev_edge_ids.pop();
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.laws.swap(0, 1);
        assert_all_views_reject(&g.to_bytes());

        let mut g = sample_graph();
        g.laws[1].law_id = g.laws[0].law_id.clone();
        assert_all_views_reject(&g.to_bytes());
    }

    #[test]
    fn raw_byte_offset_and_overflow_boundaries_are_rejected_without_panics() {
        let valid = sample_graph().to_bytes();
        let layout = GraphLayout::parse(&valid).unwrap();

        let mut bad = valid.clone();
        bad[layout.snap_date.0] = 0xFF;
        assert_all_views_reject(&bad);

        let mut bad = valid.clone();
        bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_all_views_reject(&bad);

        let mut bad = valid.clone();
        let first_law = layout.law_offsets[0];
        bad[first_law..first_law + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_all_views_reject(&bad);

        let n_laws_off = layout.law_offsets[0] - 4;
        let n_arts_off = layout.arts_off - 4;
        let arts_end = layout.arts_off + layout.n_arts * 12;
        let n_ext_off = layout
            .ext_offsets
            .first()
            .map(|off| off - 4)
            .unwrap_or(arts_end);
        let count_offsets = [
            n_laws_off,
            n_arts_off,
            n_ext_off,
            layout.fwd_offsets_off - 4,
            layout.fwd_targets_off - 4,
            layout.fwd_meta_off - 4,
            layout.rev_offsets_off - 4,
            layout.rev_sources_off - 4,
            layout.rev_edge_ids_off - 4,
        ];
        for off in count_offsets {
            let mut bad = valid.clone();
            bad[off..off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_all_views_reject(&bad);
        }

        let mut bad = valid.clone();
        bad[layout.fwd_meta_off] = 0xFF;
        assert_all_views_reject(&bad);

        let total_nodes = layout.total_nodes as u32;
        let mut bad = valid.clone();
        bad[layout.fwd_targets_off..layout.fwd_targets_off + 4]
            .copy_from_slice(&total_nodes.to_le_bytes());
        assert_all_views_reject(&bad);

        let mut bad = valid.clone();
        bad[layout.rev_sources_off..layout.rev_sources_off + 4]
            .copy_from_slice(&total_nodes.to_le_bytes());
        assert_all_views_reject(&bad);

        let mut bad = valid.clone();
        bad[layout.rev_edge_ids_off..layout.rev_edge_ids_off + 4]
            .copy_from_slice(&(layout.n_edges as u32).to_le_bytes());
        assert_all_views_reject(&bad);

        let mut bad = valid.clone();
        bad[layout.arts_off..layout.arts_off + 4]
            .copy_from_slice(&(layout.law_offsets.len() as u32).to_le_bytes());
        assert_all_views_reject(&bad);

        let last_off_pos = layout.fwd_offsets_off + layout.total_nodes * 4;
        let mut bad = valid.clone();
        bad[last_off_pos..last_off_pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_all_views_reject(&bad);
    }

    #[test]
    fn single_byte_mutations_never_panic_and_valid_views_are_lookup_safe() {
        let bytes = sample_graph().to_bytes();
        for i in 0..bytes.len() {
            for mask in [0x00u8, 0x80u8, 0xFFu8] {
                let mut mutated = bytes.clone();
                mutated[i] ^= mask;
                let _ = KlawGraph::from_bytes(&mutated);
                if let Ok(view) = KlawGraphView::from_bytes(&mutated) {
                    for idx in 0..view.laws_len() {
                        let _ = view.law(idx);
                    }
                    for idx in 0..view.arts_len() {
                        let _ = view.art(idx);
                    }
                    for idx in 0..view.ext_sentinels_len() {
                        let _ = view.ext_sentinel(idx);
                    }
                    for u in 0..=view.node_count() as u32 {
                        let _ = view.cites_iter(u).count();
                        let _ = view.cited_by_iter(u).count();
                    }
                    let _ = view.find_law_idx("법률:001");
                }
            }
        }
    }

    #[test]
    fn file_view_rejects_corrupt_files_and_tracks_generation_replacement() {
        let path = temp_graph_path("file_backing");
        let g1 = sample_graph();
        let b1 = g1.to_bytes();

        std::fs::write(&path, &b1).unwrap();
        let view1 = KlawGraphView::from_file(&path).unwrap();
        assert_view_matches_owned(&view1, &g1);

        let mut bad = b1.clone();
        bad[0..4].copy_from_slice(b"NOPE");
        std::fs::write(&path, &bad).unwrap();
        assert!(KlawGraphView::from_file(&path).is_err());

        std::fs::write(&path, &b1[..b1.len() - 1]).unwrap();
        assert!(KlawGraphView::from_file(&path).is_err());

        std::fs::write(&path, &b1).unwrap();
        let old_view = KlawGraphView::from_file(&path).unwrap();
        let mut g2 = sample_graph();
        g2.snap_date = "2026-12-15".into();
        let b2 = g2.to_bytes();
        let tmp = path.with_extension("new");
        std::fs::write(&tmp, &b2).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let new_view = KlawGraphView::from_file(&path).unwrap();
        assert_eq!(old_view.snap_date(), g1.snap_date);
        assert_eq!(new_view.snap_date(), g2.snap_date);

        // 힙 백킹은 파일 내용을 읽어 두므로 열린 뒤의 절단·교체·삭제에 영향을 받지 않는다.
        // 향후 mmap 백킹은 같은 절단에서 SIGBUS가 날 수 있으므로 별도 계약과 테스트가 필요하다.
        {
            let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.set_len(0).unwrap();
        }
        assert_view_matches_owned(&old_view, &g1);
        assert_view_matches_owned(&new_view, &g2);

        std::fs::remove_file(&path).unwrap();
        assert_view_matches_owned(&old_view, &g1);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn random_graph(seed: u64, n_laws: usize, n_edges: usize) -> KlawGraph {
        // 결정적 의사난수(테스트 전용). 외부 크레이트 없이 같은 입력에서 같은 그래프를 만든다.
        let mut state = seed | 1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let laws: Vec<LawNode> = (0..n_laws)
            .map(|i| LawNode {
                law_id: format!("법률:{:04}", (i * 7) % n_laws),
                name: format!("합성법{i}"),
                kind: "법률".into(),
                mst: format!("{}", 1000 + i),
                effective: "20260101".into(),
            })
            .collect();
        let mut edges = Vec::with_capacity(n_edges);
        for _ in 0..n_edges {
            let a = (next() as usize) % n_laws;
            let b = (next() as usize) % n_laws;
            let kind = match next() % 4 {
                0 => EdgeKind::Cite,
                1 => EdgeKind::Junyong,
                2 => EdgeKind::Delegate,
                _ => EdgeKind::Amend,
            };
            edges.push(EdgeInput {
                src_law: format!("법률:{a:04}"),
                dst_law: if next() % 11 == 0 {
                    format!("미수집:{}", next() % 5)
                } else {
                    format!("법률:{b:04}")
                },
                kind,
                src_art_jo: (next() % 5) as u32,
                dst_art_jo: (next() % 5) as u32,
                is_external: false,
            });
        }
        let mut arts = Vec::new();
        for law in 0..n_laws {
            for jo in 0..3u32 {
                if next() % 4 == 0 {
                    continue;
                }
                arts.push(ArtNode {
                    law_idx: law as u32,
                    jo,
                    jo_br: (next() % 2) as u16,
                    ord: (next() % 2) as u16,
                });
            }
        }
        KlawGraph::build("2026-12-17", laws, arts, edges)
    }

    fn assert_stores_agree(owned: &GraphStore, view: &GraphStore) {
        assert_eq!(owned.kind(), "owned");
        assert_eq!(view.kind(), "view");
        assert_eq!(owned.snap_date(), view.snap_date());
        assert_eq!(owned.laws_len(), view.laws_len());
        assert_eq!(owned.arts_len(), view.arts_len());
        assert_eq!(owned.ext_sentinels_len(), view.ext_sentinels_len());
        assert_eq!(owned.node_count(), view.node_count());
        assert_eq!(owned.edge_count(), view.edge_count());
        // 법령 노드 전수: id·이름·종류·mst·시행일과 조문 순서가 같아야 한다.
        for idx in 0..owned.node_count() {
            let a = owned.law(idx);
            let b = view.law(idx);
            assert_eq!(a, b, "law {idx} 불일치");
            let arts_a: Vec<ArtNode> = owned.law_arts(idx as u32).collect();
            let arts_b: Vec<ArtNode> = view.law_arts(idx as u32).collect();
            assert_eq!(arts_a, arts_b, "law {idx} 조문 불일치");
            // 이진 탐색 구간이 전 조문 필터와 같은지 확인한다.
            let filtered: Vec<ArtNode> = match owned {
                GraphStore::Owned(g) => g
                    .arts
                    .iter()
                    .filter(|a| a.law_idx == idx as u32)
                    .cloned()
                    .collect(),
                GraphStore::View(_) => unreachable!(),
            };
            assert_eq!(arts_a, filtered, "law {idx} 조문 구간 불일치");
            let out_a: Vec<(u32, EdgeMeta)> = owned.out_edges(idx as u32).collect();
            let out_b: Vec<(u32, EdgeMeta)> = view.out_edges(idx as u32).collect();
            assert_eq!(out_a, out_b, "law {idx} 정방향 간선 불일치");
            let in_a: Vec<u32> = owned.in_sources(idx as u32).collect();
            let in_b: Vec<u32> = view.in_sources(idx as u32).collect();
            assert_eq!(in_a, in_b, "law {idx} 역방향 원천 불일치");
        }
        for idx in 0..owned.ext_sentinels_len() {
            assert_eq!(owned.ext_sentinel(idx), view.ext_sentinel(idx));
        }
        // 범위 밖 인덱스는 양쪽 모두 빈 결과여야 한다.
        let out_of_range = owned.node_count() as u32 + 3;
        assert_eq!(
            owned.out_edges(out_of_range).count(),
            view.out_edges(out_of_range).count()
        );
        assert_eq!(
            owned.in_sources(out_of_range).count(),
            view.in_sources(out_of_range).count()
        );
        assert_eq!(
            owned.law_arts(out_of_range).count(),
            view.law_arts(out_of_range).count()
        );
        assert!(owned.law(owned.laws_len() + 2).is_none());
        assert!(view.law(view.laws_len() + 2).is_none());
    }

    #[test]
    fn graph_store_owned_and_view_agree_on_random_graphs() {
        for (seed, laws, edges) in [(1u64, 32usize, 200usize), (7, 4, 12), (0x528, 120, 900)] {
            let g = random_graph(seed, laws, edges);
            let bytes = g.to_bytes();
            let owned = GraphStore::owned(KlawGraph::from_bytes(&bytes).unwrap());
            let view = GraphStore::view(KlawGraphView::from_bytes(&bytes).unwrap());
            assert_stores_agree(&owned, &view);
            // 같은 바이트에서 다시 만든 소유 그래프도 동일하다(직렬화 왕복 불변).
            assert_eq!(g, *match &owned {
                GraphStore::Owned(g) => g,
                _ => unreachable!(),
            });
        }
    }

    #[test]
    fn graph_store_law_arts_range_matches_full_scan_with_dense_and_empty_laws() {
        // 조문이 몰린 법령과 조문이 하나도 없는 법령이 섞인 그래프에서 구간 탐색을 확인한다.
        let laws = vec![
            LawNode { law_id: "법률:001".into(), name: "A".into(), kind: "법률".into(), mst: "1".into(), effective: "20260101".into() },
            LawNode { law_id: "법률:002".into(), name: "B".into(), kind: "법률".into(), mst: "2".into(), effective: "20260101".into() },
            LawNode { law_id: "법률:003".into(), name: "C".into(), kind: "법률".into(), mst: "3".into(), effective: "20260101".into() },
        ];
        let arts = vec![
            ArtNode { law_idx: 0, jo: 1, jo_br: 0, ord: 0 },
            ArtNode { law_idx: 0, jo: 2, jo_br: 0, ord: 0 },
            ArtNode { law_idx: 0, jo: 2, jo_br: 1, ord: 0 },
            ArtNode { law_idx: 2, jo: 1, jo_br: 0, ord: 0 },
        ];
        let g = KlawGraph::build("2026-12-17", laws, arts, vec![]);
        let bytes = g.to_bytes();
        let view = KlawGraphView::from_bytes(&bytes).unwrap();
        assert_eq!(view.arts_range(0), (0, 3));
        assert_eq!(view.arts_range(1), (3, 3));
        assert_eq!(view.arts_range(2), (3, 4));
        assert_eq!(view.arts_range(3), (4, 4));
        let store = GraphStore::owned(g);
        assert_eq!(store.law_arts(0).count(), 3);
        assert_eq!(store.law_arts(1).count(), 0);
        assert_eq!(store.law_arts(2).count(), 1);
        assert_eq!(store.law_arts(3).count(), 0);
    }
}
