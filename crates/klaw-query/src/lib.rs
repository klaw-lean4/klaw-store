//! Klaw Plane 1 질의·영향분석·재검증·검색 라이브러리 (`#388` Part 4).

use klaw_store::graph::{ArtNode, KlawGraph};
use klaw_store::ingest::{
    load_store_abbreviations, StoredAbbreviation, StoredConflict, StoredNorm, StoredUnitSurface,
};
use klaw_store::key::Provenance12;
use klaw_store::manifest::{load_generation_manifest, LawManifestRow, StoreManifest};
use klaw_store::pack::UnitPackReader;
use klaw_store::search_idx::{score_one_norm, NormSearchIndexReader};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// 한국어 법령명·조문 가운뎃점 폴딩 (`dot_fold`): `·` / `ㆍ` / `・` / 공백 정규화.
pub fn dot_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '·' | 'ㆍ' | '・' | '•' | ' ' | '\t' | '\n' | '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn bigrams_folded(folded: &str) -> BTreeSet<String> {
    let chars: Vec<char> = folded.chars().collect();
    let mut out = BTreeSet::new();
    if chars.len() < 2 {
        if !folded.is_empty() {
            out.insert(folded.to_string());
        }
        return out;
    }
    for w in chars.windows(2) {
        let mut bg = String::with_capacity(8);
        bg.push(w[0]);
        bg.push(w[1]);
        out.insert(bg);
    }
    out
}

/// 2-gram 토큰 집합 생성 (`libkiwi` 미설치 환경 폴백).
pub fn bigrams(s: &str) -> BTreeSet<String> {
    bigrams_folded(&dot_fold(s))
}

/// 법률 핵심 복합명사 사전 최장일치 + 2-gram 하이브리드 토큰화 (`libkiwi` 미설치 오프라인 폴백).
pub fn legal_tokens(s: &str) -> BTreeSet<String> {
    const LEGAL_DICT: &[&str] = &[
        "시행규칙", "시행령", "대통령령", "총리령", "지방자치단체", "심의위원회",
        "과태료", "과징금", "행정규칙", "준용한다", "위임", "보존하여야", "신고하여야",
    ];
    let folded = dot_fold(s);
    let mut toks = bigrams_folded(&folded);
    for &kw in LEGAL_DICT {
        if folded.contains(kw) {
            toks.insert(format!("dict:{kw}"));
        }
    }
    toks
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub kind: String,
    pub law_id: String,
    pub name: String,
    pub loc: String,
    pub snippet: String,
    pub score: usize,
}

/// `dot_fold` 부분 문자열 일치 + 법령사전/2-gram 겹침 점수로 법령명을 검색한다.
pub fn search_laws(graph: &KlawGraph, query: &str, limit: usize) -> Vec<SearchHit> {
    search_laws_with_abrv(graph, &[], query, limit)
}

/// 공식 약칭(`lsAbrv`, 예: `10ㆍ27법난법`)을 함께 대조해 법령명을 검색한다.
pub fn search_laws_with_abrv(
    graph: &KlawGraph,
    abrvs: &[StoredAbbreviation],
    query: &str,
    limit: usize,
) -> Vec<SearchHit> {
    let q_fold = dot_fold(query);
    if q_fold.is_empty() {
        return Vec::new();
    }
    let q_toks = legal_tokens(query);
    let mut abrv_by_law: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for a in abrvs {
        abrv_by_law
            .entry(a.law_id.as_str())
            .or_default()
            .push(a.abrv.as_str());
    }
    let mut hits = Vec::new();
    for l in &graph.laws {
        let n_fold = dot_fold(&l.name);
        let mut exact_bonus = if n_fold.contains(&q_fold) { 1000 } else { 0 };
        let mut matched_abrv: Option<&str> = None;
        if let Some(ab_list) = abrv_by_law.get(l.law_id.as_str()) {
            for &ab in ab_list {
                let af = dot_fold(ab);
                if !af.is_empty() && (af == q_fold || af.contains(&q_fold)) {
                    exact_bonus = exact_bonus.max(if af == q_fold { 1500 } else { 1200 });
                    matched_abrv = Some(ab);
                    break;
                }
            }
        }
        let l_toks = legal_tokens(&l.name);
        let overlap = q_toks.intersection(&l_toks).count();
        let score = exact_bonus + overlap;
        if score > 0 {
            let snippet = match matched_abrv {
                Some(ab) => format!("{} (약칭: {ab})", l.name),
                None => l.name.clone(),
            };
            hits.push(SearchHit {
                kind: "law".into(),
                law_id: l.law_id.clone(),
                name: l.name.clone(),
                loc: String::new(),
                snippet,
                score,
            });
        }
    }
    hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.law_id.cmp(&b.law_id)));
    hits.truncate(limit);
    hits
}

pub fn resolve_law_id_or_abrv(
    graph: &KlawGraph,
    abrvs: &[StoredAbbreviation],
    raw: &str,
) -> Option<u32> {
    if let Some(i) = graph.find_law_idx(raw) {
        return Some(i);
    }
    let qf = dot_fold(raw);
    if !qf.is_empty() {
        for a in abrvs {
            if dot_fold(&a.abrv) == qf || a.bare_id == raw {
                if let Some(i) = graph.find_law_idx(&a.law_id) {
                    return Some(i);
                }
            }
        }
    }
    None
}

pub fn load_abbreviations_if_present(
    store_dir: &Path,
    manifest: &StoreManifest,
) -> Vec<StoredAbbreviation> {
    load_store_abbreviations(store_dir, manifest).unwrap_or_default()
}

/// 규범 본문·주체·행위를 `dot_fold` + 법령사전/2-gram 점수로 전문 검색한다.
pub fn search_norms(norms: &[StoredNorm], query: &str, limit: usize) -> Vec<SearchHit> {
    let q_fold = dot_fold(query);
    if q_fold.is_empty() {
        return Vec::new();
    }
    let q_toks = legal_tokens(query);
    let mut hits = Vec::new();
    for n in norms {
        let combined = format!("{} {} {} {}", n.law_name, n.subj, n.act, n.text);
        let c_fold = dot_fold(&combined);
        let exact_bonus = if c_fold.contains(&q_fold) { 1000 } else { 0 };
        let n_toks = legal_tokens(&combined);
        let overlap = q_toks.intersection(&n_toks).count();
        let score = exact_bonus + overlap;
        if score > 0 {
            let loc = if n.jo_br > 0 {
                format!("제{}조의{}", n.jo, n.jo_br)
            } else {
                format!("제{}조", n.jo)
            };
            hits.push(SearchHit {
                kind: n.rec_kind.clone(),
                law_id: n.law_id.clone(),
                name: n.law_name.clone(),
                loc,
                snippet: n.text.chars().take(120).collect(),
                score,
            });
        }
    }
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.law_id.cmp(&b.law_id))
            .then_with(|| a.loc.cmp(&b.loc))
    });
    hits.truncate(limit);
    hits
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArticleSummary {
    pub law_id: String,
    pub jo: u32,
    pub jo_br: u16,
    pub ord: u16,
    pub label: String,
    pub norm_count: usize,
}

pub fn query_articles(
    graph: &KlawGraph,
    norms: &[StoredNorm],
    law_id: &str,
    jo: Option<u32>,
    jo_br: Option<u16>,
) -> Result<Vec<ArticleSummary>, String> {
    let Some(lidx) = graph.find_law_idx(law_id) else {
        return Err(format!("법령 없음: {law_id}"));
    };
    let mut counts: BTreeMap<(u32, u16), usize> = BTreeMap::new();
    for n in norms {
        if n.law_id == law_id {
            *counts.entry((n.jo, n.jo_br)).or_default() += 1;
        }
    }
    let matched: Vec<&ArtNode> = graph
        .arts
        .iter()
        .filter(|a| {
            a.law_idx == lidx
                && jo.is_none_or(|j| a.jo == j)
                && jo_br.is_none_or(|b| a.jo_br == b)
        })
        .collect();
    Ok(matched
        .into_iter()
        .map(|a| {
            let label = if a.jo_br > 0 {
                format!("제{}조의{}", a.jo, a.jo_br)
            } else {
                format!("제{}조", a.jo)
            };
            ArticleSummary {
                law_id: law_id.to_string(),
                jo: a.jo,
                jo_br: a.jo_br,
                ord: a.ord,
                label,
                norm_count: counts.get(&(a.jo, a.jo_br)).copied().unwrap_or(0),
            }
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiHopNode {
    pub hop: usize,
    pub node: String,
}

/// k-hop 정방향(`forward=true`) 또는 역방향(`forward=false`) 도달 노드를 BFS 레벨 순서로 계산한다 (`O(|V|+|E|)`).
pub fn traverse_khop(graph: &KlawGraph, start: u32, max_hops: usize, forward: bool) -> Vec<MultiHopNode> {
    let n = graph.node_count();
    let mut visited = vec![false; n];
    visited[start as usize] = true;
    let mut frontier = vec![start];
    let mut out = Vec::new();

    for hop in 1..=max_hops {
        if frontier.is_empty() {
            break;
        }
        let mut next_set = BTreeSet::new();
        for u in frontier {
            if forward {
                for (dst, _) in graph.cites(u) {
                    if !visited[dst as usize] {
                        visited[dst as usize] = true;
                        next_set.insert(dst);
                    }
                }
            } else {
                for (src, _) in graph.cited_by(u) {
                    if !visited[src as usize] {
                        visited[src as usize] = true;
                        next_set.insert(src);
                    }
                }
            }
        }
        let mut level_labels: Vec<String> = next_set.iter().map(|&idx| graph.node_label(idx)).collect();
        level_labels.sort();
        for lb in level_labels {
            out.push(MultiHopNode { hop, node: lb });
        }
        frontier = next_set.into_iter().collect();
    }
    out
}

pub fn filter_norms(
    norms: &[StoredNorm],
    law_id: Option<&str>,
    jo: Option<u32>,
    rec_kind: Option<&str>,
    modality: Option<&str>,
    limit: usize,
) -> Vec<StoredNorm> {
    norms
        .iter()
        .filter(|n| {
            law_id.is_none_or(|l| n.law_id == l)
                && jo.is_none_or(|j| n.jo == j)
                && rec_kind.is_none_or(|k| n.rec_kind == k)
                && modality.is_none_or(|m| n.modality == m)
        })
        .take(limit)
        .cloned()
        .collect()
}

pub fn filter_conflicts(
    conflicts: &[StoredConflict],
    law_query: Option<&str>,
    grade: Option<&str>,
    kind: Option<&str>,
    limit: usize,
) -> Vec<StoredConflict> {
    conflicts
        .iter()
        .filter(|c| {
            law_query.is_none_or(|l| c.law_a.contains(l) || c.law_b.contains(l))
                && grade.is_none_or(|g| c.grade == g)
                && kind.is_none_or(|k| c.conflict_kind == k)
        })
        .take(limit)
        .cloned()
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationDiff {
    pub from_version: u64,
    pub to_version: u64,
    pub added_laws: Vec<String>,
    pub removed_laws: Vec<String>,
    pub modified_laws: Vec<String>,
    pub edges_delta: i64,
    pub unique_units_delta: i64,
    pub norms_delta: i64,
    pub conflicts_delta: i64,
}

fn load_active_law_shas(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let fh = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut map = BTreeMap::new();
    for ln in BufReader::new(fh).lines() {
        let ln = ln.map_err(|e| e.to_string())?;
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        let row: LawManifestRow = serde_json::from_str(t).map_err(|e| e.to_string())?;
        if !row.superseded {
            map.insert(row.law_id, row.sha256);
        }
    }
    Ok(map)
}

pub fn diff_generations(store_dir: &Path, from_v: u64, to_v: u64) -> Result<GenerationDiff, String> {
    let ma: StoreManifest = load_generation_manifest(store_dir, from_v)?;
    let mb: StoreManifest = load_generation_manifest(store_dir, to_v)?;
    let shas_a = load_active_law_shas(&store_dir.join(&ma.laws_manifest_file))?;
    let shas_b = load_active_law_shas(&store_dir.join(&mb.laws_manifest_file))?;

    let mut added_laws = Vec::new();
    let mut removed_laws = Vec::new();
    let mut modified_laws = Vec::new();

    for (lid, sha_b) in &shas_b {
        match shas_a.get(lid) {
            None => added_laws.push(lid.clone()),
            Some(sha_a) if sha_a != sha_b => modified_laws.push(lid.clone()),
            _ => {}
        }
    }
    for lid in shas_a.keys() {
        if !shas_b.contains_key(lid) {
            removed_laws.push(lid.clone());
        }
    }

    Ok(GenerationDiff {
        from_version: from_v,
        to_version: to_v,
        added_laws,
        removed_laws,
        modified_laws,
        edges_delta: mb.edges_count as i64 - ma.edges_count as i64,
        unique_units_delta: mb.unique_units_count as i64 - ma.unique_units_count as i64,
        norms_delta: mb.norms_count as i64 - ma.norms_count as i64,
        conflicts_delta: mb.conflicts_count as i64 - ma.conflicts_count as i64,
    })
}

/// 0-FN 파서 영향 분석 모드 (`#388` Part 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpactMode {
    Kterm,
    Knorm,
    Tag,
    Pred,
    Cfg,
}

impl ImpactMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "kterm" => Ok(Self::Kterm),
            "knorm" => Ok(Self::Knorm),
            "tag" => Ok(Self::Tag),
            "pred" => Ok(Self::Pred),
            "cfg" => Ok(Self::Cfg),
            other => Err(format!("지원하지 않는 impact 모드: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReport {
    pub mode: String,
    pub total_units: usize,
    pub impacted_indices: Vec<usize>,
    pub full_fallback: bool,
}

/// 12B 프로비넌스 배열에서 0-FN 보수적 영향 단위 인덱스를 산출한다.
pub fn analyze_impact(
    prov: &[Provenance12],
    mode: ImpactMode,
    req_mask: u32,
    target_id: Option<u32>,
) -> ImpactReport {
    analyze_impact_with_surfaces(prov, None, mode, None, req_mask, target_id)
}

/// 표면 텍스트(`surfaces`)와 `--term` 이 함께 주어지면 공백 제외 2음절 이상에서 2-gram 교집합으로 후보를 좁히고,
/// 0~1음절 변이에서는 전체 미파싱(`!ok`) + 기존 규칙 사용 단위로 폴백해 100% 0-FN 을 보장한다.
pub fn analyze_impact_with_surfaces(
    prov: &[Provenance12],
    surfaces: Option<&[StoredUnitSurface]>,
    mode: ImpactMode,
    term_filter: Option<&str>,
    req_mask: u32,
    target_id: Option<u32>,
) -> ImpactReport {
    let mode_s = format!("{mode:?}").to_lowercase();
    if matches!(mode, ImpactMode::Cfg)
        || (matches!(mode, ImpactMode::Tag) && req_mask == 0)
        || (matches!(mode, ImpactMode::Pred) && target_id.is_none())
    {
        return ImpactReport {
            mode: mode_s,
            total_units: prov.len(),
            impacted_indices: (0..prov.len()).collect(),
            full_fallback: true,
        };
    }

    let term_bgs: Option<BTreeSet<String>> = match (surfaces, term_filter) {
        (Some(sf), Some(tf)) if sf.len() == prov.len() => {
            let non_ws = tf.chars().filter(|c| !c.is_whitespace()).count();
            if non_ws >= 2 {
                Some(bigrams(tf))
            } else {
                None
            }
        }
        _ => None,
    };

    let mut out = Vec::new();
    for (idx, p) in prov.iter().enumerate() {
        let surface_matches = |idx_u: usize| -> bool {
            match (&term_bgs, surfaces) {
                (Some(q_bgs), Some(sf)) => {
                    let s_bgs = bigrams(&sf[idx_u].text);
                    q_bgs.is_subset(&s_bgs)
                }
                _ => true,
            }
        };
        let hit = match mode {
            ImpactMode::Kterm => p.used_kb_term() || (!p.is_ok() && surface_matches(idx)),
            ImpactMode::Knorm => p.used_norm() || (!p.is_ok() && surface_matches(idx)),
            ImpactMode::Tag => !p.is_ok() || (p.lattice_term_mask & req_mask) != 0,
            ImpactMode::Pred => !p.is_ok() || target_id.is_none_or(|id| p.pred_rule_id() as u32 == id),
            ImpactMode::Cfg => true,
        };
        if hit {
            out.push(idx);
        }
    }
    ImpactReport {
        mode: mode_s,
        total_units: prov.len(),
        impacted_indices: out,
        full_fallback: false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverifyUnitTask {
    pub mode_bit: u8,
    pub digest_hex: String,
    pub text: String,
    pub cached_ir_found: bool,
    pub law_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverifyPlan {
    pub mode: String,
    pub full_fallback: bool,
    pub impacted_occurrences: usize,
    pub unique_units_to_reverify: usize,
    pub tasks: Vec<ReverifyUnitTask>,
}

fn parse_hex16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// `kq reverify`: 영향받은 단위들을 고유 `(mode_bit, digest)` 단위로 중복 제거하고 Packfile 캐시 존재 여부를 검증해 결정적 재검증 작업표를 만든다.
pub fn build_reverify_plan(
    impact: &ImpactReport,
    surfaces: &[StoredUnitSurface],
    mut pack_reader: Option<&mut UnitPackReader>,
) -> Result<ReverifyPlan, String> {
    let mut grouped: BTreeMap<(u8, String), (String, BTreeSet<String>)> = BTreeMap::new();
    for &idx in &impact.impacted_indices {
        let sf = surfaces.get(idx).ok_or_else(|| {
            format!(
                "인덱스 {idx}가 surfaces 범위를 벗어났습니다 (len: {})",
                surfaces.len()
            )
        })?;
        let entry = grouped
            .entry((sf.mode_bit, sf.digest_hex.clone()))
            .or_insert_with(|| (sf.text.clone(), BTreeSet::new()));
        entry.1.insert(sf.law_id.clone());
    }

    let mut tasks = Vec::with_capacity(grouped.len());
    for ((mode_bit, digest_hex), (text, laws)) in grouped {
        let cached_ir_found = match (pack_reader.as_deref_mut(), parse_hex16(&digest_hex)) {
            (Some(rd), Some(d)) => rd.get_raw(mode_bit, &d)?.is_some(),
            _ => false,
        };
        tasks.push(ReverifyUnitTask {
            mode_bit,
            digest_hex,
            text,
            cached_ir_found,
            law_ids: laws.into_iter().collect(),
        });
    }

    Ok(ReverifyPlan {
        mode: impact.mode.clone(),
        full_fallback: impact.full_fallback,
        impacted_occurrences: impact.impacted_indices.len(),
        unique_units_to_reverify: tasks.len(),
        tasks,
    })
}

pub fn load_jsonl_vec<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>, String> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let fh = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::with_capacity(64);
    for ln in BufReader::with_capacity(256 * 1024, fh).lines() {
        let ln = ln.map_err(|e| e.to_string())?;
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        out.push(serde_json::from_str::<T>(t).map_err(|e| e.to_string())?);
    }
    Ok(out)
}

/// `KLWS` 역색인이 존재하면 `O(log V)` 포스팅 조회로 검색하고, 없거나 1음절 질의이면 스트리밍 선형 스캔으로 폴백한다.
pub fn search_norms_indexed_or_streaming(
    store_dir: &Path,
    manifest: &StoreManifest,
    query: &str,
    limit: usize,
) -> Result<Vec<SearchHit>, String> {
    let Some(nf) = &manifest.norms_file else {
        return Ok(Vec::new());
    };
    let norms_path = store_dir.join(nf);
    if !norms_path.is_file() || limit == 0 {
        return Ok(Vec::new());
    }
    if let Some(ixf) = &manifest.norms_search_idx_file {
        let idx_path = store_dir.join(ixf);
        if idx_path.is_file() {
            let mut nfh = File::open(&norms_path).map_err(|e| e.to_string())?;
            let nlen = nfh.metadata().map_err(|e| e.to_string())?.len();
            let mut rd = NormSearchIndexReader::open(&idx_path, nlen)?;
            if let Some(indexed_hits) = rd.search_norms(&mut nfh, query, limit)? {
                return Ok(indexed_hits
                    .into_iter()
                    .map(|h| SearchHit {
                        kind: h.kind,
                        law_id: h.law_id,
                        name: h.name,
                        loc: h.loc,
                        snippet: h.snippet,
                        score: h.score,
                    })
                    .collect());
            }
        }
    }
    search_norms_streaming(&norms_path, query, limit)
}

pub fn search_norms_streaming(
    norms_path: &Path,
    query: &str,
    limit: usize,
) -> Result<Vec<SearchHit>, String> {
    let q_fold = dot_fold(query);
    if q_fold.is_empty() || !norms_path.is_file() || limit == 0 {
        return Ok(Vec::new());
    }
    let q_toks = legal_tokens(query);
    let fh = File::open(norms_path).map_err(|e| format!("{}: {e}", norms_path.display()))?;
    let compact_cap = limit.saturating_mul(8).max(256);
    let cmp_hit = |a: &SearchHit, b: &SearchHit| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.law_id.cmp(&b.law_id))
            .then_with(|| a.loc.cmp(&b.loc))
    };
    let mut hits = Vec::with_capacity(compact_cap);
    for ln in BufReader::with_capacity(512 * 1024, fh).lines() {
        let ln = ln.map_err(|e| e.to_string())?;
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        let n: StoredNorm = serde_json::from_str(t).map_err(|e| e.to_string())?;
        if let Some(h) = score_one_norm(&n, &q_fold, &q_toks) {
            hits.push(SearchHit {
                kind: h.kind,
                law_id: h.law_id,
                name: h.name,
                loc: h.loc,
                snippet: h.snippet,
                score: h.score,
            });
            if hits.len() >= compact_cap {
                hits.sort_by(cmp_hit);
                hits.truncate(limit);
            }
        }
    }
    hits.sort_by(cmp_hit);
    hits.truncate(limit);
    Ok(hits)
}

pub fn query_articles_indexed_or_streaming(
    store_dir: &Path,
    manifest: &StoreManifest,
    graph: &KlawGraph,
    law_id: &str,
    jo: Option<u32>,
    jo_br: Option<u16>,
) -> Result<Vec<ArticleSummary>, String> {
    if graph.find_law_idx(law_id).is_none() {
        return Err(format!("법령 없음: {law_id}"));
    }
    let Some(nf) = &manifest.norms_file else {
        return query_articles(graph, &[], law_id, jo, jo_br);
    };
    let norms_path = store_dir.join(nf);
    if !norms_path.is_file() {
        return query_articles(graph, &[], law_id, jo, jo_br);
    }
    if let Some(ixf) = &manifest.norms_search_idx_file {
        let idx_path = store_dir.join(ixf);
        if idx_path.is_file() {
            let mut nfh = File::open(&norms_path).map_err(|e| e.to_string())?;
            let nlen = nfh.metadata().map_err(|e| e.to_string())?.len();
            let mut rd = NormSearchIndexReader::open(&idx_path, nlen)?;
            let law_norms = rd.load_norms_for_law(&mut nfh, law_id)?;
            return query_articles(graph, &law_norms, law_id, jo, jo_br);
        }
    }
    let law_norms = filter_norms_streaming(&norms_path, Some(law_id), None, None, None, usize::MAX)?;
    query_articles(graph, &law_norms, law_id, jo, jo_br)
}

pub fn filter_norms_indexed_or_streaming(
    store_dir: &Path,
    manifest: &StoreManifest,
    law_id: Option<&str>,
    jo: Option<u32>,
    rec_kind: Option<&str>,
    modality: Option<&str>,
    limit: usize,
) -> Result<Vec<StoredNorm>, String> {
    let Some(nf) = &manifest.norms_file else {
        return Ok(Vec::new());
    };
    let norms_path = store_dir.join(nf);
    if !norms_path.is_file() || limit == 0 {
        return Ok(Vec::new());
    }
    if let (Some(lid), Some(ixf)) = (law_id, &manifest.norms_search_idx_file) {
        let idx_path = store_dir.join(ixf);
        if idx_path.is_file() {
            let mut nfh = File::open(&norms_path).map_err(|e| e.to_string())?;
            let nlen = nfh.metadata().map_err(|e| e.to_string())?.len();
            let mut rd = NormSearchIndexReader::open(&idx_path, nlen)?;
            let law_norms = rd.load_norms_for_law(&mut nfh, lid)?;
            return Ok(filter_norms(&law_norms, Some(lid), jo, rec_kind, modality, limit));
        }
    }
    filter_norms_streaming(&norms_path, law_id, jo, rec_kind, modality, limit)
}

pub fn filter_norms_streaming(
    norms_path: &Path,
    law_id: Option<&str>,
    jo: Option<u32>,
    rec_kind: Option<&str>,
    modality: Option<&str>,
    limit: usize,
) -> Result<Vec<StoredNorm>, String> {
    if !norms_path.is_file() || limit == 0 {
        return Ok(Vec::new());
    }
    let fh = File::open(norms_path).map_err(|e| format!("{}: {e}", norms_path.display()))?;
    let mut out = Vec::with_capacity(limit.min(256));
    for ln in BufReader::with_capacity(256 * 1024, fh).lines() {
        let ln = ln.map_err(|e| e.to_string())?;
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(lid) = law_id {
            if !t.contains(lid) {
                continue;
            }
        }
        let n: StoredNorm = serde_json::from_str(t).map_err(|e| e.to_string())?;
        if law_id.is_none_or(|l| n.law_id == l)
            && jo.is_none_or(|j| n.jo == j)
            && rec_kind.is_none_or(|k| n.rec_kind == k)
            && modality.is_none_or(|m| n.modality == m)
        {
            out.push(n);
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

pub fn filter_conflicts_streaming(
    conflicts_path: &Path,
    law_query: Option<&str>,
    grade: Option<&str>,
    kind: Option<&str>,
    limit: usize,
) -> Result<Vec<StoredConflict>, String> {
    if !conflicts_path.is_file() || limit == 0 {
        return Ok(Vec::new());
    }
    let fh = File::open(conflicts_path).map_err(|e| format!("{}: {e}", conflicts_path.display()))?;
    let mut out = Vec::with_capacity(limit.min(256));
    for ln in BufReader::with_capacity(256 * 1024, fh).lines() {
        let ln = ln.map_err(|e| e.to_string())?;
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        let c: StoredConflict = serde_json::from_str(t).map_err(|e| e.to_string())?;
        if law_query.is_none_or(|l| c.law_a.contains(l) || c.law_b.contains(l))
            && grade.is_none_or(|g| c.grade == g)
            && kind.is_none_or(|k| c.conflict_kind == k)
        {
            out.push(c);
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use klaw_store::graph::LawNode;
    use klaw_store::ingest::ingest_build_dir;
    use klaw_store::manifest::verify_store;
    use klaw_store::pack::decode_provenance_auto;
    use std::fs;

    #[test]
    fn dot_fold_and_bigram_search_matches_middle_dot_variants() {
        let laws = vec![
            LawNode { law_id: "법률:1".into(), name: "지방세기본법".into(), kind: "법률".into(), mst: "1".into(), effective: "20260101".into() },
            LawNode { law_id: "법률:2".into(), name: "초·중등교육법".into(), kind: "법률".into(), mst: "2".into(), effective: "20260101".into() },
        ];
        let g = KlawGraph::build("2026-12-14", laws, vec![], vec![]);
        let hits = search_laws(&g, "초중등교육법", 10);
        assert_eq!(hits.first().unwrap().law_id, "법률:2");
    }

    #[test]
    fn impact_analysis_is_zero_fn_and_falls_back_on_cfg_or_zero_req() {
        let prov = vec![
            Provenance12::pack(0b001, true, false, false, false, 0, 10, 1, 0),
            Provenance12::pack(0b010, true, false, true, false, 0, 20, 1, 0),
            Provenance12::pack(0b100, false, false, false, false, 2, 0, 0, 99),
        ];
        let r_knorm = analyze_impact(&prov, ImpactMode::Knorm, 0, None);
        assert!(!r_knorm.full_fallback);
        assert_eq!(r_knorm.impacted_indices, vec![1, 2]);

        let r_tag_zero = analyze_impact(&prov, ImpactMode::Tag, 0, None);
        assert!(r_tag_zero.full_fallback);
        assert_eq!(r_tag_zero.impacted_indices, vec![0, 1, 2]);

        let r_cfg = analyze_impact(&prov, ImpactMode::Cfg, 1, None);
        assert!(r_cfg.full_fallback);
        assert_eq!(r_cfg.impacted_indices.len(), 3);
    }

    #[test]
    fn golden_25_queries_end_to_end_ingest_and_verify() {
        let root = std::env::temp_dir().join(format!("klaw_kq_g25_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bout = root.join("build_out");
        let sdir = root.join("store");
        fs::create_dir_all(bout.join("shards")).unwrap();
        fs::create_dir_all(bout.join("sem")).unwrap();

        fs::write(
            bout.join("laws_manifest.jsonl"),
            concat!(
                r#"{"kind":"법률","bare_id":"001","law_id":"법률:001","mst":"법률:101","effective":"20260101","promulgated":"20251201","sha256":"sha1","ordin_shard":null,"superseded":false}"#, "\n",
                r#"{"kind":"대통령령","bare_id":"002","law_id":"대통령령:002","mst":"대통령령:102","effective":"20260101","promulgated":"20251215","sha256":"sha2","ordin_shard":null,"superseded":false}"#, "\n",
                r#"{"kind":"조례","bare_id":"003","law_id":"조례:003","mst":"조례:103","effective":"20260201","promulgated":"20260115","sha256":"sha3","ordin_shard":"p00","superseded":false}"#, "\n"
            ),
        ).unwrap();

        fs::write(
            bout.join("refs.jsonl"),
            concat!(
                r#"{"src":"002","src_name":"초·중등교육법 시행령","src_art":1000,"dst":"001","dst_name":"초·중등교육법","dst_art":2000}"#, "\n",
                r#"{"src":"003","src_name":"서울특별시 교육조례","src_art":3000,"dst":"002","dst_name":"초·중등교육법 시행령","dst_art":1000,"subs":[["장관","교육감"]]}"#, "\n",
                r#"{"src":"001","src_name":"초·중등교육법","src_art":2000,"dst":"002","dst_name":"초·중등교육법 시행령","dst_art":1000}"#, "\n",
                r#"{"src":"003","src_name":"서울특별시 교육조례","src_art":4000,"dst":null,"dst_name":"미수집외부법","dst_art":1000}"#, "\n"
            ),
        ).unwrap();

        fs::write(
            bout.join("shards/norm-00.jsonl"),
            concat!(
                r#"{"law":"001","law_name":"초·중등교육법","art":2000,"para":1,"item":0,"sent":0,"idx":1,"mod":"OBL","subj":"학교장","act":"보존하","text":"학교장은 안전점검 기록을 3년간 보존하여야 한다."}"#, "\n",
                r#"{"law":"003","law_name":"서울특별시 교육조례","art":3000,"para":1,"item":0,"sent":0,"idx":2,"mod":"PROH","subj":"이용자","act":"훼손하","text":"이용자는 시설물을 훼손하여서는 아니 된다."}"#, "\n"
            ),
        ).unwrap();

        fs::write(
            bout.join("conflicts.jsonl"),
            r#"{"grade":"B","kind":"dutyClash","a":{"law":"초·중등교육법","art":"제2조"},"b":{"law":"서울특별시 교육조례","art":"제3조"},"lean":"KLawC.Checks.C0000.c0"}"#.to_string() + "\n",
        ).unwrap();

        fs::write(
            bout.join("sem/001.jsonl"),
            concat!(
                r#"{"_meta":true,"version":"vsem1"}"#, "\n",
                r#"{"law":"001","art":2000,"para":1,"item":0,"mok":0,"unit":"para","ok":true,"rule":"obl","mod":"OBL","text":"학교장은 안전점검 기록을 3년간 보존하여야 한다."}"#, "\n",
                r#"{"law":"001","art":2000,"para":1,"item":1000,"mok":0,"unit":"item","ok":true,"rule":"item","norm":["n1"],"text":"안전점검 기록부"}"#, "\n",
                r#"{"law":"001","art":5000,"para":1,"item":0,"mok":0,"unit":"para","ok":false,"reason":"unknownPredicate","tail":"참조표","text":"사항이외에는 별지 참조표"}"#, "\n"
            ),
        ).unwrap();

        // v1 적재 및 검증 (G2 Q1~Q3)
        let m1 = ingest_build_dir(&bout, &sdir, Some("2026-12-14")).unwrap();
        assert_eq!(m1.version, 1); // Q1
        assert_eq!(m1.laws_count, 3); // Q2
        assert_eq!(m1.ext_sentinels_count, 1); // Q3

        // v2 변이 적재 (법률:001 sha 변경 + 신규 법령 법률:004 추가)
        fs::write(
            bout.join("laws_manifest.jsonl"),
            concat!(
                r#"{"kind":"법률","bare_id":"001","law_id":"법률:001","mst":"법률:101","effective":"20260101","promulgated":"20251201","sha256":"sha1_mod","ordin_shard":null,"superseded":false}"#, "\n",
                r#"{"kind":"대통령령","bare_id":"002","law_id":"대통령령:002","mst":"대통령령:102","effective":"20260101","promulgated":"20251215","sha256":"sha2","ordin_shard":null,"superseded":false}"#, "\n",
                r#"{"kind":"조례","bare_id":"003","law_id":"조례:003","mst":"조례:103","effective":"20260201","promulgated":"20260115","sha256":"sha3","ordin_shard":"p00","superseded":false}"#, "\n",
                r#"{"kind":"법률","bare_id":"004","law_id":"법률:004","mst":"법률:104","effective":"20260301","promulgated":"20260215","sha256":"sha4","ordin_shard":null,"superseded":false}"#, "\n"
            ),
        ).unwrap();
        let m2 = ingest_build_dir(&bout, &sdir, Some("2026-12-15")).unwrap();
        assert_eq!(m2.version, 2); // Q4

        let (vm, graph) = verify_store(&sdir).unwrap();
        assert_eq!(vm.version, 2); // Q5
        assert_eq!(graph.laws.len(), 4); // Q6

        let norms: Vec<StoredNorm> =
            load_jsonl_vec(&sdir.join(vm.norms_file.as_ref().unwrap())).unwrap();
        let conflicts: Vec<StoredConflict> =
            load_jsonl_vec(&sdir.join(vm.conflicts_file.as_ref().unwrap())).unwrap();
        let surfaces: Vec<StoredUnitSurface> =
            load_jsonl_vec(&sdir.join(vm.unit_surfaces_file.as_ref().unwrap())).unwrap();
        let prov = decode_provenance_auto(
            &fs::read(sdir.join(vm.provenance_file.as_ref().unwrap())).unwrap(),
        )
        .unwrap();

        // Q7~Q9: article 조회
        let arts_001 = query_articles(&graph, &norms, "법률:001", None, None).unwrap();
        assert_eq!(arts_001.len(), 2); // Q7 (제2조, 제5조)
        assert_eq!(arts_001[0].norm_count, 1); // Q8
        assert!(query_articles(&graph, &norms, "없는법", None, None).is_err()); // Q9

        // Q10~Q13: 1-hop / 3-hop cites & cited-by, SCC, dominators
        let idx_001 = graph.find_law_idx("법률:001").unwrap();
        let idx_003 = graph.find_law_idx("조례:003").unwrap();
        let rev_2hop = traverse_khop(&graph, idx_001, 2, false);
        assert!(rev_2hop.iter().any(|h| h.hop == 1 && h.node == "대통령령:002")); // Q10
        assert!(rev_2hop.iter().any(|h| h.hop == 2 && h.node == "조례:003")); // Q11
        let fwd_003 = traverse_khop(&graph, idx_003, 2, true);
        assert!(fwd_003.iter().any(|h| h.node == "ext:미수집외부법")); // Q12
        assert_eq!(graph.tarjan_scc().len(), 1); // Q13 (001 <-> 002 순환)
        assert!(!graph.dominators(idx_003).is_empty()); // Q14

        // Q15~Q17: norms & conflicts 필터
        assert_eq!(filter_norms(&norms, Some("법률:001"), None, None, Some("OBL"), 10).len(), 1); // Q15
        assert_eq!(filter_norms(&norms, None, None, None, Some("PROH"), 10).len(), 1); // Q16
        assert_eq!(filter_conflicts(&conflicts, Some("초·중등교육법"), Some("B"), None, 10).len(), 1); // Q17

        // Q18~Q19: 세대 간 diff (v1 -> v2)
        let diff = diff_generations(&sdir, 1, 2).unwrap();
        assert_eq!(diff.added_laws, vec!["법률:004".to_string()]); // Q18
        assert_eq!(diff.modified_laws, vec!["법률:001".to_string()]); // Q19

        // Q20~Q23: 0-FN impact (2음절 바이그램 필터 vs 1음절 폴백 vs Cfg 폴백)
        let imp_knorm_exact = analyze_impact_with_surfaces(
            &prov,
            Some(&surfaces),
            ImpactMode::Knorm,
            Some("사항이외에는"),
            0,
            None,
        );
        assert_eq!(imp_knorm_exact.impacted_indices, vec![1, 2]); // Q20 (기존 used_norm 1번 + 미파싱 매칭 2번)
        let imp_kterm_miss = analyze_impact_with_surfaces(
            &prov,
            Some(&surfaces),
            ImpactMode::Kterm,
            Some("전혀없는용어"),
            0,
            None,
        );
        assert!(imp_kterm_miss.impacted_indices.is_empty()); // Q21
        let imp_1char = analyze_impact_with_surfaces(
            &prov,
            Some(&surfaces),
            ImpactMode::Kterm,
            Some("별"),
            0,
            None,
        );
        assert_eq!(imp_1char.impacted_indices, vec![2]); // Q22 (1음절 0-FN 폴백)
        let imp_cfg = analyze_impact(&prov, ImpactMode::Cfg, 0, None);
        assert!(imp_cfg.full_fallback && imp_cfg.impacted_indices.len() == 3); // Q23

        // Q24: Packfile 연동 reverify
        let mut pack_rd = UnitPackReader::open(
            &sdir.join(vm.units_pack_file.unwrap()),
            &sdir.join(vm.units_idx_file.unwrap()),
        )
        .unwrap();
        let plan = build_reverify_plan(&imp_knorm_exact, &surfaces, Some(&mut pack_rd)).unwrap();
        assert_eq!(plan.unique_units_to_reverify, 2);
        assert!(plan.tasks.iter().all(|t| t.cached_ir_found)); // Q24

        // 범위 초과 인덱스는 0-FN 보장을 위해 조용히 무시하지 않고 오류를 반환해야 한다
        let mut oob_imp = imp_knorm_exact.clone();
        oob_imp.impacted_indices.push(surfaces.len() + 10);
        assert!(build_reverify_plan(&oob_imp, &surfaces, Some(&mut pack_rd)).is_err());

        // Q25: 가운뎃점 폴딩 법령 검색 + 규범 본문 전문 검색 + KLWS 역색인 일치 검증
        assert_eq!(search_laws(&graph, "초중등교육법시행령", 5)[0].law_id, "대통령령:002");
        assert_eq!(search_norms(&norms, "안전점검 기록을 3년간 보존", 5)[0].law_id, "법률:001"); // Q25
        let (m2_manifest, fast_g) = klaw_store::manifest::open_store_fast(&sdir).unwrap();
        assert_eq!(fast_g.laws.len(), 4);
        let idx_hits = search_norms_indexed_or_streaming(&sdir, &m2_manifest, "안전점검 기록을 3년간 보존", 5).unwrap();
        assert_eq!(idx_hits[0].law_id, "법률:001");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_sub_stores_promotes_cross_shard_edges_and_builds_unified_index() {
        let root = std::env::temp_dir().join(format!("klaw_merge_sub_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let b_law = root.join("b_law");
        let b_ord = root.join("b_ord");
        let s_law = root.join("s_law");
        let s_ord = root.join("s_ord");
        let s_all = root.join("s_all");
        fs::create_dir_all(b_law.join("shards")).unwrap();
        fs::create_dir_all(b_ord.join("shards")).unwrap();

        fs::write(
            b_law.join("laws_manifest.jsonl"),
            r#"{"kind":"법률","bare_id":"001","law_id":"법률:001","mst":"법률:101","effective":"20260101","promulgated":"20251201","sha256":"s1","ordin_shard":null,"superseded":false}"#.to_string() + "\n",
        ).unwrap();
        fs::write(
            b_law.join("shards/norm-00.jsonl"),
            r#"{"law":"001","law_name":"안전기본법","art":1000,"para":1,"item":0,"sent":0,"idx":0,"mod":"OBL","subj":"장관","act":"고시","text":"장관은 안전기준을 고시하여야 한다."}"#.to_string() + "\n",
        ).unwrap();
        ingest_build_dir(&b_law, &s_law, Some("2026-12-14")).unwrap();

        fs::write(
            b_ord.join("laws_manifest.jsonl"),
            r#"{"kind":"조례","bare_id":"901","law_id":"조례:901","mst":"조례:901","effective":"20260201","promulgated":"20260115","sha256":"s9","ordin_shard":"p00","superseded":false}"#.to_string() + "\n",
        ).unwrap();
        fs::write(
            b_ord.join("refs.jsonl"),
            r#"{"src":"901","src_name":"서울시 안전조례","src_art":1000,"dst":null,"dst_name":"안전기본법","dst_art":1000}"#.to_string() + "\n",
        ).unwrap();
        fs::write(
            b_ord.join("shards/norm-00.jsonl"),
            r#"{"law":"901","law_name":"서울시 안전조례","art":1000,"para":1,"item":0,"sent":0,"idx":0,"mod":"OBL","subj":"시장","act":"수립","text":"시장은 과태료 부과계획을 수립하여야 한다."}"#.to_string() + "\n",
        ).unwrap();
        ingest_build_dir(&b_ord, &s_ord, Some("2026-12-14")).unwrap();

        let merged = klaw_store::ingest::merge_sub_stores(&[s_law, s_ord], &s_all, Some("2026-12-14")).unwrap();
        assert_eq!(merged.laws_count, 2);
        assert_eq!(merged.ext_sentinels_count, 0, "cross-shard external sentinel must promote to resolved law");
        assert_eq!(merged.edges_count, 1);
        assert_eq!(merged.norms_count, 2);
        let (_, g) = verify_store(&s_all).unwrap();
        let hits = search_norms_indexed_or_streaming(&s_all, &merged, "과태료 부과계획", 5).unwrap();
        assert_eq!(hits[0].law_id, "조례:901");
        assert_eq!(g.cited_by(g.find_law_idx("법률:001").unwrap()).len(), 1);

        let _ = fs::remove_dir_all(&root);
    }
}
