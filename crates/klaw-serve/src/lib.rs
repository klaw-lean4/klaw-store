//! `#388` Part 5 (Plane 2): `db/openapi.yaml` 읽기 전용 HTTP 질의 서버 및 시점 분리 라우터.
//!
//! - 기준일(`as_of`) 미지정 시 Plane 1 로컬 정규 저장소(`klaw-store`: `KlawGraph` CSR/CSC + 세대 매니페스트)로 응답한다.
//! - 기준일(`as_of=YYYY-MM-DD`) 지정 시 Plane 2 시점 백엔드(`Plane2Snapshot` 또는 PostgreSQL 17 `psql` 어댑터)로만
//!   라우팅하여 시점 불일치(temporal skew)를 원천 차단한다.

use klaw_query::{dot_fold, load_abbreviations_if_present, load_jsonl_vec};
use klaw_store::graph::{EdgeKind, GraphStore, LawRef};
use klaw_store::ingest::{StoredCaseMeta, StoredConflict, StoredNorm};
use klaw_store::norms::{NormCacheLimits, NormIndexSource, NormLoadMode, NormStore};
use klaw_store::manifest::{
    open_store_backing_with_verify, GraphBackingMode, LawManifestRow, StoreManifest,
    StoreVerifyMode, VerifyReport,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    mpsc, Arc, Condvar, Mutex, OnceLock, RwLock,
};
use std::time::{Duration, Instant};

// ============================================================
// OpenAPI 3.1 응답 스키마 (`db/openapi.yaml` 1:1 대응)
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub ok: bool,
    pub plane1_generation: u64,
    pub snap_date: String,
    pub plane2_pg_enabled: bool,
    /// 빌드 모드(`--defer-store`)로 스토어 질의가 막혀 있는지 (#23).
    #[serde(default)]
    pub store_deferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawVersion {
    pub mst: String,
    pub law_id: String,
    pub kind: String,
    pub level: String,
    pub name: String,
    pub promulgated: Option<String>,
    pub effective: String,
    pub valid: String,
    #[serde(default)]
    pub defect_count: usize,
    #[serde(default)]
    pub grade_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArticleItem {
    pub mst: String,
    pub law_id: String,
    pub part: String,
    pub jo: i32,
    pub jo_br: i32,
    pub ord: i32,
    pub title: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactClosureResponse {
    pub target_law_id: String,
    pub as_of: Option<String>,
    pub plane: String,
    pub impacted_law_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactHop {
    pub hop: usize,
    pub law_id: String,
    pub via_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyFinding {
    pub id: u64,
    pub snap_date: String,
    pub law_id: String,
    pub peer_law_id: Option<String>,
    pub finding_kind: String,
    pub grade: String,
    pub lean_theorem: String,
    pub summary: String,
    /// 충돌 한쪽 조항 표기(예: `제5조 제1항`). 스토어 `StoredConflict.art_a` 보존 (#918).
    #[serde(default)]
    pub art_a: String,
    /// 충돌 상대 조항 표기. 스토어 `StoredConflict.art_b` 보존 (#918).
    #[serde(default)]
    pub art_b: String,
    /// 표시 동일 발견이 몇 건 합쳐졌는지 (#930). 1이면 중복 없음.
    #[serde(default = "default_merged_count")]
    pub merged_count: u64,
    /// 해석된 법령명(응답 표시용).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub law_name: Option<String>,
}

/// 선택적 보조 파일 `citation_edges.jsonl` 의 한 행.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CitationEdgeRow {
    pub src_law_id: String,
    pub dst_law_id: String,
    #[serde(default)]
    pub art_ref: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub has_dangling: bool,
}

/// 선택적 보조 파일 `structural_findings.jsonl` 의 한 행(StoredConflict / VerifyFinding 양쪽 호환).
#[derive(Debug, Clone, Deserialize)]
struct SupplementalFindingRow {
    #[serde(default, alias = "law_id")]
    law_a: String,
    #[serde(default, alias = "peer_law_id")]
    law_b: Option<String>,
    #[serde(default, alias = "finding_kind")]
    conflict_kind: String,
    #[serde(default)]
    grade: String,
    #[serde(default)]
    lean_theorem: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    art_a: String,
    #[serde(default)]
    art_b: String,
    #[serde(default)]
    snap_date: Option<String>,
}

/// `GET /v1/laws/{id}/graph` 의 법령 노드.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphLawNode {
    pub law_id: String,
    pub name: String,
    pub level: String,
    pub kind: String,
    pub relation: String,
    pub defect_count: usize,
    pub grade_counts: BTreeMap<String, usize>,
}

/// `GET /v1/laws/{id}/graph` 의 법령 간선.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphLawEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub article_ref: String,
    pub has_defect: bool,
    pub grade: String,
    pub summary: String,
}

/// `GET /v1/laws/{id}/graph` 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawGraphResponse {
    pub center: GraphLawNode,
    pub nodes: Vec<GraphLawNode>,
    pub edges: Vec<GraphLawEdge>,
    pub total_neighbors: usize,
    pub defective_neighbors: usize,
}

fn default_merged_count() -> u64 {
    1
}

/// 표시·상세가 완전히 같은 발견을 하나로 합친다 (#930).
///
/// 스토어 충돌 레코드는 규범 쌍 witness 단위라, 같은 조항 쌍 충돌이
/// witness 번호만 달라 수십 건 반복될 수 있다(예: 방위산업기술 보호지침
/// 제28조 제1항↔제2항 28건). 스냅샷 날짜·법령·상대·종류·등급·요약·
/// 조항 쌍이 모두 같으면 첫 건만 남기고 `merged_count`에 원본 건수를
/// 누적한다. 입력 `merged_count`는 0일 수 있어(스냅샷 JSON) 건마다
/// 최소 1로 정규화하고, 누적은 포화 덧셈으로 거대값 랩·패닉을 막는다.
/// 합친 뒤 id는 1부터 다시 매긴다(상세 조회는 이 id 기준).
pub fn dedup_findings(findings: Vec<VerifyFinding>) -> Vec<VerifyFinding> {
    let mut out: Vec<VerifyFinding> = Vec::with_capacity(findings.len());
    let mut index: std::collections::HashMap<
        (
            String,
            String,
            Option<String>,
            String,
            String,
            String,
            String,
            String,
        ),
        usize,
    > = std::collections::HashMap::new();
    for mut f in findings {
        f.merged_count = f.merged_count.max(1);
        let key = (
            f.snap_date.clone(),
            f.law_id.clone(),
            f.peer_law_id.clone(),
            f.finding_kind.clone(),
            f.grade.clone(),
            f.summary.clone(),
            f.art_a.clone(),
            f.art_b.clone(),
        );
        match index.get(&key) {
            Some(&i) => {
                out[i].merged_count = out[i].merged_count.saturating_add(f.merged_count);
            }
            None => {
                index.insert(key, out.len());
                out.push(f);
            }
        }
    }
    for (i, f) in out.iter_mut().enumerate() {
        f.id = (i + 1) as u64;
    }
    out
}

/// 발견 상세의 충돌 한쪽 위치와 조문 원문 (#918).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingPlace {
    /// 발견 레코드에 적힌 법령 식별자 또는 법령명 원문.
    pub law: String,
    /// 스토어에서 해석된 법령 ID. 해석 실패 시 빈 문자열.
    pub resolved_law_id: String,
    /// 조항 표기(예: `제5조 제1항`).
    pub art: String,
    /// 해당 조의 규범 원문. 찾지 못하면 빈 문자열(침묵 대체 금지, 명시적 빈 값).
    pub quote: String,
}

/// `GET /v1/findings/{id}` 상세 응답 (#918).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingDetail {
    #[serde(flatten)]
    pub finding: VerifyFinding,
    /// 등급의 뜻(등급 근거 표기).
    pub grade_label: String,
    /// 충돌 쌍 양쪽 위치·조문. 상대가 없으면 한쪽만 담는다.
    pub places: Vec<FindingPlace>,
}

/// 등급 표기(포털 GRADE_META와 같은 뜻).
pub fn grade_label(grade: &str) -> &'static str {
    match grade {
        "A" => "등급 A · 인용/형식 결함",
        "B" => "등급 B · 적합 조건 해소",
        "C" => "등급 C · 규범 충돌 후보",
        "M" => "등급 M · 정의 불일치/기타",
        _ => "등급 미상",
    }
}

/// 조항 표기에서 (조, 조의 가지) 번호를 뽑는다. `제5조`, `제5조의2 제1항` 형태.
pub fn parse_art_jo(art: &str) -> Option<(u32, u16)> {
    let (jo, jo_br, _, _) = parse_art_place(art)?;
    Some((jo, jo_br))
}

/// 조항 표기에서 (조, 조의 가지, 항, 호)를 뽑는다. 항·호가 없으면 0.
pub fn parse_art_place(art: &str) -> Option<(u32, u16, u16, u16)> {
    let rest = art.trim().strip_prefix('제')?;
    let (jo_raw, tail) = rest.split_once('조')?;
    let jo: u32 = jo_raw.trim().parse().ok()?;
    if jo == 0 {
        return None;
    }
    let (jo_br, tail) = match tail.strip_prefix('의') {
        Some(br) => {
            let digits: String = br.chars().take_while(|c| c.is_ascii_digit()).collect();
            (digits.parse().unwrap_or(0), &br[digits.len()..])
        }
        None => (0, tail),
    };
    let mut para = 0u16;
    let mut item = 0u16;
    for token in tail.split_whitespace() {
        let Some(num) = token.strip_prefix('제') else {
            continue;
        };
        if let Some(v) = num.strip_suffix('항') {
            para = v.parse().unwrap_or(0);
        } else if let Some(v) = num.strip_suffix('호') {
            item = v.parse().unwrap_or(0);
        }
    }
    Some((jo, jo_br, para, item))
}

/// 판례 목록 항목 (`GET /v1/cases`, #922).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSummary {
    pub law_id: String,
    pub case_no: String,
    pub case_name: String,
    pub court: String,
    /// 선고일자 ISO `YYYY-MM-DD`. 원본에 없으면 `None`.
    pub decided_on: Option<String>,
    pub judgment_type: String,
    pub case_type: String,
    /// 판시사항 앞부분 발췌.
    pub holding_excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseListResponse {
    pub total: usize,
    pub items: Vec<CaseSummary>,
}

/// 판례 본문 절(주문·판결요지 등).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSection {
    pub title: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseCitedLaw {
    pub law_id: String,
    pub name: String,
    pub kind: String,
    pub level: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CaseAuditSummaryCounts {
    pub cited_articles: usize,
    pub valid_count: usize,
    pub defect_or_missing_count: usize,
    pub omitted_hint_count: usize,
    pub divergent_peer_cases: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmittedRelatedHint {
    pub kind: String,
    pub label: String,
    pub law_id: String,
    pub reason: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatuteCheckItem {
    pub raw_citation: String,
    pub resolved_law_id: String,
    pub law_name: String,
    pub article_label: String,
    pub status: String,
    pub status_reason: String,
    pub article_excerpt: String,
    pub article_findings: Vec<VerifyFinding>,
    pub omitted_related: Vec<OmittedRelatedHint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCaseComparisonItem {
    pub law_id: String,
    pub case_no: String,
    pub case_name: String,
    pub court: String,
    pub decided_on: Option<String>,
    pub outcome: String,
    pub outcome_label: String,
    pub is_divergent: bool,
    pub shared_citations: Vec<String>,
    pub holding_excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PeerComparisons {
    pub same_outcome_count: usize,
    pub divergent_outcome_count: usize,
    pub peers: Vec<PeerCaseComparisonItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CaseStatutoryAudit {
    pub overall_verdict: String,
    pub this_case_outcome: String,
    pub this_case_outcome_label: String,
    pub summary_counts: CaseAuditSummaryCounts,
    pub statute_checks: Vec<StatuteCheckItem>,
    pub peer_comparisons: PeerComparisons,
}

/// 판례 상세 (`GET /v1/cases/{law_id}`, #922).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseDetail {
    pub law_id: String,
    pub case_no: String,
    pub case_name: String,
    pub court: String,
    pub decided_on: Option<String>,
    pub judgment_type: String,
    pub case_type: String,
    pub holding: String,
    pub cited_statutes: String,
    pub cited_cases: String,
    pub sections: Vec<CaseSection>,
    pub cited_laws: Vec<CaseCitedLaw>,
    pub findings: Vec<VerifyFinding>,
    #[serde(default)]
    pub statutory_audit: CaseStatutoryAudit,
}

// ============================================================
// 날짜·식별자·URL 유틸리티
// ============================================================

/// `YYYY-MM-DD` 형식 및 달력 유효성 검증 후 `(year, month, day)` 정수를 반환한다.
pub fn parse_iso_date(s: &str) -> Result<(i32, u32, u32), String> {
    let b = s.as_bytes();
    if !s.is_ascii() || b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(format!("유효하지 않은 YYYY-MM-DD 날짜 형식: {s}"));
    }
    let y: i32 = s[0..4]
        .parse()
        .map_err(|_| format!("유효하지 않은 연도: {s}"))?;
    let m: u32 = s[5..7]
        .parse()
        .map_err(|_| format!("유효하지 않은 월: {s}"))?;
    let d: u32 = s[8..10]
        .parse()
        .map_err(|_| format!("유효하지 않은 일: {s}"))?;
    if !(1..=12).contains(&m) {
        return Err(format!("월 범위 오류(1..12): {s}"));
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if d < 1 || d > max_d {
        return Err(format!("일 범위 오류(1..{max_d}): {s}"));
    }
    Ok((y, m, d))
}

/// 법령명 정규화(공백·낫표 제거, 영문 소문자화).
pub fn normalize_law_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '「' | '」' | '『' | '』'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// 단기 연도(`4200..=4350`)를 서기(`year - 2333`)로 변환한다.
fn normalize_dangi_iso(iso: &str) -> Option<String> {
    let (mut y, m, d) = parse_iso_date(iso).ok()?;
    if (4200..=4350).contains(&y) {
        y -= 2333;
        let converted = format!("{y:04}-{m:02}-{d:02}");
        if parse_iso_date(&converted).is_ok() {
            return Some(converted);
        }
        return None;
    }
    Some(iso.to_string())
}

/// `YYYYMMDD` 또는 `YYYY-MM-DD` 문자열을 ISO `YYYY-MM-DD`로 정규화한다(단기 연도 자동 변환 포함).
pub fn normalize_date_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let b = trimmed.as_bytes();
    // 빠른 경로: 흔한 두 형태는 분리자 필터·format 없이 바로 처리한다(검색 색인 구축이
    // 법령마다 이 함수를 부른다, 로드맵 S3).
    if b.len() == 10 && b[4] == b'-' && b[7] == b'-' {
        return normalize_dangi_iso(trimmed);
    }
    if b.len() == 8 && b.iter().all(|c| c.is_ascii_digit()) {
        let mut out = String::with_capacity(10);
        out.push_str(&trimmed[0..4]);
        out.push('-');
        out.push_str(&trimmed[4..6]);
        out.push('-');
        out.push_str(&trimmed[6..8]);
        return normalize_dangi_iso(&out);
    }
    let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 8 {
        let cand = format!("{}-{}-{}", &digits[0..4], &digits[4..6], &digits[6..8]);
        return normalize_dangi_iso(&cand);
    }
    None
}

/// PostgreSQL 반개구간 `daterange` (`[YYYY-MM-DD,YYYY-MM-DD)` 또는 `[YYYY-MM-DD,)`) 포함 여부를 판정한다.
pub fn daterange_contains(valid: &str, as_of: &str) -> bool {
    let Ok(target) = parse_iso_date(as_of) else {
        return false;
    };
    let t = valid.trim();
    if t.len() < 3 {
        return false;
    }
    let inc_lo = t.starts_with('[');
    let inc_hi = t.ends_with(']');
    let inner = &t[1..t.len() - 1];
    let Some((lo_s, hi_s)) = inner.split_once(',') else {
        return false;
    };
    let lo_s = lo_s.trim();
    if !lo_s.is_empty() {
        let Ok(lo) = parse_iso_date(lo_s) else {
            return false;
        };
        if inc_lo {
            if target < lo {
                return false;
            }
        } else if target <= lo {
            return false;
        }
    }
    let hi_s = hi_s.trim();
    if !hi_s.is_empty() && hi_s != "infinity" {
        let Ok(hi) = parse_iso_date(hi_s) else {
            return false;
        };
        if inc_hi {
            if target > hi {
                return false;
            }
        } else if target >= hi {
            return false;
        }
    }
    true
}

/// URL 경로·쿼리 퍼센트 디코딩 (UTF-8 검증 포함).
pub fn percent_decode(input: &str, plus_as_space: bool) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(format!("불완전한 퍼센트 인코딩: {input}"));
                }
                let hi = (bytes[i + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| format!("잘못된 hex 문자: {input}"))?;
                let lo = (bytes[i + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| format!("잘못된 hex 문자: {input}"))?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "UTF-8 디코딩 실패".to_string())
}

fn parse_query_map(raw_query: Option<&str>) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let Some(q) = raw_query else {
        return Ok(map);
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k_raw, true)?;
        let v = percent_decode(v_raw, true)?;
        map.insert(k, v);
    }
    Ok(map)
}

fn edge_kind_str(k: EdgeKind) -> &'static str {
    match k {
        EdgeKind::Cite => "cite",
        EdgeKind::Junyong => "junyong",
        EdgeKind::Delegate => "delegate",
        EdgeKind::Amend => "amend",
    }
}

/// 비법령 문서 코퍼스 식별자 접두어 → (kind, 위계 표기) (#922).
///
/// 판례 등 문서 코퍼스는 빌드 산출물에 `laws_manifest.jsonl`이 없어 스토어 노드의
/// `kind`가 비어 있고, 종전 분류는 이를 전부 법률로 떨어뜨렸다. 문서 id는
/// `PREC207120`처럼 코퍼스 접두어+일련번호 형태이므로 접두어로 구분한다.
fn doc_kind_and_level(law_id: &str, raw_kind: &str, name: &str) -> Option<(String, String)> {
    const DOC_PREFIXES: &[(&str, &str, &str)] = &[
        ("PREC", "prec", "판례"),
        ("DETC", "detc", "헌재결정례"),
        ("EXPC", "expc", "법령해석례"),
        ("DECC", "decc", "행정심판례"),
        ("TRTY", "trty", "조약"),
        ("LICBYL", "licbyl", "별표·서식"),
    ];
    for (prefix, kind, level) in DOC_PREFIXES {
        if law_id
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
            || raw_kind.trim() == *kind
            || raw_kind.trim() == *level
            || name.starts_with(&format!("{level} "))
        {
            return Some((kind.to_string(), level.to_string()));
        }
    }
    None
}

fn classify_kind_and_level(raw_kind: &str, name: &str, law_id: &str) -> (String, String) {
    if let Some(doc) = doc_kind_and_level(law_id, raw_kind, name) {
        return doc;
    }
    let rk = raw_kind.trim();
    if rk == "admrul" || rk.contains("훈령") || rk.contains("예규") || rk.contains("고시") || rk.contains("행정규칙") {
        return ("admrul".into(), "행정규칙".into());
    }
    if rk == "ordin" || rk.contains("조례") || rk.contains("자치") {
        let lvl = if rk.contains("규칙") || name.ends_with("규칙") {
            "규칙"
        } else {
            "조례"
        };
        return ("ordin".into(), lvl.into());
    }
    let lvl = if rk.contains("헌법") || name.contains("헌법") {
        "헌법"
    } else if rk.contains("대통령령") || name.ends_with("시행령") {
        "대통령령"
    } else if rk.contains("총리령") || rk.contains("부령") || rk.contains("규칙") || name.ends_with("시행규칙") {
        "총리령·부령"
    } else {
        "법률"
    };
    ("law".into(), lvl.into())
}

/// 기계적 신호 종류인지 본다. 결함 단정이 아니라 원문 표기·인용 방식에서
/// 기계적으로 뽑은 검토 신호라, 발견 목록에서 분리해 볼 수 있어야 한다.
/// 삭제하거나 등급을 내리지 않고 `signal` 조회 인자로만 나눈다.
pub fn is_mechanical_signal_kind(kind: &str) -> bool {
    matches!(kind, "paraJump" | "itemJump" | "delegationUnreceived")
}

fn normalize_finding_kind(raw: &str) -> String {
    match raw {
        "conflict" | "qty_conflict" | "def_conflict" | "typing" | "deleg" | "cap" | "bracket"
        | "fault" => raw.to_string(),
        // 결함 종류를 뭉개지 않고 그대로 보존한다. 종류가 사라지면
        // 기계적 신호(paraJump 등)를 발견과 분리할 수 없다.
        "danglingArticle" | "danglingPara" | "danglingItem" | "danglingMok" | "danglingAnnex"
        | "deletedArticle" | "deletedPara" | "deletedItem" | "deletedMok"
        | "duplicateArticle" | "addendumDangling" | "addendumDateClash" | "paraJump"
        | "itemJump" | "delegationUnreceived" | "citeOrder" | "invalidDate" | "repeatedWord"
        | "junyongCycle" | "unconstitutionalAmendedAfter" | "unconstitutionalInForce"
        // klaw-verify 교차 검증 방출 kind: 대법원 위임입법 무효 판시(--prec)·
        // 유권해석↔현행 행정규칙 충돌(--expc, 해석일자 미상 포함).
        | "ultraViresInForce" | "ultraViresAmendedAfter"
        | "expcConflictInForce" | "expcConflictAmendedAfter" | "expcConflictDateUnknown"
        | "provisionExpired" | "effectiveDate" => raw.to_string(),
        other if other.contains("Deleg") || other.contains("deleg") => "deleg".into(),
        other if other.contains("cap") || other.contains("Cap") => "cap".into(),
        other if other.contains("bracket") || other.contains("Bracket") => "bracket".into(),
        _ => "fault".into(),
    }
}

// ============================================================
// Plane 2 시점 백엔드 (오프라인 스냅샷 + PostgreSQL 17 `psql` 어댑터)
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalEdge {
    pub src_law_id: String,
    pub dst_law_id: String,
    pub edge_kind: String,
    pub valid: String,
}

/// 오프라인·CI 결정적 검증 및 경량 시점 이력 서빙용 Plane 2 스냅샷 번들.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Plane2Snapshot {
    #[serde(default)]
    pub versions: Vec<LawVersion>,
    #[serde(default)]
    pub articles: Vec<ArticleItem>,
    #[serde(default)]
    pub edges: Vec<TemporalEdge>,
    #[serde(default)]
    pub findings: Vec<VerifyFinding>,
}

impl Plane2Snapshot {
    pub fn load_json(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[derive(Debug, Default)]
pub struct PsqlPoolStats {
    pub spawns: AtomicU64,
    pub reuses: AtomicU64,
    pub respawns: AtomicU64,
    pub queries: AtomicU64,
    /// 풀 고갈로 유휴 워커를 기다린 요청 수 (#528 Phase 5D).
    pub waits: AtomicU64,
    /// 대기 시간 초과로 실패한 요청 수.
    pub wait_timeouts: AtomicU64,
    /// 쿼리 데드라인 초과로 워커를 폐기한 횟수.
    pub query_timeouts: AtomicU64,
    /// 쿼리 실패 뒤 `RESET ALL`로 세션을 초기화한 횟수.
    pub session_resets: AtomicU64,
    /// 타임아웃·연결 끊김·초기화 실패 등으로 폐기한 워커 수.
    pub discards: AtomicU64,
    /// 대기 큐에서 보낸 시간 합계(마이크로초).
    pub wait_us_total: AtomicU64,
}

const PSQL_SESSION_PREAMBLE: &str =
    "SET standard_conforming_strings = on;\nSET default_transaction_read_only = on;\n";
/// 쿼리 실패 뒤 세션 상태(트랜잭션·SET·임시 객체 등) 누수를 막기 위해 초기화하고
/// 읽기 전용 프리앰블을 다시 적용한다.
const PSQL_SESSION_RESET_SQL: &str =
    "RESET ALL;\nSET standard_conforming_strings = on;\nSET default_transaction_read_only = on;\n";

fn env_duration_ms(name: &str, default_ms: u64) -> Duration {
    Duration::from_millis(
        std::env::var(name)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(default_ms),
    )
}

enum PsqlWorkerError {
    BrokenPipe(String),
    QueryFailed(String),
    Timeout(String),
}

struct PsqlWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<std::io::Result<String>>,
    stderr_lines: Arc<Mutex<VecDeque<String>>>,
    seq: u64,
}

impl PsqlWorker {
    fn spawn(psql_cmd: &str) -> Result<Self, String> {
        let tokens = split_cmd_tokens(psql_cmd)?;
        let Some((prog, rest)) = tokens.split_first() else {
            return Err("빈 --pg-psql 명령".into());
        };
        let mut cmd = Command::new(prog);
        for arg in rest {
            cmd.arg(arg);
        }
        cmd.args(["-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1"]);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| format!("psql 실행 실패: {e}"))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "psql stdin 핸들 획득 실패".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "psql stdout 핸들 획득 실패".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "psql stderr 핸들 획득 실패".to_string())?;

        // stdout은 워커 수명 동안 전용 리더 스레드가 읽어 채널로 넘긴다.
        // 질의 쪽은 recv_timeout으로 데드라인을 지킬 수 있고, 타임아웃 시 워커를 폐기한다.
        let (line_tx, line_rx) = mpsc::channel::<std::io::Result<String>>();
        if let Err(e) = std::thread::Builder::new()
            .name("klaw-psql-stdout".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            let _ = line_tx.send(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "psql stdout EOF",
                            )));
                            break;
                        }
                        Ok(_) => {
                            if line_tx.send(Ok(std::mem::take(&mut line))).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = line_tx.send(Err(e));
                            break;
                        }
                    }
                }
            })
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("psql stdout 리더 스레드 생성 실패: {e}"));
        }

        let stderr_lines = Arc::new(Mutex::new(VecDeque::with_capacity(64)));
        let stderr_bg = Arc::clone(&stderr_lines);
        if let Err(e) = std::thread::Builder::new()
            .name("klaw-psql-stderr".into())
            .spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let trimmed = line.trim().to_string();
                            if !trimmed.is_empty() {
                                let mut q = stderr_bg.lock().unwrap_or_else(|e| e.into_inner());
                                if q.len() >= 64 {
                                    q.pop_front();
                                }
                                q.push_back(trimmed);
                            }
                        }
                    }
                }
            })
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("psql stderr 리더 스레드 생성 실패: {e}"));
        }

        if let Err(e) = stdin
            .write_all(PSQL_SESSION_PREAMBLE.as_bytes())
            .and_then(|_| stdin.flush())
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("psql 초기화 쓰기 실패: {e}"));
        }

        Ok(Self {
            child,
            stdin: Some(stdin),
            lines: line_rx,
            stderr_lines,
            seq: 0,
        })
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn drain_stderr(&self) -> Vec<String> {
        let mut q = self.stderr_lines.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }

    fn eof_detail(&self, fallback: &str) -> String {
        let errs = self.drain_stderr();
        if errs.is_empty() {
            fallback.to_string()
        } else {
            errs.join(" | ")
        }
    }

    fn query_json_lines(
        &mut self,
        sql: &str,
        deadline: Duration,
    ) -> Result<Vec<String>, PsqlWorkerError> {
        let _ = self.drain_stderr();
        self.seq = self.seq.wrapping_add(1);
        let sentinel = format!("__KLAW_PSQL_END_{}__", self.seq);
        let mut payload = String::with_capacity(sql.len() + 64);
        payload.push_str(sql);
        if !sql.ends_with('\n') {
            payload.push('\n');
        }
        payload.push_str(&format!("SELECT '{sentinel}';\n"));

        let Some(stdin) = self.stdin.as_mut() else {
            return Err(PsqlWorkerError::BrokenPipe("psql stdin 닫힘".into()));
        };
        if let Err(e) = stdin
            .write_all(payload.as_bytes())
            .and_then(|_| stdin.flush())
        {
            return Err(PsqlWorkerError::BrokenPipe(format!(
                "psql stdin 쓰기 실패: {e}"
            )));
        }

        let started = Instant::now();
        let mut out = Vec::new();
        loop {
            let remaining = deadline.saturating_sub(started.elapsed());
            let recv = if remaining.is_zero() {
                Err(mpsc::RecvTimeoutError::Timeout)
            } else {
                self.lines.recv_timeout(remaining)
            };
            match recv {
                Ok(Ok(line)) => {
                    let t = line.trim();
                    if t == sentinel {
                        break;
                    }
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
                Ok(Err(e)) => {
                    let detail = self.eof_detail(&format!("예기치 않은 EOF/읽기 오류: {e}"));
                    return Err(PsqlWorkerError::BrokenPipe(format!(
                        "psql 프로세스 종료: {detail}"
                    )));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(PsqlWorkerError::Timeout(format!(
                        "psql 쿼리 타임아웃: {}ms 초과",
                        deadline.as_millis()
                    )));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let detail = self.eof_detail("예기치 않은 EOF");
                    return Err(PsqlWorkerError::BrokenPipe(format!(
                        "psql 프로세스 종료: {detail}"
                    )));
                }
            }
        }

        let errs = self.drain_stderr();
        if let Some(err_msg) = errs
            .iter()
            .find(|l| l.starts_with("ERROR:") || l.starts_with("FATAL:") || l.starts_with("PANIC:"))
        {
            return Err(PsqlWorkerError::QueryFailed(format!(
                "psql 쿼리 오류: {err_msg}"
            )));
        }
        Ok(out)
    }
}

impl Drop for PsqlWorker {
    fn drop(&mut self) {
        drop(self.stdin.take());
        // 타임아웃·재시도 경로에서 대기 중인 프로세스가 EOF를 무시해도 Drop이 멈추지 않게 종료한다.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct PsqlPoolState {
    idle: Vec<PsqlWorker>,
    /// 살아 있는 유휴 워커 + 체크아웃된 워커 + 스폰 중 예약 슬롯의 합.
    total: usize,
    /// 체크아웃되었거나 스폰 중인 슬롯 수 (total == idle.len() + in_use).
    in_use: usize,
}

/// Plane 2 PostgreSQL `psql` 영속 코프로세스 워커 풀 (#528 Phase 5D).
/// - 사전 기동(`prewarm`), 상한이 있는 슬롯 풀과 대기 큐(`ready` Condvar)
/// - 쿼리 데드라인과 대기 타임아웃
/// - 쿼리 실패 뒤 `RESET ALL` 세션 초기화(실패 시 워커 폐기), broken-pipe 자동 재스폰
pub struct PsqlPool {
    psql_cmd: String,
    max_size: usize,
    query_timeout: Duration,
    acquire_timeout: Duration,
    state: Mutex<PsqlPoolState>,
    ready: Condvar,
    pub stats: PsqlPoolStats,
}

impl PsqlPool {
    pub fn new(psql_cmd: impl Into<String>) -> Self {
        let max_size = std::env::var("KLAW_PG_POOL_SIZE")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(4)
            .clamp(1, 32);
        Self::with_max_size(psql_cmd, max_size)
    }

    pub fn with_max_size(psql_cmd: impl Into<String>, max_size: usize) -> Self {
        Self::with_timeouts(
            psql_cmd,
            max_size,
            env_duration_ms("KLAW_PG_QUERY_TIMEOUT_MS", 5_000),
            env_duration_ms("KLAW_PG_ACQUIRE_TIMEOUT_MS", 5_000),
        )
    }

    pub fn with_timeouts(
        psql_cmd: impl Into<String>,
        max_size: usize,
        query_timeout: Duration,
        acquire_timeout: Duration,
    ) -> Self {
        Self {
            psql_cmd: psql_cmd.into(),
            max_size: max_size.clamp(1, 32),
            query_timeout: query_timeout.max(Duration::from_millis(1)),
            acquire_timeout: acquire_timeout.max(Duration::from_millis(1)),
            state: Mutex::new(PsqlPoolState {
                idle: Vec::new(),
                total: 0,
                in_use: 0,
            }),
            ready: Condvar::new(),
            stats: PsqlPoolStats::default(),
        }
    }

    pub fn idle_len(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).idle.len()
    }

    pub fn in_use_len(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).in_use
    }

    pub fn max_size(&self) -> usize {
        self.max_size
    }

    pub fn query_timeout(&self) -> Duration {
        self.query_timeout
    }

    pub fn acquire_timeout(&self) -> Duration {
        self.acquire_timeout
    }

    /// 서버 기동 시 유휴 워커를 미리 스폰한다. `KLAW_PG_PREWARM`(기본: 풀 크기, 0=비활성).
    pub fn prewarm(&self) -> Result<usize, String> {
        let desired = std::env::var("KLAW_PG_PREWARM")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(self.max_size)
            .min(self.max_size);
        self.prewarm_count(desired)
    }

    /// 유휴 워커가 `desired`개가 될 때까지(최대 풀 크기) 사전 스폰한다.
    pub fn prewarm_count(&self, desired: usize) -> Result<usize, String> {
        let desired = desired.min(self.max_size);
        let mut spawned = 0usize;
        loop {
            let reserve = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.idle.len() >= desired || st.total >= self.max_size {
                    false
                } else {
                    st.total += 1;
                    st.in_use += 1;
                    true
                }
            };
            if !reserve {
                break;
            }
            self.stats.spawns.fetch_add(1, Ordering::Relaxed);
            match PsqlWorker::spawn(&self.psql_cmd) {
                Ok(worker) => {
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.in_use = st.in_use.saturating_sub(1);
                        st.idle.push(worker);
                    }
                    self.ready.notify_one();
                    spawned += 1;
                }
                Err(e) => {
                    self.release_failed_slot();
                    return Err(e);
                }
            }
        }
        Ok(spawned)
    }

    fn release_failed_slot(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_use = st.in_use.saturating_sub(1);
        st.total = st.total.saturating_sub(1);
        drop(st);
        self.ready.notify_one();
    }

    fn discard_worker(&self, worker: PsqlWorker) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_use = st.in_use.saturating_sub(1);
        st.total = st.total.saturating_sub(1);
        drop(st);
        drop(worker);
        self.stats.discards.fetch_add(1, Ordering::Relaxed);
        self.ready.notify_one();
    }

    fn release_worker(&self, mut worker: PsqlWorker, alive_hint: bool) {
        let keep = alive_hint && worker.is_alive();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_use = st.in_use.saturating_sub(1);
        if keep && st.idle.len() < self.max_size {
            st.idle.push(worker);
            drop(st);
            self.ready.notify_one();
        } else {
            st.total = st.total.saturating_sub(1);
            drop(st);
            drop(worker);
            self.stats.discards.fetch_add(1, Ordering::Relaxed);
            self.ready.notify_one();
        }
    }

    fn record_wait(&self, wait_started: Option<Instant>) {
        if let Some(started) = wait_started {
            self.stats
                .wait_us_total
                .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    }

    /// 유휴 워커를 얻거나(재사용), 슬롯을 예약해 새로 스폰한다. 풀 고갈 시 `acquire_timeout`까지 대기한다.
    fn acquire_worker(&self) -> Result<(PsqlWorker, bool), String> {
        let mut wait_started: Option<Instant> = None;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(mut worker) = guard.idle.pop() {
                guard.in_use += 1;
                drop(guard);
                self.record_wait(wait_started);
                if worker.is_alive() {
                    self.stats.reuses.fetch_add(1, Ordering::Relaxed);
                    return Ok((worker, true));
                }
                // 죽은 유휴 워커는 같은 슬롯에서 교체 스폰한다.
                self.stats.respawns.fetch_add(1, Ordering::Relaxed);
                self.stats.discards.fetch_add(1, Ordering::Relaxed);
                drop(worker);
                self.stats.spawns.fetch_add(1, Ordering::Relaxed);
                return match PsqlWorker::spawn(&self.psql_cmd) {
                    Ok(fresh) => Ok((fresh, false)),
                    Err(e) => {
                        self.release_failed_slot();
                        Err(e)
                    }
                };
            }
            if guard.total < self.max_size {
                guard.total += 1;
                guard.in_use += 1;
                drop(guard);
                self.record_wait(wait_started);
                self.stats.spawns.fetch_add(1, Ordering::Relaxed);
                return match PsqlWorker::spawn(&self.psql_cmd) {
                    Ok(fresh) => Ok((fresh, false)),
                    Err(e) => {
                        self.release_failed_slot();
                        Err(e)
                    }
                };
            }

            let now = Instant::now();
            let started = *wait_started.get_or_insert_with(|| {
                self.stats.waits.fetch_add(1, Ordering::Relaxed);
                now
            });
            let deadline = started + self.acquire_timeout;
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                self.record_wait(wait_started);
                self.stats.wait_timeouts.fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "psql 풀 대기 시간 초과: {}ms 동안 유휴 워커 없음 (max_size={})",
                    self.acquire_timeout.as_millis(),
                    self.max_size
                ));
            }
            let (g, _) = self
                .ready
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }

    pub fn run_json_lines(&self, sql: &str) -> Result<Vec<String>, String> {
        self.run_json_lines_with_timeout(sql, self.query_timeout)
    }

    pub fn run_json_lines_with_timeout(
        &self,
        sql: &str,
        query_timeout: Duration,
    ) -> Result<Vec<String>, String> {
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        let (mut worker, from_pool) = self.acquire_worker()?;
        let query_timeout = query_timeout.max(Duration::from_millis(1));
        match worker.query_json_lines(sql, query_timeout) {
            Ok(lines) => {
                let alive = worker.is_alive();
                self.release_worker(worker, alive);
                Ok(lines)
            }
            Err(PsqlWorkerError::Timeout(e)) => {
                self.stats.query_timeouts.fetch_add(1, Ordering::Relaxed);
                self.discard_worker(worker);
                Err(e)
            }
            Err(PsqlWorkerError::BrokenPipe(_)) if from_pool => {
                // 풀에서 재사용한 워커가 질의 중 끊기면 같은 슬롯에서 재스폰 후 1회 재시도한다.
                drop(worker);
                self.stats.respawns.fetch_add(1, Ordering::Relaxed);
                self.stats.discards.fetch_add(1, Ordering::Relaxed);
                self.stats.spawns.fetch_add(1, Ordering::Relaxed);
                let mut fresh = match PsqlWorker::spawn(&self.psql_cmd) {
                    Ok(w) => w,
                    Err(e) => {
                        self.release_failed_slot();
                        return Err(e);
                    }
                };
                match fresh.query_json_lines(sql, query_timeout) {
                    Ok(lines) => {
                        let alive = fresh.is_alive();
                        self.release_worker(fresh, alive);
                        Ok(lines)
                    }
                    Err(PsqlWorkerError::Timeout(e)) => {
                        self.stats.query_timeouts.fetch_add(1, Ordering::Relaxed);
                        self.discard_worker(fresh);
                        Err(e)
                    }
                    Err(PsqlWorkerError::BrokenPipe(e) | PsqlWorkerError::QueryFailed(e)) => {
                        self.discard_worker(fresh);
                        Err(e)
                    }
                }
            }
            Err(PsqlWorkerError::BrokenPipe(e)) => {
                self.discard_worker(worker);
                Err(e)
            }
            Err(PsqlWorkerError::QueryFailed(e)) => {
                // 실패한 세션의 상태(SET·트랜잭션·임시 객체)가 다음 요청으로 새지 않도록 초기화한다.
                // 초기화까지 실패하면 워커를 폐기해 다음 요청이 새 세션을 스폰하게 한다.
                let reset_ok = worker
                    .query_json_lines(PSQL_SESSION_RESET_SQL, query_timeout)
                    .is_ok();
                if reset_ok && worker.is_alive() {
                    self.stats.session_resets.fetch_add(1, Ordering::Relaxed);
                    let alive = worker.is_alive();
                    self.release_worker(worker, alive);
                } else {
                    self.discard_worker(worker);
                }
                Err(e)
            }
        }
    }
}

pub enum Plane2Backend {
    Snapshot(Plane2Snapshot),
    Psql(PsqlPool),
}

impl Plane2Backend {
    pub fn psql(psql_cmd: impl Into<String>) -> Self {
        Self::Psql(PsqlPool::new(psql_cmd))
    }
}

fn sql_quote_literal(s: &str) -> String {
    format!("'{}'", s.replace('\0', "").replace('\'', "''"))
}

fn split_cmd_tokens(raw: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in raw.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => quote = Some(ch),
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err("닫히지 않은 따옴표가 포함된 --pg-psql 명령".into());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

impl Plane2Backend {
    pub fn get_law(&self, law_id: &str, as_of: &str) -> Result<Option<LawVersion>, String> {
        match self {
            Self::Snapshot(snap) => Ok(snap
                .versions
                .iter()
                .find(|v| v.law_id == law_id && daterange_contains(&v.valid, as_of))
                .cloned()),
            Self::Psql(pool) => {
                let sql = format!(
                    "SELECT row_to_json(t) FROM (\
                     SELECT lv.mst, lv.law_id, l.kind, l.level, lv.name, \
                            lv.promulgated::text AS promulgated, lv.effective::text AS effective, \
                            lv.valid::text AS valid \
                     FROM law_version lv JOIN law l ON l.law_id = lv.law_id \
                     WHERE lv.law_id = {} AND lv.valid @> {}::date \
                     ORDER BY lv.effective DESC, lv.mst DESC LIMIT 1\
                     ) t;\n",
                    sql_quote_literal(law_id),
                    sql_quote_literal(as_of)
                );
                let lines = pool.run_json_lines(&sql)?;
                match lines.first() {
                    Some(ln) => serde_json::from_str::<LawVersion>(ln)
                        .map(Some)
                        .map_err(|e| format!("PG LawVersion 역직렬화 실패: {e}")),
                    None => Ok(None),
                }
            }
        }
    }

    pub fn list_articles(&self, law_id: &str, as_of: &str) -> Result<Option<Vec<ArticleItem>>, String> {
        match self {
            Self::Snapshot(snap) => {
                let Some(ver) = snap
                    .versions
                    .iter()
                    .find(|v| v.law_id == law_id && daterange_contains(&v.valid, as_of))
                else {
                    return Ok(None);
                };
                let mut items: Vec<ArticleItem> = snap
                    .articles
                    .iter()
                    .filter(|a| a.mst == ver.mst)
                    .cloned()
                    .collect();
                items.sort_by(|a, b| {
                    a.part
                        .cmp(&b.part)
                        .then_with(|| a.jo.cmp(&b.jo))
                        .then_with(|| a.jo_br.cmp(&b.jo_br))
                        .then_with(|| a.ord.cmp(&b.ord))
                });
                Ok(Some(items))
            }
            Self::Psql(pool) => {
                if self.get_law(law_id, as_of)?.is_none() {
                    return Ok(None);
                }
                let sql = format!(
                    "SELECT row_to_json(t) FROM (\
                     SELECT a.mst, a.law_id, a.part, a.jo, a.jo_br, a.ord, a.title, a.text \
                     FROM article a \
                     WHERE a.law_id = {} AND a.valid @> {}::date \
                     ORDER BY a.part ASC, a.jo ASC, a.jo_br ASC, a.ord ASC\
                     ) t;\n",
                    sql_quote_literal(law_id),
                    sql_quote_literal(as_of)
                );
                let lines = pool.run_json_lines(&sql)?;
                let mut out = Vec::with_capacity(lines.len());
                for ln in lines {
                    out.push(
                        serde_json::from_str::<ArticleItem>(&ln)
                            .map_err(|e| format!("PG ArticleItem 역직렬화 실패: {e}"))?,
                    );
                }
                Ok(Some(out))
            }
        }
    }

    /// `002_deps.sql` `impact_law_closure` 와 동일한 1-컬럼 `UNION` 역방향 도달 폐포.
    pub fn impact_closure(&self, target_law_id: &str, as_of: &str) -> Result<Vec<String>, String> {
        match self {
            Self::Snapshot(snap) => {
                let mut rev_adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
                for e in &snap.edges {
                    if !e.dst_law_id.is_empty() && daterange_contains(&e.valid, as_of) {
                        rev_adj
                            .entry(e.dst_law_id.as_str())
                            .or_default()
                            .insert(e.src_law_id.as_str());
                    }
                }
                let mut visited: BTreeSet<String> = BTreeSet::new();
                let mut q: VecDeque<String> = VecDeque::new();
                visited.insert(target_law_id.to_string());
                q.push_back(target_law_id.to_string());
                while let Some(cur) = q.pop_front() {
                    if let Some(srcs) = rev_adj.get(cur.as_str()) {
                        for &src in srcs {
                            if visited.insert(src.to_string()) {
                                q.push_back(src.to_string());
                            }
                        }
                    }
                }
                Ok(visited.into_iter().collect())
            }
            Self::Psql(pool) => {
                let sql = format!(
                    "SELECT impacted_law_id FROM impact_law_closure({}, {}::date) ORDER BY impacted_law_id ASC;\n",
                    sql_quote_literal(target_law_id),
                    sql_quote_literal(as_of)
                );
                pool.run_json_lines(&sql)
            }
        }
    }

    /// `002_deps.sql` `shortest_impact_path` 와 동일한 결정적 역방향 레벨 BFS.
    pub fn shortest_path(
        &self,
        target_law_id: &str,
        from_law_id: &str,
        as_of: &str,
        max_hops: usize,
    ) -> Result<Vec<ImpactHop>, String> {
        match self {
            Self::Snapshot(snap) => {
                let mut edges: Vec<(String, String, String)> = snap
                    .edges
                    .iter()
                    .filter(|e| !e.dst_law_id.is_empty() && daterange_contains(&e.valid, as_of))
                    .map(|e| (e.src_law_id.clone(), e.dst_law_id.clone(), e.edge_kind.clone()))
                    .collect();
                Ok(bfs_shortest_reverse_path(
                    target_law_id,
                    from_law_id,
                    max_hops,
                    &mut edges,
                ))
            }
            Self::Psql(pool) => {
                let sql = format!(
                    "SELECT row_to_json(t) FROM (\
                     SELECT hop, law_id, via_kind FROM shortest_impact_path({}, {}, {}::date, {})\
                     ) t;\n",
                    sql_quote_literal(target_law_id),
                    sql_quote_literal(from_law_id),
                    sql_quote_literal(as_of),
                    max_hops
                );
                let lines = pool.run_json_lines(&sql)?;
                let mut out = Vec::with_capacity(lines.len());
                for ln in lines {
                    out.push(
                        serde_json::from_str::<ImpactHop>(&ln)
                            .map_err(|e| format!("PG ImpactHop 역직렬화 실패: {e}"))?,
                    );
                }
                Ok(out)
            }
        }
    }
}

/// `002_deps.sql` `shortest_impact_path` 와 완전히 동일한 타이브레이킹(`ORDER BY src ASC, dst ASC, kind ASC`) 역방향 BFS.
/// 문자열 간선 목록 위의 역방향 레벨 BFS. Plane 2 스냅샷 질의(`shortest_impact_path`
/// 대체 경로)가 쓰고, Phase 5 이전 Plane 1 경로와의 동치를 확인하는 테스트 참조 구현이기도 하다.
/// Plane 1 `KlawGraph` 순회는 `bfs_shortest_reverse_path_graph` 를 쓴다(전역 간선 복제 없음).
fn bfs_shortest_reverse_path(
    target_law_id: &str,
    from_law_id: &str,
    max_hops: usize,
    edges: &mut Vec<(String, String, String)>,
) -> Vec<ImpactHop> {
    if target_law_id.is_empty() || from_law_id.is_empty() || target_law_id == from_law_id {
        return Vec::new();
    }
    edges.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
    edges.dedup();

    let mut visited: Vec<String> = vec![target_law_id.to_string()];
    let mut visited_set: BTreeSet<String> = [target_law_id.to_string()].into_iter().collect();
    let mut parent_idx: Vec<usize> = vec![0];
    let mut via_kind: Vec<String> = vec![String::new()];
    let mut frontier: BTreeSet<String> = [target_law_id.to_string()].into_iter().collect();
    let mut hop = 0usize;
    let mut found_idx: Option<usize> = None;

    while hop < max_hops && !frontier.is_empty() && found_idx.is_none() {
        hop += 1;
        let mut next_frontier = BTreeSet::new();
        for (src, dst, kind) in edges.iter() {
            if !frontier.contains(dst) || visited_set.contains(src) {
                continue;
            }
            let p_pos = visited.iter().position(|x| x == dst).unwrap_or(0);
            visited.push(src.clone());
            visited_set.insert(src.clone());
            parent_idx.push(p_pos);
            via_kind.push(kind.clone());
            next_frontier.insert(src.clone());
            if src == from_law_id {
                found_idx = Some(visited.len() - 1);
                break;
            }
        }
        frontier = next_frontier;
    }

    let Some(mut cur) = found_idx else {
        return Vec::new();
    };
    let mut chain: Vec<(String, String)> = Vec::new();
    while cur > 0 {
        chain.push((visited[cur].clone(), via_kind[cur].clone()));
        cur = parent_idx[cur];
    }
    chain.reverse();
    chain
        .into_iter()
        .enumerate()
        .map(|(idx, (lid, vk))| ImpactHop {
            hop: idx + 1,
            law_id: lid,
            via_kind: vk,
        })
        .collect()
}

/// 역방향 BFS로 `from`→`target` 최단 인용 경로를 찾는다.
///
/// 이전 구현은 호출마다 그래프 전체 간선을 `(String, String, String)` 로 복제한 뒤
/// 정렬했는데, 300만 간선 코퍼스(#456 실측)에서는 요청당 수백 MB급 할당과
/// `O(E log E)` 정렬이 든다. 여기서는 CSR/CSC 슬라이스만 순회하며 노드별 할당이 없다.
///
/// 방문 순서와 `via_kind` 선택 규칙은 기존 구현과 같다.
/// - 같은 홉 안에서는 법령 id 사전순(= 인덱스 순서, `laws` 정렬 불변식)으로 방문한다.
/// - 한 원천이 여러 대상과 연결되면 가장 작은 대상 id 간선의 종류를 쓴다.
fn bfs_shortest_reverse_path_graph(
    graph: &GraphStore,
    target: u32,
    from: u32,
    max_hops: usize,
) -> Vec<ImpactHop> {
    if target == from || max_hops == 0 {
        return Vec::new();
    }
    let n = graph.node_count();
    let laws_len = graph.laws_len();
    let mut seen = vec![false; n];
    let mut order_of = vec![u32::MAX; n];
    // 홉별 frontier 멤버십을 빈번히 확인하므로 표식 배열을 쓴다.
    let mut mark = vec![0u32; n];
    let mut visited: Vec<u32> = vec![target];
    let mut parent: Vec<usize> = vec![0];
    let mut via: Vec<String> = vec![String::new()];
    seen[target as usize] = true;
    order_of[target as usize] = 0;

    let mut frontier: Vec<u32> = vec![target];
    let mut found: Option<usize> = None;

    for hop in 0..max_hops {
        if frontier.is_empty() || found.is_some() {
            break;
        }
        let stamp = (hop as u32).wrapping_add(1);
        for &dst in &frontier {
            mark[dst as usize] = stamp;
        }

        // 후보 원천: frontier 로 들어오는 간선의 원천(미방문).
        // `BTreeMap` 키 순서가 곧 방문 순서(법령 id 사전순)다.
        let mut candidates: BTreeMap<u32, (usize, String)> = BTreeMap::new();
        for &dst in &frontier {
            for src in graph.in_sources(dst) {
                // 법령 노드만 방문한다. 외부 센티넬 인덱스는 이 경로의 대상이 아니다
                // (기존 구현도 `dst < laws.len()` 조건으로 센티넬 간선을 버렸다).
                if (src as usize) >= laws_len || seen[src as usize] {
                    continue;
                }
                if candidates.contains_key(&src) {
                    continue;
                }
                let mut best: Option<(u32, &'static str)> = None;
                for (t, meta) in graph.out_edges(src) {
                    if (t as usize) >= laws_len || mark[t as usize] != stamp {
                        continue;
                    }
                    let kind = edge_kind_str(meta.kind);
                    best = match best {
                        Some((bt, bk)) if (bt, bk) <= (t, kind) => Some((bt, bk)),
                        _ => Some((t, kind)),
                    };
                }
                if let Some((best_dst, kind)) = best {
                    candidates.insert(src, (order_of[best_dst as usize] as usize, kind.to_string()));
                }
            }
        }

        let mut next_frontier: Vec<u32> = Vec::new();
        for (src, (parent_order, kind)) in candidates {
            if seen[src as usize] {
                continue;
            }
            seen[src as usize] = true;
            order_of[src as usize] = visited.len() as u32;
            visited.push(src);
            parent.push(parent_order);
            via.push(kind);
            if src == from {
                found = Some(visited.len() - 1);
                break;
            }
            next_frontier.push(src);
        }
        frontier = next_frontier;
    }

    let Some(mut cur) = found else {
        return Vec::new();
    };
    let mut chain: Vec<(String, String)> = Vec::new();
    while cur > 0 {
        let law_id = graph
            .law(visited[cur] as usize)
            .map(|n| n.law_id.to_string())
            .unwrap_or_default();
        chain.push((law_id, via[cur].clone()));
        cur = parent[cur];
    }
    chain.reverse();
    chain
        .into_iter()
        .enumerate()
        .map(|(idx, (lid, vk))| ImpactHop {
            hop: idx + 1,
            law_id: lid,
            via_kind: vk,
        })
        .collect()
}

// ============================================================
// Plane 1 + Plane 2 통합 애플리케이션 상태 및 HTTP 라우터
// ============================================================

// ============================================================
// Observability 메트릭 (lock-free 원자적 카운터 + Prometheus 포맷)
// ============================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointSlot {
    Health = 0,
    OpenApi = 1,
    Findings = 2,
    LawDetail = 3,
    LawArticles = 4,
    LawImpact = 5,
    LawShortestPath = 6,
    Cases = 7,
    CaseDetail = 8,
    Metrics = 9,
    MetricsSummary = 10,
    WorkersStream = 11,
    /// 워커 claim 결과 경합 엔드포인트 (#528 Phase 5E).
    Claim = 12,
    /// 워커 result 보고 엔드포인트 (#528 Phase 5E).
    Result = 13,
    Other = 14,
}

impl EndpointSlot {
    const ALL: [Self; 15] = [
        Self::Health,
        Self::OpenApi,
        Self::Findings,
        Self::LawDetail,
        Self::LawArticles,
        Self::LawImpact,
        Self::LawShortestPath,
        Self::Cases,
        Self::CaseDetail,
        Self::Metrics,
        Self::MetricsSummary,
        Self::WorkersStream,
        Self::Claim,
        Self::Result,
        Self::Other,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Health => "/v1/health",
            Self::OpenApi => "/v1/openapi.yaml",
            Self::Findings => "/v1/findings",
            Self::LawDetail => "/v1/laws/{law_id}",
            Self::LawArticles => "/v1/laws/{law_id}/articles",
            Self::LawImpact => "/v1/laws/{law_id}/impact",
            Self::LawShortestPath => "/v1/laws/{law_id}/shortest-path",
            Self::Cases => "/v1/cases",
            Self::CaseDetail => "/v1/cases/{law_id}",
            Self::Metrics => "/metrics",
            Self::MetricsSummary => "/v1/metrics/summary",
            Self::WorkersStream => "/v1/workers/stream",
            Self::Claim => "/v1/workers/jobs/claim",
            Self::Result => "/v1/workers/jobs/{job_id}/result",
            Self::Other => "other",
        }
    }

    fn from_norm_path(norm_path: &str) -> Self {
        if norm_path == "/v1/health" {
            return Self::Health;
        }
        if norm_path == "/openapi.yaml" || norm_path == "/v1/openapi.yaml" {
            return Self::OpenApi;
        }
        if norm_path == "/v1/findings" || norm_path.starts_with("/v1/findings/") {
            return Self::Findings;
        }
        if norm_path == "/v1/cases" {
            return Self::Cases;
        }
        if norm_path.starts_with("/v1/cases/") {
            return Self::CaseDetail;
        }
        if norm_path == "/metrics" {
            return Self::Metrics;
        }
        if norm_path == "/v1/metrics/summary" {
            return Self::MetricsSummary;
        }
        if norm_path == "/v1/workers/stream" {
            return Self::WorkersStream;
        }
        if norm_path == "/v1/workers/jobs/claim" {
            return Self::Claim;
        }
        if norm_path.starts_with("/v1/workers/jobs/") && norm_path.ends_with("/result") {
            return Self::Result;
        }
        if let Some(rest) = norm_path.strip_prefix("/v1/laws/") {
            let segs: Vec<&str> = rest.split('/').collect();
            if !segs.is_empty() && !segs[0].is_empty() {
                return match segs.as_slice() {
                    [_] => Self::LawDetail,
                    [_, "articles"] => Self::LawArticles,
                    [_, "impact"] => Self::LawImpact,
                    [_, "shortest-path"] => Self::LawShortestPath,
                    _ => Self::Other,
                };
            }
        }
        Self::Other
    }
}

#[derive(Default)]
pub struct EndpointCounters {
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    pub not_modified: AtomicU64,
    pub latency_us_total: AtomicU64,
}

pub struct ServeMetrics {
    started_at: Instant,
    slots: [EndpointCounters; 15],
    /// SSE 연결에 슬롯을 실제로 내준 횟수 (#528 Phase 5E).
    sse_opened_total: AtomicU64,
    /// SSE 연결이 정상 종료·에러·핸드셰이크 실패로 정리된 횟수.
    sse_closed_total: AtomicU64,
    /// 동시 연결 상한 초과로 503 을 돌려준 횟수.
    sse_rejected_total: AtomicU64,
    /// 정리 경로가 중복 실행돼 감소가 0 아래로 내려가려 한 횟수(0 이어야 정상).
    sse_underflows_total: AtomicU64,
    /// 워커가 작업 lease 를 얻은 횟수.
    worker_leases_acquired_total: AtomicU64,
    /// 결과 보고로 lease 가 반납된 횟수.
    worker_leases_released_total: AtomicU64,
    jobs_claimed_total: AtomicU64,
    jobs_completed_total: AtomicU64,
    jobs_failed_total: AtomicU64,
    /// 이미 종료된 작업에 다시 도착한 결과 보고(멱등 처리) 횟수.
    jobs_result_duplicate_total: AtomicU64,
    /// lease 없이(queued 상태에서) 도착한 결과 보고 횟수. 완료 수에 넣지 않는다.
    jobs_result_unleased_total: AtomicU64,
    /// lease 소유자와 다른 워커가 보고한 결과 수. lease 카운터를 건드리지 않는다.
    jobs_result_owner_mismatch_total: AtomicU64,
}

impl Default for ServeMetrics {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            slots: Default::default(),
            sse_opened_total: AtomicU64::new(0),
            sse_closed_total: AtomicU64::new(0),
            sse_rejected_total: AtomicU64::new(0),
            sse_underflows_total: AtomicU64::new(0),
            worker_leases_acquired_total: AtomicU64::new(0),
            worker_leases_released_total: AtomicU64::new(0),
            jobs_claimed_total: AtomicU64::new(0),
            jobs_completed_total: AtomicU64::new(0),
            jobs_failed_total: AtomicU64::new(0),
            jobs_result_duplicate_total: AtomicU64::new(0),
            jobs_result_unleased_total: AtomicU64::new(0),
            jobs_result_owner_mismatch_total: AtomicU64::new(0),
        }
    }
}

impl ServeMetrics {
    fn record(&self, slot: EndpointSlot, status: u16, elapsed_us: u64) {
        let c = &self.slots[slot as usize];
        c.requests.fetch_add(1, Ordering::Relaxed);
        if status >= 400 {
            c.errors.fetch_add(1, Ordering::Relaxed);
        } else if status == 304 {
            c.not_modified.fetch_add(1, Ordering::Relaxed);
        }
        c.latency_us_total.fetch_add(elapsed_us, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self, plane1_generation: u64) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP klaw_serve_uptime_seconds Server uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "klaw_serve_uptime_seconds {:.3}",
            self.started_at.elapsed().as_secs_f64()
        );
        let _ = writeln!(
            out,
            "# HELP klaw_serve_plane1_generation Active Plane 1 store manifest generation."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_plane1_generation gauge");
        let _ = writeln!(out, "klaw_serve_plane1_generation {plane1_generation}");

        let _ = writeln!(
            out,
            "# HELP klaw_serve_requests_total Total HTTP requests by endpoint."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_requests_total counter");
        for slot in EndpointSlot::ALL {
            let v = self.slots[slot as usize].requests.load(Ordering::Relaxed);
            let _ = writeln!(out, "klaw_serve_requests_total{{endpoint=\"{}\"}} {v}", slot.label());
        }

        let _ = writeln!(
            out,
            "# HELP klaw_serve_errors_total Total HTTP 4xx/5xx error responses by endpoint."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_errors_total counter");
        for slot in EndpointSlot::ALL {
            let v = self.slots[slot as usize].errors.load(Ordering::Relaxed);
            let _ = writeln!(out, "klaw_serve_errors_total{{endpoint=\"{}\"}} {v}", slot.label());
        }

        let _ = writeln!(
            out,
            "# HELP klaw_serve_not_modified_total Total HTTP 304 Not Modified responses by endpoint."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_not_modified_total counter");
        for slot in EndpointSlot::ALL {
            let v = self.slots[slot as usize].not_modified.load(Ordering::Relaxed);
            let _ = writeln!(out, "klaw_serve_not_modified_total{{endpoint=\"{}\"}} {v}", slot.label());
        }

        let _ = writeln!(
            out,
            "# HELP klaw_serve_request_duration_microseconds_sum Cumulative request duration in microseconds by endpoint."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_request_duration_microseconds_sum counter");
        for slot in EndpointSlot::ALL {
            let v = self.slots[slot as usize].latency_us_total.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "klaw_serve_request_duration_microseconds_sum{{endpoint=\"{}\"}} {v}",
                slot.label()
            );
        }

        let _ = writeln!(
            out,
            "# HELP klaw_serve_request_duration_microseconds_avg Average request duration in microseconds by endpoint."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_request_duration_microseconds_avg gauge");
        for slot in EndpointSlot::ALL {
            let c = &self.slots[slot as usize];
            let reqs = c.requests.load(Ordering::Relaxed);
            let sum = c.latency_us_total.load(Ordering::Relaxed);
            let avg = if reqs > 0 { sum as f64 / reqs as f64 } else { 0.0 };
            let _ = writeln!(
                out,
                "klaw_serve_request_duration_microseconds_avg{{endpoint=\"{}\"}} {avg:.2}",
                slot.label()
            );
        }
        out
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PsqlPoolObs {
    pub spawns: u64,
    pub reuses: u64,
    pub respawns: u64,
    pub queries: u64,
    pub waits: u64,
    pub wait_timeouts: u64,
    pub query_timeouts: u64,
    pub session_resets: u64,
    pub discards: u64,
    pub wait_us_total: u64,
    pub idle: u64,
    pub in_use: u64,
    pub max_size: u64,
}

/// #528 Phase 5E 통합 관측 스냅샷.
/// `/v1/metrics/summary`(`to_json`)와 `/metrics`(`append_prometheus`)가 같은 필드를
/// 쓰므로 두 엔드포인트의 값이 어긋나지 않는다.
#[derive(Debug, Clone, Serialize)]
pub struct Observability {
    pub http_pool_size: u64,
    pub sse_configured_max: u64,
    pub sse_max: u64,
    pub sse_active: u64,
    pub sse_opened_total: u64,
    pub sse_closed_total: u64,
    pub sse_rejected_total: u64,
    pub sse_underflows_total: u64,
    pub workers_total: u64,
    pub workers_online: u64,
    pub workers_gpu_idle: u64,
    pub worker_leases_active: u64,
    pub worker_jobs_completed_reported: u64,
    pub worker_jobs_failed_reported: u64,
    pub jobs_queued: u64,
    pub jobs_running: u64,
    pub jobs_claimed_total: u64,
    pub jobs_completed_total: u64,
    pub jobs_failed_total: u64,
    pub jobs_result_duplicate_total: u64,
    pub jobs_result_unleased_total: u64,
    pub jobs_result_owner_mismatch_total: u64,
    pub worker_leases_acquired_total: u64,
    pub worker_leases_released_total: u64,
    pub plane2_mode: &'static str,
    /// 빌드 모드 (#23): 스토어 의존 질의가 503 `store_deferred` 로 거부되는 상태.
    pub store_deferred: bool,
    pub psql: PsqlPoolObs,
    pub graph_backing_kind: &'static str,
    /// `KLAW_SERVE_GRAPH_BACKING` 이 요청한 백킹.
    pub graph_backing_requested: &'static str,
    /// 요청 백킹 열기 실패로 폴백했는지 여부.
    pub graph_backing_fallback: bool,
    /// 기동 검증 요청(`fast`/`full`)과 실제 수행(`seal`/`full`), 전체 SHA-256 여부 (S1).
    pub verify_requested: &'static str,
    pub verify_effective: &'static str,
    pub verify_full_sha256: bool,
    pub verify_seal_note: Option<String>,
    pub graph_laws: u64,
    /// 규범 적재 방식(`lazy`/`eager`)과 캐시 상태.
    pub norms_mode: &'static str,
    /// 규범 색인을 만든 경로(`artifact`|`scan`|`eager`). N3 후속 지표.
    pub norms_index: &'static str,
    /// 세대 색인을 쓰지 못한 사유(정상이면 `null`).
    pub norms_index_note: Option<String>,
    /// 규범 페이지 워밍 상태(`off`|`requested`|`warm …`|`failed: …`). S3-후속 3 지표.
    pub norms_prefetch: String,
    pub norms_total: u64,
    pub norms_cached_laws: u64,
    pub norms_cache_bytes: u64,
    pub graph_articles: u64,
    pub graph_edges: u64,
    pub graph_ext_sentinels: u64,
    pub pack_formats: &'static [(&'static str, bool)],
}

impl Observability {
    /// `/v1/metrics/summary.observability` 본문.
    pub fn to_json(&self) -> serde_json::Value {
        let mut pack = serde_json::Map::new();
        for (name, readable) in self.pack_formats {
            pack.insert((*name).to_string(), json!(u8::from(*readable)));
        }
        json!({
            "store_deferred": self.store_deferred,
            "http": {
                "pool_size": self.http_pool_size,
                "sse_configured_max": self.sse_configured_max,
                "sse_max": self.sse_max
            },
            "sse": {
                "active": self.sse_active,
                "opened_total": self.sse_opened_total,
                "closed_total": self.sse_closed_total,
                "rejected_total": self.sse_rejected_total,
                "counter_underflows_total": self.sse_underflows_total
            },
            "workers": {
                "total": self.workers_total,
                "online": self.workers_online,
                "gpu_idle": self.workers_gpu_idle,
                "leases_active": self.worker_leases_active,
                "jobs_completed_reported": self.worker_jobs_completed_reported,
                "jobs_failed_reported": self.worker_jobs_failed_reported,
                "queued_jobs": self.jobs_queued,
                "running_jobs": self.jobs_running,
                "jobs_claimed_total": self.jobs_claimed_total,
                "jobs_completed_total": self.jobs_completed_total,
                "jobs_failed_total": self.jobs_failed_total,
                "result_duplicate_total": self.jobs_result_duplicate_total,
                "result_unleased_total": self.jobs_result_unleased_total,
                "result_owner_mismatch_total": self.jobs_result_owner_mismatch_total,
                "leases_acquired_total": self.worker_leases_acquired_total,
                "leases_released_total": self.worker_leases_released_total
            },
            "plane2": {
                "mode": self.plane2_mode,
                "psql_pool": {
                    "spawns": self.psql.spawns,
                    "reuses": self.psql.reuses,
                    "respawns": self.psql.respawns,
                    "queries": self.psql.queries,
                    "waits": self.psql.waits,
                    "wait_timeouts": self.psql.wait_timeouts,
                    "query_timeouts": self.psql.query_timeouts,
                    "session_resets": self.psql.session_resets,
                    "discards": self.psql.discards,
                    "wait_us_total": self.psql.wait_us_total,
                    "idle": self.psql.idle,
                    "in_use": self.psql.in_use,
                    "max_size": self.psql.max_size
                }
            },
            "graph": {
                "backing": self.graph_backing_kind,
                "requested_backing": self.graph_backing_requested,
                "backing_fallback": self.graph_backing_fallback,
                "laws": self.graph_laws,
                "articles": self.graph_articles,
                "edges": self.graph_edges,
                "ext_sentinels": self.graph_ext_sentinels
            },
            "verify": {
                "requested": self.verify_requested,
                "effective": self.verify_effective,
                "full_sha256": self.verify_full_sha256,
                "seal_note": self.verify_seal_note
            },
            "norms": {
                "mode": self.norms_mode,
                "index": self.norms_index,
                "index_note": self.norms_index_note,
                "prefetch": self.norms_prefetch,
                "total": self.norms_total,
                "cached_laws": self.norms_cached_laws,
                "cache_bytes": self.norms_cache_bytes
            },
            "storage": {
                "pack_format_readable": serde_json::Value::Object(pack)
            }
        })
    }

    /// `/metrics` Prometheus 출력에 Phase 5E/5B/5C/5D 지표를 덧붙인다.
    pub fn append_prometheus(&self, out: &mut String) {
        use std::fmt::Write as _;
        let gauge = |out: &mut String, name: &str, help: &str, value: f64| {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} gauge");
            let _ = writeln!(out, "{name} {value}");
        };
        let counter = |out: &mut String, name: &str, help: &str, value: u64| {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {value}");
        };

        gauge(
            out,
            "klaw_serve_http_pool_size",
            "HTTP worker thread pool size serving requests.",
            self.http_pool_size as f64,
        );
        gauge(
            out,
            "klaw_serve_sse_configured_max_connections",
            "Configured SSE connection limit (KLAW_SSE_MAX_CLIENTS).",
            self.sse_configured_max as f64,
        );
        gauge(
            out,
            "klaw_serve_sse_max_connections",
            "Effective SSE connection limit after reserving part of the HTTP pool.",
            self.sse_max as f64,
        );
        gauge(
            out,
            "klaw_serve_sse_active_connections",
            "SSE streams currently holding a slot.",
            self.sse_active as f64,
        );
        counter(
            out,
            "klaw_serve_sse_opened_total",
            "SSE streams that acquired a slot.",
            self.sse_opened_total,
        );
        counter(
            out,
            "klaw_serve_sse_closed_total",
            "SSE streams that released their slot.",
            self.sse_closed_total,
        );
        counter(
            out,
            "klaw_serve_sse_rejected_total",
            "SSE connections rejected with 503 because the limit was reached.",
            self.sse_rejected_total,
        );
        counter(
            out,
            "klaw_serve_sse_counter_underflows_total",
            "Masked attempts to decrement the SSE counter below zero (must stay 0).",
            self.sse_underflows_total,
        );

        gauge(out, "klaw_serve_workers_total", "Known workers.", self.workers_total as f64);
        gauge(out, "klaw_serve_workers_online", "Workers with a fresh heartbeat.", self.workers_online as f64);
        gauge(out, "klaw_serve_workers_gpu_idle", "Online GPU workers that are idle.", self.workers_gpu_idle as f64);
        gauge(out, "klaw_serve_worker_leases_active", "Active job leases reported by workers.", self.worker_leases_active as f64);
        gauge(
            out,
            "klaw_serve_worker_jobs_completed_reported",
            "Completed jobs reported by workers (per-worker gauges, not monotonic).",
            self.worker_jobs_completed_reported as f64,
        );
        gauge(
            out,
            "klaw_serve_worker_jobs_failed_reported",
            "Failed jobs reported by workers (per-worker gauges, not monotonic).",
            self.worker_jobs_failed_reported as f64,
        );
        gauge(out, "klaw_serve_jobs_queued", "Queued jobs.", self.jobs_queued as f64);
        gauge(out, "klaw_serve_jobs_running", "Running or leased jobs.", self.jobs_running as f64);
        counter(out, "klaw_serve_jobs_claimed_total", "Successful job claims served.", self.jobs_claimed_total);
        counter(out, "klaw_serve_jobs_completed_total", "Result reports accepted as completed.", self.jobs_completed_total);
        counter(out, "klaw_serve_jobs_failed_total", "Result reports accepted as failed.", self.jobs_failed_total);
        counter(
            out,
            "klaw_serve_jobs_result_duplicate_total",
            "Result reports for already finished jobs (idempotent, not counted again).",
            self.jobs_result_duplicate_total,
        );
        counter(
            out,
            "klaw_serve_jobs_result_unleased_total",
            "Result reports for jobs that held no lease.",
            self.jobs_result_unleased_total,
        );
        counter(
            out,
            "klaw_serve_jobs_result_owner_mismatch_total",
            "Result reports from a worker other than the lease owner.",
            self.jobs_result_owner_mismatch_total,
        );
        counter(
            out,
            "klaw_serve_worker_leases_acquired_total",
            "Leases granted by claim.",
            self.worker_leases_acquired_total,
        );
        counter(
            out,
            "klaw_serve_worker_leases_released_total",
            "Leases released by result reports.",
            self.worker_leases_released_total,
        );

        let _ = writeln!(
            out,
            "# HELP klaw_serve_plane2_backend Active Plane 2 backend."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_plane2_backend gauge");
        for mode in ["psql_pool", "snapshot", "none"] {
            let v = u8::from(mode == self.plane2_mode);
            let _ = writeln!(out, "klaw_serve_plane2_backend{{mode=\"{mode}\"}} {v}");
        }

        counter(out, "klaw_serve_psql_pool_spawns_total", "psql pool workers spawned.", self.psql.spawns);
        counter(out, "klaw_serve_psql_pool_reuses_total", "psql pool checkout reuses.", self.psql.reuses);
        counter(out, "klaw_serve_psql_pool_respawns_total", "psql pool respawns after a broken pipe.", self.psql.respawns);
        counter(out, "klaw_serve_psql_pool_queries_total", "psql pool queries executed.", self.psql.queries);
        counter(out, "klaw_serve_psql_pool_waits_total", "psql pool acquisitions that had to wait.", self.psql.waits);
        counter(out, "klaw_serve_psql_pool_wait_timeouts_total", "psql pool acquisitions that timed out waiting.", self.psql.wait_timeouts);
        counter(out, "klaw_serve_psql_pool_query_timeouts_total", "psql queries that hit the query deadline.", self.psql.query_timeouts);
        counter(out, "klaw_serve_psql_pool_session_resets_total", "psql sessions reset after a failed query.", self.psql.session_resets);
        counter(out, "klaw_serve_psql_pool_discards_total", "psql pool workers discarded.", self.psql.discards);
        counter(out, "klaw_serve_psql_pool_wait_microseconds_total", "Time spent waiting for a psql pool slot, in microseconds.", self.psql.wait_us_total);
        gauge(out, "klaw_serve_psql_pool_idle", "Idle psql pool workers.", self.psql.idle as f64);
        gauge(out, "klaw_serve_psql_pool_in_use", "Checked out psql pool workers.", self.psql.in_use as f64);
        gauge(out, "klaw_serve_psql_pool_max_size", "psql pool size limit.", self.psql.max_size as f64);

        let _ = writeln!(
            out,
            "# HELP klaw_serve_graph_backing_info Plane 1 graph backing actually in use (Phase 5B/N2)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_graph_backing_info gauge");
        let _ = writeln!(
            out,
            "klaw_serve_graph_backing_info{{kind=\"{}\"}} 1",
            self.graph_backing_kind
        );
        let _ = writeln!(
            out,
            "# HELP klaw_serve_graph_backing_fallback Requested graph backing failed and another backing is serving (1 = fell back)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_graph_backing_fallback gauge");
        let _ = writeln!(
            out,
            "klaw_serve_graph_backing_fallback{{requested=\"{}\"}} {}",
            self.graph_backing_requested,
            u8::from(self.graph_backing_fallback)
        );
        let _ = writeln!(
            out,
            "# HELP klaw_serve_verify_mode_info Startup store verification actually performed (S1: generation seal fast path or full SHA-256)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_verify_mode_info gauge");
        let _ = writeln!(
            out,
            "klaw_serve_verify_mode_info{{requested=\"{}\",effective=\"{}\"}} 1",
            self.verify_requested, self.verify_effective
        );
        let _ = writeln!(
            out,
            "# HELP klaw_serve_verify_full_sha256 Whether startup re-hashed every store artifact with SHA-256 (1 = full, 0 = seal fast path)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_verify_full_sha256 gauge");
        let _ = writeln!(
            out,
            "klaw_serve_verify_full_sha256 {}",
            u8::from(self.verify_full_sha256)
        );
        let _ = writeln!(
            out,
            "# HELP klaw_serve_norms_mode_info Norm loading mode in use (N3: lazy per-law loading with LRU)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_norms_mode_info gauge");
        let _ = writeln!(out, "klaw_serve_norms_mode_info{{mode=\"{}\"}} 1", self.norms_mode);
        let _ = writeln!(
            out,
            "# HELP klaw_serve_norms_index_info How the law_id->offset index was built (N3 follow-up: generation artifact or file scan)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_norms_index_info gauge");
        let _ = writeln!(
            out,
            "klaw_serve_norms_index_info{{source=\"{}\"}} 1",
            self.norms_index
        );
        let _ = writeln!(
            out,
            "# HELP klaw_serve_norms_prefetch_info Norm file page warming state after startup (S3 follow-up: first-miss I/O)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_norms_prefetch_info gauge");
        let prefetch_kind = self
            .norms_prefetch
            .split_whitespace()
            .next()
            .unwrap_or("off")
            .trim_end_matches(':');
        let _ = writeln!(
            out,
            "klaw_serve_norms_prefetch_info{{state=\"{}\"}} 1",
            prefetch_kind
        );
        gauge(out, "klaw_serve_norms_total", "Norm records in the current generation.", self.norms_total as f64);
        gauge(out, "klaw_serve_norms_cache_laws", "Law units currently held by the norm cache.", self.norms_cached_laws as f64);
        gauge(out, "klaw_serve_norms_cache_bytes", "Approximate bytes held by the norm cache.", self.norms_cache_bytes as f64);
        gauge(out, "klaw_serve_graph_laws", "Plane 1 graph law nodes.", self.graph_laws as f64);
        gauge(out, "klaw_serve_graph_articles", "Plane 1 graph article nodes.", self.graph_articles as f64);
        gauge(out, "klaw_serve_graph_edges", "Plane 1 graph edges.", self.graph_edges as f64);
        gauge(
            out,
            "klaw_serve_graph_ext_sentinels",
            "Plane 1 graph external sentinels.",
            self.graph_ext_sentinels as f64,
        );

        let _ = writeln!(
            out,
            "# HELP klaw_serve_store_pack_format_readable Store pack formats this build can read (1 = yes)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_store_pack_format_readable gauge");
        for (name, readable) in self.pack_formats {
            let _ = writeln!(
                out,
                "klaw_serve_store_pack_format_readable{{format=\"{name}\"}} {}",
                u8::from(*readable)
            );
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalWorkerNode {
    pub worker_id: String,
    pub worker: String,
    pub online: bool,
    pub last_heartbeat_age_sec: u64,
    pub cpu_pct: f64,
    pub free_disk_gb: f64,
    pub gpu: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_backend: Option<String>,
    pub gpu_busy: bool,
    pub vram_free_mb: u64,
    pub active_leases: u64,
    pub completed_jobs: u64,
    /// 워커가 보고한 실패 작업 수 (#528 Phase 5E).
    #[serde(default)]
    pub failed_jobs: u64,
    pub audit_pass_rate: f64,
    pub last_seen: f64,
    #[serde(skip_serializing, default)]
    pub last_seen_secs: f64,
}

#[derive(Debug, Clone)]
pub struct PortalWorkerMetrics {
    pub audit_sample_bps: u64,
    pub determinism_failures: u64,
    pub min_idle_vram_mb: u64,
    pub heartbeat_interval_sec: u64,
}

impl Default for PortalWorkerMetrics {
    fn default() -> Self {
        Self {
            audit_sample_bps: 100,
            determinism_failures: 0,
            min_idle_vram_mb: 2048,
            heartbeat_interval_sec: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LawSearchEntry {
    pub version: LawVersion,
    pub name_lc: String,
    pub law_id_lc: String,
    pub level_lc: String,
    pub kind_lc: String,
}

/// 법령 매니페스트 맵과 사전 정규화 검색 색인(로드맵 S3).
///
/// S1 까지 `ServeState::load` 는 기동할 때마다 `laws_manifest.v{N}.jsonl`(합성 60k 에서 11.1MB)을
/// 전량 JSON 파싱하고 `manifest_by_id`·`bare_to_law_id` BTreeMap 을 만들고 법령 검색 색인까지
/// 구축했다(합성 60k 에서 합계 ~250ms). 이제 이 셋은 첫 사용 때 [`ServeState::law_derived`] 가
/// 한 번만 만들고, 기동 경로에서는 빠진다. 서버(`main`)는 기동 직후 백그라운드에서 미리
/// 만들도록 [`ServeState::spawn_warm_law_derived`] 를 부른다.
pub struct LawDerived {
    pub manifest_by_id: BTreeMap<String, LawManifestRow>,
    pub bare_to_law_id: BTreeMap<String, String>,
    /// 정규화된 법령명(공백·낫표 제거) -> 대표 `law_id`.
    pub name_to_law_id: BTreeMap<String, String>,
    /// `law_id` -> 원 법령명.
    pub law_id_to_name: BTreeMap<String, String>,
    /// `law_id` -> (결함 건수, 등급별 건수).
    pub law_defect_counts: BTreeMap<String, (usize, BTreeMap<String, usize>)>,
    pub law_search_index: Vec<LawSearchEntry>,
    /// 검색 색인의 3-바이트 부분열 역색인(로드맵 S3-후속 2).
    pub law_trigrams: LawSearchTrigramIndex,
    /// 검색 색인의 종류별 항목 목록(로드맵 S3-후속 2).
    pub law_kinds: LawKindIndex,
}

/// 판례 인용 조문 역색인(`(canonical_law_key, jo) -> Vec<case_law_id>`) 및 판례 결론 캐시.
pub struct CaseCitationIndex {
    pub by_article: BTreeMap<(String, u32), Vec<String>>,
    pub outcomes: BTreeMap<String, (&'static str, &'static str)>,
}

/// 법령 검색 색인의 3-바이트 트라이그램 역색인(로드맵 S3-후속 2).
///
/// `/v1/laws?q=` 는 색인 항목을 선형 스캔하며 네 필드(`name`·`law_id`·`level`·`kind`)에
/// `contains` 를 걸었다. 매치가 상한(최대 200)보다 적은 질의는 끝까지 스캔해야 해서
/// 200k 코퍼스에서 p95 가 30ms 대로 컸다.
///
/// 질의가 3바이트 이상이면 **가장 짧은 트라이그램 게시 목록**만 훑고 `contains` 로 확인한다.
/// 질의가 부분열로 매칭되면 그 질의의 모든 트라이그램도 매칭된 항목에 존재하므로 결과 집합은
/// 같고, 게시 목록이 항목 번호 오름차순이라 결과 **순서도** 종전 선형 스캔과 같다.
/// 2바이트 이하 질의는 이 색인으로 좁힐 수 없어 종전 선형 스캔으로 되돌아간다.
///
/// 결정적이고 새 크레이트 의존성이 없다(정수 키 정렬만 쓴다).
#[derive(Debug, Default)]
pub struct LawSearchTrigramIndex {
    /// 오름차순 트라이그램 키.
    keys: Vec<u32>,
    /// `keys.len() + 1` 개: 키 `i` 의 게시 시작(마지막 값은 `postings.len()`).
    starts: Vec<u32>,
    /// 트라이그램별 색인 항목 번호(각 목록은 오름차순).
    postings: Vec<u32>,
}

/// 서로 다른 필드의 같은 트라이그램은 한 항목에 한 번만 센다(항목당 중복 제거).
fn trigram_key(window: &[u8]) -> u32 {
    ((window[0] as u32) << 16) | ((window[1] as u32) << 8) | window[2] as u32
}

impl LawSearchTrigramIndex {
    fn build(entries: &[LawSearchEntry]) -> Self {
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        let mut buf: Vec<u32> = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            buf.clear();
            for field in [
                &entry.name_lc,
                &entry.law_id_lc,
                &entry.level_lc,
                &entry.kind_lc,
            ] {
                let bytes = field.as_bytes();
                if bytes.len() < 3 {
                    continue;
                }
                for window in bytes.windows(3) {
                    buf.push(trigram_key(window));
                }
            }
            buf.sort_unstable();
            buf.dedup();
            for &key in &buf {
                pairs.push((key, i as u32));
            }
        }
        pairs.sort_unstable();
        let mut keys: Vec<u32> = Vec::new();
        let mut starts: Vec<u32> = Vec::new();
        let mut start = 0usize;
        for j in 0..=pairs.len() {
            if j == pairs.len() || (j > 0 && pairs[j].0 != pairs[j - 1].0) {
                if j > start {
                    keys.push(pairs[start].0);
                    starts.push(start as u32);
                }
                start = j;
            }
        }
        starts.push(pairs.len() as u32);
        let postings: Vec<u32> = pairs.iter().map(|p| p.1).collect();
        Self {
            keys,
            starts,
            postings,
        }
    }

    /// 한 트라이그램의 게시 목록(없으면 빈 슬라이스).
    fn postings_for(&self, key: u32) -> &[u32] {
        match self.keys.binary_search(&key) {
            Ok(i) => &self.postings[self.starts[i] as usize..self.starts[i + 1] as usize],
            Err(_) => &[],
        }
    }

    /// 질의를 좁힐 게시 목록(가장 짧은 것). `None` 이면 이 색인으로 처리할 수 없는 질의다
    /// (2바이트 이하). 트라이그램 하나라도 색인에 없으면 매치가 없으므로 빈 슬라이스다.
    fn candidate_postings(&self, needle: &str) -> Option<&[u32]> {
        let bytes = needle.as_bytes();
        if bytes.len() < 3 {
            return None;
        }
        let mut best: Option<&[u32]> = None;
        for window in bytes.windows(3) {
            let list = self.postings_for(trigram_key(window));
            if list.is_empty() {
                return Some(&[]);
            }
            if best.map_or(true, |b| list.len() < b.len()) {
                best = Some(list);
            }
        }
        best
    }

    /// 트라이그램 키 수와 게시 목록 길이 합(측정·지표용).
    pub fn stats(&self) -> (usize, usize) {
        (self.keys.len(), self.postings.len())
    }
}

/// 종류(`kind_lc`)별 색인 항목 번호 목록.
///
/// 종류 값은 코퍼스 전체에서 몇 가지뿐이라 항목당 4바이트만 더 쓴다. 종류 필터가 있는 질의에서
/// 트라이그램 후보보다 이 목록이 짧으면 이쪽을 훑어, 종류가 아예 없는 값이거나 질의가 짧은
/// 경우에도 끝까지 스캔하지 않는다(결과·순서는 같다).
#[derive(Debug, Default)]
pub struct LawKindIndex {
    kinds: Vec<String>,
    starts: Vec<u32>,
    postings: Vec<u32>,
}

impl LawKindIndex {
    fn build(entries: &[LawSearchEntry]) -> Self {
        let mut order: Vec<(String, u32)> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.kind_lc.clone(), i as u32))
            .collect();
        order.sort_unstable();
        let mut kinds: Vec<String> = Vec::new();
        let mut starts: Vec<u32> = Vec::new();
        let postings: Vec<u32> = order.iter().map(|p| p.1).collect();
        for j in 0..order.len() {
            if j == 0 || order[j].0 != order[j - 1].0 {
                kinds.push(order[j].0.clone());
                starts.push(j as u32);
            }
        }
        starts.push(order.len() as u32);
        Self {
            kinds,
            starts,
            postings,
        }
    }

    fn postings_for(&self, kind_lc: &str) -> &[u32] {
        if kind_lc.is_empty() {
            return &[];
        }
        match self.kinds.binary_search_by(|k| k.as_str().cmp(kind_lc)) {
            Ok(i) => &self.postings[self.starts[i] as usize..self.starts[i + 1] as usize],
            Err(_) => &[],
        }
    }

    #[cfg(test)]
    fn stats(&self) -> (usize, usize) {
        (self.kinds.len(), self.postings.len())
    }
}

/// 한 색인 항목이 질의·종류 필터에 맞는지(선형 스캔과 역색인 경로가 같은 판정을 쓴다).
#[inline]
fn law_search_entry_matches(entry: &LawSearchEntry, needle: &str, kind_lc: &str) -> bool {
    if !kind_lc.is_empty() && entry.kind_lc != kind_lc {
        return false;
    }
    needle.is_empty()
        || entry.name_lc.contains(needle)
        || entry.law_id_lc.contains(needle)
        || entry.level_lc.contains(needle)
        || entry.kind_lc.contains(needle)
}

/// `/v1/laws` 검색 본체. 질의 정규화·종류 필터·상한 규칙은 종전과 같고 후보 고르는 방식만 다르다.
///
/// 질의가 3바이트 이상이고 역색인이 있으면 가장 짧은 게시 목록(항목 번호 오름차순)을 훑고,
/// 그 외(빈 질의·2바이트 이하)에는 전 항목을 순서대로 본다. 두 경로 모두 같은
/// [`law_search_entry_matches`] 판정을 쓰므로 결과·순서가 같다.
fn search_law_entries<'a>(
    entries: &'a [LawSearchEntry],
    trigrams: &LawSearchTrigramIndex,
    kinds: &LawKindIndex,
    q: &str,
    kind: &str,
    limit: usize,
) -> Vec<&'a LawVersion> {
    let q_trim = q.trim();
    let q_lc = if q_trim.is_empty() {
        String::new()
    } else {
        q_trim.to_ascii_lowercase()
    };
    let kind_trim = kind.trim();
    let kind_lc = if kind_trim.is_empty() || kind_trim.eq_ignore_ascii_case("all") {
        String::new()
    } else {
        kind_trim.to_ascii_lowercase()
    };

    let cap = limit.clamp(1, 200);
    let mut out: Vec<&LawVersion> = Vec::with_capacity(cap.min(entries.len()));
    // 후보 목록은 둘 다 결과의 상위집합이고 오름차순이므로, 짧은 쪽을 훑고 같은
    // 판정 함수로 확인하면 된다(어느 쪽을 훑어도 결과·순서가 같다).
    let mut candidates: Option<&[u32]> = trigrams.candidate_postings(&q_lc);
    if !kind_lc.is_empty() {
        let kind_list = kinds.postings_for(&kind_lc);
        candidates = Some(match candidates {
            Some(q_list) if q_list.len() <= kind_list.len() => q_list,
            _ => kind_list,
        });
    }
    if let Some(candidates) = candidates {
        for &i in candidates {
            let Some(entry) = entries.get(i as usize) else {
                continue;
            };
            if law_search_entry_matches(entry, &q_lc, &kind_lc) {
                out.push(&entry.version);
                if out.len() >= cap {
                    break;
                }
            }
        }
        return out;
    }
    for entry in entries {
        if law_search_entry_matches(entry, &q_lc, &kind_lc) {
            out.push(&entry.version);
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

/// 종전 선형 스캔 구현(참조). 역색인 경로의 동치 시험 기준으로만 쓴다(로드맵 S3-후속 2).
#[cfg(test)]
fn search_law_entries_scan_reference<'a>(
    entries: &'a [LawSearchEntry],
    q: &str,
    kind: &str,
    limit: usize,
) -> Vec<&'a LawVersion> {
    let q_trim = q.trim();
    let q_lc = if q_trim.is_empty() {
        String::new()
    } else {
        q_trim.to_ascii_lowercase()
    };
    let kind_trim = kind.trim();
    let kind_lc = if kind_trim.is_empty() || kind_trim.eq_ignore_ascii_case("all") {
        String::new()
    } else {
        kind_trim.to_ascii_lowercase()
    };
    let cap = limit.clamp(1, 200);
    let mut out: Vec<&LawVersion> = Vec::with_capacity(cap.min(entries.len()));
    for entry in entries {
        if !kind_lc.is_empty() && entry.kind_lc != kind_lc {
            continue;
        }
        if !q_lc.is_empty()
            && !entry.name_lc.contains(&q_lc)
            && !entry.law_id_lc.contains(&q_lc)
            && !entry.level_lc.contains(&q_lc)
            && !entry.kind_lc.contains(&q_lc)
        {
            continue;
        }
        out.push(&entry.version);
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// 전량 상주 모드(`eager`)의 규범 묶음. 합계는 적재 때 한 번만 센다(메트릭 호출이
/// 전체 규범을 다시 훑지 않게).
#[derive(Debug)]
pub struct EagerNorms {
    pub by_law: BTreeMap<String, Arc<Vec<StoredNorm>>>,
    pub total: usize,
    pub bytes: usize,
}

/// 규범 적재 백킹. `Eager` 는 예전 동작(기동 시 전량 파싱), `Lazy` 는 법령 단위 지연 적재다.
#[derive(Debug)]
pub enum NormBacking {
    Eager(EagerNorms),
    Lazy(NormStore),
}

impl NormBacking {
    pub fn mode(&self) -> &'static str {
        match self {
            Self::Eager(_) => "eager",
            Self::Lazy(_) => "lazy",
        }
    }

    pub fn total_count(&self) -> usize {
        match self {
            Self::Eager(e) => e.total,
            Self::Lazy(s) => s.total_count(),
        }
    }

    /// 캐시(또는 상주) 법령 수와 대략 바이트.
    pub fn cached(&self) -> (usize, usize) {
        match self {
            Self::Eager(e) => (e.by_law.len(), e.bytes),
            Self::Lazy(s) => s.cache_stats(),
        }
    }

    /// 규범 색인을 만든 경로(`artifact`|`scan`|`eager`).
    pub fn index_source(&self) -> &'static str {
        match self {
            Self::Eager(_) => "eager",
            Self::Lazy(s) => match s.index_source() {
                NormIndexSource::Artifact => "artifact",
                NormIndexSource::Scan => "scan",
            },
        }
    }

    /// 세대 색인을 쓰지 못한 사유.
    pub fn index_note(&self) -> Option<&str> {
        match self {
            Self::Eager(_) => None,
            Self::Lazy(s) => s.index_note(),
        }
    }

    /// 한 법령의 규범. 없으면 `None`, 읽기·파싱 실패는 `Err`.
    pub fn get_law(&self, law_id: &str) -> Result<Option<Arc<Vec<StoredNorm>>>, String> {
        match self {
            Self::Eager(e) => Ok(e.by_law.get(law_id).cloned()),
            Self::Lazy(s) => s.get_law(law_id),
        }
    }
}

fn norm_approx_bytes(n: &StoredNorm) -> usize {
    n.norm_key.len() + n.law_id.len() + n.law_name.len() + n.text.len() + 64
}

/// `KLAW_SERVE_NORMS_MODE` 해석. 미설정·빈 값·`auto` 는 기본 `lazy`. 알 수 없는 값은 기동 오류.
fn resolve_norms_env(value: Option<&str>) -> Result<NormLoadMode, String> {
    match value {
        None => Ok(NormLoadMode::Lazy),
        Some(v) => {
            let t = v.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("auto") {
                return Ok(NormLoadMode::Lazy);
            }
            NormLoadMode::parse(t).ok_or_else(|| {
                format!("KLAW_SERVE_NORMS_MODE 값이 올바르지 않습니다: {v} (lazy|eager)")
            })
        }
    }
}

fn norms_mode_from_env() -> Result<NormLoadMode, String> {
    resolve_norms_env(std::env::var("KLAW_SERVE_NORMS_MODE").ok().as_deref())
}

fn norms_cache_limits_from_env() -> NormCacheLimits {
    let laws = std::env::var("KLAW_SERVE_NORMS_CACHE_LAWS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(NormCacheLimits::default().max_laws);
    let mb = std::env::var("KLAW_SERVE_NORMS_CACHE_MB")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(NormCacheLimits::default().max_bytes / (1024 * 1024));
    NormCacheLimits {
        max_laws: laws,
        max_bytes: mb.saturating_mul(1024 * 1024),
    }
}

/// `KLAW_SERVE_NORMS_INDEX` 해석. 미설정·빈 값·`on`/`auto` 는 세대 색인을 쓰고, `off` 는 스캔한다.
fn resolve_norms_index_env(value: Option<&str>) -> Result<bool, String> {
    match value {
        None => Ok(true),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "on" | "1" | "true" | "yes" => Ok(true),
            "off" | "0" | "false" | "no" | "scan" => Ok(false),
            _ => Err(format!(
                "KLAW_SERVE_NORMS_INDEX 값이 올바르지 않습니다: {v} (on|off)"
            )),
        },
    }
}

fn norms_index_from_env() -> Result<bool, String> {
    resolve_norms_index_env(std::env::var("KLAW_SERVE_NORMS_INDEX").ok().as_deref())
}

/// `KLAW_SERVE_NORMS_PREFETCH` 해석. 기본은 꺼짐이다.
///
/// 기동 뒤 세대 규범 파일을 한 번 훑으면 첫 미스가 페이지 캐시 적중이 되지만, 그 효과는
/// 파일이 페이지 캐시에 남을 때만이다(로드맵 S3-후속 3 측정). 규범 166MB 합성 코퍼스에서는
/// 1.7초를 쓰고도 첫 미스가 5.1ms → 1.9ms 로 일부만 즐었고, 20MB 코퍼스에서는
/// 600~700µs → 2~16µs 로 없앴다. 그래서 기본은 꺼 두고, 페이지 캐시가 규범 파일을
/// 유지하는 환경에서만 켜도록 남긴다.
fn resolve_norms_prefetch_env(value: Option<&str>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "on" | "1" | "true" | "yes" => Ok(true),
            "off" | "0" | "false" | "no" => Ok(false),
            _ => Err(format!(
                "KLAW_SERVE_NORMS_PREFETCH 값이 올바르지 않습니다: {v} (on|off)"
            )),
        },
    }
}

fn norms_prefetch_from_env() -> Result<bool, String> {
    resolve_norms_prefetch_env(std::env::var("KLAW_SERVE_NORMS_PREFETCH").ok().as_deref())
}

/// `KLAW_SERVE_DEFER_STORE` 해석 (#23). 기본은 꺼짐이다.
///
/// 켜면 빌드 모드: 기동 뒤 파생 인덱스 워밍·규범 프리페치를 하지 않고, 스토어 의존
/// 질의(법령·판례·발견)는 503 `store_deferred` 로 명시 거부한다. 워커 heartbeat·작업
/// 배정·health·metrics·pipeline status 는 스토어 없이 동작하므로 그대로 서빙한다.
/// 코퍼스 빌드 중 serve RSS 가 빌드 몫 RAM 을 잠식하지 않게 하는 것이 목적이다.
fn resolve_defer_store_env(value: Option<&str>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "0" | "false" | "no" => Ok(false),
            "on" | "1" | "true" | "yes" => Ok(true),
            _ => Err(format!(
                "KLAW_SERVE_DEFER_STORE 값이 올바르지 않습니다: {v} (on|off)"
            )),
        },
    }
}

fn defer_store_from_env() -> Result<bool, String> {
    resolve_defer_store_env(std::env::var("KLAW_SERVE_DEFER_STORE").ok().as_deref())
}

/// CLI `--defer-store` 와 `KLAW_SERVE_DEFER_STORE` 를 합쳐 빌드 모드 여부를 정한다 (#23).
/// `main` 이 Plane 2 스냅샷 적재·psql 풀 prewarm 보다 먼저 호출해, 빌드 모드에서는
/// 그 적재 자체를 건너뛸 수 있게 한다(RSS 절감이 선적재로 무효화되지 않도록).
pub fn resolve_defer_store(cli_defer_store: bool) -> Result<bool, String> {
    if cli_defer_store {
        Ok(true)
    } else {
        defer_store_from_env()
    }
}

/// 스토어 파생 상태·규범·발견 적재에 의존하는 경로인지 (#23).
/// 빌드 모드에서는 이 경로만 503 으로 막고 나머지는 그대로 서빙한다.
fn is_store_dependent_path(norm_path: &str) -> bool {
    norm_path == "/v1/laws"
        || norm_path.starts_with("/v1/laws/")
        || norm_path == "/v1/cases"
        || norm_path.starts_with("/v1/cases/")
        || norm_path == "/v1/findings"
        || norm_path.starts_with("/v1/findings/")
}

/// 규범 파일을 모드에 맞게 적재한다.
fn load_norms(
    store_dir: &Path,
    manifest: &StoreManifest,
    mode: NormLoadMode,
    limits: NormCacheLimits,
    use_index: bool,
) -> Result<NormBacking, String> {
    let Some(nf) = manifest.norms_file.as_ref() else {
        return Ok(NormBacking::Eager(EagerNorms {
            by_law: BTreeMap::new(),
            total: 0,
            bytes: 0,
        }));
    };
    let path = store_dir.join(nf);
    // 규범 레코드 수가 매니페스트와 다르면 다른 세대·잘린 파일을 서빙할 수 있다.
    let check_count = |got: usize| -> Result<(), String> {
        if manifest.norms_count != 0 && got != manifest.norms_count {
            return Err(format!(
                "규범 레코드 수가 매니페스트와 불일치: {got} != {}",
                manifest.norms_count
            ));
        }
        Ok(())
    };
    match mode {
        NormLoadMode::Lazy => {
            // 세대 색인(`norms.v{N}.idx`)이 있으면 그것으로 열고, 없거나 쓸 수 없으면
            // NormStore 가 규범 파일 스캔으로 되돌아간다. 스토어 검증(`open_store_backing_with_verify`)이
            // 이미 색인 구조를 전수 확인(전체 검증)했거나 세대 지문으로 바이트를 고정(빠른 검증)했므로
            // 얕은 열기를 쓴다(로드맵 S3: 기동 때 8.8MB 색인 전체를 페이지 폴트하지 않는다).
            let idx_path = if use_index {
                manifest.norms_idx_file.as_ref().map(|f| store_dir.join(f))
            } else {
                None
            };
            let store = NormStore::open_indexed_shallow(
                &path,
                idx_path.as_deref(),
                manifest.norms_sha256.as_deref(),
                limits,
            )?;
            check_count(store.total_count())?;
            Ok(NormBacking::Lazy(store))
        }
        NormLoadMode::Eager => {
            let norms: Vec<StoredNorm> = load_jsonl_vec(&path)?;
            check_count(norms.len())?;
            let total = norms.len();
            let bytes = norms.iter().map(norm_approx_bytes).sum();
            let mut by_law: BTreeMap<String, Vec<StoredNorm>> = BTreeMap::new();
            for n in norms {
                by_law.entry(n.law_id.clone()).or_default().push(n);
            }
            Ok(NormBacking::Eager(EagerNorms {
                by_law: by_law
                    .into_iter()
                    .map(|(k, v)| (k, Arc::new(v)))
                    .collect(),
                total,
                bytes,
            }))
        }
    }
}

/// 유휴 SSE keepalive 주기 해석. `KLAW_SSE_KEEPALIVE_SEC`(1..=3600, 기본 15초).
/// 값이 있으나 범위를 벗어나거나 숫자가 아니면 기동 오류로 낸다(조용히 기본값으로 두지 않는다).
fn resolve_sse_keepalive(value: Option<&str>) -> Result<Duration, String> {
    match value {
        None => Ok(Duration::from_secs(15)),
        Some(v) => {
            let t = v.trim();
            if t.is_empty() {
                return Ok(Duration::from_secs(15));
            }
            match t.parse::<u64>() {
                Ok(sec) if (1..=3600).contains(&sec) => Ok(Duration::from_secs(sec)),
                _ => Err(format!(
                    "KLAW_SSE_KEEPALIVE_SEC 값이 올바르지 않습니다: {v} (1..=3600)"
                )),
            }
        }
    }
}

/// `KLAW_SERVE_VERIFY` 해석(로드맵 S1). 미설정·빈 값·`auto` 는 기본 `fast`(세대 검증
/// 지문이 맞으면 전체 SHA-256 재해싱을 건너뛰고, 어긋나면 전체 검증으로 되돌아간다).
/// `full` 은 기동마다 모든 아티팩트를 다시 SHA-256 으로 해싱한다. 알 수 없는 값은 기동 오류.
fn resolve_verify_env(value: Option<&str>) -> Result<StoreVerifyMode, String> {
    match value {
        None => Ok(StoreVerifyMode::Fast),
        Some(v) => {
            let t = v.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("auto") {
                return Ok(StoreVerifyMode::Fast);
            }
            StoreVerifyMode::parse(t).ok_or_else(|| {
                format!("KLAW_SERVE_VERIFY 값이 올바르지 않습니다: {v} (fast|full)")
            })
        }
    }
}

fn verify_mode_from_env() -> Result<StoreVerifyMode, String> {
    resolve_verify_env(std::env::var("KLAW_SERVE_VERIFY").ok().as_deref())
}

/// `KLAW_SERVE_GRAPH_BACKING` 해석. 미설정·빈 값·`auto` 는 기본 `mmap`(로드맵 S2).
///
/// `mmap` 은 `klaw.graph` 페이지를 커널이 공유·회수하게 해 콜드 오픈과 기동 RSS 가
/// 가장 작다(S1: 합성 60k 에서 콜드 오픈 37ms·RSS 5.0MB vs view 247ms·25.4MB). 매핑·열기에
/// 실패하면 `owned` 로 폴백한다. `view`·`owned` 는 명시적으로 골라 되돌릴 때 쓴다.
/// 알 수 없는 값은 조용히 무시하지 않고 기동 오류로 낸다. 오타가 "항상 기본값"으로 숨으면
/// 지표만 보고는 설정이 먹었는지 알 수 없다.
fn graph_backing_mode_from_env() -> Result<GraphBackingMode, String> {
    resolve_backing_env(std::env::var("KLAW_SERVE_GRAPH_BACKING").ok().as_deref())
}

/// [`graph_backing_mode_from_env`] 의 순수 부분(환경변수 없이 시험한다).
fn resolve_backing_env(value: Option<&str>) -> Result<GraphBackingMode, String> {
    match value {
        None => Ok(GraphBackingMode::Mmap),
        Some(v) => {
            let t = v.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("auto") {
                return Ok(GraphBackingMode::Mmap);
            }
            GraphBackingMode::parse(t).ok_or_else(|| {
                format!("KLAW_SERVE_GRAPH_BACKING 값이 올바르지 않습니다: {v} (view|owned|mmap)")
            })
        }
    }
}

/// 요청한 그래프 백킹으로 스토어를 열고, 실패하면 다른 백킹으로 폴백한다.
///
/// 돌려주는 폴백 사유는 "요청한 백킹을 열지 못했다"는 사실과 그 이유를 담는다. 실제 백킹
/// 종류는 연 스토어에서 읽으므로 지표(`klaw_serve_graph_backing_info`)와 로그가 어긋나지
/// 않고, 검증 보고서도 실제로 연 백킹의 것을 그대로 돌려준다. 두 백킹 모두 실패하면 요청
/// 백킹과 폴백의 오류를 함께 낸다.
fn open_graph_with_fallback<V, O, M>(
    requested: GraphBackingMode,
    mut open_view: V,
    mut open_owned: O,
    mut open_mmap: M,
) -> Result<(StoreManifest, GraphStore, Option<String>, VerifyReport), String>
where
    V: FnMut() -> Result<(StoreManifest, GraphStore, VerifyReport), String>,
    O: FnMut() -> Result<(StoreManifest, GraphStore, VerifyReport), String>,
    M: FnMut() -> Result<(StoreManifest, GraphStore, VerifyReport), String>,
{
    match requested {
        GraphBackingMode::View => match open_view() {
            Ok((m, g, rep)) => Ok((m, g, None, rep)),
            Err(view_err) => match open_owned() {
                Ok((m, g, rep)) => Ok((
                    m,
                    g,
                    Some(format!("view 백킹 열기 실패로 owned 폴백: {view_err}")),
                    rep,
                )),
                Err(owned_err) => Err(format!(
                    "view 백킹 열기 실패: {view_err}; owned 폴백도 실패: {owned_err}"
                )),
            },
        },
        GraphBackingMode::Owned => open_owned().map(|(m, g, rep)| (m, g, None, rep)),
        // mmap 이 실패하면(매핑 불가 파일시스템·빈 파일·손상) 소유 그래프로 폴백한다.
        // 폴백 사실과 사유는 `graph.backing_fallback` 지표와 기동 로그에 남는다.
        GraphBackingMode::Mmap => match open_mmap() {
            Ok((m, g, rep)) => Ok((m, g, None, rep)),
            Err(mmap_err) => match open_owned() {
                Ok((m, g, rep)) => Ok((
                    m,
                    g,
                    Some(format!("mmap 백킹 열기 실패로 owned 폴백: {mmap_err}")),
                    rep,
                )),
                Err(owned_err) => Err(format!(
                    "mmap 백킹 열기 실패: {mmap_err}; owned 폴백도 실패: {owned_err}"
                )),
            },
        },
    }
}

/// 기동 옵션. `None` 인 항목은 환경변수와 기본값을 쓴다.
#[derive(Debug, Clone, Default)]
pub struct ServeLoadOptions {
    pub reviews_file: Option<PathBuf>,
    pub reviews_file_explicit: bool,
    pub coordinator_state_path: Option<PathBuf>,
    /// `KLAW_SERVE_GRAPH_BACKING` (기본 `mmap`, 실패 시 `owned` 폴백).
    pub graph_backing: Option<GraphBackingMode>,
    /// `KLAW_SERVE_NORMS_MODE` (기본 `lazy`).
    pub norms_mode: Option<NormLoadMode>,
    /// `KLAW_SERVE_NORMS_CACHE_LAWS` / `KLAW_SERVE_NORMS_CACHE_MB`.
    pub norms_cache: Option<NormCacheLimits>,
    /// `KLAW_SERVE_NORMS_INDEX` (`on`|`auto` 기본, `off` 는 세대 색인을 쓰지 않는다).
    pub norms_index: Option<bool>,
    /// `KLAW_SERVE_NORMS_PREFETCH` (`off` 기본 = 기동 뒤 규범 파일 페이지 워밍 안 함,
    /// `on` 은 한 번 훑어 첫 미스를 줄인다). 지연 적재일 때만 의미가 있다.
    pub norms_prefetch: Option<bool>,
    /// `KLAW_SERVE_VERIFY` (`fast` 기본 = 세대 검증 지문, `full` = 매번 전체 SHA-256).
    pub verify_mode: Option<StoreVerifyMode>,
    /// `KLAW_SERVE_DEFER_STORE` (`off` 기본, `on` = 빌드 모드 #23).
    /// CLI `--defer-store` 가 `Some(true)` 로 덮는다.
    pub defer_store: Option<bool>,
}

pub struct ServeState {
    pub manifest: StoreManifest,
    /// Plane 1 그래프. `KLAW_SERVE_GRAPH_BACKING` 에 따라 소유 `KlawGraph` 또는 제로카피
    /// `KlawGraphView` 를 감싼 공통 접근자다. 조회·순회 규칙은 `GraphStore` 가 하나로 갖는다.
    pub graph: GraphStore,
    /// 스토어 디렉터리(지연 파생 상태 초기화에 쓴다).
    store_dir: PathBuf,
    /// 기동 뒤 첫 사용 때 만드는 법령 파생 상태(매니페스트 맵·검색 색인, 로드맵 S3).
    /// `law_derived()` 가 한 번만 만든다.
    law_derived: OnceLock<Result<LawDerived, String>>,
    /// 판례 메타데이터 맵(`cases.v{N}.jsonl`, #922). 첫 판례 질의 때 한 번만 읽는다.
    case_meta: OnceLock<Result<BTreeMap<String, StoredCaseMeta>, String>>,
    /// 판례 인용 조문 역색인. 첫 판례 감사 때 한 번만 만든다.
    case_citation_index: OnceLock<Result<CaseCitationIndex, String>>,
    pub abrv_to_law_id: BTreeMap<String, String>,
    /// 선택적 보조 인용 간선(`citation_edges.jsonl`).
    pub citation_edges: Vec<CitationEdgeRow>,
    /// 규범 조회 백킹(`lazy` 지연 적재 + LRU / `eager` 전량 상주).
    pub norms: NormBacking,
    /// 기동 뒤 규범 파일 페이지 워밍을 할지(로드맵 S3-후속 3).
    pub norms_prefetch_requested: bool,
    /// 규범 페이지 워밍 상태: `off` | `requested` | `warm [bytes]` | `failed: <사유>`.
    norms_prefetch_state: Mutex<String>,
    pub findings: Vec<VerifyFinding>,
    pub plane2: Option<Plane2Backend>,
    pub openapi_yaml: Option<String>,
    pub metrics: ServeMetrics,
    pub portal_jobs: RwLock<VecDeque<serde_json::Value>>,
    pub portal_reviews: RwLock<VecDeque<serde_json::Value>>,
    pub reviews_file: Option<PathBuf>,
    pub reviews_file_explicit: bool,
    pub coordinator_state_path: Option<PathBuf>,
    pub portal_workers: RwLock<BTreeMap<String, PortalWorkerNode>>,
    pub portal_worker_metrics: Mutex<PortalWorkerMetrics>,
    pub workers_rev: Mutex<u64>,
    pub workers_notify: Condvar,
    pub sse_active_clients: AtomicUsize,
    pub sse_max_clients: usize,
    /// 유휴 SSE keepalive 주기(`KLAW_SSE_KEEPALIVE_SEC`, 기본 15초).
    pub sse_keepalive: Duration,
    /// `serve_listener` 가 정한 실제 SSE 동시 연결 상한 (0 = 미설정, 설정값 사용).
    pub sse_effective_max: AtomicUsize,
    /// `serve_listener` 의 HTTP 워커 스레드 풀 크기 (0 = 아직 미설정).
    pub http_pool_size: AtomicUsize,
    /// 실제로 쓰는 Plane 1 그래프 백킹 (`owned` = 파싱된 소유 구조, `view` = 제로카피 바이트 뷰).
    pub graph_backing_kind: &'static str,
    /// `KLAW_SERVE_GRAPH_BACKING` 이 요청한 백킹 (`view`/`owned`). 실패 폴백 판정 근거다.
    pub graph_backing_requested: &'static str,
    /// 요청한 백킹을 열지 못해 다른 백킹으로 폴백한 이유. 폴백이 없으면 `None`.
    pub graph_backing_fallback: Option<String>,
    /// 기동 검증 결과(로드맵 S1). `verify_requested` 는 `fast`/`full`, `verify_effective` 는
    /// 실제 수행한 검증(`seal`/`full`), `verify_full_sha256` 는 전체 SHA-256 수행 여부다.
    pub verify_requested: &'static str,
    pub verify_effective: &'static str,
    pub verify_full_sha256: bool,
    /// 지문 빠른 검증을 건너뛰고 전체 검증으로 간 사유(정상 지문이면 `None`).
    pub verify_seal_note: Option<String>,
    /// 빌드 모드 (#23): 스토어 의존 질의를 503 으로 막고 파생 상태를 만들지 않는다.
    pub store_deferred: bool,
}

impl ServeState {
    pub fn load(
        store_dir: &Path,
        plane2: Option<Plane2Backend>,
        openapi_path: Option<&Path>,
    ) -> Result<Self, String> {
        let default_reviews = store_dir.join("portal_reviews.jsonl");
        Self::load_with_options(
            store_dir,
            plane2,
            openapi_path,
            Some(default_reviews),
            false,
            None,
        )
    }

    pub fn load_with_options(
        store_dir: &Path,
        plane2: Option<Plane2Backend>,
        openapi_path: Option<&Path>,
        reviews_file: Option<PathBuf>,
        reviews_file_explicit: bool,
        coordinator_state_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::load_with_options_and_backing(
            store_dir,
            plane2,
            openapi_path,
            reviews_file,
            reviews_file_explicit,
            coordinator_state_path,
            None,
        )
    }

    /// [`Self::load_with_options`] 에 그래프 백킹을 명시하는 변형.
    ///
    /// `requested_backing` 이 `None` 이면 `KLAW_SERVE_GRAPH_BACKING`(기본 `mmap`)을 쓴다.
    /// 테스트가 환경변수 없이 두 백킹을 같은 프로세스에서 비교할 수 있게 열어 둔다.
    pub fn load_with_options_and_backing(
        store_dir: &Path,
        plane2: Option<Plane2Backend>,
        openapi_path: Option<&Path>,
        reviews_file: Option<PathBuf>,
        reviews_file_explicit: bool,
        coordinator_state_path: Option<PathBuf>,
        requested_backing: Option<GraphBackingMode>,
    ) -> Result<Self, String> {
        Self::load_with_serve_options(
            store_dir,
            plane2,
            openapi_path,
            ServeLoadOptions {
                reviews_file,
                reviews_file_explicit,
                coordinator_state_path,
                graph_backing: requested_backing,
                ..ServeLoadOptions::default()
            },
        )
    }

    /// 그래프 백킹·규범 적재 방식을 모두 명시하는 기동. `None` 항목은 환경변수/기본값을 쓴다.
    pub fn load_with_serve_options(
        store_dir: &Path,
        mut plane2: Option<Plane2Backend>,
        openapi_path: Option<&Path>,
        opts: ServeLoadOptions,
    ) -> Result<Self, String> {
        let ServeLoadOptions {
            reviews_file,
            reviews_file_explicit,
            coordinator_state_path,
            graph_backing,
            norms_mode,
            norms_cache,
            norms_index,
            norms_prefetch,
            verify_mode,
            defer_store,
        } = opts;
        let store_deferred = match defer_store {
            Some(v) => v,
            None => defer_store_from_env()?,
        };
        // 빌드 모드에서는 Plane 2 백엔드를 보유하지 않는다 (#23). 호출자가 이미
        // 적재한 스냅샷을 넘겨도 여기서 떨어뜨려 상주를 끝내고, health 의
        // `plane2_pg_enabled` 가 질의 차단 상태와 어긋나지 않게 한다.
        // (`main` 은 적재 자체를 건너뛰므로 이 경로는 라이브러리 호출자용 방어다.)
        if store_deferred {
            plane2 = None;
        }
        let requested_mode = match graph_backing {
            Some(m) => m,
            None => graph_backing_mode_from_env()?,
        };
        let requested_verify = match verify_mode {
            Some(v) => v,
            None => verify_mode_from_env()?,
        };
        let (manifest, graph, backing_fallback, verify_report) = open_graph_with_fallback(
            requested_mode,
            || open_store_backing_with_verify(store_dir, GraphBackingMode::View, requested_verify),
            || open_store_backing_with_verify(store_dir, GraphBackingMode::Owned, requested_verify),
            || open_store_backing_with_verify(store_dir, GraphBackingMode::Mmap, requested_verify),
        )?;
        let graph_backing_kind = graph.kind();

        let norms_index_use = match norms_index {
            Some(v) => v,
            None => norms_index_from_env()?,
        };
        // 환경변수 오타는 빌드 모드에서도 기동 오류로 유지한다(기존 해석기 계약).
        let norms_mode_requested = match norms_mode {
            Some(m) => m,
            None => norms_mode_from_env()?,
        };
        let norms_prefetch_requested = match norms_prefetch {
            Some(v) => v,
            None => norms_prefetch_from_env()?,
        };
        // 빌드 모드에서는 규범 전량 상주(eager)와 프리페치를 강제 해제한다 (#23).
        let (norms_mode_use, norms_prefetch_use) = if store_deferred {
            (NormLoadMode::Lazy, false)
        } else {
            (
                norms_mode_requested,
                norms_prefetch_requested && norms_mode_requested == NormLoadMode::Lazy,
            )
        };
        let norms = load_norms(
            store_dir,
            &manifest,
            norms_mode_use,
            norms_cache.unwrap_or_else(norms_cache_limits_from_env),
            norms_index_use,
        )?;

        // 빌드 모드에서는 발견·인용 간선·약칭 적재를 건너뛴다 (#23).
        // 해당 질의는 503 으로 막히므로 빈 값으로 둬도 침묵 오답이 되지 않는다.
        let raw_conflicts: Vec<StoredConflict> = if store_deferred {
            Vec::new()
        } else {
            match &manifest.conflicts_file {
                Some(cf) => load_jsonl_vec(&store_dir.join(cf))?,
                None => Vec::new(),
            }
        };
        let snap_iso =
            normalize_date_str(&manifest.snap_date).unwrap_or_else(|| "2026-12-14".into());
        let mut findings = Vec::with_capacity(raw_conflicts.len());
        for (idx, c) in raw_conflicts.into_iter().enumerate() {
            let grade = match c.grade.as_str() {
                "A" | "B" | "C" | "M" => c.grade,
                _ => "M".into(),
            };
            findings.push(VerifyFinding {
                id: (idx + 1) as u64,
                snap_date: snap_iso.clone(),
                law_id: c.law_a,
                peer_law_id: if c.law_b.trim().is_empty() {
                    None
                } else {
                    Some(c.law_b)
                },
                finding_kind: normalize_finding_kind(&c.conflict_kind),
                grade,
                lean_theorem: c.lean_theorem,
                summary: c.summary,
                art_a: c.art_a,
                art_b: c.art_b,
                merged_count: 1,
                law_name: None,
            });
        }
        let structural_path = store_dir.join("structural_findings.jsonl");
        if !store_deferred && structural_path.is_file() {
            let extra_rows: Vec<SupplementalFindingRow> = load_jsonl_vec(&structural_path)?;
            for row in extra_rows {
                if row.law_a.trim().is_empty() {
                    continue;
                }
                let grade = match row.grade.as_str() {
                    "A" | "B" | "C" | "M" => row.grade,
                    _ => "M".into(),
                };
                let peer = row
                    .law_b
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let row_snap = row
                    .snap_date
                    .as_deref()
                    .and_then(normalize_date_str)
                    .unwrap_or_else(|| snap_iso.clone());
                findings.push(VerifyFinding {
                    id: (findings.len() + 1) as u64,
                    snap_date: row_snap,
                    law_id: row.law_a,
                    peer_law_id: peer,
                    finding_kind: normalize_finding_kind(&row.conflict_kind),
                    grade,
                    lean_theorem: row.lean_theorem,
                    summary: row.summary,
                    art_a: row.art_a,
                    art_b: row.art_b,
                    merged_count: 1,
                    law_name: None,
                });
            }
        }
        let citation_edges_path = store_dir.join("citation_edges.jsonl");
        let citation_edges: Vec<CitationEdgeRow> = if !store_deferred
            && citation_edges_path.is_file()
        {
            load_jsonl_vec(&citation_edges_path)?
        } else {
            Vec::new()
        };
        if let Some(Plane2Backend::Snapshot(snap)) = &plane2 {
            if !store_deferred && findings.is_empty() && !snap.findings.is_empty() {
                findings = snap.findings.clone();
            }
        }
        // 표시 동일 발견 중복 합치기 (#930)
        let findings = dedup_findings(findings);

        let mut abrv_to_law_id = BTreeMap::new();
        let abbreviations = if store_deferred {
            Vec::new()
        } else {
            load_abbreviations_if_present(store_dir, &manifest)
        };
        for a in abbreviations {
            let folded = dot_fold(&a.abrv);
            if !folded.is_empty() {
                abrv_to_law_id.entry(folded).or_insert_with(|| a.law_id.clone());
            }
            abrv_to_law_id.entry(a.abrv).or_insert(a.law_id);
        }

        let openapi_yaml = match openapi_path {
            Some(p) if p.is_file() => Some(fs::read_to_string(p).map_err(|e| e.to_string())?),
            _ => None,
        };

        let loaded_reviews = match &reviews_file {
            Some(p) if p.is_file() => load_reviews_jsonl(p)?,
            _ => Vec::new(),
        };

        let resolved_coord = coordinator_state_path.or_else(|| {
            let cand = store_dir.join("remote_coord").join("state.json");
            if cand.is_file() {
                Some(cand)
            } else {
                None
            }
        });

        let sse_max_clients = std::env::var("KLAW_SSE_MAX_CLIENTS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(64)
            .max(1);
        let sse_keepalive = resolve_sse_keepalive(std::env::var("KLAW_SSE_KEEPALIVE_SEC").ok().as_deref())?;

        let state = Self {
            manifest,
            graph,
            store_dir: store_dir.to_path_buf(),
            law_derived: OnceLock::new(),
            case_meta: OnceLock::new(),
            case_citation_index: OnceLock::new(),
            abrv_to_law_id,
            citation_edges,
            norms,
            norms_prefetch_requested: norms_prefetch_use,
            norms_prefetch_state: Mutex::new(if norms_prefetch_use {
                "requested".to_string()
            } else {
                "off".to_string()
            }),
            findings,
            plane2,
            openapi_yaml,
            metrics: ServeMetrics::default(),
            portal_jobs: RwLock::new(VecDeque::new()),
            portal_reviews: RwLock::new(VecDeque::from(loaded_reviews)),
            reviews_file,
            reviews_file_explicit,
            coordinator_state_path: resolved_coord,
            portal_workers: RwLock::new(BTreeMap::new()),
            portal_worker_metrics: Mutex::new(PortalWorkerMetrics::default()),
            workers_rev: Mutex::new(0),
            workers_notify: Condvar::new(),
            sse_active_clients: AtomicUsize::new(0),
            sse_max_clients,
            sse_keepalive,
            sse_effective_max: AtomicUsize::new(0),
            http_pool_size: AtomicUsize::new(0),
            graph_backing_kind,
            graph_backing_requested: requested_mode.as_str(),
            graph_backing_fallback: backing_fallback,
            verify_requested: verify_report.requested.as_str(),
            verify_effective: verify_report.effective,
            verify_full_sha256: verify_report.full_sha256,
            verify_seal_note: verify_report.seal_note,
            store_deferred,
        };
        Ok(state)
    }

    /// 법령 파생 상태(매니페스트 맵·검색 색인)를 돌려준다. 첫 호출이 한 번만 만든다.
    ///
    /// 만드는 데 실패하면(예: 매니페스트 JSONL 이 스키마와 안 맞는 세대) 그 오류를 그대로
    /// 돌려주고, 이를 쓰는 엔드포인트는 500 으로 응답한다(빈 목록·404 로 숨기지 않는다).
    pub fn law_derived(&self) -> Result<&LawDerived, String> {
        self.law_derived
            .get_or_init(|| {
                build_law_derived(
                    &self.store_dir,
                    &self.manifest,
                    &self.graph,
                    &self.abrv_to_law_id,
                    &self.findings,
                )
            })
            .as_ref()
            .map_err(|e| e.clone())
    }

    /// 기동 응답을 막지 않고 백그라운드에서 파생 상태를 미리 만든다(서버 `main` 용).
    ///
    /// 누가 먼저 만들든 [`Self::law_derived`] 는 같은 결과를 한 번만 만든다. 이 호출이 없거나
    /// 만들기 전에 요청이 오면 첫 요청이 그 비용을 낸다.
    pub fn spawn_warm_law_derived(self: &Arc<Self>) {
        if self.store_deferred {
            return;
        }
        let state = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("klaw-law-derived".into())
            .spawn(move || {
                let _ = state.law_derived();
            });
    }

    /// 세대 규범 파일을 순차로 한 번 읽어 페이지 캐시를 데운다(로드맵 S3-후속 3).
    ///
    /// 지연 적재의 첫 미스는 그 법령 줄만 임의 읽기하므로 파일 페이지가 없으면 디스크 지연이
    /// 그대로 지연이 된다. 파일 내용은 바뀌지 않고 읽은 바이트도 버리므로 응답·RSS 가
    /// 바뀌지 않는다(응답 동치 시험으로 고정).
    pub fn prefetch_norms(&self) -> Result<u64, String> {
        let bytes = match &self.norms {
            NormBacking::Lazy(s) => s.prefetch_pages()?,
            // 전량 상주 모드는 이미 파일을 다 읽었다.
            NormBacking::Eager(_) => 0,
        };
        if let Ok(mut st) = self.norms_prefetch_state.lock() {
            *st = format!("warm {bytes}B");
        }
        Ok(bytes)
    }

    /// 기동 뒤 백그라운드에서 [`Self::prefetch_norms`] 를 돌린다. 실패는 상태 문자열로 남긴다.
    pub fn spawn_prefetch_norms(self: &Arc<Self>) {
        if !self.norms_prefetch_requested {
            return;
        }
        let state = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("klaw-norms-prefetch".into())
            .spawn(move || match state.prefetch_norms() {
                Ok(bytes) => println!("klaw-serve: 규범 페이지 프리페치 {bytes}B"),
                Err(e) => {
                    if let Ok(mut st) = state.norms_prefetch_state.lock() {
                        *st = format!("failed: {e}");
                    }
                    eprintln!("klaw-serve: 규범 페이지 프리페치 실패: {e}");
                }
            });
    }

    /// 규범 페이지 워밍 상태 문자열(지표·시험용).
    pub fn norms_prefetch_state(&self) -> String {
        self.norms_prefetch_state
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    /// 파생 상태가 이미 만들어졌는지(측정·시험용). 기동 직후에는 거짓이어야 한다.
    pub fn law_derived_initialized(&self) -> bool {
        self.law_derived.get().is_some()
    }

    /// 매니페스트 맵(법령 id → 매니페스트 레코드). 첫 호출이 파생 상태를 만든다.
    pub fn manifest_by_id(&self) -> Result<&BTreeMap<String, LawManifestRow>, String> {
        Ok(&self.law_derived()?.manifest_by_id)
    }

    /// 사전 정규화된 법령 검색 색인. 첫 호출이 파생 상태를 만든다.
    pub fn law_search_index(&self) -> Result<&Vec<LawSearchEntry>, String> {
        Ok(&self.law_derived()?.law_search_index)
    }

    /// 워커 등록 기록을 실제로 지운다: heartbeat 메모리 레지스트리와
    /// 코디네이터 상태 파일의 워커 항목을 제거한다. 살아 있는 워커는 다음
    /// heartbeat에서 재등록되며, 진행 중 임대 작업 기록은 건드리지 않는다.
    pub fn delete_worker_node(&self, worker_id: &str) -> Result<serde_json::Value, (u16, String)> {
        let snapshot = self.build_workers_snapshot();
        let node = snapshot["nodes"]
            .as_array()
            .and_then(|nodes| {
                nodes
                    .iter()
                    .find(|n| n.get("worker_id").and_then(|v| v.as_str()) == Some(worker_id))
                    .cloned()
            });
        let removed_memory = self
            .portal_workers
            .write()
            .unwrap()
            .remove(worker_id)
            .is_some();
        let mut removed_state_file = false;
        if let Some(coord_path) = &self.coordinator_state_path {
            if coord_path.is_file() {
                let txt = fs::read_to_string(coord_path).map_err(|e| (500, e.to_string()))?;
                let mut val: serde_json::Value =
                    serde_json::from_str(&txt).map_err(|e| (500, e.to_string()))?;
                if let Some(workers) = val.get_mut("workers") {
                    if let Some(obj) = workers.as_object_mut() {
                        removed_state_file = obj.remove(worker_id).is_some();
                    } else if let Some(arr) = workers.as_array_mut() {
                        let before = arr.len();
                        arr.retain(|w| {
                            w.get("alias").and_then(|v| v.as_str()) != Some(worker_id)
                        });
                        removed_state_file = arr.len() != before;
                    }
                }
                if removed_state_file {
                    let tmp = coord_path.with_extension("json.tmp-delete");
                    fs::write(&tmp, serde_json::to_string_pretty(&val).unwrap())
                        .map_err(|e| (500, e.to_string()))?;
                    fs::rename(&tmp, coord_path).map_err(|e| (500, e.to_string()))?;
                }
            }
        }
        if !removed_memory && !removed_state_file && node.is_none() {
            return Err((404, format!("워커를 찾을 수 없음: {worker_id}")));
        }
        self.notify_workers_changed();
        Ok(json!({
            "deleted": true,
            "worker_id": worker_id,
            "removed_from_registry": removed_memory,
            "removed_from_state_file": removed_state_file,
            "active_leases": node
                .as_ref()
                .and_then(|n| n.get("active_leases"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            "note": "살아 있는 워커는 다음 heartbeat에서 재등록됩니다",
        }))
    }

    pub fn notify_workers_changed(&self) {
        let mut rev = self.workers_rev.lock().unwrap_or_else(|e| e.into_inner());
        *rev = rev.saturating_add(1);
        self.workers_notify.notify_all();
    }

    pub fn build_workers_snapshot(&self) -> serde_json::Value {
        let mut jobs: Vec<serde_json::Value> =
            self.portal_jobs.read().unwrap().iter().cloned().collect();
        let now_secs = now_unix_secs_f64();
        let mut nodes_map: BTreeMap<String, PortalWorkerNode> = BTreeMap::new();

        if let Some(ref coord_path) = self.coordinator_state_path {
            if coord_path.is_file() {
                load_coordinator_state_into(coord_path, now_secs, &mut nodes_map, &mut jobs);
            }
        }

        {
            let live_workers = self.portal_workers.read().unwrap();
            for (k, w) in live_workers.iter() {
                let age_sec = if now_secs >= w.last_seen_secs && w.last_seen_secs > 0.0 {
                    (now_secs - w.last_seen_secs) as u64
                } else {
                    0
                };
                let mut updated = w.clone();
                updated.last_heartbeat_age_sec = age_sec;
                updated.online = w.online && age_sec < 120;
                nodes_map.insert(k.clone(), updated);
            }
        }

        let nodes: Vec<PortalWorkerNode> = nodes_map.into_values().collect();
        let metrics = self.portal_worker_metrics.lock().unwrap().clone();
        // 큰 base64 본문은 목록에서 빼고 크기만 싣는다. 결과 본문은
        // GET /v1/workers/jobs/{job_id} 로 하나씩 가져간다.
        let jobs_total = jobs.len();
        jobs.truncate(SNAPSHOT_MAX_JOBS);
        for j in jobs.iter_mut() {
            strip_job_blobs(j);
        }
        json!({
            "nodes": nodes,
            "jobs": jobs,
            "jobs_total": jobs_total,
            "audit_sample_bps": metrics.audit_sample_bps,
            "determinism_failures": metrics.determinism_failures,
            "min_idle_vram_mb": metrics.min_idle_vram_mb,
            "heartbeat_interval_sec": metrics.heartbeat_interval_sec
        })
    }

    /// Phase 5E: `/v1/metrics/summary` 와 `/metrics` 가 같은 값을 노출하도록 한 곳에서 모은 스냅샷.
    pub fn build_observability(&self) -> Observability {
        let snap = self.build_workers_snapshot();
        let nodes = snap["nodes"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);
        let jobs = snap["jobs"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);

        let mut workers_total = 0u64;
        let mut workers_online = 0u64;
        let mut workers_gpu_idle = 0u64;
        let mut worker_leases_active = 0u64;
        let mut worker_jobs_completed_reported = 0u64;
        let mut worker_jobs_failed_reported = 0u64;
        for n in nodes {
            workers_total = workers_total.saturating_add(1);
            let online = n.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
            if online {
                workers_online = workers_online.saturating_add(1);
            }
            let gpu = n.get("gpu").and_then(|v| v.as_bool()).unwrap_or(false);
            let gpu_busy = n.get("gpu_busy").and_then(|v| v.as_bool()).unwrap_or(false);
            if online && gpu && !gpu_busy {
                workers_gpu_idle = workers_gpu_idle.saturating_add(1);
            }
            worker_leases_active = worker_leases_active.saturating_add(
                n.get("active_leases").and_then(|v| v.as_u64()).unwrap_or(0),
            );
            worker_jobs_completed_reported = worker_jobs_completed_reported.saturating_add(
                n.get("completed_jobs").and_then(|v| v.as_u64()).unwrap_or(0),
            );
            worker_jobs_failed_reported = worker_jobs_failed_reported
                .saturating_add(n.get("failed_jobs").and_then(|v| v.as_u64()).unwrap_or(0));
        }

        let norms_cached = self.norms.cached();
        let mut jobs_queued = 0u64;
        let mut jobs_running = 0u64;
        for j in jobs {
            let st = j
                .get("status")
                .or_else(|| j.get("state"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            match st {
                "queued" => jobs_queued = jobs_queued.saturating_add(1),
                "running" | "leased" => jobs_running = jobs_running.saturating_add(1),
                _ => {}
            }
        }

        let (plane2_mode, psql) = match &self.plane2 {
            Some(Plane2Backend::Psql(pool)) => (
                "psql_pool",
                PsqlPoolObs {
                    spawns: pool.stats.spawns.load(Ordering::Relaxed),
                    reuses: pool.stats.reuses.load(Ordering::Relaxed),
                    respawns: pool.stats.respawns.load(Ordering::Relaxed),
                    queries: pool.stats.queries.load(Ordering::Relaxed),
                    waits: pool.stats.waits.load(Ordering::Relaxed),
                    wait_timeouts: pool.stats.wait_timeouts.load(Ordering::Relaxed),
                    query_timeouts: pool.stats.query_timeouts.load(Ordering::Relaxed),
                    session_resets: pool.stats.session_resets.load(Ordering::Relaxed),
                    discards: pool.stats.discards.load(Ordering::Relaxed),
                    wait_us_total: pool.stats.wait_us_total.load(Ordering::Relaxed),
                    idle: pool.idle_len() as u64,
                    in_use: pool.in_use_len() as u64,
                    max_size: pool.max_size() as u64,
                },
            ),
            Some(Plane2Backend::Snapshot(_)) => ("snapshot", PsqlPoolObs::default()),
            None => ("none", PsqlPoolObs::default()),
        };

        Observability {
            http_pool_size: self.http_pool_size.load(Ordering::Relaxed) as u64,
            sse_configured_max: self.sse_max_clients as u64,
            sse_max: self.sse_effective_max() as u64,
            sse_active: self.sse_active_clients.load(Ordering::Acquire) as u64,
            sse_opened_total: self.metrics.sse_opened_total.load(Ordering::Relaxed),
            sse_closed_total: self.metrics.sse_closed_total.load(Ordering::Relaxed),
            sse_rejected_total: self.metrics.sse_rejected_total.load(Ordering::Relaxed),
            sse_underflows_total: self.metrics.sse_underflows_total.load(Ordering::Relaxed),
            workers_total,
            workers_online,
            workers_gpu_idle,
            worker_leases_active,
            worker_jobs_completed_reported,
            worker_jobs_failed_reported,
            jobs_queued,
            jobs_running,
            jobs_claimed_total: self.metrics.jobs_claimed_total.load(Ordering::Relaxed),
            jobs_completed_total: self.metrics.jobs_completed_total.load(Ordering::Relaxed),
            jobs_failed_total: self.metrics.jobs_failed_total.load(Ordering::Relaxed),
            jobs_result_duplicate_total: self
                .metrics
                .jobs_result_duplicate_total
                .load(Ordering::Relaxed),
            jobs_result_unleased_total: self
                .metrics
                .jobs_result_unleased_total
                .load(Ordering::Relaxed),
            jobs_result_owner_mismatch_total: self
                .metrics
                .jobs_result_owner_mismatch_total
                .load(Ordering::Relaxed),
            worker_leases_acquired_total: self
                .metrics
                .worker_leases_acquired_total
                .load(Ordering::Relaxed),
            worker_leases_released_total: self
                .metrics
                .worker_leases_released_total
                .load(Ordering::Relaxed),
            plane2_mode,
            store_deferred: self.store_deferred,
            psql,
            graph_backing_kind: self.graph_backing_kind,
            graph_backing_requested: self.graph_backing_requested,
            graph_backing_fallback: self.graph_backing_fallback.is_some(),
            verify_requested: self.verify_requested,
            verify_effective: self.verify_effective,
            verify_full_sha256: self.verify_full_sha256,
            verify_seal_note: self.verify_seal_note.clone(),
            graph_laws: self.graph.laws_len() as u64,
            norms_mode: self.norms.mode(),
            norms_index: self.norms.index_source(),
            norms_index_note: self.norms.index_note().map(|s| s.to_string()),
            norms_prefetch: self.norms_prefetch_state(),
            norms_total: self.norms.total_count() as u64,
            norms_cached_laws: norms_cached.0 as u64,
            norms_cache_bytes: norms_cached.1 as u64,
            graph_articles: self.graph.arts_len() as u64,
            graph_edges: self.graph.edge_count() as u64,
            graph_ext_sentinels: self.graph.ext_sentinels_len() as u64,
            pack_formats: klaw_store::pack::supported_pack_formats(),
        }
    }

    /// `/metrics` Prometheus 출력. 요청 카운터 + Phase 5E 통합 관측 지표.
    pub fn build_prometheus(&self) -> String {
        use std::fmt::Write as _;
        let mut out = self.metrics.render_prometheus(self.manifest.version);
        self.build_observability().append_prometheus(&mut out);
        let _ = writeln!(
            out,
            "# HELP klaw_serve_store_deferred Build mode: store queries rejected with 503 (#23)."
        );
        let _ = writeln!(out, "# TYPE klaw_serve_store_deferred gauge");
        let _ = writeln!(
            out,
            "klaw_serve_store_deferred {}",
            u8::from(self.store_deferred)
        );
        out
    }

    #[inline]
    fn sse_effective_max(&self) -> usize {
        let eff = self.sse_effective_max.load(Ordering::Acquire);
        if eff == 0 {
            self.sse_max_clients
        } else {
            eff
        }
    }

    pub fn build_metrics_summary(&self) -> serde_json::Value {
        let uptime_sec = (self.metrics.started_at.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
        let mut requests_total: u64 = 0;
        let mut errors_total: u64 = 0;
        let mut cache_304_hits: u64 = 0;
        let mut endpoints = Vec::with_capacity(EndpointSlot::ALL.len());

        for slot in EndpointSlot::ALL {
            let c = &self.metrics.slots[slot as usize];
            let reqs = c.requests.load(Ordering::Relaxed);
            let errs = c.errors.load(Ordering::Relaxed);
            let not_mod = c.not_modified.load(Ordering::Relaxed);
            let sum_us = c.latency_us_total.load(Ordering::Relaxed);
            let avg_us = if reqs > 0 {
                ((sum_us as f64 / reqs as f64) * 100.0).round() / 100.0
            } else {
                0.0
            };
            requests_total = requests_total.saturating_add(reqs);
            errors_total = errors_total.saturating_add(errs);
            cache_304_hits = cache_304_hits.saturating_add(not_mod);
            endpoints.push(json!({
                "endpoint": slot.label(),
                "requests": reqs,
                "errors": errs,
                "not_modified": not_mod,
                "avg_latency_us": avg_us,
            }));
        }

        let etag_hit_rate_pct = if requests_total > 0 {
            ((cache_304_hits as f64 / requests_total as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };

        let obs = self.build_observability();
        let psql_pool = json!({
            "spawns": obs.psql.spawns,
            "reuses": obs.psql.reuses,
            "respawns": obs.psql.respawns,
            "queries": obs.psql.queries,
            "waits": obs.psql.waits,
            "wait_timeouts": obs.psql.wait_timeouts,
            "query_timeouts": obs.psql.query_timeouts,
            "session_resets": obs.psql.session_resets,
            "discards": obs.psql.discards,
            "wait_us_total": obs.psql.wait_us_total,
            "idle": obs.psql.idle,
            "in_use": obs.psql.in_use,
            "max_size": obs.psql.max_size
        });

        json!({
            "store_deferred": self.store_deferred,
            "uptime_sec": uptime_sec,
            "requests_total": requests_total,
            "errors_total": errors_total,
            "cache_304_hits": cache_304_hits,
            "etag_hit_rate_pct": etag_hit_rate_pct,
            "endpoints": endpoints,
            "psql_pool": psql_pool,
            "workers": {
                "total": obs.workers_total,
                "online": obs.workers_online,
                "gpu_idle": obs.workers_gpu_idle,
                "queued_jobs": obs.jobs_queued,
                "running_jobs": obs.jobs_running,
                "leases_active": obs.worker_leases_active,
                "completed_jobs_reported": obs.worker_jobs_completed_reported,
                "failed_jobs_reported": obs.worker_jobs_failed_reported
            },
            "observability": obs.to_json()
        })
    }

    /// 법령 id 별칭(베어 id·약칭)을 풀어 그래프의 `law_id` 로 맞춘다.
    ///
    /// 그래프에 그대로 있는 id 는 파생 상태(매니페스트 맵)를 초기화하지 않고 바로 돌려준다.
    fn resolve_plane1_law_id(&self, raw_id: &str) -> Result<String, String> {
        if self.graph.find_law_idx(raw_id).is_some() {
            return Ok(raw_id.to_string());
        }
        let d = self.law_derived()?;
        Ok(resolve_plane1_law_id_in(
            &self.graph,
            &d.bare_to_law_id,
            &self.abrv_to_law_id,
            raw_id,
        ))
    }

    /// 사전 정규화된 `law_search_index`와 그 트라이그램 역색인을 쓴다(로드맵 S3-후속 2).
    /// 역색인으로 좁힌 후보만 `contains` 로 확인하고, 2바이트 이하 질의는 종전 선형 스캔으로 처리한다.
    pub fn search_laws(&self, q: &str, kind: &str, limit: usize) -> Result<Vec<&LawVersion>, String> {
        self.search_laws_filtered(q, kind, false, None, limit)
    }

    /// 결함 보유 법령(`defective_only`) 및 등급(`grade=A|B|C|M`) 필터를 지원하는 법령 검색.
    pub fn search_laws_filtered(
        &self,
        q: &str,
        kind: &str,
        defective_only: bool,
        grade: Option<&str>,
        limit: usize,
    ) -> Result<Vec<&LawVersion>, String> {
        let derived = self.law_derived()?;
        if !defective_only && grade.is_none() {
            return Ok(search_law_entries(
                &derived.law_search_index,
                &derived.law_trigrams,
                &derived.law_kinds,
                q,
                kind,
                limit,
            ));
        }
        let needle = q.trim().to_ascii_lowercase();
        let kind_lc = kind.trim().to_ascii_lowercase();
        let mut matched: Vec<&LawVersion> = derived
            .law_search_index
            .iter()
            .filter(|e| {
                if defective_only && e.version.defect_count == 0 {
                    return false;
                }
                if let Some(g) = grade {
                    if e.version.grade_counts.get(g).copied().unwrap_or(0) == 0 {
                        return false;
                    }
                }
                law_search_entry_matches(e, &needle, &kind_lc)
            })
            .map(|e| &e.version)
            .collect();
        if needle.is_empty() {
            matched.sort_by(|a, b| {
                b.defect_count
                    .cmp(&a.defect_count)
                    .then_with(|| a.law_id.cmp(&b.law_id))
            });
        }
        matched.truncate(limit);
        Ok(matched)
    }

    fn plane1_law_version(&self, raw_id: &str) -> Result<Option<LawVersion>, String> {
        let d = self.law_derived()?;
        let Some(mut v) = plane1_law_version_in(
            &self.manifest,
            &self.graph,
            &d.manifest_by_id,
            &d.bare_to_law_id,
            &self.abrv_to_law_id,
            raw_id,
        ) else {
            return Ok(None);
        };
        if let Some((cnt, grades)) = d.law_defect_counts.get(&v.law_id) {
            v.defect_count = *cnt;
            v.grade_counts = grades.clone();
        }
        Ok(Some(v))
    }

    /// `GET /v1/laws/{id}/graph?defective_only=true|false`:
    /// (a) 그래프 간선 + `citation_edges.jsonl`, (b) 교차 법령 `findings`,
    /// (c) 법령 체계(`OO법` <-> `시행령` <-> `시행규칙`), (d) 조문 내 `「타법명」` 언급을 통합한다.
    pub fn law_graph(
        &self,
        raw_id: &str,
        defective_only: bool,
    ) -> Result<Option<LawGraphResponse>, String> {
        let d = self.law_derived()?;
        let lid = self
            .resolve_finding_law_id(raw_id)?
            .unwrap_or_else(|| resolve_plane1_law_id_in(&self.graph, &d.bare_to_law_id, &self.abrv_to_law_id, raw_id));
        let Some(center_idx) = self.graph.find_law_idx(&lid) else {
            return Ok(None);
        };
        let Some(center_ref) = self.graph.law(center_idx as usize) else {
            return Ok(None);
        };
        let center_id = center_ref.law_id.to_string();
        let (center_kind, center_level) =
            classify_kind_and_level(center_ref.kind, center_ref.name, center_ref.law_id);
        let (c_def, c_grades) = d
            .law_defect_counts
            .get(&center_id)
            .cloned()
            .unwrap_or_default();
        let center = GraphLawNode {
            law_id: center_id.clone(),
            name: center_ref.name.to_string(),
            level: center_level,
            kind: center_kind,
            relation: "center".into(),
            defect_count: c_def,
            grade_counts: c_grades,
        };

        let mut neighbor_rel: BTreeMap<String, String> = BTreeMap::new();
        let mut edges: Vec<GraphLawEdge> = Vec::new();
        let mut seen_edge: BTreeSet<(String, String, String, String, bool)> = BTreeSet::new();

        let mut push_edge = |from: String,
                             to: String,
                             relation: String,
                             article_ref: String,
                             has_defect: bool,
                             grade: String,
                             summary: String| {
            if from == to {
                return;
            }
            let neighbor_id = if from == center_id {
                to.clone()
            } else if to == center_id {
                from.clone()
            } else {
                return;
            };
            neighbor_rel
                .entry(neighbor_id)
                .or_insert_with(|| relation.clone());
            let key = (
                from.clone(),
                to.clone(),
                relation.clone(),
                article_ref.clone(),
                has_defect,
            );
            if seen_edge.insert(key) {
                edges.push(GraphLawEdge {
                    from,
                    to,
                    relation,
                    article_ref,
                    has_defect,
                    grade,
                    summary,
                });
            }
        };

        // (a) Plane 1 CSR out_edges / in_edges + optional citation_edges.jsonl
        for (target, meta) in self.graph.out_edges(center_idx) {
            if let Some(dst) = self.graph.law(target as usize) {
                let rel = edge_kind_str(meta.kind).to_string();
                push_edge(
                    center_id.clone(),
                    dst.law_id.to_string(),
                    rel,
                    String::new(),
                    false,
                    String::new(),
                    String::new(),
                );
            }
        }
        for src_idx in self.graph.in_sources(center_idx) {
            if let Some(src) = self.graph.law(src_idx as usize) {
                push_edge(
                    src.law_id.to_string(),
                    center_id.clone(),
                    "referenced_by".into(),
                    String::new(),
                    false,
                    String::new(),
                    String::new(),
                );
            }
        }
        for ce in &self.citation_edges {
            let src = self
                .resolve_finding_law_id(&ce.src_law_id)?
                .unwrap_or_else(|| ce.src_law_id.clone());
            let dst = self
                .resolve_finding_law_id(&ce.dst_law_id)?
                .unwrap_or_else(|| ce.dst_law_id.clone());
            if src == center_id || dst == center_id {
                push_edge(
                    src,
                    dst,
                    "citation".into(),
                    ce.art_ref.clone(),
                    ce.has_dangling,
                    if ce.has_dangling { "A".into() } else { String::new() },
                    if ce.has_dangling {
                        format!("미해결 인용 간선 ({}건)", ce.count.max(1))
                    } else {
                        String::new()
                    },
                );
            }
        }

        // (b) 교차 법령 findings
        for f in &self.findings {
            let res_a = self.resolve_finding_law_id(&f.law_id)?;
            let res_b = match f.peer_law_id.as_deref() {
                Some(p) if !p.trim().is_empty() => self.resolve_finding_law_id(p)?,
                _ => None,
            };
            match (res_a.as_deref(), res_b.as_deref()) {
                (Some(a), Some(b)) if a == center_id && b != center_id => {
                    let art_ref = if !f.art_a.is_empty() && !f.art_b.is_empty() {
                        format!("{} ↔ {}", f.art_a, f.art_b)
                    } else if !f.art_a.is_empty() {
                        f.art_a.clone()
                    } else {
                        f.art_b.clone()
                    };
                    push_edge(
                        center_id.clone(),
                        b.to_string(),
                        "conflict".into(),
                        art_ref,
                        true,
                        f.grade.clone(),
                        f.summary.clone(),
                    );
                }
                (Some(a), Some(b)) if b == center_id && a != center_id => {
                    let art_ref = if !f.art_a.is_empty() && !f.art_b.is_empty() {
                        format!("{} ↔ {}", f.art_a, f.art_b)
                    } else if !f.art_b.is_empty() {
                        f.art_b.clone()
                    } else {
                        f.art_a.clone()
                    };
                    push_edge(
                        a.to_string(),
                        center_id.clone(),
                        "conflict".into(),
                        art_ref,
                        true,
                        f.grade.clone(),
                        f.summary.clone(),
                    );
                }
                _ => {}
            }
        }

        // (c) 법령 체계(OO법 <-> OO법 시행령 <-> OO법 시행규칙)
        let base_name = center
            .name
            .trim()
            .strip_suffix("시행규칙")
            .or_else(|| center.name.trim().strip_suffix("시행령"))
            .unwrap_or(center.name.trim())
            .trim();
        if !base_name.is_empty() {
            let candidates = [
                (base_name.to_string(), "parent_statute"),
                (format!("{base_name} 시행령"), "subordinate_decree"),
                (format!("{base_name} 시행규칙"), "subordinate_rule"),
            ];
            for (cand_name, rel) in candidates {
                let norm_k = normalize_law_name(&cand_name);
                if let Some(other_id) = d.name_to_law_id.get(&norm_k) {
                    if other_id != &center_id {
                        let (from, to) = if rel == "parent_statute" {
                            (other_id.clone(), center_id.clone())
                        } else {
                            (center_id.clone(), other_id.clone())
                        };
                        push_edge(
                            from,
                            to,
                            rel.into(),
                            String::new(),
                            false,
                            String::new(),
                            String::new(),
                        );
                    }
                }
            }
        }

        // (d) 조문 내 「타법명」 언급
        if let Some(norms) = self.norms.get_law(&center_id)? {
            for n in norms.iter() {
                let mut rest = n.text.as_str();
                while let Some(start) = rest.find('「') {
                    let after_open = &rest[start + '「'.len_utf8()..];
                    let Some(end) = after_open.find('」') else {
                        break;
                    };
                    let mentioned = after_open[..end].trim();
                    rest = &after_open[end + '」'.len_utf8()..];
                    if mentioned.is_empty() {
                        continue;
                    }
                    let norm_k = normalize_law_name(mentioned);
                    if let Some(other_id) = d.name_to_law_id.get(&norm_k) {
                        if other_id != &center_id {
                            let art_ref = if n.jo > 0 {
                                if n.jo_br > 0 {
                                    format!("제{}조의{}", n.jo, n.jo_br)
                                } else {
                                    format!("제{}조", n.jo)
                                }
                            } else {
                                String::new()
                            };
                            push_edge(
                                center_id.clone(),
                                other_id.clone(),
                                "mention".into(),
                                art_ref,
                                false,
                                String::new(),
                                String::new(),
                            );
                        }
                    }
                }
            }
        }

        // 이웃 노드 빌드 및 결함 집계
        let mut defect_edge_neighbors: BTreeSet<String> = BTreeSet::new();
        for e in &edges {
            if e.has_defect {
                let nb = if e.from == center_id { &e.to } else { &e.from };
                defect_edge_neighbors.insert(nb.clone());
            }
        }

        let mut all_nodes: Vec<(bool, GraphLawNode)> = Vec::with_capacity(neighbor_rel.len());
        let mut defective_neighbors = 0usize;
        for (nid, rel) in &neighbor_rel {
            let (name, level, kind) = if let Some(idx) = self.graph.find_law_idx(nid) {
                if let Some(n) = self.graph.law(idx as usize) {
                    let (k, l) = classify_kind_and_level(n.kind, n.name, n.law_id);
                    (n.name.to_string(), l, k)
                } else {
                    (
                        d.law_id_to_name.get(nid).cloned().unwrap_or_else(|| nid.clone()),
                        String::new(),
                        String::new(),
                    )
                }
            } else {
                (
                    d.law_id_to_name.get(nid).cloned().unwrap_or_else(|| nid.clone()),
                    String::new(),
                    String::new(),
                )
            };
            let (dc, gc) = d.law_defect_counts.get(nid).cloned().unwrap_or_default();
            let has_def_edge = defect_edge_neighbors.contains(nid);
            if dc > 0 || has_def_edge {
                defective_neighbors += 1;
            }
            all_nodes.push((
                has_def_edge,
                GraphLawNode {
                    law_id: nid.clone(),
                    name,
                    level,
                    kind,
                    relation: rel.clone(),
                    defect_count: dc,
                    grade_counts: gc,
                },
            ));
        }

        let total_neighbors = all_nodes.len();
        if defective_only {
            all_nodes.retain(|(has_def_edge, n)| n.defect_count > 0 || *has_def_edge);
        }
        all_nodes.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.defect_count.cmp(&a.1.defect_count))
                .then_with(|| a.1.law_id.cmp(&b.1.law_id))
        });
        all_nodes.truncate(24);
        let kept_ids: BTreeSet<String> = all_nodes.iter().map(|(_, n)| n.law_id.clone()).collect();
        let nodes: Vec<GraphLawNode> = all_nodes.into_iter().map(|(_, n)| n).collect();
        let edges: Vec<GraphLawEdge> = edges
            .into_iter()
            .filter(|e| {
                (e.from == center_id && kept_ids.contains(&e.to))
                    || (e.to == center_id && kept_ids.contains(&e.from))
            })
            .collect();

        Ok(Some(LawGraphResponse {
            center,
            nodes,
            edges,
            total_neighbors,
            defective_neighbors,
        }))
    }

    /// Plane 1 조문 목록. 규범 백킹이 지연 적재면 그 법령의 규범만 읽는다.
    fn plane1_articles(&self, raw_id: &str) -> Result<Option<Vec<ArticleItem>>, String> {
        let lid = self.resolve_plane1_law_id(raw_id)?;
        let Some(law_idx) = self.graph.find_law_idx(&lid) else {
            return Ok(None);
        };
        let Some(node) = self.graph.law(law_idx as usize) else {
            return Ok(None);
        };
        let mst = if !node.mst.is_empty() {
            node.mst.to_string()
        } else {
            node.law_id.to_string()
        };

        let mut texts_by_jo: BTreeMap<(u32, u16), Vec<String>> = BTreeMap::new();
        if let Some(norms) = self.norms.get_law(node.law_id)? {
            for n in norms.iter() {
                if !n.text.is_empty() {
                    let entry = texts_by_jo.entry((n.jo, n.jo_br)).or_default();
                    if !entry.contains(&n.text) {
                        entry.push(n.text.clone());
                    }
                }
            }
        }

        let mut seen_keys = BTreeSet::new();
        let mut out = Vec::new();
        for a in self.graph.law_arts(law_idx) {
            seen_keys.insert((a.jo, a.jo_br, a.ord));
            let text = texts_by_jo
                .get(&(a.jo, a.jo_br))
                .map(|v| v.join("\n"))
                .unwrap_or_default();
            out.push(ArticleItem {
                mst: mst.clone(),
                law_id: node.law_id.to_string(),
                part: "본칙".into(),
                jo: a.jo as i32,
                jo_br: a.jo_br as i32,
                ord: a.ord as i32,
                title: String::new(),
                text,
            });
        }
        for (&(jo, jo_br), lines) in &texts_by_jo {
            if jo > 0 && !seen_keys.contains(&(jo, jo_br, 0)) {
                out.push(ArticleItem {
                    mst: mst.clone(),
                    law_id: node.law_id.to_string(),
                    part: "본칙".into(),
                    jo: jo as i32,
                    jo_br: jo_br as i32,
                    ord: 0,
                    title: String::new(),
                    text: lines.join("\n"),
                });
            }
        }
        out.sort_by(|a, b| {
            a.part
                .cmp(&b.part)
                .then_with(|| a.jo.cmp(&b.jo))
                .then_with(|| a.jo_br.cmp(&b.jo_br))
                .then_with(|| a.ord.cmp(&b.ord))
        });
        Ok(Some(out))
    }

    /// 판례 메타데이터 맵. 스토어에 `cases` 파일이 없는 세대에서는 빈 맵이다(#922).
    fn case_meta(&self) -> Result<&BTreeMap<String, StoredCaseMeta>, String> {
        self.case_meta
            .get_or_init(|| {
                let mut map = BTreeMap::new();
                if let Some(cf) = &self.manifest.cases_file {
                    let rows: Vec<StoredCaseMeta> = load_jsonl_vec(&self.store_dir.join(cf))?;
                    for r in rows {
                        map.entry(r.law_id.clone()).or_insert(r);
                    }
                }
                Ok(map)
            })
            .as_ref()
            .map_err(|e| e.clone())
    }

    /// 판례 인용 조문 역색인(`OnceLock`). 첫 판례 감사 때 한 번만 만든다.
    fn case_citation_index(&self) -> Result<&CaseCitationIndex, String> {
        self.case_citation_index
            .get_or_init(|| {
                let meta = self.case_meta()?;
                let derived = self.law_derived()?;
                let mut by_article: BTreeMap<(String, u32), Vec<String>> = BTreeMap::new();
                let mut outcomes: BTreeMap<String, (&'static str, &'static str)> = BTreeMap::new();
                for (cid, m) in meta {
                    let out = classify_case_outcome(&m.holding, &[], &m.judgment_type);
                    outcomes.insert(cid.clone(), out);
                    let src = if !m.cited_statutes.trim().is_empty() {
                        m.cited_statutes.as_str()
                    } else {
                        m.holding.as_str()
                    };
                    let mut seen_keys: BTreeSet<(String, u32)> = BTreeSet::new();
                    for (law_name, jo, _jo_br, _raw) in extract_statute_citations(src) {
                        let norm = normalize_law_name(&law_name);
                        let key = derived
                            .name_to_law_id
                            .get(&norm)
                            .cloned()
                            .or_else(|| self.abrv_to_law_id.get(&law_name).cloned())
                            .unwrap_or(norm);
                        if seen_keys.insert((key.clone(), jo)) {
                            by_article.entry((key, jo)).or_default().push(cid.clone());
                        }
                    }
                }
                Ok(CaseCitationIndex { by_article, outcomes })
            })
            .as_ref()
            .map_err(|e| e.clone())
    }

    /// 판례 검색(#922). 사건번호·사건명·법원·판시사항·이름·id 부분 문자열 매칭,
    /// 선고일 내림차순(사건번호 정확 일치가 먼저, 단기 연도 정규화 기준 정렬).
    pub fn search_cases(
        &self,
        q: &str,
        limit: usize,
        offset: usize,
    ) -> Result<CaseListResponse, String> {
        let derived = self.law_derived()?;
        let meta = self.case_meta()?;
        let needle = q.trim().to_ascii_lowercase();
        let mut hits: Vec<(bool, String, CaseSummary)> = Vec::new();
        for entry in &derived.law_search_index {
            if entry.kind_lc != "prec" {
                continue;
            }
            let m = meta.get(&entry.version.law_id);
            let case_no = m.map(|x| x.case_no.clone()).unwrap_or_else(|| {
                entry
                    .version
                    .name
                    .strip_prefix("판례 ")
                    .unwrap_or("")
                    .to_string()
            });
            if !needle.is_empty() {
                let hay = [
                    entry.name_lc.as_str(),
                    entry.law_id_lc.as_str(),
                    &case_no.to_ascii_lowercase(),
                    &m.map(|x| x.case_name.to_ascii_lowercase()).unwrap_or_default(),
                    &m.map(|x| x.court.to_ascii_lowercase()).unwrap_or_default(),
                    &m.map(|x| x.holding.to_ascii_lowercase()).unwrap_or_default(),
                ];
                if !hay.iter().any(|h| h.contains(&needle)) {
                    continue;
                }
            }
            let decided_raw = m.map(|x| x.decided_on.clone()).unwrap_or_default();
            let decided_iso = normalize_date_str(&decided_raw);
            let sort_date = decided_iso.clone().unwrap_or_default();
            let holding = m.map(|x| x.holding.as_str()).unwrap_or("");
            hits.push((
                !needle.is_empty() && case_no.to_ascii_lowercase() == needle,
                sort_date,
                CaseSummary {
                    law_id: entry.version.law_id.clone(),
                    case_no,
                    case_name: m.map(|x| x.case_name.clone()).unwrap_or_default(),
                    court: m.map(|x| x.court.clone()).unwrap_or_default(),
                    decided_on: decided_iso,
                    judgment_type: m.map(|x| x.judgment_type.clone()).unwrap_or_default(),
                    case_type: m.map(|x| x.case_type.clone()).unwrap_or_default(),
                    holding_excerpt: holding.chars().take(160).collect(),
                },
            ));
        }
        hits.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.law_id.cmp(&a.2.law_id))
        });
        let total = hits.len();
        let items = hits
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 200))
            .map(|(_, _, item)| item)
            .collect();
        Ok(CaseListResponse { total, items })
    }

    fn case_section_title(jo: i32) -> &'static str {
        match jo / 100_000 {
            1 => "주문",
            2 => "판결요지",
            3 => "결정요지",
            4 => "재결요지",
            5 => "회답",
            6 => "별표",
            7 => "서식",
            8 => "부록",
            9 => "구조문",
            10 => "신조문",
            11 => "삼단비교",
            12 => "위임정보",
            13 => "관련법령",
            14 => "체계도",
            15 => "용어정의",
            16 => "용어연계",
            17 => "목록",
            18 => "판시사항",
            19 => "이유",
            20 => "전문",
            _ => "본문",
        }
    }

    /// 판례 상세(#922). 메타데이터·본문 절·인용 법령(그래프 간선)·발견·법령 정합성 감사를 모은다.
    pub fn case_detail(&self, raw_id: &str) -> Result<Option<CaseDetail>, String> {
        let lid = self.resolve_plane1_law_id(raw_id)?;
        let Some(idx) = self.graph.find_law_idx(&lid) else {
            return Ok(None);
        };
        let Some(node) = self.graph.law(idx as usize) else {
            return Ok(None);
        };
        let (kind, _) = classify_kind_and_level(node.kind, node.name, node.law_id);
        if kind != "prec" {
            return Ok(None);
        }
        let meta = self.case_meta()?;
        let m = meta.get(node.law_id);
        let case_no = m.map(|x| x.case_no.clone()).unwrap_or_else(|| {
            node.name.strip_prefix("판례 ").unwrap_or("").to_string()
        });

        // 본문 절: 조문 코드 상위 자리가 절 종류다(주문 1..=전문 20, klaw-xml kdocs::sec_name_of 동기화).
        fn sec_title(jo: i32) -> String {
            ServeState::case_section_title(jo).into()
        }
        let mut sections: Vec<CaseSection> = Vec::new();
        if let Some(articles) = self.plane1_articles(node.law_id)? {
            for a in articles {
                if a.text.trim().is_empty() {
                    continue;
                }
                let title = sec_title(a.jo);
                if let Some(last) = sections.last_mut().filter(|s: &&mut CaseSection| s.title == title) {
                    last.text.push('\n');
                    last.text.push_str(&a.text);
                } else {
                    sections.push(CaseSection { title, text: a.text });
                }
            }
        }

        let mut cited: BTreeMap<String, CaseCitedLaw> = BTreeMap::new();
        for (target, _meta) in self.graph.out_edges(idx) {
            if let Some(dst) = self.graph.law(target as usize) {
                if dst.law_id == node.law_id {
                    continue;
                }
                let (dk, dl) = classify_kind_and_level(dst.kind, dst.name, dst.law_id);
                cited.entry(dst.law_id.to_string()).or_insert_with(|| CaseCitedLaw {
                    law_id: dst.law_id.to_string(),
                    name: dst.name.to_string(),
                    kind: dk,
                    level: dl,
                });
            }
        }

        let findings: Vec<VerifyFinding> = self
            .findings
            .iter()
            .filter(|f| {
                f.law_id == node.law_id
                    || f.peer_law_id.as_deref() == Some(node.law_id)
            })
            .cloned()
            .collect();

        let holding = m.map(|x| x.holding.clone()).unwrap_or_default();
        let cited_statutes = m.map(|x| x.cited_statutes.clone()).unwrap_or_default();
        let judgment_type = m.map(|x| x.judgment_type.clone()).unwrap_or_default();

        let statutory_audit = self.build_case_statutory_audit(
            node.law_id,
            &holding,
            &cited_statutes,
            &judgment_type,
            &sections,
        )?;

        Ok(Some(CaseDetail {
            law_id: node.law_id.to_string(),
            case_no,
            case_name: m.map(|x| x.case_name.clone()).unwrap_or_default(),
            court: m.map(|x| x.court.clone()).unwrap_or_default(),
            decided_on: m.and_then(|x| normalize_date_str(&x.decided_on)),
            judgment_type,
            case_type: m.map(|x| x.case_type.clone()).unwrap_or_default(),
            holding,
            cited_statutes,
            cited_cases: m.map(|x| x.cited_cases.clone()).unwrap_or_default(),
            sections,
            cited_laws: cited.into_values().collect(),
            findings,
            statutory_audit,
        }))
    }

    fn build_case_statutory_audit(
        &self,
        case_law_id: &str,
        holding: &str,
        cited_statutes: &str,
        judgment_type: &str,
        sections: &[CaseSection],
    ) -> Result<CaseStatutoryAudit, String> {
        let derived = self.law_derived()?;
        let (this_outcome, this_outcome_label) =
            classify_case_outcome(holding, sections, judgment_type);

        // 인용 조문 추출(cited_statutes 우선, 이어서 holding + sections)
        let mut raw_cites = extract_statute_citations(cited_statutes);
        raw_cites.extend(extract_statute_citations(holding));
        for sec in sections {
            raw_cites.extend(extract_statute_citations(&sec.text));
        }

        // 중복 제거 및 전체 본문 텍스트 준비(단서·인접조문·시행령 언급 여부 검사)
        let mut full_case_text = String::with_capacity(holding.len() + cited_statutes.len() + 256);
        full_case_text.push_str(cited_statutes);
        full_case_text.push('\n');
        full_case_text.push_str(holding);
        for sec in sections {
            full_case_text.push('\n');
            full_case_text.push_str(&sec.text);
        }

        let mut dedup_cites: Vec<(String, u32, u16, String)> = Vec::new();
        let mut seen_cite: BTreeSet<(String, u32, u16)> = BTreeSet::new();
        for (lname, jo, jo_br, raw) in raw_cites {
            let norm = normalize_law_name(&lname);
            if norm.is_empty() || jo == 0 {
                continue;
            }
            if seen_cite.insert((norm, jo, jo_br)) {
                dedup_cites.push((lname, jo, jo_br, raw));
            }
        }
        dedup_cites.truncate(32);

        let mut statute_checks: Vec<StatuteCheckItem> = Vec::with_capacity(dedup_cites.len());
        let mut valid_count = 0usize;
        let mut defect_or_missing_count = 0usize;
        let mut omitted_hint_count = 0usize;
        let mut audit_keys: Vec<(String, u32, String)> = Vec::new();

        for (lname, jo, jo_br, raw_citation) in &dedup_cites {
            let article_label = if *jo_br > 0 {
                format!("제{}조의{}", jo, jo_br)
            } else {
                format!("제{}조", jo)
            };
            let norm_name = normalize_law_name(lname);
            let resolved_id = derived
                .name_to_law_id
                .get(&norm_name)
                .cloned()
                .or_else(|| self.abrv_to_law_id.get(lname.as_str()).cloned())
                .or_else(|| self.resolve_finding_law_id(lname).ok().flatten());

            let peer_key = resolved_id.clone().unwrap_or_else(|| norm_name.clone());
            audit_keys.push((peer_key, *jo, format!("{} {}", lname, article_label)));

            let Some(rid) = resolved_id else {
                defect_or_missing_count += 1;
                statute_checks.push(StatuteCheckItem {
                    raw_citation: raw_citation.clone(),
                    resolved_law_id: String::new(),
                    law_name: lname.clone(),
                    article_label,
                    status: "unmatched_law".into(),
                    status_reason: "스토어에서 해당 법령을 찾지 못했습니다(폐지·약칭·표기 불일치 가능).".into(),
                    article_excerpt: String::new(),
                    article_findings: Vec::new(),
                    omitted_related: Vec::new(),
                });
                continue;
            };

            let canonical_name = derived
                .law_id_to_name
                .get(&rid)
                .cloned()
                .unwrap_or_else(|| lname.clone());
            let canonical_norm = normalize_law_name(&canonical_name);

            let norms_arc = self.norms.get_law(&rid)?.unwrap_or_default();
            let mut art_lines: Vec<String> = Vec::new();
            for n in norms_arc.iter() {
                if n.jo == *jo && n.jo_br == *jo_br && !n.text.is_empty() && !art_lines.contains(&n.text) {
                    art_lines.push(n.text.clone());
                }
            }
            let full_art_text = art_lines.join("\n");
            let article_excerpt: String = full_art_text.chars().take(240).collect();

            let exists_in_graph = self
                .graph
                .find_law_idx(&rid)
                .map(|gidx| self.graph.law_arts(gidx).any(|a| a.jo == *jo && a.jo_br == *jo_br))
                .unwrap_or(false);

            // 해당 조문에 연결된 findings 수집
            let mut article_findings: Vec<VerifyFinding> = Vec::new();
            for f in &self.findings {
                let fa_match = f.law_id == rid
                    || normalize_law_name(&f.law_id) == canonical_norm;
                let fb_match = f
                    .peer_law_id
                    .as_deref()
                    .map(|p| p == rid || normalize_law_name(p) == canonical_norm)
                    .unwrap_or(false);
                if !fa_match && !fb_match {
                    continue;
                }
                let art_matches = |art_str: &str| -> bool {
                    if art_str.trim().is_empty() {
                        return false;
                    }
                    parse_art_jo(art_str) == Some((*jo, *jo_br))
                };
                if (fa_match && art_matches(&f.art_a)) || (fb_match && art_matches(&f.art_b)) {
                    let mut fc = f.clone();
                    if fc.law_name.is_none() {
                        fc.law_name = Some(canonical_name.clone());
                    }
                    article_findings.push(fc);
                }
            }

            let (status, status_reason) = if full_art_text.is_empty() && !exists_in_graph {
                defect_or_missing_count += 1;
                (
                    "missing_or_amended".to_string(),
                    format!("현행 {} 에서 {} 원문을 찾지 못했습니다(개정·삭제 가능).", canonical_name, article_label),
                )
            } else if !article_findings.is_empty() {
                defect_or_missing_count += 1;
                (
                    "defect_in_statute".to_string(),
                    format!("{} {} 에 검증 결함 {}건이 등록되어 있습니다.", canonical_name, article_label, article_findings.len()),
                )
            } else {
                valid_count += 1;
                (
                    "valid".to_string(),
                    format!("현행 {} {} 존재 및 등록 결함 없음.", canonical_name, article_label),
                )
            };

            // 누락 가능 연관 조문·단서·위임 법령 힌트 검사
            let mut omitted_related: Vec<OmittedRelatedHint> = Vec::new();
            if !full_art_text.is_empty() {
                if full_art_text.contains("다만")
                    && !full_case_text.contains("다만")
                    && !full_case_text.contains("단서")
                {
                    let excerpt = full_art_text
                        .find("다만")
                        .map(|pos| full_art_text[pos..].chars().take(140).collect())
                        .unwrap_or_default();
                    omitted_related.push(OmittedRelatedHint {
                        kind: "proviso".into(),
                        label: format!("{} {} 단서", canonical_name, article_label),
                        law_id: rid.clone(),
                        reason: "조문에 '다만' 예외 단서가 있으나 판시사항·본문에 단서 언급이 없습니다.".into(),
                        excerpt,
                    });
                }

                // 인접 가지조문(제N조의2 등)
                let next_br = if *jo_br == 0 { 2 } else { jo_br + 1 };
                let adj_label = format!("제{}조의{}", jo, next_br);
                if !seen_cite.contains(&(canonical_norm.clone(), *jo, next_br))
                    && !full_case_text.contains(&adj_label)
                {
                    let adj_text: String = norms_arc
                        .iter()
                        .filter(|n| n.jo == *jo && n.jo_br == next_br && !n.text.is_empty())
                        .map(|n| n.text.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !adj_text.is_empty() {
                        omitted_related.push(OmittedRelatedHint {
                            kind: "adjacent_article".into(),
                            label: format!("{} {}", canonical_name, adj_label),
                            law_id: rid.clone(),
                            reason: format!("인접 가지조문({})이 존재하나 판례에서 인용되지 않았습니다.", adj_label),
                            excerpt: adj_text.chars().take(140).collect(),
                        });
                    }
                }

                // 위임 하위법령(시행령·시행규칙)
                let sub_candidates: &[(&str, &str)] = &[
                    ("대통령령", "시행령"),
                    ("시행규칙", "시행규칙"),
                    ("부령", "시행규칙"),
                ];
                let mut added_sub: BTreeSet<&str> = BTreeSet::new();
                for (kw, suffix) in sub_candidates {
                    if full_art_text.contains(kw) && added_sub.insert(suffix) {
                        let sub_name = format!("{} {}", canonical_name, suffix);
                        let sub_norm = normalize_law_name(&sub_name);
                        if let Some(sub_id) = derived.name_to_law_id.get(&sub_norm) {
                            if !full_case_text.contains(&sub_name) {
                                omitted_related.push(OmittedRelatedHint {
                                    kind: "delegated_decree".into(),
                                    label: sub_name.clone(),
                                    law_id: sub_id.clone(),
                                    reason: format!("조문이 '{}'에 위임하고 있으나 하위 {} 인용이 확인되지 않았습니다.", kw, suffix),
                                    excerpt: String::new(),
                                });
                            }
                        }
                    }
                }
            }

            omitted_hint_count += omitted_related.len();
            statute_checks.push(StatuteCheckItem {
                raw_citation: raw_citation.clone(),
                resolved_law_id: rid,
                law_name: canonical_name,
                article_label,
                status,
                status_reason,
                article_excerpt,
                article_findings,
                omitted_related,
            });
        }

        // 타 판례 비교(동일 법령·조문 인용 판례)
        let idx = self.case_citation_index()?;
        let meta = self.case_meta()?;
        let mut peer_shared: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (key, jo, display_label) in &audit_keys {
            if let Some(cids) = idx.by_article.get(&(key.clone(), *jo)) {
                for cid in cids {
                    if cid == case_law_id {
                        continue;
                    }
                    let entry = peer_shared.entry(cid.clone()).or_default();
                    if !entry.contains(display_label) {
                        entry.push(display_label.clone());
                    }
                }
            }
        }

        let mut same_outcome_count = 0usize;
        let mut divergent_outcome_count = 0usize;
        let mut peer_items: Vec<PeerCaseComparisonItem> = Vec::with_capacity(peer_shared.len());
        for (pid, shared) in peer_shared {
            let (p_out, p_label) = idx
                .outcomes
                .get(&pid)
                .copied()
                .unwrap_or(("neutral", "기타/중립"));
            let is_divergent =
                this_outcome != "neutral" && p_out != "neutral" && this_outcome != p_out;
            if is_divergent {
                divergent_outcome_count += 1;
            } else if this_outcome != "neutral" && p_out == this_outcome {
                same_outcome_count += 1;
            }
            let pm = meta.get(&pid);
            peer_items.push(PeerCaseComparisonItem {
                law_id: pid.clone(),
                case_no: pm.map(|x| x.case_no.clone()).unwrap_or_default(),
                case_name: pm.map(|x| x.case_name.clone()).unwrap_or_default(),
                court: pm.map(|x| x.court.clone()).unwrap_or_default(),
                decided_on: pm.and_then(|x| normalize_date_str(&x.decided_on)),
                outcome: p_out.to_string(),
                outcome_label: p_label.to_string(),
                is_divergent,
                shared_citations: shared,
                holding_excerpt: pm
                    .map(|x| x.holding.chars().take(160).collect())
                    .unwrap_or_default(),
            });
        }
        peer_items.sort_by(|a, b| {
            b.is_divergent
                .cmp(&a.is_divergent)
                .then_with(|| b.shared_citations.len().cmp(&a.shared_citations.len()))
                .then_with(|| b.decided_on.cmp(&a.decided_on))
                .then_with(|| a.law_id.cmp(&b.law_id))
        });
        peer_items.truncate(8);

        let overall_verdict = if defect_or_missing_count > 0 || divergent_outcome_count > 0 {
            "defect_or_divergence".to_string()
        } else if omitted_hint_count > 0 {
            "needs_attention".to_string()
        } else {
            "all_valid".to_string()
        };

        Ok(CaseStatutoryAudit {
            overall_verdict,
            this_case_outcome: this_outcome.to_string(),
            this_case_outcome_label: this_outcome_label.to_string(),
            summary_counts: CaseAuditSummaryCounts {
                cited_articles: statute_checks.len(),
                valid_count,
                defect_or_missing_count,
                omitted_hint_count,
                divergent_peer_cases: divergent_outcome_count,
            },
            statute_checks,
            peer_comparisons: PeerComparisons {
                same_outcome_count,
                divergent_outcome_count,
                peers: peer_items,
            },
        })
    }

    /// 발견 상세 (#918): 충돌 쌍 양쪽의 조문 원문을 스토어에서 붙인다.
    /// 법령 식별자는 ID일 수도, 법령명일 수도 있다(충돌 레코드는 이름). 이름은
    /// 그래프 노드 이름 정확 일치로만 해석하고, 못 찾으면 빈 원문으로 명시한다.
    fn finding_detail(&self, finding: &VerifyFinding) -> Result<FindingDetail, String> {
        let mut sides: Vec<(&str, &str)> = vec![(&finding.law_id, &finding.art_a)];
        if let Some(peer) = finding.peer_law_id.as_deref() {
            if !peer.trim().is_empty() {
                sides.push((peer, &finding.art_b));
            }
        }
        let mut places = Vec::with_capacity(sides.len());
        for (law, art) in sides {
            let resolved = self.resolve_finding_law_id(law)?;
            let quote = match (&resolved, parse_art_place(art)) {
                (Some(lid), Some((jo, jo_br, para, item))) => {
                    // 항·호까지 적힌 표기는 규범 레코드를 그 단위로 좁히고,
                    // 좁힌 결과가 비면 조 전체 원문으로 넓힌다.
                    let node_law_id = self
                        .graph
                        .find_law_idx(lid)
                        .and_then(|idx| self.graph.law(idx as usize))
                        .map(|n| n.law_id.to_string())
                        .unwrap_or_else(|| lid.clone());
                    let norms = self.norms.get_law(&node_law_id)?.unwrap_or_default();
                    let pick = |narrow: bool| -> String {
                        let mut seen: Vec<String> = Vec::new();
                        for n in norms.iter() {
                            if n.jo != jo || n.jo_br != jo_br || n.text.is_empty() {
                                continue;
                            }
                            if narrow && para > 0 && n.para != para {
                                continue;
                            }
                            if narrow && item > 0 && n.item != item {
                                continue;
                            }
                            if !seen.contains(&n.text) {
                                seen.push(n.text.clone());
                            }
                        }
                        seen.join("\n")
                    };
                    let narrowed = pick(true);
                    if narrowed.is_empty() {
                        pick(false)
                    } else {
                        narrowed
                    }
                }
                _ => String::new(),
            };
            places.push(FindingPlace {
                law: law.to_string(),
                resolved_law_id: resolved.unwrap_or_default(),
                art: art.to_string(),
                quote,
            });
        }
        let mut finding_out = finding.clone();
        if finding_out.law_name.is_none() {
            if let Ok(derived) = self.law_derived() {
                if let Some(lid) = places.first().map(|p| p.resolved_law_id.as_str()).filter(|s| !s.is_empty()) {
                    finding_out.law_name = derived.law_id_to_name.get(lid).cloned();
                }
            }
        }
        Ok(FindingDetail {
            grade_label: grade_label(&finding.grade).to_string(),
            finding: finding_out,
            places,
        })
    }

    /// 발견 레코드의 법령 표기(ID·약칭·정규화 법령명)를 스토어 법령 ID로 해석한다.
    fn resolve_finding_law_id(&self, raw: &str) -> Result<Option<String>, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(None);
        }
        let resolved = self.resolve_plane1_law_id(raw)?;
        if self.graph.find_law_idx(&resolved).is_some() {
            return Ok(Some(resolved));
        }
        let derived = self.law_derived()?;
        let norm = normalize_law_name(raw);
        if !norm.is_empty() {
            if let Some(id) = derived.name_to_law_id.get(&norm) {
                return Ok(Some(id.clone()));
            }
        }
        for idx in 0..self.graph.laws_len() {
            if let Some(node) = self.graph.law(idx) {
                if node.name == raw || normalize_law_name(node.name) == norm {
                    return Ok(Some(node.law_id.to_string()));
                }
            }
        }
        Ok(None)
    }

    fn plane1_impact_closure_resolved(&self, resolved_law_id: &str, raw_id: &str) -> Vec<String> {
        plane1_impact_closure_in(&self.graph, resolved_law_id)
            .unwrap_or_else(|| vec![raw_id.to_string()])
    }

    fn plane1_shortest_path(
        &self,
        raw_target: &str,
        raw_from: &str,
        max_hops: usize,
    ) -> Result<Vec<ImpactHop>, String> {
        let target = self.resolve_plane1_law_id(raw_target)?;
        let from = self.resolve_plane1_law_id(raw_from)?;
        let (Some(target_idx), Some(from_idx)) = (
            self.graph.find_law_idx(&target),
            self.graph.find_law_idx(&from),
        ) else {
            return Ok(Vec::new());
        };
        Ok(bfs_shortest_reverse_path_graph(&self.graph, target_idx, from_idx, max_hops))
    }
}

/// 영향 폐포(역방향 도달 법령 집합)를 `law_id` 오름차순으로 돌려준다. 법령이 없으면 `None`.
///
/// 종전 구현(S3 이전)은 방문 표시를 `BTreeSet<u32>` 로 두고 마지막에 `law_id` 문자열을
/// 정렬했다. 200k 법령·3M 간선에서 역간선 도는 매 회마다 나무 탐색(캐시 미스)이 생기고
/// 문자열 정렬이 `O(n log n)` 비교를 했다(로드맵 S3 보고: `/impact` p50 ~350ms).
///
/// 여기서는
/// - 방문 표시를 비트셋(`Vec<u64>`)으로 바꾸고,
/// - 역간선은 백킹 분기를 밖으로 뺀 [`GraphStore::for_each_in_source`] 로 직접 순회하며,
/// - 법령 테이블이 `law_id` 오름차순이라는 레이아웃 불변식(모든 적재 경로가
///   `KlawGraph::build` 정렬·`validate_invariants`·`GraphLayout::parse` 로 강제한다)에
///   기대어 노드 인덱스 오름차순으로 id 를 모은다(정렬 제거).
///
/// 결과 집합·순서는 [`plane1_impact_closure_reference`] 와 같다(동치 시험).
fn plane1_impact_closure_in(graph: &GraphStore, start_law_id: &str) -> Option<Vec<String>> {
    let start = graph.find_law_idx(start_law_id)?;
    let laws_len = graph.laws_len();
    let mut seen = vec![0u64; laws_len / 64 + 1];
    let mut stack: Vec<u32> = Vec::with_capacity(64);
    seen[(start as usize) >> 6] |= 1u64 << (start & 63);
    stack.push(start);
    while let Some(v) = stack.pop() {
        graph.for_each_in_source(v, |src| {
            let i = src as usize;
            if i < laws_len {
                let w = i >> 6;
                let bit = 1u64 << (i & 63);
                if seen[w] & bit == 0 {
                    seen[w] |= bit;
                    stack.push(src);
                }
            }
        });
    }
    let mut ids: Vec<String> = Vec::with_capacity(
        seen.iter().map(|w| w.count_ones() as usize).sum::<usize>(),
    );
    for (wi, &word) in seen.iter().enumerate() {
        let mut bits = word;
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if let Some(id) = graph.law_id(wi * 64 + bit) {
                ids.push(id.to_string());
            }
        }
    }
    Some(ids)
}

/// 영향 폐포 참조 구현(최적화 전 형태). `BTreeSet<u32>` 방문 + `law_id` 문자열 정렬로
/// 느리지만 규칙이 그대로 남아 있어 동치 시험의 기준이 된다(로드맵 N1 의 참조 구현 유지).
#[cfg(test)]
fn plane1_impact_closure_reference(graph: &GraphStore, start_law_id: &str) -> Vec<String> {
    let Some(start) = graph.find_law_idx(start_law_id) else {
        return Vec::new();
    };
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    let mut q: VecDeque<u32> = VecDeque::new();
    let laws_len = graph.laws_len();
    visited.insert(start);
    q.push_back(start);
    while let Some(v) = q.pop_front() {
        for src_idx in graph.in_sources(v) {
            if (src_idx as usize) < laws_len && visited.insert(src_idx) {
                q.push_back(src_idx);
            }
        }
    }
    let mut ids: Vec<String> = visited
        .into_iter()
        .filter_map(|i| graph.law(i as usize).map(|n| n.law_id.to_string()))
        .collect();
    ids.sort();
    ids
}

/// 법령 id 별칭(베어 id·약칭)까지 풀어 그래프의 `law_id` 로 맞춘다.
fn resolve_plane1_law_id_in(
    graph: &GraphStore,
    bare_to_law_id: &BTreeMap<String, String>,
    abrv_to_law_id: &BTreeMap<String, String>,
    raw_id: &str,
) -> String {
    if graph.find_law_idx(raw_id).is_some() {
        return raw_id.to_string();
    }
    if let Some(mapped) = bare_to_law_id.get(raw_id) {
        return mapped.clone();
    }
    if let Some((_, bare)) = raw_id.split_once(':') {
        if let Some(mapped) = bare_to_law_id.get(bare) {
            return mapped.clone();
        }
    }
    if let Some(mapped) = abrv_to_law_id.get(raw_id) {
        return mapped.clone();
    }
    let folded = dot_fold(raw_id);
    if !folded.is_empty() {
        if let Some(mapped) = abrv_to_law_id.get(&folded) {
            return mapped.clone();
        }
    }
    raw_id.to_string()
}

/// 그래프 노드와 매니페스트 레코드로 법령 버전을 만든다(조회와 검색 색인 구축이 같은 함수를 쓴다).
fn law_version_from_node(
    manifest: &StoreManifest,
    node: LawRef<'_>,
    mrow: Option<&LawManifestRow>,
) -> LawVersion {
    let eff = normalize_date_str(node.effective)
        .or_else(|| mrow.and_then(|r| normalize_date_str(&r.effective)))
        .or_else(|| normalize_date_str(&manifest.snap_date))
        .unwrap_or_else(|| "2026-12-14".into());
    let prom = mrow.and_then(|r| normalize_date_str(&r.promulgated));
    let (kind, level) = classify_kind_and_level(node.kind, node.name, node.law_id);
    let mst = if !node.mst.is_empty() {
        node.mst.to_string()
    } else {
        mrow.map(|r| r.mst.clone())
            .unwrap_or_else(|| node.law_id.to_string())
    };
    LawVersion {
        mst,
        law_id: node.law_id.to_string(),
        kind,
        level,
        name: node.name.to_string(),
        promulgated: prom,
        valid: format!("[{eff},)"),
        effective: eff,
        defect_count: 0,
        grade_counts: BTreeMap::new(),
    }
}

/// 그래프 노드 + 매니페스트 레코드로 법령 버전을 만든다(별칭 해석 포함).
fn plane1_law_version_in(
    manifest: &StoreManifest,
    graph: &GraphStore,
    manifest_by_id: &BTreeMap<String, LawManifestRow>,
    bare_to_law_id: &BTreeMap<String, String>,
    abrv_to_law_id: &BTreeMap<String, String>,
    raw_id: &str,
) -> Option<LawVersion> {
    let lid = resolve_plane1_law_id_in(graph, bare_to_law_id, abrv_to_law_id, raw_id);
    let idx = graph.find_law_idx(&lid)? as usize;
    let node = graph.law(idx)?;
    Some(law_version_from_node(
        manifest,
        node,
        manifest_by_id.get(node.law_id),
    ))
}

/// 매니페스트의 모든 비대체 법령(정렬된 `law_id` 순)으로 사전 정규화 검색 색인을 만든다.
///
/// 매니페스트 키와 그래프 법령은 둘 다 `law_id` 오름차순이다. 두 정렬을 한 번에 훑어
/// 법령마다 하던 이분 탐색(`find_law_idx`, 법령당 ~16회 문자열 비교)을 없앤다(로드맵 S3).
/// 그래프에 그대로 없는 키만 별칭 해석을 거치는 느린 길을 탄다.
fn build_law_search_index_in(
    manifest: &StoreManifest,
    graph: &GraphStore,
    manifest_by_id: &BTreeMap<String, LawManifestRow>,
    bare_to_law_id: &BTreeMap<String, String>,
    abrv_to_law_id: &BTreeMap<String, String>,
) -> Vec<LawSearchEntry> {
    let mut index = Vec::with_capacity(manifest_by_id.len());
    let laws_len = graph.laws_len();
    let mut gi = 0usize;
    for (key, _) in manifest_by_id.iter() {
        while gi < laws_len {
            match graph.law_id(gi) {
                Some(gid) if gid < key.as_str() => gi += 1,
                _ => break,
            }
        }
        let version = if gi < laws_len && graph.law_id(gi) == Some(key.as_str()) {
            // 직접 맞은 키의 노드는 `node.law_id == key` 이므로 매니페스트 레코드는 그 키의 것이다.
            graph
                .law(gi)
                .map(|node| law_version_from_node(manifest, node, manifest_by_id.get(node.law_id)))
        } else {
            plane1_law_version_in(
                manifest,
                graph,
                manifest_by_id,
                bare_to_law_id,
                abrv_to_law_id,
                key,
            )
        };
        let Some(version) = version else {
            continue;
        };
        let name_lc = version.name.to_ascii_lowercase();
        let law_id_lc = version.law_id.to_ascii_lowercase();
        let level_lc = version.level.to_ascii_lowercase();
        let kind_lc = version.kind.to_ascii_lowercase();
        index.push(LawSearchEntry {
            version,
            name_lc,
            law_id_lc,
            level_lc,
            kind_lc,
        });
    }
    index
}

/// 판례 결론의 결정적 분류기(`positive` / `negative` / `neutral`).
pub fn classify_case_outcome(
    holding: &str,
    sections: &[CaseSection],
    judgment_type: &str,
) -> (&'static str, &'static str) {
    if judgment_type.contains("국패") || judgment_type.contains("납세자승") {
        return ("positive", "인용/파기/적극");
    }
    if judgment_type.contains("국승") {
        return ("negative", "기각/유죄/소극");
    }
    const POS: &[&str] = &["인용", "파기", "취소", "무죄", "위헌", "(적극)", "위법함", "부당함"];
    const NEG: &[&str] = &["기각", "상고기각", "합헌", "유죄", "각하", "(소극)", "적법함"];
    let check_text = |text: &str| -> Option<(&'static str, &'static str)> {
        if POS.iter().any(|k| text.contains(k)) {
            return Some(("positive", "인용/파기/적극"));
        }
        if NEG.iter().any(|k| text.contains(k)) {
            return Some(("negative", "기각/유죄/소극"));
        }
        None
    };
    for sec in sections {
        if sec.title == "주문" {
            if let Some(res) = check_text(&sec.text) {
                return res;
            }
        }
    }
    if let Some(res) = check_text(holding) {
        return res;
    }
    for sec in sections {
        if let Some(res) = check_text(&sec.text) {
            return res;
        }
    }
    if let Some(res) = check_text(judgment_type) {
        return res;
    }
    ("neutral", "기타/중립")
}

/// 텍스트(`cited_statutes`, `holding`, `sections`)에서 `(법령명, 조, 조의가지, 원문표기)` 목록을 추출한다.
pub fn extract_statute_citations(text: &str) -> Vec<(String, u32, u16, String)> {
    let mut out = Vec::new();
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i].1 == '제' && i + 1 < n && chars[i + 1].1.is_ascii_digit() {
            let jo_start_byte = chars[i].0;
            let mut j = i + 1;
            while j < n && chars[j].1.is_ascii_digit() {
                j += 1;
            }
            if j < n && chars[j].1 == '조' {
                let jo_digits = &text[chars[i + 1].0..chars[j].0];
                if let Ok(jo) = jo_digits.parse::<u32>() {
                    if jo > 0 && jo < 10_000 {
                        let mut end_idx = j + 1;
                        let mut jo_br = 0u16;
                        if end_idx < n && chars[end_idx].1 == '의' {
                            let mut k = end_idx + 1;
                            while k < n && chars[k].1.is_ascii_digit() {
                                k += 1;
                            }
                            if k > end_idx + 1 {
                                let br_str = &text[chars[end_idx + 1].0..if k < n { chars[k].0 } else { text.len() }];
                                jo_br = br_str.parse::<u16>().unwrap_or(0);
                                end_idx = k;
                            }
                        }
                        let art_end_byte = if end_idx < n { chars[end_idx].0 } else { text.len() };
                        // 앞쪽에서 법령명 추출(구분자 `,`, `/`, `;`, `\n`, `(`, `[`, `·` 까지 역탐색)
                        let prefix = text[..jo_start_byte].trim_end();
                        let law_raw = if let Some(stripped) = prefix.strip_suffix('」') {
                            stripped
                                .rsplit_once('「')
                                .map(|(_, inside)| inside.trim())
                                .unwrap_or("")
                        } else {
                            let sep_pos = prefix
                                .rfind(|c: char| matches!(c, ',' | '/' | ';' | '\n' | '\r' | '(' | '[' | ':' | '.'))
                                .map(|p| p + 1)
                                .unwrap_or(0);
                            let seg = prefix[sep_pos..].trim();
                            // 앞쪽 조사/단어 정리: 가장 마지막 법령명 후보(최대 32자)
                            if seg.chars().count() > 32 {
                                seg.rsplit_once(' ').map(|(_, tail)| tail.trim()).unwrap_or(seg)
                            } else {
                                seg
                            }
                        };
                        let law_clean = law_raw
                            .trim_matches(|c: char| matches!(c, '「' | '」' | '『' | '』' | '"' | '\'' | ' '))
                            .trim();
                        if !law_clean.is_empty() && law_clean.chars().count() >= 2 {
                            let raw_citation = format!("{} {}", law_clean, &text[jo_start_byte..art_end_byte]);
                            out.push((law_clean.to_string(), jo, jo_br, raw_citation));
                        }
                        i = end_idx;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// 법령 파생 상태(매니페스트 맵 + 검색 색인 + 법령명 맵 + 결함 집계)를 만든다(로드맵 S3: 기동 경로에서 빠졌다).
fn build_law_derived(
    store_dir: &Path,
    manifest: &StoreManifest,
    graph: &GraphStore,
    abrv_to_law_id: &BTreeMap<String, String>,
    findings: &[VerifyFinding],
) -> Result<LawDerived, String> {
    let manifest_path = store_dir.join(&manifest.laws_manifest_file);
    // `load_jsonl_vec` 는 없는 파일을 빈 벡터로 돌려준다. 지연 적재에서는 기동 뒤 파일이
    // 사라질 수 있으므로(또는 다른 디렉터리를 가리키게 될 수 있으므로) 여기서 누락을 오류로 낸다.
    if !manifest_path.is_file() {
        return Err(format!("법령 매니페스트 파일이 없습니다: {}", manifest_path.display()));
    }
    let rows: Vec<LawManifestRow> = load_jsonl_vec(&manifest_path)?;
    let mut manifest_by_id = BTreeMap::new();
    let mut bare_to_law_id = BTreeMap::new();
    for r in rows {
        if !r.superseded {
            bare_to_law_id
                .entry(r.bare_id.clone())
                .or_insert_with(|| r.law_id.clone());
            manifest_by_id.insert(r.law_id.clone(), r);
        }
    }
    let mut law_search_index = build_law_search_index_in(
        manifest,
        graph,
        &manifest_by_id,
        &bare_to_law_id,
        abrv_to_law_id,
    );

    let mut name_to_law_id: BTreeMap<String, String> = BTreeMap::new();
    let mut law_id_to_name: BTreeMap<String, String> = BTreeMap::new();
    for entry in &law_search_index {
        let lid = &entry.version.law_id;
        let name = &entry.version.name;
        law_id_to_name.entry(lid.clone()).or_insert_with(|| name.clone());
        let norm = normalize_law_name(name);
        if !norm.is_empty() {
            name_to_law_id.entry(norm).or_insert_with(|| lid.clone());
        }
    }
    for gi in 0..graph.laws_len() {
        if let Some(node) = graph.law(gi) {
            law_id_to_name
                .entry(node.law_id.to_string())
                .or_insert_with(|| node.name.to_string());
            let norm = normalize_law_name(node.name);
            if !norm.is_empty() {
                name_to_law_id
                    .entry(norm)
                    .or_insert_with(|| node.law_id.to_string());
            }
        }
    }

    let resolve_for_defect = |raw: &str| -> Option<String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let direct = resolve_plane1_law_id_in(graph, &bare_to_law_id, abrv_to_law_id, raw);
        if graph.find_law_idx(&direct).is_some() {
            return Some(direct);
        }
        let norm = normalize_law_name(raw);
        name_to_law_id.get(&norm).cloned()
    };

    let mut law_defect_counts: BTreeMap<String, (usize, BTreeMap<String, usize>)> = BTreeMap::new();
    for f in findings {
        let mut targets: Vec<String> = Vec::with_capacity(2);
        if let Some(a) = resolve_for_defect(&f.law_id) {
            targets.push(a);
        }
        if let Some(peer) = f.peer_law_id.as_deref() {
            if let Some(b) = resolve_for_defect(peer) {
                if !targets.contains(&b) {
                    targets.push(b);
                }
            }
        }
        for tid in targets {
            let entry = law_defect_counts
                .entry(tid)
                .or_insert_with(|| (0, BTreeMap::new()));
            entry.0 += 1;
            *entry.1.entry(f.grade.clone()).or_insert(0) += 1;
        }
    }

    for entry in &mut law_search_index {
        if let Some((cnt, grades)) = law_defect_counts.get(&entry.version.law_id) {
            entry.version.defect_count = *cnt;
            entry.version.grade_counts = grades.clone();
        }
    }

    let law_trigrams = LawSearchTrigramIndex::build(&law_search_index);
    let law_kinds = LawKindIndex::build(&law_search_index);
    Ok(LawDerived {
        manifest_by_id,
        bare_to_law_id,
        name_to_law_id,
        law_id_to_name,
        law_defect_counts,
        law_search_index,
        law_trigrams,
        law_kinds,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub etag: Option<String>,
}

impl HttpResponse {
    fn json<T: Serialize>(status: u16, payload: &T) -> Self {
        let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body,
            etag: None,
        }
    }

    fn err(status: u16, code: &str, msg: impl Into<String>) -> Self {
        Self::json(
            status,
            &json!({
                "error": code,
                "message": msg.into()
            }),
        )
    }

    pub fn reason_phrase(&self) -> &'static str {
        match self.status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            304 => "Not Modified",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            414 => "URI Too Long",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "OK",
        }
    }
}

fn fnv1a_64(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for part in parts {
        for &b in part.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn compute_v1_etag(
    manifest_version: u64,
    norm_path: &str,
    query: &BTreeMap<String, String>,
    body: &[u8],
) -> String {
    let mut canonical_query = String::new();
    for (idx, (k, v)) in query.iter().enumerate() {
        if idx > 0 {
            canonical_query.push('&');
        }
        canonical_query.push_str(k);
        canonical_query.push('=');
        canonical_query.push_str(v);
    }
    let mut bh: u64 = 0xcbf29ce484222325;
    for &b in body {
        bh ^= b as u64;
        bh = bh.wrapping_mul(0x100000001b3);
    }
    let body_hex = format!("{bh:016x}");
    let ver_str = manifest_version.to_string();
    let hash = fnv1a_64(&[&ver_str, norm_path, &canonical_query, &body_hex]);
    format!("\"v{manifest_version}-{hash:016x}\"")
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    for candidate in if_none_match.split(',') {
        let c = candidate.trim();
        if c == "*" {
            return true;
        }
        let c_norm = c.strip_prefix("W/").unwrap_or(c);
        if c_norm == target {
            return true;
        }
    }
    false
}

/// HTTP 요청 하나를 결정적으로 처리한다 (`GET`/`HEAD` 및 포털 `POST`/`OPTIONS` 허용).
pub fn handle_request(state: &ServeState, method: &str, raw_target: &str) -> HttpResponse {
    handle_request_with_body_and_headers(state, method, raw_target, &[], None)
}

pub fn handle_request_with_body(
    state: &ServeState,
    method: &str,
    raw_target: &str,
    body: &[u8],
) -> HttpResponse {
    handle_request_with_body_and_headers(state, method, raw_target, body, None)
}

/// `If-None-Match` 등 요청 헤더를 포함해 읽기 전용 HTTP 요청을 처리하고 메트릭을 기록한다.
pub fn handle_request_with_headers(
    state: &ServeState,
    method: &str,
    raw_target: &str,
    if_none_match: Option<&str>,
) -> HttpResponse {
    handle_request_with_body_and_headers(state, method, raw_target, &[], if_none_match)
}

pub fn handle_request_with_body_and_headers(
    state: &ServeState,
    method: &str,
    raw_target: &str,
    body: &[u8],
    if_none_match: Option<&str>,
) -> HttpResponse {
    let started = Instant::now();
    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let path = raw_path.trim_end_matches('/');
    let norm_path = if path.is_empty() { "/" } else { path };
    let slot = EndpointSlot::from_norm_path(norm_path);

    let mut resp = handle_request_inner(state, method, norm_path, raw_query, body);

    let is_mutable_portal_path = norm_path == "/v1/workers"
        || norm_path.starts_with("/v1/workers/")
        || norm_path == "/v1/reviews"
        || norm_path == "/v1/pipeline/status"
        || norm_path == "/v1/metrics/summary";

    if resp.status == 200
        && (method == "GET" || method == "HEAD")
        && !is_mutable_portal_path
        && (norm_path.starts_with("/v1/") || norm_path == "/openapi.yaml")
    {
        if let Ok(query) = parse_query_map(raw_query) {
            let etag = compute_v1_etag(state.manifest.version, norm_path, &query, &resp.body);
            if if_none_match.is_some_and(|hdr| etag_matches(hdr, &etag)) {
                resp = HttpResponse {
                    status: 304,
                    content_type: resp.content_type,
                    body: Vec::new(),
                    etag: Some(etag),
                };
            } else {
                resp.etag = Some(etag);
            }
        }
    }

    let elapsed_us = started.elapsed().as_micros() as u64;
    state.metrics.record(slot, resp.status, elapsed_us);
    resp
}

fn handle_request_inner(
    state: &ServeState,
    method: &str,
    norm_path: &str,
    raw_query: Option<&str>,
    body: &[u8],
) -> HttpResponse {
    // 빌드 모드 (#23): 스토어 의존 질의는 파생 상태를 만들지 않고 명시 거부한다.
    // 빈 결과로 숨기지 않는다(INV-03). OPTIONS 도 예외가 아니다 — 스토어 경로는
    // 메서드와 무관하게 503 이라는 계약을 그대로 지킨다. 워커·상태 경로는 아래로 흐른다.
    if state.store_deferred && is_store_dependent_path(norm_path) {
        return HttpResponse::err(
            503,
            "store_deferred",
            "빌드 모드(--defer-store)에서는 스토어 질의를 서빙하지 않습니다",
        );
    }

    if method == "OPTIONS" {
        return HttpResponse {
            status: 204,
            content_type: "text/plain; charset=utf-8",
            body: Vec::new(),
            etag: None,
        };
    }

    if method == "POST" {
        if norm_path == "/v1/workers/jobs" {
            let payload: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::err(400, "invalid_json", format!("잘못된 JSON: {e}")),
            };
            let batch_kind = payload
                .get("batch_kind")
                .or_else(|| payload.get("kind"))
                .and_then(|v| v.as_str())
                .unwrap_or("gpu_earley_batch");
            let shard_id = payload.get("shard_id").and_then(|v| v.as_str()).unwrap_or("law_p01");
            let req_gpu = payload
                .get("req_gpu")
                .and_then(|v| v.as_bool())
                .unwrap_or(batch_kind != "shard_verify");
            let req_vram_mb = if req_gpu {
                payload
                    .get("req_vram_mb")
                    .or_else(|| payload.get("vram_mb"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1536)
            } else {
                0
            };
            let payload_b64 = payload
                .get("payload_b64")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let mut jobs = state.portal_jobs.write().unwrap();
            let next_num = jobs
                .iter()
                .filter_map(|j| {
                    j.get("job_id")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.strip_prefix("job-"))
                        .and_then(|n| n.parse::<usize>().ok())
                })
                .max()
                .unwrap_or(0)
                .max(jobs.len())
                + 1;
            let job_id = format!("job-{:04}", next_num);
            let now = chrono_like_now();
            let job = json!({
                "job_id": job_id,
                "shard_id": shard_id,
                "batch_kind": batch_kind,
                "kind": batch_kind,
                "req_gpu": req_gpu,
                "req_vram_mb": req_vram_mb,
                "state": "queued",
                "status": "queued",
                "worker": null,
                "attempts": 0,
                "audit_sampled": false,
                "updated_at": now,
                "created_at": now,
                "payload_b64": payload_b64
            });
            jobs.push_front(job.clone());
            prune_finished_jobs(&mut jobs, PORTAL_JOBS_RETAIN);
            drop(jobs);
            state.notify_workers_changed();
            return HttpResponse::json(201, &job);
        }
        if norm_path == "/v1/workers/jobs/claim" {
            let payload: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::err(400, "invalid_json", format!("잘못된 JSON: {e}")),
            };
            let worker_id = payload
                .get("worker_id")
                .or_else(|| payload.get("worker"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let Some(worker_id) = worker_id else {
                return HttpResponse::err(400, "invalid_worker_id", "worker_id가 필요합니다");
            };
            let allowed_kinds: Option<Vec<String>> = payload
                .get("allowed_job_kinds")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                });
            let vram_free_mb = payload
                .get("vram_free_mb")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);

            let mut jobs = state.portal_jobs.write().unwrap();
            let now = chrono_like_now();
            let mut claimed: Option<serde_json::Value> = None;
            for j in jobs.iter_mut().rev() {
                let status = j
                    .get("status")
                    .or_else(|| j.get("state"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if status != "queued" {
                    continue;
                }
                let kind = j
                    .get("kind")
                    .or_else(|| j.get("batch_kind"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if let Some(ref kinds) = allowed_kinds {
                    if !kinds.iter().any(|k| k == kind) {
                        continue;
                    }
                }
                let req_gpu = j.get("req_gpu").and_then(|v| v.as_bool()).unwrap_or(false);
                if req_gpu {
                    let req_vram = j.get("req_vram_mb").and_then(|v| v.as_u64()).unwrap_or(0);
                    if vram_free_mb < req_vram {
                        continue;
                    }
                }
                if let Some(obj) = j.as_object_mut() {
                    let attempts = obj.get("attempts").and_then(|v| v.as_u64()).unwrap_or(0) + 1;
                    obj.insert("state".into(), json!("running"));
                    obj.insert("status".into(), json!("running"));
                    obj.insert("worker".into(), json!(worker_id));
                    obj.insert("attempts".into(), json!(attempts));
                    obj.insert("updated_at".into(), json!(now));
                }
                claimed = Some(j.clone());
                break;
            }
            drop(jobs);

            if let Some(job) = claimed {
                state
                    .metrics
                    .jobs_claimed_total
                    .fetch_add(1, Ordering::Relaxed);
                let mut workers = state.portal_workers.write().unwrap();
                if let Some(node) = workers.get_mut(&worker_id) {
                    node.active_leases = node.active_leases.saturating_add(1);
                    state
                        .metrics
                        .worker_leases_acquired_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                drop(workers);
                state.notify_workers_changed();
                return HttpResponse::json(200, &json!({ "ok": true, "job": job }));
            }
            return HttpResponse::json(200, &json!({ "ok": true, "job": null }));
        }
        if let Some(rest) = norm_path.strip_prefix("/v1/workers/jobs/") {
            if let Some(job_id) = rest.strip_suffix("/cancel") {
                let mut jobs = state.portal_jobs.write().unwrap();
                let now = chrono_like_now();
                let mut found = false;
                let mut prev_status = String::new();
                let mut lease_owner: Option<String> = None;
                for j in jobs.iter_mut() {
                    if j.get("job_id").and_then(|v| v.as_str()) != Some(job_id) {
                        continue;
                    }
                    found = true;
                    if let Some(obj) = j.as_object_mut() {
                        prev_status = obj
                            .get("status")
                            .or_else(|| obj.get("state"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        lease_owner = obj
                            .get("worker")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        // 끝난 작업은 바꾸지 않는다. 완료 결과를 취소로 덮으면 결과가 사라진다 (#939).
                        if !matches!(prev_status.as_str(), "completed" | "failed" | "cancelled") {
                            obj.insert("state".into(), json!("cancelled"));
                            obj.insert("status".into(), json!("cancelled"));
                            obj.insert("updated_at".into(), json!(now));
                        }
                    }
                    break;
                }
                drop(jobs);
                if !found {
                    return HttpResponse::err(404, "not_found", format!("작업을 찾을 수 없음: {job_id}"));
                }
                match prev_status.as_str() {
                    "cancelled" => {
                        return HttpResponse::json(
                            200,
                            &json!({ "ok": true, "job_id": job_id, "idempotent": true }),
                        );
                    }
                    "completed" | "failed" => {
                        return HttpResponse::err(
                            409,
                            "already_finished",
                            format!("이미 끝난 작업은 취소할 수 없음: {job_id} ({prev_status})"),
                        );
                    }
                    _ => {}
                }
                // 실행 중이던 작업이면 소유 워커의 lease 를 여기서 반납한다. 뒤에 오는 결과
                // 보고는 멱등 처리되어 반납하지 않으므로, 여기서 하지 않으면 영영 남는다 (#939).
                if matches!(prev_status.as_str(), "running" | "leased") {
                    if let Some(wid) = lease_owner {
                        let mut workers = state.portal_workers.write().unwrap();
                        let released = match workers.get_mut(&wid) {
                            Some(node) if node.active_leases > 0 => {
                                node.active_leases -= 1;
                                true
                            }
                            _ => false,
                        };
                        drop(workers);
                        if released {
                            state
                                .metrics
                                .worker_leases_released_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                state.notify_workers_changed();
                return HttpResponse::json(200, &json!({ "ok": true, "job_id": job_id }));
            }
            if let Some(job_id) = rest.strip_suffix("/result") {
                let payload: serde_json::Value = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err(400, "invalid_json", format!("잘못된 JSON: {e}")),
                };
                let status_str = payload
                    .get("status")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("completed");
                if status_str != "completed" && status_str != "failed" {
                    return HttpResponse::err(
                        400,
                        "invalid_status",
                        "status는 completed 또는 failed여야 합니다",
                    );
                }
                let req_worker_id = payload
                    .get("worker_id")
                    .or_else(|| payload.get("worker"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let summary = payload
                    .get("summary")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let duration_ms = payload.get("duration_ms").and_then(|v| v.as_u64());
                let result_b64 = payload
                    .get("result_b64")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let backend = payload
                    .get("backend")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                let mut jobs = state.portal_jobs.write().unwrap();
                let now = chrono_like_now();
                let mut updated_job: Option<serde_json::Value> = None;
                let mut prev_status = String::new();
                let mut lease_owner: Option<String> = None;
                let mut duplicate = false;
                let mut foreign = false;
                for j in jobs.iter_mut() {
                    if j.get("job_id").and_then(|v| v.as_str()) == Some(job_id) {
                        if let Some(obj) = j.as_object_mut() {
                            prev_status = obj
                                .get("status")
                                .or_else(|| obj.get("state"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            lease_owner = obj
                                .get("worker")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            // 이미 끝난 작업(멱등 재보고)은 상태·메타데이터를 건드리지 않는다.
                            duplicate = matches!(
                                prev_status.as_str(),
                                "completed" | "failed" | "cancelled"
                            );
                            // lease 를 쥔 워커가 아닌 다른 워커의 보고는 작업을 바꾸지 않는다.
                            // 받아들이면 소유자의 lease 가 반납되지 않고, 소유자의 진짜 결과가
                            // 멱등 응답으로 버려진다 (#939).
                            // worker_id 를 생략한 보고도 소유자 불일치다. 생략을 허용하면
                            // 필드 하나 빼는 것만으로 비소유자 검사를 우회한다.
                            foreign = !duplicate
                                && matches!(prev_status.as_str(), "running" | "leased")
                                && lease_owner.is_some()
                                && req_worker_id.as_deref() != lease_owner.as_deref();
                            if !duplicate && !foreign {
                                obj.insert("state".into(), json!(status_str));
                                obj.insert("status".into(), json!(status_str));
                                obj.insert("updated_at".into(), json!(now));
                                let reporter = req_worker_id
                                    .clone()
                                    .or_else(|| lease_owner.clone());
                                if let Some(ref wid) = reporter {
                                    obj.insert("worker".into(), json!(wid));
                                }
                                if let Some(ref s) = summary {
                                    obj.insert("summary".into(), json!(s));
                                }
                                if let Some(d) = duration_ms {
                                    obj.insert("duration_ms".into(), json!(d));
                                }
                                if let Some(ref r) = result_b64 {
                                    obj.insert("result_b64".into(), json!(r));
                                }
                                if let Some(ref b) = backend {
                                    obj.insert("backend".into(), json!(b));
                                }
                            }
                        }
                        updated_job = Some(j.clone());
                        break;
                    }
                }
                drop(jobs);

                let Some(mut job) = updated_job else {
                    return HttpResponse::err(404, "not_found", format!("작업을 찾을 수 없음: {job_id}"));
                };
                // 워커의 응답 수신 상한을 넘지 않도록 결과 응답에는 본문을 되돌려주지 않는다.
                strip_job_blobs(&mut job);

                if foreign {
                    state
                        .metrics
                        .jobs_result_owner_mismatch_total
                        .fetch_add(1, Ordering::Relaxed);
                    return HttpResponse::err(
                        409,
                        "lease_owner_mismatch",
                        format!("작업 {job_id} 의 lease 소유 워커가 아님"),
                    );
                }

                if duplicate {
                    state
                        .metrics
                        .jobs_result_duplicate_total
                        .fetch_add(1, Ordering::Relaxed);
                    return HttpResponse::json(
                        200,
                        &json!({ "ok": true, "idempotent": true, "job": job }),
                    );
                }

                // lease 회계: 이전 상태가 running/leased 이고 보고 워커가 lease 소유자와
                // 같을 때만 반납한다. 아니면 완료·lease 카운터를 부풀리지 않고 따로 센다.
                let was_leased = matches!(prev_status.as_str(), "running" | "leased");
                let owner_matches = match (&lease_owner, &req_worker_id) {
                    (Some(l), Some(r)) => l == r,
                    _ => false,
                };
                if !was_leased {
                    state
                        .metrics
                        .jobs_result_unleased_total
                        .fetch_add(1, Ordering::Relaxed);
                } else if !owner_matches {
                    state
                        .metrics
                        .jobs_result_owner_mismatch_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                if status_str == "completed" {
                    state
                        .metrics
                        .jobs_completed_total
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    state
                        .metrics
                        .jobs_failed_total
                        .fetch_add(1, Ordering::Relaxed);
                }

                let mut lease_released = false;
                if was_leased && owner_matches {
                    let wid = lease_owner.clone().or_else(|| req_worker_id.clone());
                    if let Some(wid) = wid {
                        let mut workers = state.portal_workers.write().unwrap();
                        if let Some(node) = workers.get_mut(&wid) {
                            if node.active_leases > 0 {
                                node.active_leases -= 1;
                                lease_released = true;
                            }
                            if status_str == "completed" {
                                node.completed_jobs = node.completed_jobs.saturating_add(1);
                            } else {
                                node.failed_jobs = node.failed_jobs.saturating_add(1);
                            }
                        }
                        drop(workers);
                    }
                }
                if lease_released {
                    state
                        .metrics
                        .worker_leases_released_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                state.notify_workers_changed();
                return HttpResponse::json(200, &json!({ "ok": true, "job": job }));
            }
        }
        if norm_path == "/v1/workers/heartbeat" {
            let payload: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::err(400, "invalid_json", format!("잘못된 JSON: {e}")),
            };
            let worker_id = payload
                .get("worker_id")
                .or_else(|| payload.get("worker"))
                .or_else(|| payload.get("alias"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let Some(worker_id) = worker_id else {
                return HttpResponse::err(400, "invalid_worker_id", "worker_id 또는 alias가 필요합니다");
            };
            let gpu_busy = payload.get("gpu_busy").and_then(|v| v.as_bool()).unwrap_or(false);
            let vram_free_mb = payload.get("vram_free_mb").and_then(|v| v.as_u64()).unwrap_or(0);
            let explicit_gpu_name = payload
                .get("gpu_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let explicit_gpu_backend = payload
                .get("gpu_backend")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
            let (gpu, gpu_name) = match payload.get("gpu") {
                Some(serde_json::Value::Bool(b)) => (*b, explicit_gpu_name),
                Some(serde_json::Value::String(s)) => {
                    let trimmed = s.trim();
                    let lower = trimmed.to_ascii_lowercase();
                    let has_gpu = !trimmed.is_empty() && lower != "false" && lower != "none" && lower != "0";
                    let gname = explicit_gpu_name.or_else(|| if has_gpu { Some(trimmed.to_string()) } else { None });
                    (has_gpu, gname)
                }
                _ => (gpu_busy || vram_free_mb > 0 || explicit_gpu_name.is_some(), explicit_gpu_name),
            };
            let gpu_backend = explicit_gpu_backend.or_else(|| if !gpu { Some("cpu".to_string()) } else { None });
            let cpu_pct = payload
                .get("cpu_pct")
                .or_else(|| payload.get("cpu"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let free_disk_gb = payload.get("free_disk_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let active_leases = payload
                .get("active_leases")
                .or_else(|| payload.get("leases"))
                .and_then(|v| v.as_u64());
            let completed_jobs = payload.get("completed_jobs").and_then(|v| v.as_u64());
            let failed_jobs = payload.get("failed_jobs").and_then(|v| v.as_u64());
            let audit_pass_rate = payload.get("audit_pass_rate").and_then(|v| v.as_f64()).unwrap_or(100.0);
            let online = payload.get("online").and_then(|v| v.as_bool()).unwrap_or(true);
            let now_secs = now_unix_secs_f64();

            {
                let mut metrics = state.portal_worker_metrics.lock().unwrap();
                if let Some(bps) = payload.get("audit_sample_bps").and_then(|v| v.as_u64()) {
                    metrics.audit_sample_bps = bps;
                }
                if let Some(fails) = payload.get("determinism_failures").and_then(|v| v.as_u64()) {
                    metrics.determinism_failures = fails;
                }
            }

            // 필드를 생략한 heartbeat 가 서버가 쌓은 lease·실행 카운터를 0 으로 되돌리지 않게
            // 이전 노드 값을 이어받는다 (#528 Phase 5E).
            let (active_leases, completed_jobs, failed_jobs) = {
                let workers = state.portal_workers.read().unwrap_or_else(|e| e.into_inner());
                let existing = workers.get(&worker_id);
                (
                    active_leases
                        .or_else(|| existing.map(|n| n.active_leases))
                        .unwrap_or(0),
                    completed_jobs
                        .or_else(|| existing.map(|n| n.completed_jobs))
                        .unwrap_or(0),
                    failed_jobs
                        .or_else(|| existing.map(|n| n.failed_jobs))
                        .unwrap_or(0),
                )
            };

            let node = PortalWorkerNode {
                worker_id: worker_id.clone(),
                worker: worker_id.clone(),
                online,
                last_heartbeat_age_sec: 0,
                cpu_pct,
                free_disk_gb,
                gpu,
                gpu_name,
                gpu_backend,
                gpu_busy,
                vram_free_mb,
                active_leases,
                completed_jobs,
                failed_jobs,
                audit_pass_rate,
                last_seen: now_secs,
                last_seen_secs: now_secs,
            };
            state
                .portal_workers
                .write()
                .unwrap()
                .insert(worker_id, node.clone());
            state.notify_workers_changed();
            let metrics = state.portal_worker_metrics.lock().unwrap().clone();
            return HttpResponse::json(
                200,
                &json!({
                    "ok": true,
                    "node": node,
                    "audit_sample_bps": metrics.audit_sample_bps,
                    "determinism_failures": metrics.determinism_failures,
                    "min_idle_vram_mb": metrics.min_idle_vram_mb,
                    "heartbeat_interval_sec": metrics.heartbeat_interval_sec,
                }),
            );
        }
        if norm_path == "/v1/workers/config" {
            let payload: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::err(400, "invalid_json", format!("잘못된 JSON: {e}")),
            };
            let mut metrics = state.portal_worker_metrics.lock().unwrap();
            if let Some(vram) = payload.get("min_idle_vram_mb").and_then(|v| v.as_u64()) {
                metrics.min_idle_vram_mb = vram;
            }
            if let Some(interval) = payload.get("heartbeat_interval_sec").and_then(|v| v.as_u64()) {
                metrics.heartbeat_interval_sec = interval.max(1);
            }
            if let Some(bps) = payload.get("audit_sample_bps").and_then(|v| v.as_u64()) {
                metrics.audit_sample_bps = bps.min(10_000);
            }
            let min_vram = metrics.min_idle_vram_mb;
            let hb_sec = metrics.heartbeat_interval_sec;
            let audit_bps = metrics.audit_sample_bps;
            drop(metrics);
            state.notify_workers_changed();
            return HttpResponse::json(
                200,
                &json!({
                    "ok": true,
                    "min_idle_vram_mb": min_vram,
                    "heartbeat_interval_sec": hb_sec,
                    "audit_sample_bps": audit_bps,
                }),
            );
        }
        if norm_path == "/v1/reviews" {
            let payload: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::err(400, "invalid_json", format!("잘못된 JSON: {e}")),
            };
            let mut reviews = state.portal_reviews.write().unwrap();
            let next_num = reviews
                .iter()
                .filter_map(|r| {
                    r.get("id")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.strip_prefix("rev-"))
                        .and_then(|n| n.parse::<usize>().ok())
                })
                .max()
                .unwrap_or(0)
                .max(reviews.len())
                + 1;
            let id = format!("rev-{:04}", next_num);
            let verdict = payload
                .get("verdict")
                .or_else(|| payload.get("status"))
                .and_then(|v| v.as_str())
                .unwrap_or("needs_discussion");
            let finding_id = payload.get("finding_id").and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            });
            let review = json!({
                "id": id,
                "law_id": payload.get("law_id").and_then(|v| v.as_str()).unwrap_or(""),
                "art": payload.get("art").and_then(|v| v.as_i64()),
                "finding_id": finding_id,
                "verdict": verdict,
                "status": verdict,
                "note": payload.get("note").and_then(|v| v.as_str()).unwrap_or(""),
                "reviewer": payload.get("reviewer").and_then(|v| v.as_str()).unwrap_or("reviewer"),
                "created_at": chrono_like_now()
            });
            if let Some(ref path) = state.reviews_file {
                if let Err(e) = append_review_jsonl(path, &review) {
                    if state.reviews_file_explicit {
                        return HttpResponse::err(
                            500,
                            "review_persist_failed",
                            format!("리뷰 JSONL 저장 실패: {e}"),
                        );
                    }
                    eprintln!("klaw-serve: 기본 reviews_file 쓰기 건너뜀 ({}): {e}", path.display());
                }
            }
            reviews.push_front(review.clone());
            return HttpResponse::json(201, &review);
        }
        return HttpResponse::err(405, "method_not_allowed", "읽기 전용 엔드포인트는 GET/HEAD만 허용합니다");
    }

    if method == "DELETE" {
        if let Some(rest) = norm_path.strip_prefix("/v1/workers/") {
            if !rest.is_empty() && !rest.contains('/') {
                let worker_id = match percent_decode(rest, false) {
                    Ok(s) if !s.trim().is_empty() => s,
                    _ => {
                        return HttpResponse::err(
                            400,
                            "invalid_worker_id",
                            "worker_id가 비어 있거나 잘못됐습니다",
                        )
                    }
                };
                let payload: serde_json::Value = if body.is_empty() {
                    json!({})
                } else {
                    match serde_json::from_slice(body) {
                        Ok(v) => v,
                        Err(e) => {
                            return HttpResponse::err(
                                400,
                                "invalid_json",
                                format!("잘못된 JSON: {e}"),
                            )
                        }
                    }
                };
                if payload.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
                    return HttpResponse::err(
                        400,
                        "confirm_required",
                        "워커 삭제는 confirm=true 확인이 필요합니다 (등록 기록 제거, 재등록 전까지 목록에서 사라짐)",
                    );
                }
                return match state.delete_worker_node(&worker_id) {
                    Ok(v) => HttpResponse::json(200, &v),
                    Err((status, msg)) => HttpResponse::err(status, "delete_failed", msg),
                };
            }
        }
        return HttpResponse::err(
            405,
            "method_not_allowed",
            "삭제는 /v1/workers/{worker_id} 만 허용합니다",
        );
    }

    if method != "GET" && method != "HEAD" {
        return HttpResponse::err(405, "method_not_allowed", "읽기 전용 서버는 GET/HEAD만 허용합니다");
    }

    if norm_path == "/metrics" {
        return HttpResponse {
            status: 200,
            content_type: "text/plain; version=0.0.4; charset=utf-8",
            body: state.build_prometheus().into_bytes(),
            etag: None,
        };
    }
    if norm_path == "/v1/metrics/summary" {
        return HttpResponse::json(200, &state.build_metrics_summary());
    }
    let query = match parse_query_map(raw_query) {
        Ok(m) => m,
        Err(e) => return HttpResponse::err(400, "invalid_query", e),
    };

    let as_of = match query.get("as_of").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(d) => {
            if let Err(e) = parse_iso_date(d) {
                return HttpResponse::err(400, "invalid_as_of", e);
            }
            Some(d.to_string())
        }
        None => None,
    };

    if norm_path == "/v1/health" {
        let snap =
            normalize_date_str(&state.manifest.snap_date).unwrap_or_else(|| state.manifest.snap_date.clone());
        return HttpResponse::json(
            200,
            &HealthStatus {
                ok: true,
                plane1_generation: state.manifest.version,
                snap_date: snap,
                plane2_pg_enabled: state.plane2.is_some(),
                store_deferred: state.store_deferred,
            },
        );
    }

    if norm_path == "/openapi.yaml" || norm_path == "/v1/openapi.yaml" {
        return match &state.openapi_yaml {
            Some(y) => HttpResponse {
                status: 200,
                content_type: "application/yaml; charset=utf-8",
                body: y.as_bytes().to_vec(),
                etag: None,
            },
            None => HttpResponse::err(404, "not_found", "openapi.yaml 경로가 설정되지 않았습니다"),
        };
    }

    if let Some(rest) = norm_path.strip_prefix("/v1/findings/") {
        let id_raw = match percent_decode(rest, false) {
            Ok(s) => s,
            Err(e) => return HttpResponse::err(400, "invalid_finding_id", e),
        };
        let Ok(id) = id_raw.trim().parse::<u64>() else {
            return HttpResponse::err(
                400,
                "invalid_finding_id",
                format!("발견 id는 양의 정수여야 합니다: {id_raw}"),
            );
        };
        let Some(finding) = state.findings.iter().find(|f| f.id == id) else {
            return HttpResponse::err(404, "finding_not_found", format!("발견 {id} 없음"));
        };
        return match state.finding_detail(finding) {
            Ok(detail) => HttpResponse::json(200, &detail),
            Err(e) => HttpResponse::err(500, "finding_detail_error", e),
        };
    }

    if norm_path == "/v1/findings" {
        let law_filter = query
            .get("law_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let grade_filter = match query.get("grade").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(g @ ("A" | "B" | "C" | "M")) => Some(g.to_string()),
            Some(other) => {
                return HttpResponse::err(
                    400,
                    "invalid_grade",
                    format!("grade는 A|B|C|M 중 하나여야 합니다: {other}"),
                )
            }
            None => None,
        };
        // 기계적 신호(paraJump·itemJump·delegationUnreceived) 분리 조회.
        // 기본값은 전체이며, 신호를 지우지 않고 나눠 보기만 한다.
        let signal_filter = match query.get("signal").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(s @ ("only" | "exclude")) => Some(s.to_string()),
            Some(other) => {
                return HttpResponse::err(
                    400,
                    "invalid_signal",
                    format!("signal은 only|exclude 중 하나여야 합니다: {other}"),
                )
            }
            None => None,
        };
        let limit = match query.get("limit").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(raw_l) => match raw_l.parse::<usize>() {
                Ok(v) if (1..=500).contains(&v) => v,
                _ => {
                    return HttpResponse::err(
                        400,
                        "invalid_limit",
                        format!("limit는 1..500 범위의 정수여야 합니다: {raw_l}"),
                    )
                }
            },
            None => 100,
        };

        let derived = match state.law_derived() {
            Ok(d) => d,
            Err(e) => return HttpResponse::err(500, "law_derived_error", e),
        };
        let (target_id, target_norm) = match law_filter.as_deref() {
            Some(lf) => {
                let resolved = match state.resolve_finding_law_id(lf) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err(500, "law_derived_error", e),
                };
                let t_norm = resolved
                    .as_deref()
                    .and_then(|id| derived.law_id_to_name.get(id))
                    .map(|n| normalize_law_name(n))
                    .unwrap_or_else(|| normalize_law_name(lf));
                (resolved, Some(t_norm))
            }
            None => (None, None),
        };
        let lf_norm = law_filter.as_deref().map(normalize_law_name);
        let out: Vec<VerifyFinding> = state
            .findings
            .iter()
            .filter(|f| {
                if let Some(gf) = &grade_filter {
                    if &f.grade != gf {
                        return false;
                    }
                }
                if let Some(sf) = &signal_filter {
                    let is_signal = is_mechanical_signal_kind(&f.finding_kind);
                    if (sf == "only") != is_signal {
                        return false;
                    }
                }
                if let Some(lf) = law_filter.as_deref() {
                    let tid = target_id.as_deref();
                    let tnorm = target_norm.as_deref().unwrap_or("");
                    let lnorm = lf_norm.as_deref().unwrap_or("");
                    let matches_side = |side: &str| -> bool {
                        if side == lf || tid == Some(side) {
                            return true;
                        }
                        let sn = normalize_law_name(side);
                        if !sn.is_empty() && (sn == tnorm || sn == lnorm) {
                            return true;
                        }
                        if let Some(t) = tid {
                            if derived.name_to_law_id.get(&sn).map(String::as_str) == Some(t) {
                                return true;
                            }
                        }
                        false
                    };
                    let match_a = matches_side(&f.law_id);
                    let match_b = f.peer_law_id.as_deref().map(matches_side).unwrap_or(false);
                    if !match_a && !match_b {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .map(|f| {
                let mut fc = f.clone();
                if fc.law_name.is_none() {
                    let resolved_name = derived
                        .law_id_to_name
                        .get(&fc.law_id)
                        .cloned()
                        .or_else(|| {
                            let sn = normalize_law_name(&fc.law_id);
                            derived
                                .name_to_law_id
                                .get(&sn)
                                .and_then(|id| derived.law_id_to_name.get(id))
                                .cloned()
                        });
                    fc.law_name = resolved_name;
                }
                fc
            })
            .collect();
        return HttpResponse::json(200, &out);
    }

    if let Some(rest) = norm_path.strip_prefix("/v1/laws/") {
        let segs: Vec<&str> = rest.split('/').collect();
        if segs.is_empty() || segs[0].is_empty() {
            return HttpResponse::err(400, "missing_law_id", "law_id 경로 인자가 비어 있습니다");
        }
        let law_id = match percent_decode(segs[0], false) {
            Ok(s) if !s.trim().is_empty() => s,
            Ok(_) => return HttpResponse::err(400, "missing_law_id", "law_id가 비어 있습니다"),
            Err(e) => return HttpResponse::err(400, "invalid_law_id", e),
        };

        match segs.as_slice() {
            [_] => {
                if let Some(d) = &as_of {
                    let Some(p2) = &state.plane2 else {
                        return HttpResponse::err(
                            503,
                            "plane2_pg_disabled",
                            "과거 기준일(as_of) 질의는 Plane 2 백엔드가 활성화되어야 합니다 (temporal skew 차단)",
                        );
                    };
                    return match p2.get_law(&law_id, d) {
                        Ok(Some(v)) => HttpResponse::json(200, &v),
                        Ok(None) => HttpResponse::err(404, "not_found", "해당 기준일에 유효한 법령 없음"),
                        Err(e) => HttpResponse::err(500, "plane2_error", e),
                    };
                }
                return match state.plane1_law_version(&law_id) {
                    Ok(Some(v)) => HttpResponse::json(200, &v),
                    Ok(None) => HttpResponse::err(404, "not_found", "Plane 1 저장소에 해당 법령 없음"),
                    Err(e) => HttpResponse::err(500, "law_derived_error", e),
                };
            }
            [_, "articles"] => {
                if let Some(d) = &as_of {
                    let Some(p2) = &state.plane2 else {
                        return HttpResponse::err(
                            503,
                            "plane2_pg_disabled",
                            "과거 기준일(as_of) 조문 질의는 Plane 2 백엔드가 활성화되어야 합니다",
                        );
                    };
                    return match p2.list_articles(&law_id, d) {
                        Ok(Some(items)) => HttpResponse::json(200, &items),
                        Ok(None) => HttpResponse::err(404, "not_found", "해당 기준일에 유효한 법령 없음"),
                        Err(e) => HttpResponse::err(500, "plane2_error", e),
                    };
                }
                return match state.plane1_articles(&law_id) {
                    Ok(Some(items)) => HttpResponse::json(200, &items),
                    Ok(None) => HttpResponse::err(404, "not_found", "Plane 1 저장소에 해당 법령 없음"),
                    Err(e) => HttpResponse::err(500, "norms_read_error", e),
                };
            }
            [_, "impact"] => {
                if let Some(d) = &as_of {
                    let Some(p2) = &state.plane2 else {
                        return HttpResponse::err(
                            503,
                            "plane2_pg_disabled",
                            "과거 기준일(as_of) 영향 폐포 질의는 Plane 2 백엔드가 활성화되어야 합니다",
                        );
                    };
                    return match p2.impact_closure(&law_id, d) {
                        Ok(ids) => HttpResponse::json(
                            200,
                            &ImpactClosureResponse {
                                target_law_id: law_id,
                                as_of: Some(d.clone()),
                                plane: "plane2_pg".into(),
                                impacted_law_ids: ids,
                            },
                        ),
                        Err(e) => HttpResponse::err(500, "plane2_error", e),
                    };
                }
                let resolved_target = match state.resolve_plane1_law_id(&law_id) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err(500, "law_derived_error", e),
                };
                let ids = state.plane1_impact_closure_resolved(&resolved_target, &law_id);
                return HttpResponse::json(
                    200,
                    &ImpactClosureResponse {
                        target_law_id: resolved_target,
                        as_of: None,
                        plane: "plane1_csr".into(),
                        impacted_law_ids: ids,
                    },
                );
            }
            [_, "shortest-path"] => {
                let Some(from_law_id) = query
                    .get("from_law_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    return HttpResponse::err(
                        400,
                        "missing_from_law_id",
                        "from_law_id 쿼리 파라미터가 필요합니다",
                    );
                };
                let max_hops = match query.get("max_hops").map(|s| s.trim()).filter(|s| !s.is_empty())
                {
                    Some(raw_h) => match raw_h.parse::<usize>() {
                        Ok(v) if (1..=12).contains(&v) => v,
                        _ => {
                            return HttpResponse::err(
                                400,
                                "invalid_max_hops",
                                format!("max_hops는 1..12 범위의 정수여야 합니다: {raw_h}"),
                            )
                        }
                    },
                    None => 6,
                };

                if let Some(d) = &as_of {
                    let Some(p2) = &state.plane2 else {
                        return HttpResponse::err(
                            503,
                            "plane2_pg_disabled",
                            "과거 기준일(as_of) 최단 경로 질의는 Plane 2 백엔드가 활성화되어야 합니다",
                        );
                    };
                    return match p2.shortest_path(&law_id, &from_law_id, d, max_hops) {
                        Ok(hops) => HttpResponse::json(200, &hops),
                        Err(e) => HttpResponse::err(500, "plane2_error", e),
                    };
                }
                let hops = match state.plane1_shortest_path(&law_id, &from_law_id, max_hops) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err(500, "law_derived_error", e),
                };
                return HttpResponse::json(200, &hops);
            }
            [_, "graph"] => {
                let defective_only = matches!(
                    query.get("defective_only").map(|s| s.trim().to_ascii_lowercase()).as_deref(),
                    Some("true" | "1" | "yes")
                );
                return match state.law_graph(&law_id, defective_only) {
                    Ok(Some(g)) => HttpResponse::json(200, &g),
                    Ok(None) => HttpResponse::err(404, "not_found", "Plane 1 저장소에 해당 법령 없음"),
                    Err(e) => HttpResponse::err(500, "law_graph_error", e),
                };
            }
            _ => {}
        }
    }


    if norm_path == "/v1/cases" {
        let q = query.get("q").map(|s| s.as_str()).unwrap_or("");
        let limit = query
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .clamp(1, 200);
        let offset = query
            .get("offset")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        return match state.search_cases(q, limit, offset) {
            Ok(out) => HttpResponse::json(200, &out),
            Err(e) => HttpResponse::err(500, "case_search_error", e),
        };
    }

    if let Some(rest) = norm_path.strip_prefix("/v1/cases/") {
        let law_id = match percent_decode(rest, false) {
            Ok(s) if !s.trim().is_empty() && !s.contains('/') => s,
            _ => return HttpResponse::err(400, "invalid_law_id", "판례 law_id가 비었거나 잘못됐습니다"),
        };
        return match state.case_detail(&law_id) {
            Ok(Some(detail)) => HttpResponse::json(200, &detail),
            Ok(None) => HttpResponse::err(404, "not_found", "Plane 1 저장소에 해당 판례 없음"),
            Err(e) => HttpResponse::err(500, "case_detail_error", e),
        };
    }

    if norm_path == "/v1/laws" {
        let q = query.get("q").map(|s| s.as_str()).unwrap_or("");
        let kind_f = query.get("kind").map(|s| s.as_str()).unwrap_or("");
        let defective_only = matches!(
            query.get("defective_only").map(|s| s.trim().to_ascii_lowercase()).as_deref(),
            Some("true" | "1" | "yes")
        );
        let grade_filter = match query.get("grade").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(g @ ("A" | "B" | "C" | "M")) => Some(g),
            Some(other) => {
                return HttpResponse::err(
                    400,
                    "invalid_grade",
                    format!("grade는 A|B|C|M 중 하나여야 합니다: {other}"),
                )
            }
            None => None,
        };
        let limit = query
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .clamp(1, 200);
        let out = match state.search_laws_filtered(q, kind_f, defective_only, grade_filter, limit) {
            Ok(v) => v,
            Err(e) => return HttpResponse::err(500, "law_derived_error", e),
        };
        return HttpResponse::json(200, &out);
    }

    if norm_path == "/v1/pipeline/status" {
        let snap = normalize_date_str(&state.manifest.snap_date).unwrap_or_else(|| state.manifest.snap_date.clone());
        return HttpResponse::json(
            200,
            &json!({
                "plane1": {
                    "generation": state.manifest.version,
                    "snap_date": snap,
                    "laws_count": state.manifest.laws_count,
                    "articles_count": state.manifest.arts_count,
                    "ir_units_count": state.norms.total_count(),
                    "csr_edges_count": state.manifest.edges_count,
                    "packfile_ram_mb": 512
                },
                "plane2": {
                    "pg_enabled": state.plane2.is_some(),
                    "es_nori_enabled": false,
                    "temporal_routing": "Plane 1 CSR (최신) / Plane 2 PG17 daterange (과거 as_of)"
                },
                "gpu_engine": {
                    "wgpu_backend": "wgpu / Vulkan + CUDA/ROCm 네이티브 커널",
                    "dfa_tagger_active": true,
                    "earley_buckets": ["6..16", "17..32", "33..63"],
                    "norm_sat_atom_cap": 64,
                    "lean_cert_theorem": "KLawC.Theories.ResolutionCert.checkRes_sound",
                    "check_buckets_total": 64,
                    "check_buckets_ready": 64
                }
            }),
        );
    }

    if norm_path == "/v1/workers" {
        return HttpResponse::json(200, &state.build_workers_snapshot());
    }

    if let Some(job_id) = norm_path.strip_prefix("/v1/workers/jobs/") {
        if !job_id.is_empty() && !job_id.contains('/') {
            let jobs = state.portal_jobs.read().unwrap();
            if let Some(j) = jobs
                .iter()
                .find(|j| j.get("job_id").and_then(|v| v.as_str()) == Some(job_id))
            {
                return HttpResponse::json(200, j);
            }
            return HttpResponse::err(404, "not_found", format!("작업을 찾을 수 없음: {job_id}"));
        }
    }

    if norm_path == "/v1/reviews" {
        let law_filter = query.get("law_id").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let reviews = state.portal_reviews.read().unwrap();
        let filtered: Vec<serde_json::Value> = reviews
            .iter()
            .filter(|r| match &law_filter {
                Some(id) => r.get("law_id").and_then(|x| x.as_str()) == Some(id.as_str()),
                None => true,
            })
            .cloned()
            .collect();
        return HttpResponse::json(200, &filtered);
    }

    HttpResponse::err(404, "not_found", format!("알 수 없는 경로: {norm_path}"))
}

const KEEPALIVE_IDLE_SECS: u64 = 5;
/// `/v1/workers` 스냅샷·SSE 에 싣는 최근 작업 수 상한.
const SNAPSHOT_MAX_JOBS: usize = 200;
/// 메모리에 남기는 작업 수 상한. 넘으면 끝난 작업부터 오래된 순으로 버린다.
const PORTAL_JOBS_RETAIN: usize = 2000;
/// 원격 GPU 작업 경로(`/v1/workers/jobs*`)의 요청 본문 상한.
const WORKER_JOB_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

fn strip_job_blobs(j: &mut serde_json::Value) {
    let Some(obj) = j.as_object_mut() else {
        return;
    };
    for (key, size_key) in [("payload_b64", "payload_b64_len"), ("result_b64", "result_b64_len")] {
        if let Some(v) = obj.remove(key) {
            let n = v.as_str().map_or(0, str::len);
            obj.insert(size_key.into(), json!(n));
        }
    }
}

fn prune_finished_jobs(jobs: &mut VecDeque<serde_json::Value>, retain: usize) {
    if jobs.len() <= retain {
        return;
    }
    let mut excess = jobs.len() - retain;
    // 뒤(오래된 쪽)부터 끝난 작업만 지운다. 대기·실행 중 작업은 남긴다.
    let mut i = jobs.len();
    while i > 0 && excess > 0 {
        i -= 1;
        let finished = matches!(
            jobs[i]
                .get("status")
                .or_else(|| jobs[i].get("state"))
                .and_then(|v| v.as_str())
                .unwrap_or(""),
            "completed" | "failed" | "cancelled"
        );
        if finished {
            jobs.remove(i);
            excess -= 1;
        }
    }
}
const KEEPALIVE_MAX_REQUESTS: usize = 100;
const MAX_REQUEST_LINE_BYTES: usize = 8192;
const MAX_HEADER_LINE_BYTES: usize = 8192;

fn read_line_capped<R: BufRead>(reader: &mut R, buf: &mut String, max_bytes: usize) -> Result<usize, bool> {
    buf.clear();
    let mut bytes = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok([]) => break,
            Ok(b) => b,
            Err(_) => return Ok(0),
        };
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if bytes.len() + take > max_bytes {
                return Err(true);
            }
            bytes.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if bytes.len() + len > max_bytes {
            return Err(true);
        }
        bytes.extend_from_slice(available);
        reader.consume(len);
    }
    *buf = String::from_utf8_lossy(&bytes).into_owned();
    Ok(bytes.len())
}

fn handle_connection(
    mut stream: std::net::TcpStream,
    state: &ServeState,
    stop: Option<&AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(KEEPALIVE_IDLE_SECS)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(KEEPALIVE_IDLE_SECS)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    let mut hdr = String::new();

    for req_idx in 0..KEEPALIVE_MAX_REQUESTS {
        if let Some(flag) = stop {
            if flag.load(Ordering::Relaxed) {
                break;
            }
        }
        let line_too_long = match read_line_capped(&mut reader, &mut req_line, MAX_REQUEST_LINE_BYTES) {
            Ok(0) => break,
            Ok(_) => false,
            Err(_) => true,
        };
        // 원격 GPU 작업 페이로드·결과는 1 MiB 를 넘을 수 있어 작업 경로만 상한을 키운다.
        let max_body_bytes: usize = if req_line
            .split_whitespace()
            .nth(1)
            .is_some_and(|p| p.starts_with("/v1/workers/jobs"))
        {
            WORKER_JOB_MAX_BODY_BYTES
        } else {
            1024 * 1024
        };
        let mut too_many_headers = false;
        let mut header_line_too_long = false;
        let mut payload_too_large = false;
        let mut hdr_count = 0usize;
        let mut content_length = 0usize;
        let mut if_none_match: Option<String> = None;
        let mut conn_hdr: Option<String> = None;

        if !line_too_long {
            loop {
                match read_line_capped(&mut reader, &mut hdr, MAX_HEADER_LINE_BYTES) {
                    Ok(0) => break,
                    Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                    Ok(_) => {
                        hdr_count += 1;
                        if hdr_count > 64 {
                            too_many_headers = true;
                            break;
                        }
                        if let Some((name, val)) = hdr.split_once(':') {
                            let name_trimmed = name.trim();
                            if name_trimmed.eq_ignore_ascii_case("if-none-match") {
                                if_none_match = Some(val.trim().to_string());
                            } else if name_trimmed.eq_ignore_ascii_case("connection") {
                                conn_hdr = Some(val.trim().to_ascii_lowercase());
                            } else if name_trimmed.eq_ignore_ascii_case("content-length") {
                                match val.trim().parse::<usize>() {
                                    Ok(n) if n <= max_body_bytes => content_length = n,
                                    _ => payload_too_large = true,
                                }
                            }
                        }
                    }
                    Err(_) => {
                        header_line_too_long = true;
                        break;
                    }
                }
            }
        }

        let mut body_buf = Vec::new();
        let mut body_read_ok = true;
        if !line_too_long
            && !too_many_headers
            && !header_line_too_long
            && !payload_too_large
            && content_length > 0
        {
            body_buf.resize(content_length, 0u8);
            if std::io::Read::read_exact(&mut reader, &mut body_buf).is_err() {
                body_read_ok = false;
            }
        }

        let parts: Vec<&str> = req_line.split_whitespace().collect();
        let method = parts.first().copied().unwrap_or("");
        let version = parts.get(2).copied().unwrap_or("HTTP/1.1");

        if !line_too_long
            && !too_many_headers
            && !header_line_too_long
            && !payload_too_large
            && body_read_ok
            && parts.len() >= 2
            && method == "GET"
        {
            let raw_path = parts[1].split('?').next().unwrap_or(parts[1]);
            let norm_path = raw_path.trim_end_matches('/');
            if norm_path == "/v1/workers/stream" {
                handle_sse_workers_stream(stream, state, stop);
                return;
            }
        }

        let resp = if line_too_long {
            HttpResponse::err(414, "uri_too_long", "요청 줄 길이 상한(8KiB) 초과")
        } else if too_many_headers || header_line_too_long {
            HttpResponse::err(431, "headers_too_large", "HTTP 헤더 크기 또는 개수 상한 초과")
        } else if payload_too_large {
            HttpResponse::err(413, "payload_too_large", "요청 본문 크기 상한(1MiB) 초과")
        } else if !body_read_ok {
            HttpResponse::err(400, "incomplete_body", "Content-Length만큼 요청 본문을 읽지 못했습니다")
        } else if parts.len() >= 2 {
            handle_request_with_body_and_headers(
                state,
                method,
                parts[1],
                &body_buf,
                if_none_match.as_deref(),
            )
        } else {
            HttpResponse::err(400, "bad_request", "잘못된 HTTP 요청 줄")
        };

        let client_wants_close = conn_hdr
            .as_deref()
            .is_some_and(|v| v.split(',').any(|t| t.trim() == "close"));
        let client_wants_keepalive = conn_hdr
            .as_deref()
            .is_some_and(|v| v.split(',').any(|t| t.trim() == "keep-alive"));
        let keep_alive = !line_too_long
            && !too_many_headers
            && !header_line_too_long
            && !payload_too_large
            && body_read_ok
            && req_idx + 1 < KEEPALIVE_MAX_REQUESTS
            && !client_wants_close
            && (version != "HTTP/1.0" || client_wants_keepalive);

        let mut header = format!(
            "HTTP/1.1 {} {}\r\n",
            resp.status,
            resp.reason_phrase()
        );
        if resp.status != 304 {
            header.push_str(&format!(
                "Content-Type: {}\r\nContent-Length: {}\r\n",
                resp.content_type,
                resp.body.len()
            ));
        }
        header.push_str(
            "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\n",
        );
        if let Some(etag) = &resp.etag {
            header.push_str(&format!("ETag: {etag}\r\n"));
        }
        if keep_alive {
            header.push_str(&format!(
                "Connection: keep-alive\r\nKeep-Alive: timeout={KEEPALIVE_IDLE_SECS}, max={KEEPALIVE_MAX_REQUESTS}\r\n\r\n"
            ));
        } else {
            header.push_str("Connection: close\r\n\r\n");
        }

        if stream.write_all(header.as_bytes()).is_err() {
            break;
        }
        if method != "HEAD" && resp.status != 304 && stream.write_all(&resp.body).is_err() {
            break;
        }
        if stream.flush().is_err() || !keep_alive {
            break;
        }
    }
}

struct SseClientGuard<'a> {
    active: &'a AtomicUsize,
    metrics: &'a ServeMetrics,
}

impl Drop for SseClientGuard<'_> {
    fn drop(&mut self) {
        // 음수로 내려가는 경로를 막는다. 감소가 성공한 경우에만 closed 를 센다.
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                self.metrics
                    .sse_underflows_total
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.metrics.sse_closed_total.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

fn try_acquire_sse_slot(state: &ServeState) -> Option<SseClientGuard<'_>> {
    let max_clients = state.sse_effective_max();
    let mut cur = state.sse_active_clients.load(Ordering::Acquire);
    loop {
        if cur >= max_clients {
            return None;
        }
        match state.sse_active_clients.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                state
                    .metrics
                    .sse_opened_total
                    .fetch_add(1, Ordering::Relaxed);
                return Some(SseClientGuard {
                    active: &state.sse_active_clients,
                    metrics: &state.metrics,
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

fn handle_sse_workers_stream(
    mut stream: std::net::TcpStream,
    state: &ServeState,
    stop: Option<&AtomicBool>,
) {
    let started = Instant::now();
    let Some(_guard) = try_acquire_sse_slot(state) else {
        state
            .metrics
            .sse_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        // #528 §2A 계약: 503 본문은 {"ok":false,"error":"sse_max_clients_reached","max_clients":N}
        // 이고 Retry-After: 5 를 함께 보낸다(클라이언트 재연결 백오프의 근거).
        let max_clients = state.sse_effective_max();
        let resp = HttpResponse::json(
            503,
            &json!({
                "ok": false,
                "error": "sse_max_clients_reached",
                "max_clients": max_clients
            }),
        );
        state
            .metrics
            .record(EndpointSlot::WorkersStream, 503, started.elapsed().as_micros() as u64);
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nRetry-After: 5\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
            resp.status,
            resp.reason_phrase(),
            resp.content_type,
            resp.body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(&resp.body);
        let _ = stream.flush();
        return;
    };

    // Exempt SSE stream from 5s HTTP keep-alive idle timeout. 읽기 타임아웃은 클라이언트
    // 끊김을 0.5s 주기로 감지하기 위한 `peek` 프로브에만 쓴다.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // `Connection: close` 는 이 서버가 스트림 종료·셧다운 때 소켓을 닫는다는 사실을 그대로 적은
    // 것이다(§2A 예시는 keep-alive 다). 프록시 버퍼링은 `X-Accel-Buffering: no` 로 끈다.
    let sse_header = "HTTP/1.1 200 OK\r\n\
        Content-Type: text/event-stream; charset=utf-8\r\n\
        Cache-Control: no-cache\r\n\
        Connection: close\r\n\
        X-Accel-Buffering: no\r\n\
        Access-Control-Allow-Origin: *\r\n\r\n";
    if stream.write_all(sse_header.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    state.metrics.record(
        EndpointSlot::WorkersStream,
        200,
        started.elapsed().as_micros() as u64,
    );

    let mut last_rev = {
        let rev_guard = state.workers_rev.lock().unwrap_or_else(|e| e.into_inner());
        *rev_guard
    };
    let initial_json = state.build_workers_snapshot().to_string();
    let initial_frame = format!("event: workers_snapshot\nid: {last_rev}\ndata: {initial_json}\n\n");
    if stream.write_all(initial_frame.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let mut last_ping = Instant::now();
    loop {
        if stop.is_some_and(|f| f.load(Ordering::Relaxed)) {
            break;
        }
        let next_rev = {
            let rev_guard = state.workers_rev.lock().unwrap_or_else(|e| e.into_inner());
            if *rev_guard != last_rev {
                Some(*rev_guard)
            } else {
                let (guard_after, _) = state
                    .workers_notify
                    .wait_timeout(rev_guard, Duration::from_millis(500))
                    .unwrap_or_else(|e| e.into_inner());
                if *guard_after != last_rev {
                    Some(*guard_after)
                } else {
                    None
                }
            }
        };

        if stop.is_some_and(|f| f.load(Ordering::Relaxed)) {
            break;
        }

        // 클라이언트가 끊겼는지 바로 확인한다. 다음 ping(15s) 까지 슬롯을 잡고 있으면
        // 짧은 재접속 반복에서 연결 상한이 거짓으로 소진된다 (#528 Phase 5E 누수 방지).
        let mut probe = [0u8; 1];
        match stream.peek(&mut probe) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }

        if let Some(rev) = next_rev {
            last_rev = rev;
            let payload = state.build_workers_snapshot().to_string();
            let frame = format!("event: workers_snapshot\nid: {rev}\ndata: {payload}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            last_ping = Instant::now();
        } else if last_ping.elapsed() >= state.sse_keepalive {
            if stream.write_all(b": ping\n\n").is_err() || stream.flush().is_err() {
                break;
            }
            last_ping = Instant::now();
        }
    }
}

/// HTTP 워커 스레드 풀 크기. `KLAW_HTTP_POOL_SIZE`(2..256) 우선, 기본은 가용 코어 4..32.
fn resolve_http_pool_size() -> usize {
    std::env::var("KLAW_HTTP_POOL_SIZE")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v >= 2)
        .map(|v| v.min(256))
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(4, 32)
        })
}

/// SSE 동시 연결 상한. SSE 스트림 하나가 접속 유지 동안 워커 스레드 하나를 점유하므로
/// 설정값(`KLAW_SSE_MAX_CLIENTS`)과 풀 크기의 절반 중 작은 값을 쓴다. 그래야 SSE 만으로
/// 일반 API 응답 스레드가 고갈되어 전체 요청이 기아 상태가 되는 경로가 없다.
fn resolve_sse_effective_max(configured: usize, pool_size: usize) -> usize {
    let pool_bound = (pool_size / 2).max(1);
    configured.clamp(1, pool_bound)
}

/// 지정된 `TcpListener` 위에서 유한 워커 스레드 풀 + HTTP/1.1 Keep-Alive 서버 루프를 실행한다.
pub fn serve_listener(
    listener: TcpListener,
    state: Arc<ServeState>,
    stop: Option<Arc<AtomicBool>>,
) -> Result<(), String> {
    let pool_size = resolve_http_pool_size();
    let sse_cap = resolve_sse_effective_max(state.sse_max_clients, pool_size);
    state.http_pool_size.store(pool_size, Ordering::Release);
    state.sse_effective_max.store(sse_cap, Ordering::Release);
    let (tx, rx) = mpsc::sync_channel::<std::net::TcpStream>(pool_size * 16);
    let rx = Arc::new(Mutex::new(rx));

    let mut workers = Vec::with_capacity(pool_size);
    for idx in 0..pool_size {
        let rx_w = Arc::clone(&rx);
        let st_w = Arc::clone(&state);
        let stop_w = stop.clone();
        let builder = std::thread::Builder::new().name(format!("klaw-serve-worker-{idx}"));
        let handle = builder
            .spawn(move || loop {
                let stream = {
                    let Ok(guard) = rx_w.lock() else {
                        break;
                    };
                    guard.recv()
                };
                match stream {
                    Ok(s) => handle_connection(s, &st_w, stop_w.as_deref()),
                    Err(_) => break,
                }
            })
            .map_err(|e| format!("워커 스레드 생성 실패: {e}"))?;
        workers.push(handle);
    }

    for incoming in listener.incoming() {
        if let Some(flag) = &stop {
            if flag.load(Ordering::Relaxed) {
                break;
            }
        }
        let Ok(stream) = incoming else {
            continue;
        };
        if tx.send(stream).is_err() {
            break;
        }
    }

    drop(tx);
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

fn now_unix_secs_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn chrono_like_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

fn load_reviews_jsonl(path: &Path) -> Result<Vec<serde_json::Value>, String> {
    let f = fs::File::open(path)
        .map_err(|e| format!("리뷰 JSONL 열기 실패 ({}): {e}", path.display()))?;
    let reader = BufReader::new(f);
    let mut out = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res
            .map_err(|e| format!("리뷰 JSONL 읽기 실패 ({}:{}): {e}", path.display(), idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            format!("리뷰 JSONL 파싱 실패 ({}:{}): {e}", path.display(), idx + 1)
        })?;
        if let Some(obj) = val.as_object_mut() {
            if !obj.contains_key("verdict") {
                if let Some(st) = obj.get("status").cloned() {
                    obj.insert("verdict".into(), st);
                }
            }
        }
        out.push(val);
    }
    out.reverse();
    Ok(out)
}

fn append_review_jsonl(path: &Path, review: &serde_json::Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let mut line = serde_json::to_string(review).map_err(|e| e.to_string())?;
    line.push('\n');
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())
}

fn load_coordinator_state_into(
    path: &Path,
    now_secs: f64,
    nodes_map: &mut BTreeMap<String, PortalWorkerNode>,
    jobs_out: &mut Vec<serde_json::Value>,
) {
    let Ok(txt) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
        return;
    };

    let mut leased_by: BTreeMap<String, u64> = BTreeMap::new();
    let mut completed_by: BTreeMap<String, u64> = BTreeMap::new();

    if let Some(jobs_obj) = val.get("jobs").and_then(|v| v.as_object()) {
        for (jid, jval) in jobs_obj {
            let st = jval.get("state").and_then(|v| v.as_str()).unwrap_or("queued");
            let lease_worker = jval
                .get("lease")
                .and_then(|l| l.get("worker"))
                .and_then(|w| w.as_str());
            if st == "leased" {
                if let Some(w) = lease_worker {
                    *leased_by.entry(w.to_string()).or_insert(0) += 1;
                }
            } else if st == "completed" {
                if let Some(w) = lease_worker {
                    *completed_by.entry(w.to_string()).or_insert(0) += 1;
                }
            }
            if !jobs_out
                .iter()
                .any(|existing| existing.get("job_id").and_then(|x| x.as_str()) == Some(jid.as_str()))
            {
                jobs_out.push(json!({
                    "job_id": jid,
                    "shard_id": jval.get("kind").and_then(|v| v.as_str()).unwrap_or("shard"),
                    "batch_kind": jval.get("batch_kind").and_then(|v| v.as_str()).unwrap_or("shard_verify"),
                    "req_gpu": jval.get("req_gpu").and_then(|v| v.as_bool()).unwrap_or(false),
                    "req_vram_mb": jval.get("req_vram_mb").and_then(|v| v.as_u64()).unwrap_or(0),
                    "state": st,
                    "worker": lease_worker,
                    "attempts": jval.get("attempts").and_then(|v| v.as_u64()).unwrap_or(0),
                    "updated_at": jval.get("updated_at").and_then(|v| v.as_f64()).map(|t| format!("unix:{:.0}", t)).unwrap_or_default(),
                }));
            }
        }
    }

    // Format 1: ops/remote CoordState { workers: { "<alias>": WorkerInfo } }
    if let Some(workers_obj) = val.get("workers").and_then(|v| v.as_object()) {
        for (alias, w) in workers_obj {
            let last_seen = w.get("last_seen").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let age_sec = if now_secs >= last_seen && last_seen > 0.0 {
                (now_secs - last_seen) as u64
            } else {
                0
            };
            let online = age_sec < 120;
            nodes_map.insert(
                alias.clone(),
                PortalWorkerNode {
                    worker_id: alias.clone(),
                    worker: alias.clone(),
                    online,
                    last_heartbeat_age_sec: age_sec,
                    cpu_pct: w.get("cpu").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    free_disk_gb: 0.0,
                    gpu: w.get("gpu").and_then(|v| v.as_bool()).unwrap_or(false),
                    gpu_name: None,
                    gpu_backend: None,
                    gpu_busy: w.get("gpu_busy").and_then(|v| v.as_bool()).unwrap_or(false),
                    vram_free_mb: w.get("vram_free_mb").and_then(|v| v.as_u64()).unwrap_or(0),
                    active_leases: leased_by.get(alias).copied().unwrap_or(0),
                    completed_jobs: completed_by.get(alias).copied().unwrap_or(0),
                    failed_jobs: 0,
                    audit_pass_rate: 100.0,
                    last_seen,
                    last_seen_secs: last_seen,
                },
            );
        }
    }

    // Format 2: ops/remote workers.json summary { workers: [ WorkerSummaryRow ] }
    if let Some(workers_arr) = val.get("workers").and_then(|v| v.as_array()) {
        for w in workers_arr {
            let Some(alias) = w.get("alias").and_then(|v| v.as_str()) else {
                continue;
            };
            let last_seen = w.get("last_seen").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let age_sec = if now_secs >= last_seen && last_seen > 0.0 {
                (now_secs - last_seen) as u64
            } else {
                0
            };
            let online = w.get("online").and_then(|v| v.as_bool()).unwrap_or(age_sec < 120);
            nodes_map.insert(
                alias.to_string(),
                PortalWorkerNode {
                    worker_id: alias.to_string(),
                    worker: alias.to_string(),
                    online,
                    last_heartbeat_age_sec: age_sec,
                    cpu_pct: 0.0,
                    free_disk_gb: 0.0,
                    gpu: w.get("gpu").and_then(|v| v.as_bool()).unwrap_or(false),
                    gpu_name: None,
                    gpu_backend: None,
                    gpu_busy: w.get("gpu_busy").and_then(|v| v.as_bool()).unwrap_or(false),
                    vram_free_mb: w.get("vram_free_mb").and_then(|v| v.as_u64()).unwrap_or(0),
                    active_leases: w.get("leases").and_then(|v| v.as_u64()).unwrap_or(0),
                    completed_jobs: 0,
                    failed_jobs: 0,
                    audit_pass_rate: 100.0,
                    last_seen,
                    last_seen_secs: last_seen,
                },
            );
        }
    }
}

pub fn find_default_openapi_path(store_dir: &Path) -> Option<PathBuf> {
    let mut cands = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().take(6) {
            cands.push(anc.join("db").join("openapi.yaml"));
            cands.push(anc.join("openapi.yaml"));
        }
    }
    for anc in store_dir.ancestors().take(4) {
        cands.push(anc.join("db").join("openapi.yaml"));
    }
    cands.into_iter().find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use klaw_store::graph::{EdgeInput, KlawGraph, LawNode};
    use klaw_store::ingest::{ingest_build_dir, ingest_build_dir_with_case_meta};
    use std::io::Read;
    use std::net::TcpStream;

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// 경로 인자용 퍼센트 인코딩(비예약 문자만 그대로 둔다).
    fn url_encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.as_bytes() {
            let keep = b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~');
            if keep {
                out.push(*b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    /// N2/N3 벤치·동치 시험용 합성 빌드 출력(법령·refs·규범 샤드)을 만든다.
    ///
    /// 실코퍼스(`#456`: 간선 3,072,635 / 조문 2,788,020)와 같은 형태의 입력을
    /// 규모만 바꿔 재현한다. 같은 인자에서는 언제나 같은 스토어가 나온다.
    fn write_synthetic_build_out(root: &Path, n_laws: usize, n_refs: usize, n_norms: usize, seed: u64) {
        use std::io::Write as _;
        fs::create_dir_all(root.join("shards")).unwrap();
        let mut state = seed | 1;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        next();

        {
            let f = fs::File::create(root.join("laws_manifest.jsonl")).unwrap();
            let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
            for i in 0..n_laws {
                let kind = match i % 4 {
                    0 => "법률",
                    1 => "대통령령",
                    2 => "총리령",
                    _ => "조례",
                };
                let row = json!({
                    "kind": kind,
                    "bare_id": format!("{i:06}"),
                    "law_id": format!("law:{i:06}"),
                    "mst": format!("mst:{i:06}"),
                    "effective": "20260101",
                    "promulgated": "20251201",
                    "sha256": format!("s{i:06}"),
                    "ordin_shard": null,
                    "superseded": false
                });
                writeln!(w, "{row}").unwrap();
            }
            w.flush().unwrap();
        }
        {
            let f = fs::File::create(root.join("refs.jsonl")).unwrap();
            let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
            for i in 0..n_refs {
                let src = next() % n_laws;
                let dst = next() % n_laws;
                let row = json!({
                    "src": format!("law:{src:06}"),
                    "src_name": format!("합성법 {src}"),
                    "src_art": (((i % 900) + 1) * 1000) as i64,
                    "dst": format!("law:{dst:06}"),
                    "dst_name": format!("합성법 {dst}"),
                    "dst_art": ((((i * 7) % 900) + 1) * 1000) as i64
                });
                writeln!(w, "{row}").unwrap();
            }
            w.flush().unwrap();
        }
        {
            let f = fs::File::create(root.join("shards/norm-00.jsonl")).unwrap();
            let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
            for i in 0..n_norms {
                // 실코퍼스처럼 한 법령의 규범이 파일 안에서 붙어 나오게 한다(샤드 순서).
                let law = if n_norms == 0 { 0 } else { i * n_laws / n_norms };
                let row = json!({
                    "law": format!("law:{law:06}"),
                    "law_name": format!("합성법 {law}"),
                    "art": (((i % 900) + 1) * 1000) as i64,
                    "para": 1,
                    "item": 0,
                    "sent": 0,
                    "idx": i % 5,
                    "mod": "OBL",
                    "subj": "관리자",
                    "act": "보존",
                    "text": format!("관리자는 기록 {i} 을 5년간 보존하여야 한다.")
                });
                writeln!(w, "{row}").unwrap();
            }
            w.flush().unwrap();
        }
    }

#[test]
    fn cases_classification_search_and_detail_922() {
        // 분류: 판례·문서 코퍼스는 법률로 떨어지지 않는다.
        assert_eq!(
            classify_kind_and_level("", "판례 2019도1503", "PREC207120"),
            ("prec".into(), "판례".into())
        );
        assert_eq!(
            classify_kind_and_level("", "헌재결정례 2020헌마1", "DETC101"),
            ("detc".into(), "헌재결정례".into())
        );
        assert_eq!(
            classify_kind_and_level("법률", "안전기본법", "law:001").0,
            "law"
        );

        let root = std::env::temp_dir().join(format!(
            "klaw_serve_cases_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        let meta_body = root.join("prec/body");
        fs::create_dir_all(build_out.join("shards")).unwrap();
        fs::create_dir_all(&meta_body).unwrap();
        fs::write(
            build_out.join("state.json"),
            json!({"sha256": {"PREC207120": "aa", "law:001": "bb"}}).to_string(),
        )
        .unwrap();
        fs::write(
            build_out.join("refs.jsonl"),
            format!(
                "{}\n",
                json!({
                    "src": "PREC207120", "src_name": "판례 2019도1503", "src_art": 200000000i64,
                    "dst": "law:001", "dst_name": "도로교통법", "dst_art": 148000
                })
            ),
        )
        .unwrap();
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            format!(
                "{}\n",
                json!({
                    "law": "PREC207120", "law_name": "판례 2019도1503", "art": 200000000i64,
                    "para": 1, "item": 0, "sent": 0, "idx": 0, "mod": "DECL",
                    "subj": "사람", "act": "적용", "text": "주·정차된 차만 손괴한 경우 제외된다."
                })
            ),
        )
        .unwrap();
        fs::write(
            meta_body.join("207120.xml"),
            "<PrecService><판례정보일련번호>207120</판례정보일련번호><사건명><![CDATA[도로교통법위반]]></사건명><사건번호>2019도1503</사건번호><선고일자>20190411</선고일자><법원명>대법원</법원명><사건종류명>형사</사건종류명><판결유형>판결</판결유형><판시사항><![CDATA[주·정차된 차만 손괴한 경우]]></판시사항><참조조문><![CDATA[도로교통법 제148조]]></참조조문></PrecService>",
        )
        .unwrap();
        let m = ingest_build_dir_with_case_meta(
            &build_out,
            &store_dir,
            Some("2026-12-14"),
            Some(&root.join("prec")),
        )
        .unwrap();
        assert_eq!(m.cases_count, 1);
        let st = ServeState::load(&store_dir, None, None).unwrap();

        // /v1/laws 에서도 판례로 분류된다.
        let laws = st.search_laws("2019도1503", "", 10).unwrap();
        assert_eq!(laws.len(), 1);
        assert_eq!(laws[0].kind, "prec");
        assert_eq!(laws[0].level, "판례");

        let list = st.search_cases("2019도1503", 10, 0).unwrap();
        assert_eq!(list.total, 1);
        assert_eq!(list.items[0].court, "대법원");
        assert_eq!(list.items[0].decided_on.as_deref(), Some("2019-04-11"));
        // 키워드(판시사항) 검색
        assert_eq!(st.search_cases("주·정차", 10, 0).unwrap().total, 1);
        assert_eq!(st.search_cases("없는키워드", 10, 0).unwrap().total, 0);

        let detail = st.case_detail("PREC207120").unwrap().unwrap();
        assert_eq!(detail.case_name, "도로교통법위반");
        assert_eq!(detail.holding, "주·정차된 차만 손괴한 경우");
        assert!(detail.sections.iter().any(|s| s.title == "판결요지"));
        assert!(detail.cited_laws.iter().any(|c| c.law_id == "law:001"));
        // 법령 id로는 판례 상세가 나오지 않는다.
        assert!(st.case_detail("law:001").unwrap().is_none());

        let r = handle_request(&st, "GET", "/v1/cases/PREC207120");
        assert_eq!(r.status, 200);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn m2s1_case_section_titles_sync_1_to_18_and_fallback() {
        for (k, expected) in [
            (1, "주문"),
            (2, "판결요지"),
            (3, "결정요지"),
            (4, "재결요지"),
            (5, "회답"),
            (6, "별표"),
            (7, "서식"),
            (8, "부록"),
            (9, "구조문"),
            (10, "신조문"),
            (11, "삼단비교"),
            (12, "위임정보"),
            (13, "관련법령"),
            (14, "체계도"),
            (15, "용어정의"),
            (16, "용어연계"),
            (17, "목록"),
            (18, "판시사항"),
            (19, "이유"),
            (20, "전문"),
        ] {
            let base = k * 100_000;
            assert_eq!(ServeState::case_section_title(base), expected);
            assert_eq!(ServeState::case_section_title(base + 1), expected);
            assert_eq!(ServeState::case_section_title(base + 99_999), expected);
        }
        // 음성 대조(INV-10): 일반 조문(0..=99_999), 미매핑 상위 섹션(>=21), 음수 조 코드는 "본문"으로 폴백한다.
        for jo in [
            0,
            1,
            99_999,
            2_100_000,
            2_100_001,
            2_199_999,
            9_900_000,
            19_000_000,
            i32::MAX,
            -1,
            -99_999,
            -100_000,
            -1_900_000,
            -2_000_000,
            i32::MIN,
        ] {
            assert_eq!(ServeState::case_section_title(jo), "본문", "jo={jo}");
        }

        let root = std::env::temp_dir().join(format!(
            "klaw_serve_m2s1_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        let meta_body = root.join("prec/body");
        fs::create_dir_all(build_out.join("shards")).unwrap();
        fs::create_dir_all(&meta_body).unwrap();
        fs::write(
            build_out.join("state.json"),
            json!({"sha256": {"PREC901": "aa", "PREC902": "bb"}}).to_string(),
        )
        .unwrap();
        fs::write(build_out.join("refs.jsonl"), "").unwrap();
        let shard_rows = [
            json!({
                "law": "PREC901", "law_name": "판례 2025다901", "art": 100_000_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 0, "mod": "DECL",
                "subj": "법원", "act": "기각", "text": "상고를 기각한다."
            }),
            json!({
                "law": "PREC901", "law_name": "판례 2025다901", "art": 200_000_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 1, "mod": "OBL",
                "subj": "임대인", "act": "반환", "text": "임대인은 보증금을 반환하여야 한다."
            }),
            json!({
                "law": "PREC901", "law_name": "판례 2025다901", "art": 1_800_000_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 2, "mod": "DECL",
                "subj": "임대인", "act": "반환", "text": "임대차 종료 시 보증금 반환 의무에 관한 판시사항."
            }),
            json!({
                "law": "PREC901", "law_name": "판례 2025다901", "art": 1_900_001_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 3, "mod": "DECL",
                "subj": "법원", "act": "판단", "text": "상고이유 제1점을 본다."
            }),
            json!({
                "law": "PREC901", "law_name": "판례 2025다901", "art": 1_900_002_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 4, "mod": "DECL",
                "subj": "법원", "act": "인정", "text": "원심의 판단은 정당하다."
            }),
            json!({
                "law": "PREC901", "law_name": "판례 2025다901", "art": 2_000_001_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 5, "mod": "DECL",
                "subj": "대법관", "act": "판결", "text": "대법관 전원의 일치된 의견으로 주문과 같이 판결한다."
            }),
            json!({
                "law": "PREC902", "law_name": "판례 2025다902", "art": 1_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 0, "mod": "DECL",
                "subj": "갑", "act": "지급", "text": "일반 조문 코드 폴백 본문."
            }),
            json!({
                "law": "PREC902", "law_name": "판례 2025다902", "art": 2_100_000_000i64,
                "para": 1, "item": 0, "sent": 0, "idx": 1, "mod": "DECL",
                "subj": "을", "act": "이행", "text": "미매핑 21번 섹션 폴백 본문."
            }),
        ];
        let mut shard_jsonl = String::new();
        for row in &shard_rows {
            shard_jsonl.push_str(&row.to_string());
            shard_jsonl.push('\n');
        }
        fs::write(build_out.join("shards/norm-00.jsonl"), shard_jsonl).unwrap();
        fs::write(
            meta_body.join("901.xml"),
            "<PrecService><판례정보일련번호>901</판례정보일련번호><사건명>보증금반환</사건명><사건번호>2025다901</사건번호><선고일자>20250101</선고일자><법원명>대법원</법원명><판시사항>보증금 반환 의무</판시사항></PrecService>",
        )
        .unwrap();
        fs::write(
            meta_body.join("902.xml"),
            "<PrecService><판례정보일련번호>902</판례정보일련번호><사건명>폴백대조</사건명><사건번호>2025다902</사건번호><선고일자>20250102</선고일자><법원명>대법원</법원명><판시사항>폴백 대조</판시사항></PrecService>",
        )
        .unwrap();
        ingest_build_dir_with_case_meta(
            &build_out,
            &store_dir,
            Some("2026-12-25"),
            Some(&root.join("prec")),
        )
        .unwrap();
        let st = ServeState::load(&store_dir, None, None).unwrap();
        let detail = st.case_detail("PREC901").unwrap().unwrap();
        let titles: Vec<&str> = detail.sections.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            vec!["주문", "판결요지", "판시사항", "이유", "전문"],
            "인접 19(이유)와 20(전문)이 하나의 본문으로 합쳐지지 않고 분리되어야 함: {titles:?}"
        );
        assert!(!titles.contains(&"본문"), "1..=20 섹션이 본문으로 폴백되면 안 됨: {titles:?}");
        assert_eq!(
            detail.sections[3].text,
            "상고이유 제1점을 본다.\n원심의 판단은 정당하다.",
            "동일 섹션(19 이유) 내부 연속 조문은 하나로 병합되어야 함"
        );
        assert_eq!(
            detail.sections[4].text,
            "대법관 전원의 일치된 의견으로 주문과 같이 판결한다.",
            "인접한 20(전문)은 19(이유)와 합쳐지지 않고 별도 섹션으로 분리되어야 함"
        );

        let detail_fb = st.case_detail("PREC902").unwrap().unwrap();
        let titles_fb: Vec<&str> = detail_fb.sections.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles_fb, vec!["본문"], "일반 조문·미매핑 >=21 코드는 본문 폴백 유지: {titles_fb:?}");
        assert_eq!(
            detail_fb.sections[0].text,
            "일반 조문 코드 폴백 본문.\n미매핑 21번 섹션 폴백 본문."
        );
        let _ = fs::remove_dir_all(&root);
    }

        fn build_fixture_store_and_plane2(root: &Path) -> (PathBuf, Plane2Snapshot) {
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        fs::create_dir_all(build_out.join("shards")).unwrap();

        let laws_manifest = [
            json!({
                "kind": "법률", "bare_id": "001", "law_id": "law:001", "mst": "law:2001",
                "effective": "20260101", "promulgated": "20251201", "sha256": "s1",
                "ordin_shard": null, "superseded": false
            }),
            json!({
                "kind": "대통령령", "bare_id": "002", "law_id": "law:002", "mst": "law:2002",
                "effective": "20260201", "promulgated": "20260115", "sha256": "s2",
                "ordin_shard": null, "superseded": false
            }),
            json!({
                "kind": "조례", "bare_id": "003", "law_id": "ordin:003", "mst": "ordin:2003",
                "effective": "20260301", "promulgated": "20260215", "sha256": "s3",
                "ordin_shard": "p00", "superseded": false
            }),
        ];
        fs::write(
            build_out.join("laws_manifest.jsonl"),
            laws_manifest
                .iter()
                .map(|v| format!("{v}\n"))
                .collect::<String>(),
        )
        .unwrap();

        let refs = [
            json!({
                "src": "law:002", "src_name": "안전시행령", "src_art": 1000,
                "dst": "law:001", "dst_name": "안전기본법", "dst_art": 2000
            }),
            json!({
                "src": "ordin:003", "src_name": "서울시 안전조례", "src_art": 1000,
                "dst": "law:002", "dst_name": "안전시행령", "dst_art": 1000, "subs": [["장관", "시장"]]
            }),
        ];
        fs::write(
            build_out.join("refs.jsonl"),
            refs.iter().map(|v| format!("{v}\n")).collect::<String>(),
        )
        .unwrap();

        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            format!(
                "{}\n{}\n",
                json!({
                    "law": "law:001", "law_name": "안전기본법", "art": 2000, "para": 1, "item": 0,
                    "sent": 0, "idx": 0, "mod": "OBL", "subj": "관리자", "act": "보존",
                    "text": "관리자는 기록을 5년간 보존하여야 한다."
                }),
                json!({
                    "law": "law:002", "law_name": "안전시행령", "art": 1000, "para": 1, "item": 0,
                    "sent": 0, "idx": 1, "mod": "OBL", "subj": "운영자", "act": "제출",
                    "text": "운영자는 점검표를 제출하여야 한다."
                })
            ),
        )
        .unwrap();

        fs::write(
            build_out.join("conflicts.jsonl"),
            format!(
                "{}\n",
                json!({
                    "grade": "B",
                    "lean": "KLawC.Checks.C0001.clash_0",
                    "msg": "동일 행위 의무·금지 충돌",
                    "a": {"law": "law:001", "art": "제2조"},
                    "b": {"law": "law:002", "art": "제1조"}
                })
            ),
        )
        .unwrap();

        ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();

        // 과거 시점(2025-06-01)에는 구판 law:1001 만 유효하고 ordin:003 간선은 아직 시행 전(2026-03-01)인 Plane 2 이력
        let snap = Plane2Snapshot {
            versions: vec![
                LawVersion {
                    mst: "law:1001".into(),
                    law_id: "law:001".into(),
                    kind: "law".into(),
                    level: "법률".into(),
                    name: "안전기본법(구판)".into(),
                    promulgated: Some("2024-05-01".into()),
                    effective: "2024-06-01".into(),
                    valid: "[2024-06-01,2026-01-01)".into(),
                    defect_count: 0,
                    grade_counts: BTreeMap::new(),
                },
                LawVersion {
                    mst: "law:2001".into(),
                    law_id: "law:001".into(),
                    kind: "law".into(),
                    level: "법률".into(),
                    name: "안전기본법".into(),
                    promulgated: Some("2025-12-01".into()),
                    effective: "2026-01-01".into(),
                    valid: "[2026-01-01,)".into(),
                    defect_count: 0,
                    grade_counts: BTreeMap::new(),
                },
            ],
            articles: vec![
                ArticleItem {
                    mst: "law:1001".into(),
                    law_id: "law:001".into(),
                    part: "본칙".into(),
                    jo: 2,
                    jo_br: 0,
                    ord: 0,
                    title: "보존".into(),
                    text: "관리자는 기록을 3년간 보존하여야 한다.".into(),
                },
                ArticleItem {
                    mst: "law:1001".into(),
                    law_id: "law:001".into(),
                    part: "부칙:20240501".into(),
                    jo: 1,
                    jo_br: 0,
                    ord: 1,
                    title: "시행일".into(),
                    text: "이 법은 2024년 6월 1일부터 시행한다.".into(),
                },
            ],
            edges: vec![
                TemporalEdge {
                    src_law_id: "law:002".into(),
                    dst_law_id: "law:001".into(),
                    edge_kind: "cite".into(),
                    valid: "[2025-01-01,)".into(),
                },
                TemporalEdge {
                    src_law_id: "ordin:003".into(),
                    dst_law_id: "law:002".into(),
                    edge_kind: "junyong".into(),
                    valid: "[2026-03-01,)".into(),
                },
            ],
            findings: vec![],
        };
        (store_dir, snap)
    }

    /// N2: 같은 스토어에서 `owned` 와 `view` 백킹의 Plane 1 응답이 바이트 단위로 같아야 한다.
    /// 그래프 조회·검색·조문·영향 폐포·최단 경로·메트릭 그래프 블록을 모두 비교한다.
    #[test]
    fn plane1_endpoints_are_byte_identical_between_owned_and_view_backing() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_n2_equiv_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (fixture_store, _snap) = build_fixture_store_and_plane2(&dir.join("small"));
        let rich_store = dir.join("rich_store");
        write_synthetic_build_out(&dir.join("rich_build"), 40, 400, 240, 0x17);
        ingest_build_dir(&dir.join("rich_build"), &rich_store, Some("2026-12-17")).unwrap();

        for store_dir in [fixture_store, rich_store] {
            for with_plane2 in [false, true] {
                let plane2_small = || -> Option<Plane2Backend> {
                    if !with_plane2 {
                        return None;
                    }
                    let snap = Plane2Snapshot {
                        versions: vec![LawVersion {
                            mst: "law:2001".into(),
                            law_id: "law:001".into(),
                            kind: "law".into(),
                            level: "법률".into(),
                            name: "안전기본법".into(),
                            promulgated: Some("2025-12-01".into()),
                            effective: "2026-01-01".into(),
                            valid: "[2026-01-01,)".into(),
                            defect_count: 0,
                            grade_counts: BTreeMap::new(),
                        }],
                        articles: vec![ArticleItem {
                            mst: "law:2001".into(),
                            law_id: "law:001".into(),
                            part: "본칙".into(),
                            jo: 2,
                            jo_br: 0,
                            ord: 0,
                            title: String::new(),
                            text: "관리자는 기록을 5년간 보존하여야 한다.".into(),
                        }],
                        edges: vec![],
                        findings: vec![],
                    };
                    Some(Plane2Backend::Snapshot(snap))
                };
                let owned = ServeState::load_with_options_and_backing(
                    &store_dir,
                    plane2_small(),
                    None,
                    None,
                    false,
                    None,
                    Some(GraphBackingMode::Owned),
                )
                .unwrap();
                let view = ServeState::load_with_options_and_backing(
                    &store_dir,
                    plane2_small(),
                    None,
                    None,
                    false,
                    None,
                    Some(GraphBackingMode::View),
                )
                .unwrap();
                // S2: 기본 백킹인 mmap 도 같은 응답을 줘야 한다(백킹 3종 동치).
                let mmap_state = ServeState::load_with_options_and_backing(
                    &store_dir,
                    plane2_small(),
                    None,
                    None,
                    false,
                    None,
                    Some(GraphBackingMode::Mmap),
                )
                .unwrap();
                assert_eq!(owned.graph.kind(), "owned");
                assert_eq!(view.graph.kind(), "view");
                assert_eq!(mmap_state.graph.kind(), "view");
                assert_eq!(mmap_state.graph.backing_detail(), "mmap");
                assert_eq!(mmap_state.graph_backing_requested, "mmap");
                assert_eq!(owned.manifest, view.manifest);
                assert_eq!(owned.manifest, mmap_state.manifest);

                // 법령 목록: 스토어의 모든 law_id 로 검색 질의를 만든다.
                let mut law_ids: Vec<String> = Vec::new();
                for idx in 0..owned.graph.laws_len() {
                    law_ids.push(owned.graph.law(idx).unwrap().law_id.to_string());
                }
                let mut targets: Vec<String> = vec![
                    "/v1/health".into(),
                    "/v1/pipeline/status".into(),
                    "/v1/laws".into(),
                    "/v1/laws?q=law&limit=200".into(),
                    "/v1/laws?q=안전&kind=법률&limit=5".into(),
                    "/v1/laws?q=%EC%A1%B0%EB%A1%80&limit=7".into(),
                ];
                for lid in &law_ids {
                    let enc = url_encode(lid);
                    targets.push(format!("/v1/laws/{enc}"));
                    targets.push(format!("/v1/laws/{enc}/articles"));
                    targets.push(format!("/v1/laws/{enc}/impact"));
                    for other in law_ids.iter().take(8) {
                        targets.push(format!(
                            "/v1/laws/{enc}/shortest-path?from_law_id={}&max_hops=4",
                            url_encode(other)
                        ));
                    }
                }
                // 경로 인자·질의 인자 오류 처리도 같은 응답이어야 한다.
                targets.push("/v1/laws/%ZZ".into());
                targets.push("/v1/laws/law%3A001/shortest-path".into());
                targets.push("/v1/laws/law%3A001/shortest-path?from_law_id=law%3A002&max_hops=99".into());
                targets.push("/v1/nope".into());

                let mut compared = 0usize;
                for t in &targets {
                    let a = handle_request(&owned, "GET", t);
                    let b = handle_request(&view, "GET", t);
                    let c = handle_request(&mmap_state, "GET", t);
                    assert_eq!(a.status, b.status, "GET {t} 상태 코드 불일치");
                    assert_eq!(a.content_type, b.content_type, "GET {t} content-type 불일치");
                    assert_eq!(a.etag, b.etag, "GET {t} ETag 불일치");
                    assert_eq!(a.body, b.body, "GET {t} 본문 불일치");
                    assert_eq!(a.status, c.status, "GET {t} mmap 상태 코드 불일치");
                    assert_eq!(a.content_type, c.content_type, "GET {t} mmap content-type 불일치");
                    assert_eq!(a.etag, c.etag, "GET {t} mmap ETag 불일치");
                    assert_eq!(a.body, c.body, "GET {t} mmap 본문 불일치");
                    compared += 1;
                }
                assert!(
                    compared == 6 + law_ids.len() * 3 + law_ids.len() * law_ids.len().min(8) + 4,
                    "비교한 요청이 너무 적다: {compared} (laws={})",
                    law_ids.len()
                );

                // 메트릭: uptime·요청 카운터는 다르므로 그래프 블록만 비교한다.
                let a = owned.build_observability().to_json();
                let b = view.build_observability().to_json();
                let cm = mmap_state.build_observability().to_json();
                // 백킹 이름은 당연히 다르고, 크기·조문·간선·센티넬 수는 같아야 한다.
                for key in ["laws", "articles", "edges", "ext_sentinels"] {
                    assert_eq!(a["graph"][key], b["graph"][key], "graph.{key} 불일치");
                    assert_eq!(a["graph"][key], cm["graph"][key], "graph.{key} mmap 불일치");
                }
                assert_eq!(a["graph"]["backing"], "owned");
                assert_eq!(b["graph"]["backing"], "view");
                assert_eq!(cm["graph"]["backing"], "view");
                assert_eq!(cm["graph"]["requested_backing"], "mmap");
                assert_eq!(cm["graph"]["backing_fallback"], false);
                assert_eq!(a["storage"], b["storage"]);
                assert_eq!(a["storage"], cm["storage"]);
                let pa = owned.build_prometheus();
                let pb = view.build_prometheus();
                let pc = mmap_state.build_prometheus();
                for line in [
                    "klaw_serve_graph_backing_info{kind=\"owned\"} 1",
                    "klaw_serve_graph_laws",
                    "klaw_serve_graph_articles",
                    "klaw_serve_graph_edges",
                    "klaw_serve_graph_ext_sentinels",
                ] {
                    let ga: Vec<&str> = pa.lines().filter(|l| l.starts_with(line)).collect();
                    let gb: Vec<&str> = pb.lines().filter(|l| l.starts_with(line)).collect();
                    let gc: Vec<&str> = pc.lines().filter(|l| l.starts_with(line)).collect();
                    if line.ends_with("1") {
                        assert_eq!(ga.len(), 1, "owned 지표 누락: {line}");
                        assert!(!gb.iter().any(|l| l.contains("kind=\"owned\"")));
                        assert!(!gc.iter().any(|l| l.contains("kind=\"owned\"")));
                    } else {
                        assert_eq!(ga, gb, "지표 불일치: {line}");
                        assert_eq!(ga, gc, "mmap 지표 불일치: {line}");
                    }
                }
                assert!(pc.contains("klaw_serve_graph_backing_info{kind=\"view\"} 1"));
                assert!(pc.contains("klaw_serve_graph_backing_fallback{requested=\"mmap\"} 0"));
            }
        }
    }

    /// 시험용 무작위 법령 그래프(자기고리·순환·같은 (원천,대상) 다른 종류 간선·외부 센티넬 포함).
    /// 법령 id 는 서로 다르고 `법률:{i:04}` 로 오름차순이다.
    fn random_law_graph(seed: u64, n_laws: usize, n_edges: usize, n_ext: usize) -> KlawGraph {
        let mut state = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407)
            | 1;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        let laws: Vec<LawNode> = (0..n_laws)
            .map(|i| LawNode {
                law_id: format!("법률:{i:04}"),
                name: format!("시험법 {i}"),
                kind: "법률".into(),
                mst: format!("mst:{i:04}"),
                effective: "20260101".into(),
            })
            .collect();
        let kinds = [
            EdgeKind::Cite,
            EdgeKind::Junyong,
            EdgeKind::Delegate,
            EdgeKind::Amend,
        ];
        let mut edges: Vec<EdgeInput> = Vec::with_capacity(n_edges);
        for i in 0..n_edges {
            let src = next() % n_laws;
            let external = n_ext > 0 && next() % 4 == 0;
            let (dst_law, is_external) = if external {
                (format!("외부:{:04}", next() % n_ext), true)
            } else {
                (format!("법률:{:04}", next() % n_laws), false)
            };
            edges.push(EdgeInput {
                src_law: format!("법률:{src:04}"),
                dst_law,
                kind: kinds[i % kinds.len()],
                src_art_jo: (i % 7) as u32,
                dst_art_jo: (i % 5) as u32,
                is_external,
            });
        }
        KlawGraph::build("2026-12-17", laws, Vec::new(), edges)
    }

    /// S3-후속 1 동치: 무작위 그래프에서 최적화한 영향 폐포가 구현 전 참조 구현과 전 법령에서
    /// 같고(`law_id` 순서까지), 세 백킹(`owned`/`view`/`mmap`)이 같은 값을 준다.
    #[test]
    fn impact_closure_matches_reference_on_random_graphs_all_backings() {
        let dir = std::env::temp_dir().join(format!("klaw_impact_eq_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _cleanup = TempCleanup(dir.clone());
        let mut compared = 0usize;
        let cases = [
            (1u64, 1usize, 0usize, 0usize),
            (2, 2, 6, 1),
            (3, 12, 40, 3),
            (4, 60, 240, 7),
            (5, 120, 900, 12),
            (6, 200, 600, 0),
        ];
        for (seed, laws, edges, ext) in cases {
            let graph = random_law_graph(seed, laws, edges, ext);
            let bytes = graph.to_bytes();
            let heap_view = klaw_store::graph::KlawGraphView::from_bytes(&bytes)
                .unwrap_or_else(|e| panic!("seed={seed} 힙 뷰: {e}"));
            let path = dir.join(format!("g{seed}.klaw.graph"));
            fs::write(&path, &bytes).unwrap();
            let mmap_view = klaw_store::graph::KlawGraphView::from_file_mmap(&path)
                .unwrap_or_else(|e| panic!("seed={seed} mmap 뷰: {e}"));
            assert_eq!(heap_view.laws_len(), laws, "seed={seed} 법령 수");
            assert!(
                heap_view.ext_sentinels_len() <= ext,
                "seed={seed} 외부 센티넬 수가 생성한 종류보다 많다"
            );
            let stores = [
                GraphStore::owned(graph.clone()),
                GraphStore::view(heap_view),
                GraphStore::view(mmap_view),
            ];
            let ids: Vec<String> = graph.laws.iter().map(|l| l.law_id.clone()).collect();
            for store in &stores {
                for lid in &ids {
                    let fast = plane1_impact_closure_in(store, lid)
                        .unwrap_or_else(|| panic!("seed={seed} {lid}: 그래프에 있는 법령인데 None"));
                    let slow = plane1_impact_closure_reference(store, lid);
                    assert_eq!(
                        fast, slow,
                        "seed={seed} backing={} law={lid} 폐포 불일치",
                        store.backing_detail()
                    );
                    assert!(
                        fast.windows(2).all(|w| w[0] < w[1]),
                        "seed={seed} law={lid} 폐포가 오름차순·중복 없음이 아니다"
                    );
                    assert!(
                        !fast.iter().any(|s| s.starts_with("외부:")),
                        "외부 센티넬이 법령 폐포에 들어왔다: seed={seed} law={lid}"
                    );
                    compared += 1;
                }
                // 그래프에 없는 법령은 `None` 이고, 호출부는 원문 id 한 건으로 처리한다.
                assert!(plane1_impact_closure_in(store, "없는법령:9999").is_none());
            }
        }
        assert!(compared >= 1_000, "비교 횟수가 너무 적다: {compared}");
    }

    /// S3-후속 1 동치(스토어·HTTP 경로): 합성 스토어를 세 백킹으로 띄워 모든 법령의 `/impact`
    /// 응답이 참조 구현과 같고, 세 백킹의 응답 본문 바이트도 서로 같다.
    #[test]
    fn impact_closure_on_synthetic_store_matches_reference_and_backings() {
        let root = std::env::temp_dir().join(format!("klaw_impact_store_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store_dir = root.join("store");
        fs::create_dir_all(&store_dir).unwrap();
        let build_out = root.join("build_out");
        write_synthetic_build_out(&build_out, 400, 2_500, 0, 0x2b);
        ingest_build_dir(&build_out, &store_dir, Some("2026-12-17")).unwrap();
        let _ = fs::remove_dir_all(&build_out);
        let _cleanup = TempCleanup(root);
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        let mut compared = 0usize;
        for mode in [
            GraphBackingMode::Owned,
            GraphBackingMode::View,
            GraphBackingMode::Mmap,
        ] {
            let state = ServeState::load_with_options_and_backing(
                &store_dir, None, None, None, false, None, Some(mode),
            )
            .unwrap();
            let mut joined: Vec<u8> = Vec::new();
            for idx in 0..state.graph.laws_len() {
                let lid = state.graph.law_id(idx).unwrap().to_string();
                let enc = url_encode(&lid);
                let resp = handle_request(&state, "GET", &format!("/v1/laws/{enc}/impact"));
                assert_eq!(resp.status, 200, "{lid}");
                let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
                let got: Vec<String> =
                    serde_json::from_value(body["impacted_law_ids"].clone()).unwrap();
                let expected = plane1_impact_closure_reference(&state.graph, &lid);
                assert_eq!(got, expected, "{} {lid}", state.graph.backing_detail());
                assert_eq!(body["target_law_id"], serde_json::json!(lid));
                joined.extend_from_slice(&resp.body);
                compared += 1;
            }
            bodies.push(joined);
        }
        assert!(compared >= 1_200, "비교 횟수가 너무 적다: {compared}");
        assert_eq!(bodies[1], bodies[0], "owned/view 응답 본문 불일치");
        assert_eq!(bodies[2], bodies[0], "owned/mmap 응답 본문 불일치");
    }

    /// S3-후속 2 시험용 색인 항목. 한글·ASCII 대소문자·숫자·발음기호(2바이트)·짧은 필드를 섞어
    /// 역색인 경로와 선형 스캔 경로의 모든 분기를 건드린다. `law_id` 오름차순이다.
    fn mk_search_entry(law_id: &str, name: &str, kind: &str, level: &str) -> LawSearchEntry {
        let version = LawVersion {
            mst: format!("mst:{law_id}"),
            law_id: law_id.into(),
            kind: kind.into(),
            level: level.into(),
            name: name.into(),
            promulgated: None,
            effective: "2026-01-01".into(),
            valid: "[2026-01-01,)".into(),
            defect_count: 0,
            grade_counts: BTreeMap::new(),
        };
        LawSearchEntry {
            name_lc: version.name.to_ascii_lowercase(),
            law_id_lc: version.law_id.to_ascii_lowercase(),
            level_lc: version.level.to_ascii_lowercase(),
            kind_lc: version.kind.to_ascii_lowercase(),
            version,
        }
    }

    fn search_fixture_entries() -> Vec<LawSearchEntry> {
        let rows: [(&str, &str, &str, &str); 22] = [
            ("law:000001", "개인정보 보호법", "법률", "법률"),
            ("law:000002", "개인정보 보호법 시행령", "대통령령", "대통령령"),
            ("law:000003", "개인정보 보호법 시행규칙", "총리령", "총리령·부령"),
            ("law:000004", "민법", "법률", "법률"),
            ("law:000005", "민사소송법", "법률", "법률"),
            ("law:000006", "주민등록법", "법률", "법률"),
            ("law:000007", "주민등록법 시행령", "대통령령", "대통령령"),
            ("law:000008", "서울특별시 조례 제2020호", "조례", "조례"),
            ("law:000009", "부산광역시 개인정보보호 조례", "조례", "조례"),
            ("law:000010", "Alpha Privacy Act", "법률", "법률"),
            ("law:000011", "alpha privacy act enforcement decree", "대통령령", "대통령령"),
            ("law:000012", "데이터 산업진흥법", "법률", "법률"),
            ("law:000013", "데이터 산업진흥법 시행령", "대통령령", "대통령령"),
            ("law:000014", "Café 정보공개 규정", "행정규칙", "행정규칙"),
            ("law:000015", "정보공개법", "법률", "법률"),
            ("law:000016", "전자정부법", "법률", "법률"),
            ("law:000017", "전자정부법 시행령", "대통령령", "대통령령"),
            ("law:000018", "전자정부법 시행규칙", "총리령", "총리령·부령"),
            ("law:000019", "지능정보화 기본법", "법률", "법률"),
            ("law:000020", "개인정보 보호법 시행령 일부개정령", "대통령령", "대통령령"),
            ("law:000021", "act", "법률", "법률"),
            ("law:000022", "é", "법률", "법률"),
        ];
        rows.iter()
            .map(|(id, name, kind, level)| mk_search_entry(id, name, kind, level))
            .collect()
    }

    /// S3-후속 2 동치: 트라이그램 역색인 검색이 종전 선형 스캔과 결과·순서·상한까지 같다.
    /// 질의(빈 질의·1/2바이트·3바이트·긴 질의·대소문자·공백·없는 트라이그램)·종류 필터·상한을
    /// 전수 조합해 비교하고, 역색인 경로가 실제로 쓰이는지(조용한 폴백이 아닌지)도 본다.
    #[test]
    fn law_search_trigram_index_matches_scan_reference() {
        let entries = search_fixture_entries();
        let index = LawSearchTrigramIndex::build(&entries);
        let kind_index = LawKindIndex::build(&entries);
        let queries = [
            "", "   ", "법", "법률", "법 률", "개인정보", "개인정보 보호", "보호법",
            "시행령", "시행규칙", "민법", "주민등록", "조례", "데이터 산업", "전자정부",
            "law", "LAW", "Law:000010", "000123", "0001", "1", "00", "mst:law:000002",
            "alpha", "ALPHA PRIVACY", "privacy", "act", "café", "CAFÉ", "é", "정보공개",
            "zzzz", "ㄱㄴ", " 제2020호 ", "\t\t",
        ];
        let kind_filters = ["", "all", "ALL", "법률", "대통령령", "조례", "행정규칙", "없는종류"];
        let limits = [0usize, 1, 3, 20, 200, 10_000];
        let mut compared = 0usize;
        for q in queries {
            for kind in kind_filters {
                for limit in limits {
                    let fast = search_law_entries(&entries, &index, &kind_index, q, kind, limit);
                    let slow = search_law_entries_scan_reference(&entries, q, kind, limit);
                    let fast_ids: Vec<&str> = fast.iter().map(|v| v.law_id.as_str()).collect();
                    let slow_ids: Vec<&str> = slow.iter().map(|v| v.law_id.as_str()).collect();
                    assert_eq!(
                        fast_ids, slow_ids,
                        "q={q:?} kind={kind:?} limit={limit} 결과 불일치"
                    );
                    compared += 1;
                }
            }
        }
        assert!(compared >= 1_600, "비교 횟수가 너무 적다: {compared}");

        // 역색인이 실제로 후보를 줄이는지(조용한 폴백이 아닌지) 확인한다.
        let (keys, postings) = index.stats();
        assert!(keys > 100 && postings > entries.len(), "역색인이 비었다: keys={keys} postings={postings}");
        let narrow = index
            .candidate_postings("law:000010")
            .expect("3바이트 이상 질의는 역색인 경로");
        assert!(
            narrow.len() < entries.len(),
            "역색인이 후보를 좁히지 못했다: {} / {}",
            narrow.len(),
            entries.len()
        );
        // 2바이트 이하 질의와 빈 질의는 역색인으로 좁힐 수 없다(선형 스캔 경로).
        assert!(index.candidate_postings("é").is_none());
        assert!(index.candidate_postings("").is_none());
        // 색인에 없는 트라이그램은 빈 목록이다(선형 스캔과 같은 빈 결과).
        assert_eq!(index.candidate_postings("zzzz").map(|v| v.len()), Some(0));
        // 상한은 1..=200 으로 고정된다.
        assert_eq!(search_law_entries(&entries, &index, &kind_index, "", "", 0).len(), 1);
        assert_eq!(
            search_law_entries(&entries, &index, &kind_index, "", "", 10_000).len(),
            entries.len()
        );
    }

    /// S3-후속 2 동치(스토어·HTTP 경로): 합성 스토어를 세 백킹으로 띄워 `/v1/laws` 검색 본문이
    /// 참조(선형 스캔) 직렬화와 바이트 단위로 같다.
    #[test]
    fn law_search_endpoint_matches_reference_across_backings() {
        let root = std::env::temp_dir().join(format!("klaw_laws_search_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store_dir = root.join("store");
        fs::create_dir_all(&store_dir).unwrap();
        let build_out = root.join("build_out");
        write_synthetic_build_out(&build_out, 300, 1_200, 0, 0x3c);
        ingest_build_dir(&build_out, &store_dir, Some("2026-12-17")).unwrap();
        let _ = fs::remove_dir_all(&build_out);
        let _cleanup = TempCleanup(root);
        let queries = [
            "", "법", "법률", "합성법", "합성법 12", "law", "LAW", "law:000123", "000123",
            "0001", "1", "9", "대통령령", "조례", "zzzz", "시행", "  합성법 7  ",
        ];
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        let mut compared = 0usize;
        for mode in [
            GraphBackingMode::Owned,
            GraphBackingMode::View,
            GraphBackingMode::Mmap,
        ] {
            let state = ServeState::load_with_options_and_backing(
                &store_dir, None, None, None, false, None, Some(mode),
            )
            .unwrap();
            let mut joined: Vec<u8> = Vec::new();
            for q in queries {
                for kind in ["", "법률", "대통령령", "all"] {
                    for limit in ["1", "7", "50", "200"] {
                        let target = format!(
                            "/v1/laws?q={}&kind={}&limit={}",
                            url_encode(q),
                            url_encode(kind),
                            limit
                        );
                        let resp = handle_request(&state, "GET", &target);
                        assert_eq!(resp.status, 200, "{target}");
                        let expected = serde_json::to_vec(&search_law_entries_scan_reference(
                            state.law_search_index().unwrap(),
                            q,
                            kind,
                            limit.parse::<usize>().unwrap(),
                        ))
                        .unwrap();
                        assert_eq!(
                            resp.body,
                            expected,
                            "{target} 본문이 참조 구현과 다름 ({})",
                            state.graph.backing_detail()
                        );
                        joined.extend_from_slice(&resp.body);
                        compared += 1;
                    }
                }
            }
            bodies.push(joined);
        }
        assert!(compared >= 700, "비교 횟수가 너무 적다: {compared}");
        assert_eq!(bodies[1], bodies[0], "owned/view 검색 본문 불일치");
        assert_eq!(bodies[2], bodies[0], "owned/mmap 검색 본문 불일치");
    }

    fn env_usize(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(default)
    }

    /// `/proc/self/status` 의 `VmRSS`(바이트).
    fn proc_rss_bytes() -> Option<u64> {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
                return Some(kb * 1024);
            }
        }
        None
    }

    /// `/proc/self/status` 의 `VmRSS`·`RssAnon`·`RssFile`(바이트). mmap 백킹은 파일 페이지라
    /// 총 RSS 는 비슷해도 익명 메모리가 줄어드는 것을 보여야 한다.
    fn proc_rss_split() -> (Option<u64>, Option<u64>, Option<u64>) {
        let mut total = None;
        let mut anon = None;
        let mut file = None;
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return (None, None, None);
        };
        for line in status.lines() {
            let pick = |prefix: &str| -> Option<u64> {
                line.strip_prefix(prefix)
                    .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
                    .map(|kb: u64| kb * 1024)
            };
            if line.starts_with("VmRSS:") {
                total = pick("VmRSS:");
            } else if line.starts_with("RssAnon:") {
                anon = pick("RssAnon:");
            } else if line.starts_with("RssFile:") {
                file = pick("RssFile:");
            }
        }
        (total, anon, file)
    }

    /// 페이지 캐시에서 파일을 밀어낸다(가능한 경우). 콜드 오픈 측정에 쓴다.
    #[cfg(unix)]
    fn evict_file_cache(path: &Path) -> i32 {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
        }
        const POSIX_FADV_DONTNEED: i32 = 4;
        match fs::File::open(path) {
            Ok(f) => unsafe { posix_fadvise(f.as_raw_fd(), 0, 0, POSIX_FADV_DONTNEED) },
            Err(_) => -1,
        }
    }

    #[cfg(not(unix))]
    fn evict_file_cache(_path: &Path) -> i32 {
        -1
    }

    /// 벤치 스토어 위치. `/tmp` 가 작은 환경(tmpfs 128MiB 등)이 있어 리포지터리
    /// `target/` 아래를 쓴다(버전 관리 대상 아님). 규모별로 다른 디렉터리를 쓴다.
    fn bench_store_for(laws: usize, refs: usize, norms: usize) -> PathBuf {
        if let Ok(p) = std::env::var("KLAW_BENCH_STORE_DIR") {
            return PathBuf::from(p);
        }
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("bench_store_l{laws}_r{refs}_n{norms}"))
    }

    fn prepare_bench_store(dir: &Path, laws: usize, refs: usize, norms: usize) -> bool {
        let build_out = dir.join("build_out");
        if dir.join("CURRENT").is_file() {
            return false;
        }
        let _ = fs::remove_dir_all(&build_out);
        write_synthetic_build_out(&build_out, laws, refs, norms, 0x17);
        ingest_build_dir(&build_out, dir, Some("2026-12-17")).unwrap();
        let _ = fs::remove_dir_all(&build_out);
        true
    }

    /// 저장소 디렉터리의 모든 정규 파일 페이지 캐시를 비운다(콜드 오픈 측정). 실패는 무시.
    fn evict_store_file_cache(dir: &Path) {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                if ent.path().is_file() {
                    let _ = evict_file_cache(&ent.path());
                }
            }
        }
    }

    /// S1 측정: 세대 검증 지문 빠른 경로(`fast`)와 전체 SHA-256(`full`)의 콜드 오픈 시간·
    /// 기동 `VmRSS` 를 `owned`/`view`/`mmap` 세 백킹에서 새 프로세스로 잰다.
    ///
    /// `store_open` 은 `open_store_backing_with_verify`(스토어 열기+검증), `full_startup` 은
    /// `ServeState::load_with_serve_options`(매니페스트 적재·법령 검색 색인 포함)다.
    #[test]
    #[ignore = "S1 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml s1_bench -- --ignored --nocapture"]
    fn s1_bench_startup_verify_fast_vs_full_cold_open_and_rss() {
        let laws = env_usize("KLAW_BENCH_S1_LAWS", 60_000);
        let refs = env_usize("KLAW_BENCH_S1_REFS", 200_000);
        let norms = env_usize("KLAW_BENCH_S1_NORMS", 600_000);
        let dir = bench_store_for(laws, refs, norms);
        let generated = prepare_bench_store(&dir, laws, refs, norms);
        let manifest = klaw_store::manifest::load_current_manifest(&dir).unwrap();
        let graph_path = dir.join(&manifest.graph_file);
        let file_len = |f: &Option<String>| -> u64 {
            f.as_ref()
                .and_then(|n| fs::metadata(dir.join(n)).ok())
                .map(|m| m.len())
                .unwrap_or(0)
        };
        let graph_bytes = fs::metadata(&graph_path).map(|m| m.len()).unwrap_or(0);
        let norms_bytes = file_len(&manifest.norms_file);
        let idx_bytes = file_len(&manifest.norms_idx_file);
        let sidx_bytes = file_len(&manifest.norms_search_idx_file);
        let exe = std::env::current_exe().unwrap();
        let mut measured: BTreeMap<(String, String, String), serde_json::Value> = BTreeMap::new();
        for measure in ["store", "serve"] {
            for mode in ["owned", "view", "mmap"] {
                for verify in ["fast", "full"] {
                    evict_store_file_cache(&dir);
                    let evict_rc = evict_file_cache(&graph_path);
                    let child = std::process::Command::new(&exe)
                        .args([
                            "--ignored",
                            "--exact",
                            "tests::s1_bench_child_measure_startup",
                            "--nocapture",
                            "--test-threads=1",
                        ])
                        .env("KLAW_BENCH_STORE_DIR", &dir)
                        .env("KLAW_BENCH_BACKING", mode)
                        .env("KLAW_BENCH_VERIFY", verify)
                        .env("KLAW_BENCH_MEASURE", measure)
                        .output()
                        .unwrap();
                    let stdout = String::from_utf8_lossy(&child.stdout);
                    let stderr = String::from_utf8_lossy(&child.stderr);
                    let mut out = stdout
                        .lines()
                        .find_map(|l| {
                            l.split_once("BENCH528_CHILD ")
                                .and_then(|(_, t)| serde_json::from_str::<serde_json::Value>(t).ok())
                        })
                        .unwrap_or_else(|| {
                            panic!(
                                "{measure}/{mode}/{verify} 자식 측정 출력이 없습니다: status={:?}\nstdout={stdout}\nstderr={stderr}",
                                child.status
                            )
                        });
                    assert!(
                        child.status.success(),
                        "{measure}/{mode}/{verify} 자식 측정 실패: {}\n{stderr}",
                        child.status
                    );
                    if let Some(o) = out.as_object_mut() {
                        o.insert("cache_evict_rc".into(), json!(evict_rc));
                        o.insert("measurement".into(), json!("fresh_process"));
                        let open_us = o.get("open_us").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
                        o.insert("under_50ms".into(), json!(open_us < 50_000));
                    }
                    measured.insert(
                        (measure.to_string(), mode.to_string(), verify.to_string()),
                        out,
                    );
                }
            }
        }
        let mut top = json!({
            "bench": "serve_verify_seal_fast_vs_full",
            "laws": manifest.laws_count,
            "arts": manifest.arts_count,
            "edges": manifest.edges_count,
            "norms": manifest.norms_count,
            "requested_scale": {"laws": laws, "refs": refs, "norms": norms},
            "graph_bytes": graph_bytes,
            "norms_bytes": norms_bytes,
            "norms_idx_bytes": idx_bytes,
            "norms_search_idx_bytes": sidx_bytes,
        });
        let obj = top.as_object_mut().unwrap();
        for (measure, key) in [("store", "store_open"), ("serve", "full_startup")] {
            let mut by_mode = serde_json::Map::new();
            for mode in ["owned", "view", "mmap"] {
                by_mode.insert(
                    mode.to_string(),
                    json!({
                        "fast": measured[&(measure.to_string(), mode.to_string(), "fast".to_string())],
                        "full": measured[&(measure.to_string(), mode.to_string(), "full".to_string())],
                    }),
                );
            }
            obj.insert(key.to_string(), serde_json::Value::Object(by_mode));
        }
        println!("BENCH528 {top}");
        if generated && std::env::var("KLAW_BENCH_KEEP_STORE").ok().as_deref() != Some("1") {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[ignore = "S1 벤치 내부: s1_bench_startup_verify_fast_vs_full_cold_open_and_rss 이 새 프로세스에서 호출"]
    fn s1_bench_child_measure_startup() {
        let Ok(mode_env) = std::env::var("KLAW_BENCH_BACKING") else {
            return;
        };
        let Ok(verify_env) = std::env::var("KLAW_BENCH_VERIFY") else {
            return;
        };
        let store = std::env::var("KLAW_BENCH_STORE_DIR")
            .map(PathBuf::from)
            .expect("KLAW_BENCH_STORE_DIR 가 필요합니다");
        let mode = match mode_env.as_str() {
            "owned" => GraphBackingMode::Owned,
            "mmap" => GraphBackingMode::Mmap,
            _ => GraphBackingMode::View,
        };
        let verify = match verify_env.as_str() {
            "full" => StoreVerifyMode::Full,
            _ => StoreVerifyMode::Fast,
        };
        let measure = std::env::var("KLAW_BENCH_MEASURE").unwrap_or_else(|_| "serve".into());
        let rss_before = proc_rss_bytes();
        let started = Instant::now();

        if measure == "store" {
            let (m, g, rep) = open_store_backing_with_verify(&store, mode, verify).unwrap();
            let open_us = started.elapsed().as_micros() as u64;
            let rss_after = proc_rss_bytes();
            let (_, rss_anon, rss_file) = proc_rss_split();
            let kind = g.kind().to_string();
            let detail = g.backing_detail().to_string();
            let (laws_len, arts_len, edges) = (g.laws_len(), g.arts_len(), g.edge_count());
            std::hint::black_box((&m, &g));
            drop(g);
            drop(m);
            println!(
                "BENCH528_CHILD {}",
                json!({
                    "measure": "store",
                    "backing": mode.as_str(),
                    "verify": verify.as_str(),
                    "backing_kind": kind,
                    "backing_detail": detail,
                    "open_us": open_us,
                    "requested": rep.requested.as_str(),
                    "effective": rep.effective,
                    "full_sha256": rep.full_sha256,
                    "seal_note": rep.seal_note,
                    "rss_before_bytes": rss_before,
                    "rss_after_bytes": rss_after,
                    "rss_anon_after_bytes": rss_anon,
                    "rss_file_after_bytes": rss_file,
                    "laws": laws_len,
                    "arts": arts_len,
                    "edges": edges,
                })
            );
            return;
        }

        let state = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(mode),
                verify_mode: Some(verify),
                norms_mode: Some(NormLoadMode::Lazy),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let open_us = started.elapsed().as_micros() as u64;
        let rss_after = proc_rss_bytes();
        let (_, rss_anon, rss_file) = proc_rss_split();
        let kind = state.graph.kind().to_string();
        let detail = state.graph.backing_detail().to_string();
        let (laws_len, arts_len, edges) = (
            state.graph.laws_len(),
            state.graph.arts_len(),
            state.graph.edge_count(),
        );
        let norms_total = state.norms.total_count();
        let norms_index = state.norms.index_source();
        let requested = state.verify_requested;
        let effective = state.verify_effective;
        let full_sha256 = state.verify_full_sha256;
        let seal_note = state.verify_seal_note.clone();
        std::hint::black_box(&state);
        drop(state);
        println!(
            "BENCH528_CHILD {}",
            json!({
                "measure": "serve",
                "backing": mode.as_str(),
                "verify": verify.as_str(),
                "backing_kind": kind,
                "backing_detail": detail,
                "open_us": open_us,
                "requested": requested,
                "effective": effective,
                "full_sha256": full_sha256,
                "seal_note": seal_note,
                "rss_before_bytes": rss_before,
                "rss_after_bytes": rss_after,
                "rss_anon_after_bytes": rss_anon,
                "rss_file_after_bytes": rss_file,
                "laws": laws_len,
                "arts": arts_len,
                "edges": edges,
                "norms": norms_total,
                "norms_index": norms_index,
            })
        );
    }

    fn pctile(sorted: &[u64], p: f64) -> u64 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    fn latency_summary(mut values: Vec<u64>) -> serde_json::Value {
        values.sort_unstable();
        json!({
            "n": values.len(),
            "p50_us": pctile(&values, 0.50),
            "p95_us": pctile(&values, 0.95),
            "max_us": values.last().copied().unwrap_or(0),
            "sum_us": values.iter().sum::<u64>(),
        })
    }

    /// S3 벤치용 질의 묶음(합성 스토어 기준, 결정적 선택).
    fn s3_query_targets(laws: usize) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let pick = [0usize, 1, 10, 100, 1_000, 10_000, laws / 2, laws.saturating_sub(1)];
        for &i in pick.iter().filter(|i| **i < laws) {
            let lid = url_encode(&format!("law:{i:06}"));
            out.push(("law_version".into(), format!("/v1/laws/{lid}")));
            out.push(("articles".into(), format!("/v1/laws/{lid}/articles")));
            out.push(("impact".into(), format!("/v1/laws/{lid}/impact")));
            let from = url_encode(&format!("law:{:06}", (i + 1) % laws));
            out.push((
                "shortest_path".into(),
                format!("/v1/laws/{lid}/shortest-path?from_law_id={from}&max_hops=4"),
            ));
        }
        for q in [
            "/v1/laws?q=%ED%95%A9%EC%84%B1%EB%B2%95&kind=%EB%B2%95%EB%A5%A0&limit=20",
            "/v1/laws?q=000123&limit=20",
            "/v1/laws?q=law&limit=50",
            "/v1/laws?limit=50",
        ] {
            out.push(("law_search".into(), q.to_string()));
        }
        out
    }

    /// S3 측정: 기동(S1 이후 남은 비용을 지연 파생으로 덜어낸 뒤), 파생 상태 구축 비용,
    /// 주요 조회 경로 p50/p95. 새 프로세스에서 잰다.
    #[test]
    #[ignore = "S3 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml s3_bench -- --ignored --nocapture"]
    fn s3_bench_lazy_derived_startup_and_query_latency() {
        let laws = env_usize("KLAW_BENCH_S3_LAWS", 60_000);
        let refs = env_usize("KLAW_BENCH_S3_REFS", 200_000);
        let norms = env_usize("KLAW_BENCH_S3_NORMS", 600_000);
        let dir = bench_store_for(laws, refs, norms);
        let generated = prepare_bench_store(&dir, laws, refs, norms);
        let manifest = klaw_store::manifest::load_current_manifest(&dir).unwrap();
        let exe = std::env::current_exe().unwrap();
        let mut measured: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        for phase in ["startup", "derived", "queries"] {
            if std::env::var("KLAW_BENCH_NO_EVICT").ok().as_deref() != Some("1") {
                evict_store_file_cache(&dir);
            }
            let child = std::process::Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "tests::s3_bench_child_measure",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("KLAW_BENCH_STORE_DIR", &dir)
                .env("KLAW_BENCH_PHASE", phase)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&child.stdout);
            let stderr = String::from_utf8_lossy(&child.stderr);
            let val = stdout
                .lines()
                .find_map(|l| {
                    l.split_once("BENCH528_CHILD ")
                        .and_then(|(_, t)| serde_json::from_str::<serde_json::Value>(t).ok())
                })
                .unwrap_or_else(|| {
                    panic!(
                        "s3 phase {phase} 자식 측정 출력이 없습니다: status={:?}\nstdout={stdout}\nstderr={stderr}",
                        child.status
                    )
                });
            assert!(child.status.success(), "s3 phase {phase} 자식 실패: {}", child.status);
            measured.insert(phase.to_string(), val);
        }
        let top = json!({
            "bench": "serve_s3_lazy_derived_startup_and_queries",
            "laws": manifest.laws_count,
            "arts": manifest.arts_count,
            "edges": manifest.edges_count,
            "norms": manifest.norms_count,
            "requested_scale": {"laws": laws, "refs": refs, "norms": norms},
            "startup": measured["startup"],
            "derived": measured["derived"],
            "queries": measured["queries"],
        });
        println!("BENCH528 {top}");
        if generated && std::env::var("KLAW_BENCH_KEEP_STORE").ok().as_deref() != Some("1") {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[ignore = "S3 벤치 내부: s3_bench_lazy_derived_startup_and_query_latency 가 새 프로세스에서 호출"]
    fn s3_bench_child_measure() {
        let Ok(phase) = std::env::var("KLAW_BENCH_PHASE") else {
            return;
        };
        let store = std::env::var("KLAW_BENCH_STORE_DIR")
            .map(PathBuf::from)
            .expect("KLAW_BENCH_STORE_DIR 가 필요합니다");
        let opts = || ServeLoadOptions {
            graph_backing: Some(GraphBackingMode::Mmap),
            verify_mode: Some(StoreVerifyMode::Fast),
            norms_mode: Some(NormLoadMode::Lazy),
            ..ServeLoadOptions::default()
        };
        let started = Instant::now();
        let state = ServeState::load_with_serve_options(&store, None, None, opts()).unwrap();
        let load_us = started.elapsed().as_micros() as u64;
        let rss_after_load = proc_rss_bytes();
        let (_, rss_anon_load, rss_file_load) = proc_rss_split();

        if phase == "startup" {
            println!(
                "BENCH528_CHILD {}",
                json!({
                    "phase": "startup",
                    "load_us": load_us,
                    "rss_after_load_bytes": rss_after_load,
                    "rss_anon_after_load_bytes": rss_anon_load,
                    "rss_file_after_load_bytes": rss_file_load,
                    "derived_initialized": state.law_derived_initialized(),
                    "backing_kind": state.graph.kind(),
                    "verify_effective": state.verify_effective,
                    "norms_index": state.norms.index_source(),
                })
            );
            return;
        }

        let t = Instant::now();
        let d = state.law_derived().unwrap();
        let derived_us = t.elapsed().as_micros() as u64;
        let rss_after_derived = proc_rss_bytes();
        let (_, rss_anon_derived, rss_file_derived) = proc_rss_split();
        let manifest_rows = d.manifest_by_id.len();
        let bare_rows = d.bare_to_law_id.len();
        let search_entries = d.law_search_index.len();
        let t = Instant::now();
        let hits = state.search_laws("합성법", "", 20).unwrap().len();
        let first_search_after_derived_us = t.elapsed().as_micros() as u64;

        if phase == "derived" {
            println!(
                "BENCH528_CHILD {}",
                json!({
                    "phase": "derived",
                    "load_us": load_us,
                    "derived_us": derived_us,
                    "manifest_rows": manifest_rows,
                    "bare_rows": bare_rows,
                    "search_entries": search_entries,
                    "first_search_after_derived_us": first_search_after_derived_us,
                    "search_hits": hits,
                    "rss_after_load_bytes": rss_after_load,
                    "rss_after_derived_bytes": rss_after_derived,
                    "rss_anon_after_derived_bytes": rss_anon_derived,
                    "rss_file_after_derived_bytes": rss_file_derived,
                })
            );
            return;
        }

        // phase == "queries": 파생 상태를 워밍한 뒤 주요 조회 경로를 반복 측정한다.
        let manifest = klaw_store::manifest::load_current_manifest(&store).unwrap();
        let targets = s3_query_targets(manifest.laws_count);
        let mut by_kind: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let mut first_articles_us: Vec<u64> = Vec::new();
        let mut warmup_ran = false;
        for round in 0..8 {
            for (kind, t) in &targets {
                let started = Instant::now();
                let resp = handle_request(&state, "GET", t);
                let us = started.elapsed().as_micros() as u64;
                assert_eq!(resp.status, 200, "{t} -> {}", resp.status);
                if round == 0 && kind == "articles" {
                    first_articles_us.push(us);
                } else {
                    if !warmup_ran {
                        continue;
                    }
                    by_kind.entry(kind.clone()).or_default().push(us);
                }
            }
            if round == 0 {
                // 첫 바퀴(캐시 미스 포함)는 발열로 버리고 이후 바퀴만 집계한다.
                // 다만 `articles` 첫 조회 지연은 따로 남긴다.
                warmup_ran = true;
            }
        }
        let mut lat = serde_json::Map::new();
        for (kind, vals) in by_kind {
            lat.insert(kind, latency_summary(vals));
        }
        let (cached_laws, cached_bytes) = state.norms.cached();
        println!(
            "BENCH528_CHILD {}",
            json!({
                "phase": "queries",
                "load_us": load_us,
                "derived_us": derived_us,
                "rounds": 7,
                "targets": targets.len(),
                "latency": lat,
                "first_articles_us": first_articles_us,
                "norms_cache_laws": cached_laws,
                "norms_cache_bytes": cached_bytes,
            })
        );
    }

    /// S3-후속 1 측정: `/impact` 지연을 폐포 계산과 응답 직렬화로 나눠 잰다.
    /// 폐포 자체가 얼마나 줄었는지와, 남은 시간이 응답 페이로드(법령 id 수만 건 JSON)인지를
    /// 같은 스토어에서 구분하기 위한 것이다.
    #[test]
    #[ignore = "S3-후속 1 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml s3_f1_bench -- --ignored --nocapture"]
    fn s3_f1_bench_impact_closure_and_serialization() {
        #[derive(Serialize)]
        struct BorrowedImpact<'a> {
            target_law_id: &'a str,
            as_of: Option<&'a str>,
            plane: &'a str,
            impacted_law_ids: &'a [String],
        }
        let Ok(dir) = std::env::var("KLAW_BENCH_STORE_DIR") else {
            return;
        };
        let store = PathBuf::from(dir);
        let state = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(GraphBackingMode::Mmap),
                verify_mode: Some(StoreVerifyMode::Fast),
                norms_mode: Some(NormLoadMode::Lazy),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let laws = state.graph.laws_len();
        let pick: Vec<String> = [0usize, 1, 10, 100, 1_000, 10_000, laws / 2, laws.saturating_sub(1)]
            .iter()
            .filter(|i| **i < laws)
            .map(|i| state.graph.law_id(*i).unwrap().to_string())
            .collect();
        let mut closure_us: Vec<u64> = Vec::new();
        let mut serialize_us: Vec<u64> = Vec::new();
        let mut full_us: Vec<u64> = Vec::new();
        let mut materialize_us: Vec<u64> = Vec::new();
        let mut sizes: Vec<u64> = Vec::new();
        for round in 0..6 {
            for lid in &pick {
                let t = Instant::now();
                let ids = state.plane1_impact_closure_resolved(lid, lid);
                let c = t.elapsed().as_micros() as u64;
                // 같은 수의 법령 id 를 `String` 으로 만드는 값(폐포 순회 몫과 구분하기 위한 참고값).
                let t = Instant::now();
                let all: Vec<String> = (0..laws)
                    .filter_map(|i| state.graph.law_id(i).map(|s| s.to_string()))
                    .collect();
                let m = t.elapsed().as_micros() as u64;
                assert_eq!(all.len(), laws);
                let t = Instant::now();
                let body = serde_json::to_vec(&BorrowedImpact {
                    target_law_id: lid,
                    as_of: None,
                    plane: "plane1_csr",
                    impacted_law_ids: &ids,
                })
                .unwrap();
                let s = t.elapsed().as_micros() as u64;
                let t = Instant::now();
                let resp = handle_request(&state, "GET", &format!("/v1/laws/{}/impact", url_encode(lid)));
                let f = t.elapsed().as_micros() as u64;
                assert_eq!(resp.status, 200, "{lid}");
                assert_eq!(resp.body, body, "직렬화 측정 본문이 응답과 다름: {lid}");
                if round > 0 {
                    closure_us.push(c);
                    materialize_us.push(m);
                    serialize_us.push(s);
                    full_us.push(f);
                    sizes.push(resp.body.len() as u64);
                }
            }
        }
        println!(
            "BENCH528 {}",
            json!({
                "bench": "serve_s3_followup_impact_breakdown",
                "laws": laws,
                "edges": state.graph.edge_count(),
                "targets": pick.len(),
                "rounds": 5,
                "closure_us": latency_summary(closure_us),
                "materialize_all_ids_us": latency_summary(materialize_us),
                "serialize_us": latency_summary(serialize_us),
                "full_us": latency_summary(full_us),
                "body_bytes_max": sizes.iter().max().copied().unwrap_or(0),
                "body_bytes_min": sizes.iter().min().copied().unwrap_or(0),
            })
        );
    }

    /// S3-후속 2 측정: 트라이그램 역색인 구축 시간·크기와, 같은 스토어에서의 검색 지연을
    /// 종전 선형 스캔과 나란히 잰다(결과 동일성도 함께 확인한다).
    #[test]
    #[ignore = "S3-후속 2 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml s3_f2_bench -- --ignored --nocapture"]
    fn s3_f2_bench_law_search_index_and_latency() {
        let Ok(dir) = std::env::var("KLAW_BENCH_STORE_DIR") else {
            return;
        };
        let store = PathBuf::from(dir);
        let started = Instant::now();
        let state = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(GraphBackingMode::Mmap),
                verify_mode: Some(StoreVerifyMode::Fast),
                norms_mode: Some(NormLoadMode::Lazy),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let load_us = started.elapsed().as_micros() as u64;
        let rss_after_load = proc_rss_bytes();
        let started = Instant::now();
        let derived = state.law_derived().unwrap();
        let derived_us = started.elapsed().as_micros() as u64;
        let rss_after_derived = proc_rss_bytes();
        // 구축 시간을 색인 항목에서 다시 재 본다(파생 전체 시간에서 이 몫을 본다).
        let started = Instant::now();
        let rebuilt = LawSearchTrigramIndex::build(&derived.law_search_index);
        let trigram_build_us = started.elapsed().as_micros() as u64;
        let (keys, postings) = rebuilt.stats();
        drop(rebuilt);
        let started = Instant::now();
        let rebuilt_kinds = LawKindIndex::build(&derived.law_search_index);
        let kind_build_us = started.elapsed().as_micros() as u64;
        let (kind_values, kind_postings) = rebuilt_kinds.stats();
        drop(rebuilt_kinds);
        let rss_after_rebuild_drop = proc_rss_bytes();

        let laws = state.graph.laws_len();
        let mut cases: Vec<(String, String, usize)> = Vec::new();
        for target in s3_query_targets(laws) {
            if target.0 != "law_search" {
                continue;
            }
            let query = target.1.split_once('?').map(|(_, q)| q).unwrap_or("");
            let (mut q, mut kind, mut limit) = (String::new(), String::new(), 50usize);
            for (k, v) in query.split('&').filter_map(|p| p.split_once('=')) {
                let v = url_decode_for_bench(v);
                match k {
                    "q" => q = v,
                    "kind" => kind = v,
                    "limit" => limit = v.parse().unwrap_or(50),
                    _ => {}
                }
            }
            cases.push((q, kind, limit));
        }
        // 매치가 한 건뿐인 질의(종전에는 끝까지 스캔해야 했다).
        cases.push(("000123".into(), String::new(), 20));

        let mut new_us: Vec<u64> = Vec::new();
        let mut scan_us: Vec<u64> = Vec::new();
        let mut body_us: Vec<u64> = Vec::new();
        let mut per_case: Vec<Vec<u64>> = vec![Vec::new(); cases.len()];
        let hit_counts: Vec<usize> = cases
            .iter()
            .map(|(q, kind, limit)| state.search_laws(q, kind, *limit).unwrap().len())
            .collect();
        evict_store_file_cache(&store);
        for round in 0..6 {
            for (ci, (q, kind, limit)) in cases.iter().enumerate() {
                let started = Instant::now();
                let _fast = state.search_laws(q, kind, *limit).unwrap();
                let f = started.elapsed().as_micros() as u64;
                let started = Instant::now();
                let slow = search_law_entries_scan_reference(
                    derived.law_search_index.as_slice(),
                    q,
                    kind,
                    *limit,
                );
                let s = started.elapsed().as_micros() as u64;
                let started = Instant::now();
                let target = format!(
                    "/v1/laws?q={}&kind={}&limit={}",
                    url_encode(q),
                    url_encode(kind),
                    limit
                );
                let resp = handle_request(&state, "GET", &target);
                let b = started.elapsed().as_micros() as u64;
                assert_eq!(resp.status, 200, "{target}");
                assert_eq!(
                    resp.body,
                    serde_json::to_vec(&slow).unwrap(),
                    "{target} 본문이 선형 스캔과 다름"
                );
                if round > 0 {
                    new_us.push(f);
                    scan_us.push(s);
                    body_us.push(b);
                    per_case[ci].push(b);
                }
            }
        }
        println!(
            "BENCH528 {}",
            json!({
                "bench": "serve_s3_followup_law_search_index",
                "laws": laws,
                "load_us": load_us,
                "derived_us": derived_us,
                "trigram_build_us": trigram_build_us,
                "trigram_keys": keys,
                "trigram_postings": postings,
                "kind_build_us": kind_build_us,
                "kind_values": kind_values,
                "kind_postings": kind_postings,
                "rss_after_load_bytes": rss_after_load,
                "rss_after_derived_bytes": rss_after_derived,
                "rss_after_rebuild_drop_bytes": rss_after_rebuild_drop,
                "cases": cases.len(),
                "rounds": 5,
                "index_us": latency_summary(new_us),
                "scan_reference_us": latency_summary(scan_us),
                "endpoint_us": latency_summary(body_us),
                "hits": hit_counts,
                "per_case_p50_p95_us": cases
                    .iter()
                    .enumerate()
                    .map(|(ci, (q, kind, limit))| json!({
                        "q": q,
                        "kind": kind,
                        "limit": limit,
                        "hits": hit_counts[ci],
                        "p50_us": pctile(&{
                            let mut v = per_case[ci].clone();
                            v.sort_unstable();
                            v
                        }, 0.5),
                        "max_us": per_case[ci].iter().max().copied().unwrap_or(0),
                    }))
                    .collect::<Vec<_>>(),
            })
        );
    }

    fn url_decode_for_bench(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'%' if i + 2 < bytes.len() => {
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                    match u8::from_str_radix(hex, 16) {
                        Ok(v) => {
                            out.push(v);
                            i += 3;
                        }
                        Err(_) => {
                            out.push(bytes[i]);
                            i += 1;
                        }
                    }
                }
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// S3-후속 3 프로파일: `/v1/laws/{id}/articles` 첫 미스가 디스크 읽기와 파싱·조립 중
    /// 어느 몪인지 나눠 잰다. 규범 캐시 상한을 1로 두어 같은 법령도 매번 미스가 되게 하고,
    /// (1) 페이지 캐시를 비운 진짜 콜드 미스, (2) 페이지 캐시가 따뜻한 재미스(읽기+파싱만),
    /// (3) 규범을 이미 캐시에 넣은 뒤의 조문 조립을 차례로 잰다.
    #[test]
    #[ignore = "S3-후속 3 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml s3_f3_bench -- --ignored --nocapture --test-threads=1"]
    fn s3_f3_bench_articles_first_miss_cold_vs_warm() {
        let Ok(dir) = std::env::var("KLAW_BENCH_STORE_DIR") else {
            return;
        };
        let store = PathBuf::from(dir);
        let state = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(GraphBackingMode::Mmap),
                verify_mode: Some(StoreVerifyMode::Fast),
                norms_mode: Some(NormLoadMode::Lazy),
                norms_cache: Some(NormCacheLimits {
                    max_laws: 1,
                    max_bytes: 0,
                }),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let laws = state.graph.laws_len();
        let picks: Vec<String> = [0usize, 1, 10, 100, 1_000, 10_000, laws / 2, laws.saturating_sub(1)]
            .iter()
            .filter(|i| **i < laws)
            .map(|i| state.graph.law_id(*i).unwrap().to_string())
            .collect();

        // (1) 진짜 콜드: 규범 파일 페이지 캐시를 비우고 조문 엔드포인트를 바로 부른다.
        if let Some(nf) = state.manifest.norms_file.as_deref() {
            let _ = evict_file_cache(&store.join(nf));
        }
        let mut cold_endpoint: Vec<u64> = Vec::new();
        for lid in &picks {
            let target = format!("/v1/laws/{}/articles", url_encode(lid));
            let started = Instant::now();
            let resp = handle_request(&state, "GET", &target);
            cold_endpoint.push(started.elapsed().as_micros() as u64);
            assert_eq!(resp.status, 200, "{target}");
        }

        // (2) 페이지 캐시를 다시 비우고 규범 파일을 한 번 훑어 데운 뒤 같은 요청을 잰다
        //     (로드맵 S3-후속 3 의 프리페치 효과). 데우는 데 걸린 시간도 남긴다.
        if let Some(nf) = state.manifest.norms_file.as_deref() {
            let _ = evict_file_cache(&store.join(nf));
        }
        let started = Instant::now();
        let prefetched_bytes = state.prefetch_norms().unwrap();
        let prefetch_us = started.elapsed().as_micros() as u64;
        let mut prefetched_endpoint: Vec<u64> = Vec::new();
        for lid in &picks {
            let target = format!("/v1/laws/{}/articles", url_encode(lid));
            let started = Instant::now();
            let resp = handle_request(&state, "GET", &target);
            prefetched_endpoint.push(started.elapsed().as_micros() as u64);
            assert_eq!(resp.status, 200, "{target}");
        }

        // (3) 페이지 캐시는 따뜻하고 규범 캐시는 미스(상한 1)인 `get_law`, 그 직후의
        //     조문 엔드포인트(규범 캐시 적중 = 조립·직렬화 몪).
        let mut warm_get_law: Vec<u64> = Vec::new();
        let mut warm_endpoint: Vec<u64> = Vec::new();
        let mut norm_lines: Vec<u64> = Vec::new();
        for _ in 0..5 {
            for lid in &picks {
                let started = Instant::now();
                let got = state.norms.get_law(lid).unwrap();
                warm_get_law.push(started.elapsed().as_micros() as u64);
                norm_lines.push(got.as_ref().map(|v| v.len() as u64).unwrap_or(0));
                let target = format!("/v1/laws/{}/articles", url_encode(lid));
                let started = Instant::now();
                let resp = handle_request(&state, "GET", &target);
                warm_endpoint.push(started.elapsed().as_micros() as u64);
                assert_eq!(resp.status, 200, "{target}");
            }
        }
        let norms_per_law_p50 = {
            let mut v = norm_lines.clone();
            v.sort_unstable();
            pctile(&v, 0.5)
        };
        println!(
            "BENCH528 {}",
            json!({
                "bench": "serve_s3_followup_articles_first_miss",
                "laws": laws,
                "norms": state.manifest.norms_count,
                "targets": picks.len(),
                "norms_per_law_p50": norms_per_law_p50,
                "cold_endpoint_us": latency_summary(cold_endpoint),
                "prefetch_us": prefetch_us,
                "prefetch_bytes": prefetched_bytes,
                "prefetched_endpoint_us": latency_summary(prefetched_endpoint),
                "warm_get_law_us": latency_summary(warm_get_law),
                "warm_endpoint_us": latency_summary(warm_endpoint),
            })
        );
    }

    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }

    /// S2 A/B 측정: 백킹 3종(owned/view/mmap)의 콜드 기동·기동 RSS·파생 구축 시간·주요 쿼리 p50/p95·
    /// 응답 체크섬을 새 프로세스에서 잰다. 기본 백킹이 mmap 인 결정의 근거다.
    #[test]
    #[ignore = "S2 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml s2_bench -- --ignored --nocapture"]
    fn s2_bench_backing_ab_cold_startup_rss_and_queries() {
        let laws = env_usize("KLAW_BENCH_S2_LAWS", 60_000);
        let refs = env_usize("KLAW_BENCH_S2_REFS", 600_000);
        let norms = env_usize("KLAW_BENCH_S2_NORMS", 0);
        let dir = bench_store_for(laws, refs, norms);
        let generated = prepare_bench_store(&dir, laws, refs, norms);
        let manifest = klaw_store::manifest::load_current_manifest(&dir).unwrap();
        let graph_path = dir.join(&manifest.graph_file);
        let graph_bytes = fs::metadata(&graph_path).map(|m| m.len()).unwrap_or(0);
        let exe = std::env::current_exe().unwrap();
        let mut measured: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
        for measure in ["full", "queries"] {
            for mode in ["owned", "view", "mmap"] {
                if measure == "full" {
                    evict_store_file_cache(&dir);
                }
                let child = std::process::Command::new(&exe)
                    .args([
                        "--ignored",
                        "--exact",
                        "tests::s2_bench_child_measure",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env("KLAW_BENCH_STORE_DIR", &dir)
                    .env("KLAW_BENCH_BACKING", mode)
                    .env("KLAW_BENCH_S2_MEASURE", measure)
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&child.stdout);
                let stderr = String::from_utf8_lossy(&child.stderr);
                let val = stdout
                    .lines()
                    .find_map(|l| {
                        l.split_once("BENCH528_CHILD ")
                            .and_then(|(_, t)| serde_json::from_str::<serde_json::Value>(t).ok())
                    })
                    .unwrap_or_else(|| {
                        panic!(
                            "s2 {measure}/{mode} 자식 출력 없음: status={:?}\nstdout={stdout}\nstderr={stderr}",
                            child.status
                        )
                    });
                assert!(child.status.success(), "s2 {measure}/{mode} 자식 실패: {}", child.status);
                measured.insert((measure.to_string(), mode.to_string()), val);
            }
        }
        // 백킹 3종의 응답 체크섬이 같아야 동치다.
        let ck: Vec<u64> = ["owned", "view", "mmap"]
            .iter()
            .map(|m| {
                measured[&("queries".to_string(), m.to_string())]["response_checksum"]
                    .as_u64()
                    .unwrap_or(0)
            })
            .collect();
        assert!(ck[0] != 0 && ck.iter().all(|v| *v == ck[0]), "백킹별 응답 체크섬 불일치: {ck:?}");
        let top = json!({
            "bench": "serve_s2_backing_ab_cold_startup_rss_queries",
            "laws": manifest.laws_count,
            "arts": manifest.arts_count,
            "edges": manifest.edges_count,
            "norms": manifest.norms_count,
            "requested_scale": {"laws": laws, "refs": refs, "norms": norms},
            "graph_bytes": graph_bytes,
            "startup": {
                "owned": measured[&("full".to_string(), "owned".to_string())],
                "view": measured[&("full".to_string(), "view".to_string())],
                "mmap": measured[&("full".to_string(), "mmap".to_string())],
            },
            "queries": {
                "owned": measured[&("queries".to_string(), "owned".to_string())],
                "view": measured[&("queries".to_string(), "view".to_string())],
                "mmap": measured[&("queries".to_string(), "mmap".to_string())],
            },
        });
        println!("BENCH528 {top}");
        if generated && std::env::var("KLAW_BENCH_KEEP_STORE").ok().as_deref() != Some("1") {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[ignore = "S2 벤치 내부: s2_bench_backing_ab_cold_startup_rss_and_queries 가 새 프로세스에서 호출"]
    fn s2_bench_child_measure() {
        let Ok(mode_env) = std::env::var("KLAW_BENCH_BACKING") else {
            return;
        };
        let store = std::env::var("KLAW_BENCH_STORE_DIR")
            .map(PathBuf::from)
            .expect("KLAW_BENCH_STORE_DIR 가 필요합니다");
        let mode = match mode_env.as_str() {
            "owned" => GraphBackingMode::Owned,
            "view" => GraphBackingMode::View,
            _ => GraphBackingMode::Mmap,
        };
        let measure = std::env::var("KLAW_BENCH_S2_MEASURE").unwrap_or_else(|_| "full".into());
        let rss_before = proc_rss_bytes();
        let started = Instant::now();
        let state = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(mode),
                verify_mode: Some(StoreVerifyMode::Fast),
                norms_mode: Some(NormLoadMode::Lazy),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let open_us = started.elapsed().as_micros() as u64;
        let rss_after_load = proc_rss_bytes();
        let (_, rss_anon_load, rss_file_load) = proc_rss_split();
        let t = Instant::now();
        let d = state.law_derived().unwrap();
        let derived_us = t.elapsed().as_micros() as u64;
        let rss_after_derived = proc_rss_bytes();
        let (_, rss_anon_derived, rss_file_derived) = proc_rss_split();
        let manifest_rows = d.manifest_by_id.len();
        let search_entries = d.law_search_index.len();

        if measure == "full" {
            println!(
                "BENCH528_CHILD {}",
                json!({
                    "backing": mode.as_str(),
                    "actual_kind": state.graph.kind(),
                    "backing_detail": state.graph.backing_detail(),
                    "requested": state.graph_backing_requested,
                    "fallback": state.graph_backing_fallback.is_some(),
                    "verify_effective": state.verify_effective,
                    "open_us": open_us,
                    "derived_us": derived_us,
                    "manifest_rows": manifest_rows,
                    "search_entries": search_entries,
                    "rss_before_bytes": rss_before,
                    "rss_after_load_bytes": rss_after_load,
                    "rss_anon_after_load_bytes": rss_anon_load,
                    "rss_file_after_load_bytes": rss_file_load,
                    "rss_after_derived_bytes": rss_after_derived,
                    "rss_anon_after_derived_bytes": rss_anon_derived,
                    "rss_file_after_derived_bytes": rss_file_derived,
                })
            );
            return;
        }

        // queries: 파생 상태를 워밍한 뒤 주요 조회 경로 지연을 잰다.
        let targets = s3_query_targets(state.graph.laws_len());
        let mut by_kind: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let mut checksum: u64 = 0;
        for round in 0..5 {
            for (kind, t) in &targets {
                let started = Instant::now();
                let resp = handle_request(&state, "GET", t);
                let us = started.elapsed().as_micros() as u64;
                assert_eq!(resp.status, 200, "{t} -> {}", resp.status);
                if round > 0 {
                    by_kind.entry(kind.clone()).or_default().push(us);
                }
                let mut buf = Vec::with_capacity(resp.body.len() + 8);
                buf.extend_from_slice(&(resp.status as u32).to_le_bytes());
                buf.extend_from_slice(&resp.body);
                checksum = checksum.wrapping_mul(1099511628211) ^ fnv1a64(&buf);
            }
        }
        let mut lat = serde_json::Map::new();
        for (kind, vals) in by_kind {
            lat.insert(kind, latency_summary(vals));
        }
        println!(
            "BENCH528_CHILD {}",
            json!({
                "backing": mode.as_str(),
                "actual_kind": state.graph.kind(),
                "backing_detail": state.graph.backing_detail(),
                "open_us": open_us,
                "derived_us": derived_us,
                "rounds": 4,
                "targets": targets.len(),
                "latency": lat,
                "response_checksum": checksum,
            })
        );
    }

    /// N2 측정: 같은 스토어를 `owned` 와 `view` 로 열 때의 기동 `VmRSS` 와 콜드 오픈 시간.
    ///
    /// `graph` 측정은 그래프 파일 열기만(규범·매니페스트 제외), `full` 측정은
    /// `ServeState` 전체 기동이다. 두 값 모두 새 프로세스에서 잰다.
    #[test]
    #[ignore = "N2 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml n2_bench -- --ignored --nocapture"]
    fn n2_bench_graph_backing_startup_rss_and_cold_open() {
        let laws = env_usize("KLAW_BENCH_N2_LAWS", 60_000);
        let refs = env_usize("KLAW_BENCH_N2_REFS", 600_000);
        let norms = env_usize("KLAW_BENCH_N2_NORMS", 120_000);
        let dir = bench_store_for(laws, refs, norms);
        let generated = prepare_bench_store(&dir, laws, refs, norms);
        let manifest = klaw_store::manifest::load_current_manifest(&dir).unwrap();
        let graph_path = dir.join(&manifest.graph_file);
        let graph_bytes = fs::metadata(&graph_path).map(|m| m.len()).unwrap_or(0);
        let norms_bytes = manifest
            .norms_file
            .as_ref()
            .and_then(|f| fs::metadata(dir.join(f)).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let exe = std::env::current_exe().unwrap();
        let mut measured: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
        for measure in ["graph", "full"] {
            for mode in ["owned", "view", "mmap"] {
                let evict_rc = evict_file_cache(&graph_path);
                let child = std::process::Command::new(&exe)
                    .args([
                        "--ignored",
                        "--exact",
                        "tests::n2_bench_child_measure_startup",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env("KLAW_BENCH_STORE_DIR", &dir)
                    .env("KLAW_BENCH_BACKING", mode)
                    .env("KLAW_BENCH_MEASURE", measure)
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&child.stdout);
                let stderr = String::from_utf8_lossy(&child.stderr);
                let mut out = stdout
                    .lines()
                    .find_map(|l| {
                        l.split_once("BENCH528_CHILD ")
                            .and_then(|(_, t)| serde_json::from_str::<serde_json::Value>(t).ok())
                    })
                    .unwrap_or_else(|| {
                        panic!(
                            "{measure}/{mode} 자식 측정 출력이 없습니다: status={:?}\nstdout={stdout}\nstderr={stderr}",
                            child.status
                        )
                    });
                assert!(
                    child.status.success(),
                    "{measure}/{mode} 자식 측정 실패: {}",
                    child.status
                );
                if let Some(o) = out.as_object_mut() {
                    o.insert("cache_evict_rc".into(), json!(evict_rc));
                    o.insert("measurement".into(), json!("fresh_process"));
                    o.insert("scale".into(), json!(measure));
                }
                measured.insert((measure.to_string(), mode.to_string()), out);
            }
        }
        let pct = |a: u64, b: u64| {
            if a == 0 {
                0.0
            } else {
                (((a as f64 - b as f64) * 10000.0 / a as f64).round()) / 100.0
            }
        };
        let graph_owned_rss = measured[&("graph".to_string(), "owned".to_string())]["rss_after_bytes"]
            .as_u64()
            .unwrap_or(0);
        let graph_view_rss = measured[&("graph".to_string(), "view".to_string())]["rss_after_bytes"]
            .as_u64()
            .unwrap_or(0);
        let full_owned_rss = measured[&("full".to_string(), "owned".to_string())]["rss_after_bytes"]
            .as_u64()
            .unwrap_or(0);
        let full_view_rss = measured[&("full".to_string(), "view".to_string())]["rss_after_bytes"]
            .as_u64()
            .unwrap_or(0);
        let graph_mmap_rss = measured[&("graph".to_string(), "mmap".to_string())]["rss_after_bytes"]
            .as_u64()
            .unwrap_or(0);
        let full_mmap_rss = measured[&("full".to_string(), "mmap".to_string())]["rss_after_bytes"]
            .as_u64()
            .unwrap_or(0);
        println!(
            "BENCH528 {}",
            json!({
                "bench": "serve_graph_backing_startup",
                "laws": manifest.laws_count,
                "arts": manifest.arts_count,
                "edges": manifest.edges_count,
                "norms": manifest.norms_count,
                "requested_scale": {"laws": laws, "refs": refs, "norms": norms},
                "graph_bytes": graph_bytes,
                "norms_bytes": norms_bytes,
                "graph_only": {
                    "owned": measured[&("graph".to_string(), "owned".to_string())],
                    "view": measured[&("graph".to_string(), "view".to_string())],
                    "mmap": measured[&("graph".to_string(), "mmap".to_string())],
                    "rss_reduction_pct": pct(graph_owned_rss, graph_view_rss),
                    "mmap_rss_reduction_pct": pct(graph_owned_rss, graph_mmap_rss),
                },
                "full_startup": {
                    "owned": measured[&("full".to_string(), "owned".to_string())],
                    "view": measured[&("full".to_string(), "view".to_string())],
                    "mmap": measured[&("full".to_string(), "mmap".to_string())],
                    "rss_reduction_pct": pct(full_owned_rss, full_view_rss),
                    "mmap_rss_reduction_pct": pct(full_owned_rss, full_mmap_rss),
                },
            })
        );
        if generated && std::env::var("KLAW_BENCH_KEEP_STORE").ok().as_deref() != Some("1") {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[ignore = "N2 벤치 내부: n2_bench_graph_backing_startup_rss_and_cold_open 이 새 프로세스에서 호출"]
    fn n2_bench_child_measure_startup() {
        let Ok(mode_env) = std::env::var("KLAW_BENCH_BACKING") else {
            // 부모가 띄운 자식이 아니다(테스트 필터에 함께 걸린 경우).
            return;
        };
        let store = std::env::var("KLAW_BENCH_STORE_DIR")
            .map(PathBuf::from)
            .expect("KLAW_BENCH_STORE_DIR 가 필요합니다");
        let mode = match mode_env.as_str() {
            "owned" => GraphBackingMode::Owned,
            "mmap" => GraphBackingMode::Mmap,
            _ => GraphBackingMode::View,
        };
        let measure = std::env::var("KLAW_BENCH_MEASURE").unwrap_or_else(|_| "full".into());
        let manifest = klaw_store::manifest::load_current_manifest(&store).unwrap();

        if measure == "graph" {
            let rss_before = proc_rss_bytes();
            let started = Instant::now();
            // 측정 중에는 연 그래프를 살려 둔다(중간에 버리면 RSS 가 줄어 실제 상주량을 못 잰다).
            let opened = match mode {
                GraphBackingMode::View => {
                    GraphStore::view(klaw_store::manifest::open_graph_view(&store, &manifest).unwrap())
                }
                GraphBackingMode::Owned => {
                    GraphStore::owned(klaw_store::manifest::open_graph_owned(&store, &manifest).unwrap())
                }
                GraphBackingMode::Mmap => {
                    GraphStore::view(klaw_store::manifest::open_graph_mmap(&store, &manifest).unwrap())
                }
            };
            let open_us = started.elapsed().as_micros();
            let rss_after = proc_rss_bytes();
            let (_, rss_anon_after, rss_file_after) = proc_rss_split();
            let kind = opened.backing_detail();
            let (laws_len, arts_len, edges) =
                (opened.laws_len(), opened.arts_len(), opened.edge_count());
            std::hint::black_box(&opened);
            drop(opened);
            // 참고: 웜 캐시에서 읽기와 파싱을 분리해 CPU 비용을 본다(콜드 오픈 해석용).
            let path = store.join(&manifest.graph_file);
            let t = Instant::now();
            let raw = fs::read(&path).unwrap();
            let warm_read_us = t.elapsed().as_micros();
            let t = Instant::now();
            let v = klaw_store::graph::KlawGraphView::from_shared(std::sync::Arc::new(raw.clone()))
                .unwrap();
            let view_parse_us = t.elapsed().as_micros();
            drop(v);
            let t = Instant::now();
            let g = KlawGraph::from_bytes(&raw).unwrap();
            let owned_parse_us = t.elapsed().as_micros();
            drop(g);
            // mmap 경로를 해시 검증 없이(매핑+레이아웃 검증만) 재어, 검증 비용과 매핑 비용을 가른다.
            let t = Instant::now();
            let mv = klaw_store::graph::KlawGraphView::from_file_mmap(&path).unwrap();
            let mmap_open_nohash_us = t.elapsed().as_micros();
            drop(mv);
            let parts = Some((warm_read_us, view_parse_us, owned_parse_us));
            println!(
                "BENCH528_CHILD {}",
                json!({
                    "backing": mode.as_str(),
                    "backing_detail": kind,
                    "open_us": open_us,
                    "rss_before_bytes": rss_before,
                    "rss_after_bytes": rss_after,
                    "rss_anon_after_bytes": rss_anon_after,
                    "rss_file_after_bytes": rss_file_after,
                    "laws": laws_len,
                    "arts": arts_len,
                    "edges": edges,
                    "warm_read_us": parts.map(|p| p.0),
                    "view_parse_us": parts.map(|p| p.1),
                    "owned_parse_us": parts.map(|p| p.2),
                    "mmap_open_nohash_us": mmap_open_nohash_us,
                })
            );
            return;
        }

        let rss_before = proc_rss_bytes();
        let started = Instant::now();
        let state = ServeState::load_with_options_and_backing(
            &store, None, None, None, false, None, Some(mode),
        )
        .unwrap();
        let open_us = started.elapsed().as_micros();
        let rss_after = proc_rss_bytes();
        let kind = state.graph.kind().to_string();
        let backing_detail = state.graph.backing_detail().to_string();
        let requested = state.graph_backing_requested.to_string();
        let fallback = state.graph_backing_fallback.is_some();
        let (laws_len, arts_len, edges) = (
            state.graph.laws_len(),
            state.graph.arts_len(),
            state.graph.edge_count(),
        );
        drop(state);

        // 웜 캐시 재열기(같은 프로세스) — 파일이 이미 페이지 캐시에 있는 상태의 비용.
        let started = Instant::now();
        let state2 = ServeState::load_with_options_and_backing(
            &store, None, None, None, false, None, Some(mode),
        )
        .unwrap();
        let warm_open_us = started.elapsed().as_micros();
        assert_eq!(state2.graph.kind(), kind);
        println!(
            "BENCH528_CHILD {}",
            json!({
                "backing": kind,
                "backing_detail": backing_detail,
                "requested": requested,
                "fallback": fallback,
                "open_us": open_us,
                "warm_open_us": warm_open_us,
                "rss_before_bytes": rss_before,
                "rss_after_bytes": rss_after,
                "laws": laws_len,
                "arts": arts_len,
                "edges": edges,
            })
        );
    }

    #[test]
    fn load_norms_rejects_count_mismatch_against_manifest() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_n3_count_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        fs::create_dir_all(&dir).unwrap();
        let fname = "norms.v1.jsonl";
        let line = json!({
            "norm_key": "00", "law_id": "law:001", "law_name": "시험법", "jo": 1, "jo_br": 0,
            "para": 1, "item": 0, "rec_kind": "norm", "modality": "OBL",
            "subj": "관리자", "act": "보존", "text": "본문"
        });
        fs::write(dir.join(fname), format!("{line}\n{line}\n")).unwrap();
        let manifest = klaw_store::manifest::load_current_manifest(&dir).ok();
        assert!(manifest.is_none());
        // 매니페스트를 손으로 만들어 개수 불일치만 시험한다(SHA 검증 앞단의 방어선).
        let m = StoreManifest {
            version: 1,
            snap_date: "2026-12-17".into(),
            laws_count: 1,
            arts_count: 0,
            edges_count: 0,
            ext_sentinels_count: 0,
            graph_file: "klaw.graph".into(),
            graph_sha256: String::new(),
            laws_manifest_file: "laws_manifest.jsonl".into(),
            laws_manifest_sha256: String::new(),
            provenance_file: None,
            provenance_sha256: None,
            units_pack_file: None,
            units_pack_sha256: None,
            units_idx_file: None,
            units_idx_sha256: None,
            total_units_count: 0,
            unique_units_count: 0,
            norms_file: Some(fname.into()),
            norms_sha256: Some(String::new()),
            norms_count: 3,
            norms_search_idx_file: None,
            norms_search_idx_sha256: None,
            norms_idx_file: None,
            norms_idx_sha256: None,
            conflicts_file: None,
            conflicts_sha256: None,
            conflicts_count: 0,
            unit_surfaces_file: None,
            unit_surfaces_sha256: None,
            abbreviations_file: None,
            abbreviations_sha256: None,
            cases_file: None,
            cases_sha256: None,
            cases_count: 0,
            law_slices_file: None,
            law_slices_sha256: None,
            ingest_src_hash: None,
            ingest_fingerprint: None,
        };
        for mode in [NormLoadMode::Lazy, NormLoadMode::Eager] {
            let err = load_norms(&dir, &m, mode, NormCacheLimits::default(), true).unwrap_err();
            assert!(err.contains("불일치"), "{mode:?}: {err}");
        }
        // 개수가 맞으면 두 모드 모두 열린다.
        let mut ok = m.clone();
        ok.norms_count = 2;
        for mode in [NormLoadMode::Lazy, NormLoadMode::Eager] {
            let backing = load_norms(&dir, &ok, mode, NormCacheLimits::default(), true).unwrap();
            assert_eq!(backing.total_count(), 2);
            assert_eq!(backing.get_law("law:001").unwrap().unwrap().len(), 2);
        }
    }

    /// N3: 같은 스토어에서 규범 지연 적재(`lazy`)와 전량 상주(`eager`)의 조문 응답이 같아야 한다.
    #[test]
    fn articles_responses_are_byte_identical_between_lazy_and_eager_norms() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_n3_equiv_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        write_synthetic_build_out(&dir.join("build"), 30, 200, 900, 0x3a3);
        let store = dir.join("store");
        ingest_build_dir(&dir.join("build"), &store, Some("2026-12-17")).unwrap();
        assert!(klaw_store::manifest::load_current_manifest(&store)
            .unwrap()
            .norms_file
            .is_some());

        let load = |mode: NormLoadMode| {
            ServeState::load_with_serve_options(
                &store,
                None,
                None,
                ServeLoadOptions {
                    norms_mode: Some(mode),
                    ..ServeLoadOptions::default()
                },
            )
            .unwrap()
        };
        let lazy = load(NormLoadMode::Lazy);
        let eager = load(NormLoadMode::Eager);
        assert_eq!(lazy.norms.mode(), "lazy");
        assert_eq!(eager.norms.mode(), "eager");
        assert_eq!(lazy.norms.total_count(), eager.norms.total_count());
        assert_eq!(
            handle_request(&lazy, "GET", "/v1/pipeline/status").body,
            handle_request(&eager, "GET", "/v1/pipeline/status").body
        );

        // 지연 적재는 기동 직후 캐시가 비어 있다(전량 상주가 아니다).
        let lazy_cold = lazy.build_observability().to_json();
        assert_eq!(lazy_cold["norms"]["mode"], "lazy");
        assert_eq!(lazy_cold["norms"]["cached_laws"], 0);
        let eager_cold = eager.build_observability().to_json();
        assert_eq!(eager_cold["norms"]["mode"], "eager");

        let mut law_ids = Vec::new();
        for idx in 0..lazy.graph.laws_len() {
            law_ids.push(lazy.graph.law(idx).unwrap().law_id.to_string());
        }
        let mut with_text = 0usize;
        for lid in &law_ids {
            let path = format!("/v1/laws/{}/articles", url_encode(lid));
            let a = handle_request(&lazy, "GET", &path);
            let b = handle_request(&eager, "GET", &path);
            assert_eq!(a.status, 200, "{lid} articles 상태: {}", a.status);
            assert_eq!(a.body, b.body, "{lid} 조문 본문 불일치");
            if String::from_utf8_lossy(&a.body).contains("보존하여야 한다") {
                with_text += 1;
            }
        }
        assert!(with_text >= 20, "본문이 있는 법령이 너무 적다: {with_text}");

        let la = lazy.build_observability().to_json();
        let ea = eager.build_observability().to_json();
        assert_eq!(la["norms"]["total"], ea["norms"]["total"]);
        assert_eq!(la["norms"]["mode"], "lazy");
        assert_eq!(ea["norms"]["mode"], "eager");
        // 조회 뒤에는 지연 적재도 그 법령들을 캐시에 담는다(상한 안에서).
        assert!(la["norms"]["cached_laws"].as_u64().unwrap() > 0);
        assert!(la["norms"]["cache_bytes"].as_u64().unwrap() > 0);
        assert_eq!(ea["norms"]["cached_laws"], law_ids.len() as u64);
        let prom = lazy.build_prometheus();
        assert!(prom.contains("klaw_serve_norms_mode_info{mode=\"lazy\"} 1"));
        assert!(prom.contains(&format!("klaw_serve_norms_total {}", lazy.norms.total_count())));
    }

    /// N3 후속: 세대 색인 아티팩트로 연 상태와 파일 스캔으로 연 상태의 응답이 같고,
    /// 지표가 실제 경로(`artifact`/`scan`)를 가리켜야 한다.
    #[test]
    fn norms_index_artifact_matches_scan_and_is_reported() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_n3_index_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        write_synthetic_build_out(&dir.join("build"), 24, 120, 600, 0x51d);
        let store = dir.join("store");
        ingest_build_dir(&dir.join("build"), &store, Some("2026-12-17")).unwrap();
        let manifest = klaw_store::manifest::load_current_manifest(&store).unwrap();
        assert!(
            manifest.norms_idx_file.is_some(),
            "세대 적재가 law_id->offset 색인을 쓰지 않았다"
        );

        let load = |use_index: bool| {
            ServeState::load_with_serve_options(
                &store,
                None,
                None,
                ServeLoadOptions {
                    norms_mode: Some(NormLoadMode::Lazy),
                    norms_index: Some(use_index),
                    ..ServeLoadOptions::default()
                },
            )
            .unwrap()
        };
        let with_idx = load(true);
        let without = load(false);
        let idx_json = with_idx.build_observability().to_json();
        let scan_json = without.build_observability().to_json();
        assert_eq!(idx_json["norms"]["index"], "artifact");
        assert_eq!(scan_json["norms"]["index"], "scan");
        assert_eq!(idx_json["norms"]["total"], manifest.norms_count as u64);
        assert_eq!(idx_json["norms"]["total"], scan_json["norms"]["total"]);
        let prom = with_idx.build_prometheus();
        assert!(
            prom.contains("klaw_serve_norms_index_info{source=\"artifact\"} 1"),
            "{prom}"
        );
        assert!(without
            .build_prometheus()
            .contains("klaw_serve_norms_index_info{source=\"scan\"} 1"));

        // 같은 스토어에서 색인 경로·스캔 경로의 조문 응답이 바이트 단위로 같다.
        assert_eq!(
            handle_request(&with_idx, "GET", "/v1/pipeline/status").body,
            handle_request(&without, "GET", "/v1/pipeline/status").body
        );
        let mut compared = 0usize;
        for i in 0..with_idx.graph.laws_len() {
            let lid = with_idx.graph.law(i).unwrap().law_id.to_string();
            let path = format!("/v1/laws/{}/articles", url_encode(&lid));
            let a = handle_request(&with_idx, "GET", &path);
            let b = handle_request(&without, "GET", &path);
            assert_eq!(a.status, 200, "{lid} 상태 {}", a.status);
            assert_eq!(a.body, b.body, "{lid} 조문 본문이 색인 경로와 스캔 경로에서 다르다");
            compared += 1;
        }
        assert!(compared >= 20, "비교한 법령이 너무 적다: {compared}");

        // 색인 파일을 지우면 다음 기동은 스캔으로 되돌아간다(하위 호환).
        let idx_name = manifest.norms_idx_file.clone().unwrap();
        fs::remove_file(store.join(&idx_name)).unwrap();
        // 현재 세대 매니페스트가 색인을 가리키므로 스토어 검증은 실패하지만(파일 누락),
        // 적재기 수준에서는 색인 없이도 같은 값을 준다.
        let norms_path = store.join(manifest.norms_file.as_ref().unwrap());
        let fallback = klaw_store::norms::NormStore::open_indexed(
            &norms_path,
            Some(&store.join(&idx_name)),
            manifest.norms_sha256.as_deref(),
            NormCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(fallback.index_source().as_str(), "scan");
        assert_eq!(fallback.total_count(), manifest.norms_count);
    }

    /// S3-후속 3: `KLAW_SERVE_NORMS_PREFETCH` 해석(기본 꺼짐)과, 규범 페이지 워밍이
    /// 응답을 바꾸지 않는지(동치)·상태 지표가 실제 상태를 가리키는지 확인한다.
    #[test]
    fn norms_prefetch_env_parsing_and_warming_keeps_responses() {
        assert!(!resolve_norms_prefetch_env(None).unwrap(), "기본은 꺼짐");
        assert!(resolve_norms_prefetch_env(Some("")).unwrap());
        assert!(resolve_norms_prefetch_env(Some(" auto ")).unwrap());
        assert!(resolve_norms_prefetch_env(Some("ON")).unwrap());
        assert!(!resolve_norms_prefetch_env(Some("off")).unwrap());
        assert!(!resolve_norms_prefetch_env(Some("0")).unwrap());
        let err = resolve_norms_prefetch_env(Some("nope")).unwrap_err();
        assert!(err.contains("on|off"), "{err}");

        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_s3f3_prefetch_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, _snap) = build_fixture_store_and_plane2(&dir);
        let st = ServeState::load_with_serve_options(
            &store_dir,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(GraphBackingMode::Mmap),
                verify_mode: Some(StoreVerifyMode::Fast),
                norms_mode: Some(NormLoadMode::Lazy),
                norms_prefetch: Some(true),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        assert!(st.norms_prefetch_requested, "켜면 요청된다");
        assert_eq!(st.norms_prefetch_state(), "requested");
        assert!(st.build_prometheus().contains("klaw_serve_norms_prefetch_info{state=\"requested\"} 1"));

        // 워밍 전/후 응답이 같아야 한다(파일 내용·색인을 바꾸지 않는다).
        let law_ids: Vec<String> = (0..st.graph.laws_len())
            .map(|i| st.graph.law_id(i).unwrap().to_string())
            .collect();
        let before: Vec<(u16, Vec<u8>)> = law_ids
            .iter()
            .map(|lid| {
                let r = handle_request(
                    &st,
                    "GET",
                    &format!("/v1/laws/{}/articles", url_encode(lid)),
                );
                (r.status, r.body)
            })
            .collect();
        let bytes = st.prefetch_norms().unwrap();
        assert!(bytes > 0, "규범 파일을 읽었다");
        assert!(
            st.norms_prefetch_state().starts_with("warm "),
            "{}",
            st.norms_prefetch_state()
        );
        assert!(st.build_prometheus().contains("klaw_serve_norms_prefetch_info{state=\"warm\"} 1"));
        assert_eq!(
            st.build_observability().to_json()["norms"]["prefetch"],
            serde_json::json!(st.norms_prefetch_state())
        );
        for (i, lid) in law_ids.iter().enumerate() {
            let r = handle_request(
                &st,
                "GET",
                &format!("/v1/laws/{}/articles", url_encode(lid)),
            );
            assert_eq!((r.status, r.body), before[i].clone(), "{lid} 워밍 뒤 응답이 달라졌다");
        }

        // 끄기 스위치와 eager 모드(이미 전량 상주) 에서는 요청되지 않는다.
        let off = ServeState::load_with_serve_options(
            &store_dir,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(GraphBackingMode::Mmap),
                verify_mode: Some(StoreVerifyMode::Fast),
                norms_mode: Some(NormLoadMode::Lazy),
                norms_prefetch: Some(false),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        assert!(!off.norms_prefetch_requested);
        assert_eq!(off.norms_prefetch_state(), "off");
        let eager = ServeState::load_with_serve_options(
            &store_dir,
            None,
            None,
            ServeLoadOptions {
                graph_backing: Some(GraphBackingMode::Mmap),
                verify_mode: Some(StoreVerifyMode::Fast),
                norms_mode: Some(NormLoadMode::Eager),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        assert!(!eager.norms_prefetch_requested, "eager 는 이미 전량 상주");
        assert_eq!(eager.prefetch_norms().unwrap(), 0);
    }

    /// S1: `KLAW_SERVE_VERIFY` 해석 — 기본 `fast`, `full` 은 명시, 모르는 값은 기동 오류.
    #[test]
    fn verify_mode_env_parsing_defaults_to_fast_and_rejects_unknown() {
        assert_eq!(resolve_verify_env(None).unwrap(), StoreVerifyMode::Fast);
        assert_eq!(resolve_verify_env(Some("")).unwrap(), StoreVerifyMode::Fast);
        assert_eq!(resolve_verify_env(Some(" auto ")).unwrap(), StoreVerifyMode::Fast);
        assert_eq!(resolve_verify_env(Some("fast")).unwrap(), StoreVerifyMode::Fast);
        assert_eq!(resolve_verify_env(Some("FULL")).unwrap(), StoreVerifyMode::Full);
        let err = resolve_verify_env(Some("nope")).unwrap_err();
        assert!(err.contains("fast|full"), "{err}");
    }

    /// S1: 세대 검증 지문 빠른 경로(`fast`)가 전체 검증(`full`)과 같은 응답을 내고,
    /// 지표가 실제 수행한 검증(`seal`/`full`)을 가리키며, 손상·절단·다른 세대 파일은
    /// 조용히 통과하지 않고 기동을 거부한다.
    #[test]
    fn verify_fast_seal_matches_full_and_rejects_corrupt_artifacts() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_s1_verify_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        write_synthetic_build_out(&dir.join("build"), 24, 120, 600, 0x51e);
        let store = dir.join("store");
        ingest_build_dir(&dir.join("build"), &store, Some("2026-12-17")).unwrap();
        let manifest = klaw_store::manifest::load_current_manifest(&store).unwrap();
        assert!(manifest.norms_idx_file.is_some(), "세대 적재가 norms.idx 를 쓰지 않았다");
        assert!(
            manifest.norms_search_idx_file.is_some(),
            "세대 적재가 norms_search.idx 를 쓰지 않았다"
        );
        let seal_path = store.join(klaw_store::seal::seal_file_name(manifest.version));
        assert!(seal_path.is_file(), "세대 적재가 검증 지문을 쓰지 않았다");

        let load = |verify: StoreVerifyMode, backing: GraphBackingMode| {
            ServeState::load_with_serve_options(
                &store,
                None,
                None,
                ServeLoadOptions {
                    graph_backing: Some(backing),
                    verify_mode: Some(verify),
                    norms_mode: Some(NormLoadMode::Lazy),
                    ..ServeLoadOptions::default()
                },
            )
        };

        let load_err = |verify: StoreVerifyMode,
                        backing: GraphBackingMode,
                        what: &str|
         -> String {
            match load(verify, backing) {
                Ok(_) => panic!("{what}: 손상/불일치 스토어를 열어 버렸다"),
                Err(e) => e,
            }
        };

        let fast = load(StoreVerifyMode::Fast, GraphBackingMode::Mmap).unwrap();
        assert_eq!(fast.verify_requested, "fast");
        assert_eq!(fast.verify_effective, "seal");
        assert!(!fast.verify_full_sha256);
        assert!(fast.verify_seal_note.is_none(), "{:?}", fast.verify_seal_note);
        let fj = fast.build_observability().to_json();
        assert_eq!(fj["verify"]["requested"], "fast");
        assert_eq!(fj["verify"]["effective"], "seal");
        assert_eq!(fj["verify"]["full_sha256"], false);
        assert!(fj["verify"]["seal_note"].is_null());
        let fprom = fast.build_prometheus();
        assert!(
            fprom.contains("klaw_serve_verify_mode_info{requested=\"fast\",effective=\"seal\"} 1"),
            "{fprom}"
        );
        assert!(fprom.contains("klaw_serve_verify_full_sha256 0"));

        let full = load(StoreVerifyMode::Full, GraphBackingMode::View).unwrap();
        assert_eq!(full.verify_requested, "full");
        assert_eq!(full.verify_effective, "full");
        assert!(full.verify_full_sha256);
        let oj = full.build_observability().to_json();
        assert_eq!(oj["verify"]["requested"], "full");
        assert_eq!(oj["verify"]["effective"], "full");
        assert_eq!(oj["verify"]["full_sha256"], true);
        let oprom = full.build_prometheus();
        assert!(
            oprom.contains("klaw_serve_verify_mode_info{requested=\"full\",effective=\"full\"} 1"),
            "{oprom}"
        );
        assert!(oprom.contains("klaw_serve_verify_full_sha256 1"));

        // 응답 동치: 파이프라인 상태·법령 목록·모든 법령의 조문 본문.
        assert_eq!(
            handle_request(&fast, "GET", "/v1/pipeline/status").body,
            handle_request(&full, "GET", "/v1/pipeline/status").body
        );
        assert_eq!(
            handle_request(&fast, "GET", "/v1/laws").body,
            handle_request(&full, "GET", "/v1/laws").body
        );
        let mut compared = 0usize;
        for i in 0..fast.graph.laws_len() {
            let lid = fast.graph.law(i).unwrap().law_id.to_string();
            let path = format!("/v1/laws/{}/articles", url_encode(&lid));
            let a = handle_request(&fast, "GET", &path);
            let b = handle_request(&full, "GET", &path);
            assert_eq!(a.status, 200, "{lid} 상태 {}", a.status);
            assert_eq!(a.body, b.body, "{lid} 조문 본문이 fast/full 에서 다르다");
            compared += 1;
        }
        assert!(compared >= 20, "비교한 법령이 너무 적다: {compared}");

        // 1) 지문이 없으면 전체 검증으로 돌아가고, 성공 뒤 지문을 갱신한다.
        fs::remove_file(&seal_path).unwrap();
        let no_seal = load(StoreVerifyMode::Fast, GraphBackingMode::Mmap).unwrap();
        assert_eq!(no_seal.verify_effective, "full");
        assert!(no_seal.verify_full_sha256);
        assert!(
            no_seal
                .verify_seal_note
                .as_deref()
                .unwrap_or("")
                .contains("전체 SHA-256"),
            "사유: {:?}",
            no_seal.verify_seal_note
        );
        assert!(seal_path.is_file(), "전체 검증 뒤 지문이 갱신되지 않았다");
        let again = load(StoreVerifyMode::Fast, GraphBackingMode::Mmap).unwrap();
        assert_eq!(again.verify_effective, "seal");

        // 2) norms.idx 매직 헤더 손상: 지문을 손상 파일에 맞춰 다시 써도 기동을 거부한다.
        let idx_path = store.join(manifest.norms_idx_file.as_ref().unwrap());
        let orig_idx = fs::read(&idx_path).unwrap();
        let mut bad_idx = orig_idx.clone();
        bad_idx[0] = b'X';
        fs::write(&idx_path, &bad_idx).unwrap();
        klaw_store::manifest::refresh_verify_seal(&store).unwrap();
        let err = load_err(StoreVerifyMode::Fast, GraphBackingMode::Mmap, "norms.idx 매직 손상");
        assert!(err.contains("norms") || err.contains("SHA-256"), "{err}");
        fs::write(&idx_path, &orig_idx).unwrap();
        klaw_store::manifest::refresh_verify_seal(&store).unwrap();
        assert_eq!(
            load(StoreVerifyMode::Fast, GraphBackingMode::Mmap)
                .unwrap()
                .verify_effective,
            "seal"
        );

        // 3) 규범 파일 절단: 거부한다.
        let norms_path = store.join(manifest.norms_file.as_ref().unwrap());
        let orig_norms = fs::read(&norms_path).unwrap();
        fs::write(&norms_path, &orig_norms[..orig_norms.len() / 2]).unwrap();
        let err = load_err(StoreVerifyMode::Fast, GraphBackingMode::Mmap, "규범 파일 절단");
        assert!(!err.is_empty());
        fs::write(&norms_path, &orig_norms).unwrap();
        klaw_store::manifest::refresh_verify_seal(&store).unwrap();

        // 4) 다른 세대 규범 색인으로 바꿔치기: 헤더가 가리키는 규범 해시·길이가 매니페스트와 달라 거부한다.
        let dir2 = dir.join("other");
        write_synthetic_build_out(&dir2.join("build"), 20, 100, 500, 0x77);
        let store2 = dir2.join("store");
        ingest_build_dir(&dir2.join("build"), &store2, Some("2026-12-17")).unwrap();
        let manifest2 = klaw_store::manifest::load_current_manifest(&store2).unwrap();
        let idx2 = store2.join(manifest2.norms_idx_file.as_ref().unwrap());
        fs::copy(&idx2, &idx_path).unwrap();
        klaw_store::manifest::refresh_verify_seal(&store).unwrap();
        let err = load_err(StoreVerifyMode::Fast, GraphBackingMode::Mmap, "다른 세대 규범 색인");
        assert!(err.contains("norms"), "{err}");

        // 5) 그래프 매직 손상: 거부한다.
        fs::write(&idx_path, &orig_idx).unwrap();
        klaw_store::manifest::refresh_verify_seal(&store).unwrap();
        let gp = store.join(&manifest.graph_file);
        let mut gb = fs::read(&gp).unwrap();
        gb[0] ^= 0xff;
        fs::write(&gp, &gb).unwrap();
        klaw_store::manifest::refresh_verify_seal(&store).unwrap();
        let err = load_err(StoreVerifyMode::Fast, GraphBackingMode::Mmap, "그래프 매직 손상");
        assert!(err.contains("graph") || err.contains("klaw.graph"), "{err}");
    }

    /// N3: 지연 적재 캐시는 세대 파일에 고정된다. 새 세대를 커밋해도 이전 상태는 이전 값을 준다.
    #[test]
    fn lazy_norms_stay_bound_to_their_generation() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_n3_gen_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let build = dir.join("build");
        write_synthetic_build_out(&build, 3, 4, 6, 0x77);
        let store = dir.join("store");
        ingest_build_dir(&build, &store, Some("2026-12-17")).unwrap();
        let gen1 = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                norms_mode: Some(NormLoadMode::Lazy),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let gen1_version = gen1.manifest.version;

        // 2세대: 같은 스토어에 본문만 바꿔 다시 적재한다.
        for law in 0..3 {
            let shard = build.join("shards/norm-00.jsonl");
            let mut lines = Vec::new();
            for i in 0..2 {
                lines.push(json!({
                    "law": format!("law:{law:06}"),
                    "law_name": format!("합성법 {law}"),
                    "art": ((i + 1) * 1000) as i64,
                    "para": 1, "item": 0, "sent": 0, "idx": 0,
                    "mod": "OBL", "subj": "관리자", "act": "보존",
                    "text": format!("2세대 본문 {law}-{i}")
                }));
            }
            if law == 0 {
                fs::write(
                    &shard,
                    lines.iter().map(|v| format!("{v}\n")).collect::<String>(),
                )
                .unwrap();
            }
        }
        ingest_build_dir(&build, &store, Some("2026-12-17")).unwrap();
        let gen2 = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                norms_mode: Some(NormLoadMode::Lazy),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        assert!(gen2.manifest.version > gen1_version);

        let lid = gen1.graph.law(0).unwrap().law_id.to_string();
        let path = format!("/v1/laws/{}/articles", url_encode(&lid));
        let body1 = String::from_utf8_lossy(&handle_request(&gen1, "GET", &path).body).to_string();
        let body2 = String::from_utf8_lossy(&handle_request(&gen2, "GET", &path).body).to_string();
        assert!(
            body1.contains("보존하여야 한다") && !body1.contains("2세대"),
            "1세대 상태가 새 세대 값을 준다: {body1}"
        );
        // law:000 은 2세대로 바뀌었고 나머지는 그대로다.
        assert!(body2.contains("2세대"), "2세대 상태가 새 값을 주지 않는다: {body2}");
    }

    /// N3: 지연 적재에서 규범 파일을 읽지 못하면 빈 본문(무성 성공)이 아니라 500 이어야 한다.
    #[test]
    fn lazy_norms_report_read_errors_instead_of_silent_empty_text() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_n3_err_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let build = dir.join("build");
        write_synthetic_build_out(&build, 4, 6, 20, 0x91);
        let store = dir.join("store");
        ingest_build_dir(&build, &store, Some("2026-12-17")).unwrap();
        let manifest = klaw_store::manifest::load_current_manifest(&store).unwrap();
        let st = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                norms_mode: Some(NormLoadMode::Lazy),
                norms_cache: Some(NormCacheLimits {
                    max_laws: 1,
                    max_bytes: 0,
                }),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let law_ids: Vec<String> = (0..st.graph.laws_len())
            .map(|i| st.graph.law(i).unwrap().law_id.to_string())
            .collect();
        // 0번 법령만 캐시에 올린 뒤 규범 파일을 0바이트로 자른다(열어 둔 핸들이라 삭제로는
        // 읽기 실패가 드러나지 않는다).
        let first = format!("/v1/laws/{}/articles", url_encode(&law_ids[0]));
        assert_eq!(handle_request(&st, "GET", &first).status, 200);
        let norms_path = store.join(manifest.norms_file.as_ref().unwrap());
        fs::OpenOptions::new()
            .write(true)
            .open(&norms_path)
            .unwrap()
            .set_len(0)
            .unwrap();
        // 캐시 적중은 계속 200.
        assert_eq!(handle_request(&st, "GET", &first).status, 200);
        // 캐시에 없는 법령은 조용히 빈 본문을 내지 않고 500 이어야 한다.
        let other = format!("/v1/laws/{}/articles", url_encode(&law_ids[1]));
        let resp = handle_request(&st, "GET", &other);
        assert_eq!(resp.status, 500, "규범 읽기 실패가 200 으로 숨었다");
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("norms_read_error"), "{body}");
    }

    /// N3 측정: 규범 전량 상주(`eager`)와 지연 적재(`lazy`)의 기동 `VmRSS`·조문 첫 조회 p95.
    #[test]
    #[ignore = "N3 벤치: cargo test --release --manifest-path db/klaw-serve/Cargo.toml n3_bench -- --ignored --nocapture"]
    fn n3_bench_norms_lazy_vs_eager_startup_and_articles() {
        let laws = env_usize("KLAW_BENCH_N3_LAWS", 60_000);
        let refs = env_usize("KLAW_BENCH_N3_REFS", 200_000);
        let norms = env_usize("KLAW_BENCH_N3_NORMS", 600_000);
        let article_laws = env_usize("KLAW_BENCH_ARTICLE_LAWS", 200);
        let dir = bench_store_for(laws, refs, norms);
        let generated = prepare_bench_store(&dir, laws, refs, norms);
        let manifest = klaw_store::manifest::load_current_manifest(&dir).unwrap();
        let norms_bytes = manifest
            .norms_file
            .as_ref()
            .and_then(|f| fs::metadata(dir.join(f)).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let exe = std::env::current_exe().unwrap();
        let mut measured: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        // `lazy-scan` 은 세대 색인 아티팩트를 쓰지 않고 파일을 훑는 경로다(N3 후속 A/B).
        // 두 lazy 경로는 페이지 캐시·CPU 경합에 흔들리므로 번갈아 3회씩 재고 중앙값을 쓴다.
        let mut samples: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
        for mode in ["eager", "lazy", "lazy-scan", "lazy", "lazy-scan", "lazy", "lazy-scan"] {
            let use_index = if mode == "lazy-scan" { "0" } else { "1" };
            let child = std::process::Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "tests::n3_bench_child_measure_norms",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("KLAW_BENCH_STORE_DIR", &dir)
                .env("KLAW_BENCH_NORMS_MODE", mode)
                .env("KLAW_BENCH_NORMS_INDEX", use_index)
                .env("KLAW_BENCH_ARTICLE_LAWS", article_laws.to_string())
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&child.stdout);
            let stderr = String::from_utf8_lossy(&child.stderr);
            let out = stdout
                .lines()
                .find_map(|l| {
                    l.split_once("BENCH528_CHILD ")
                        .and_then(|(_, t)| serde_json::from_str::<serde_json::Value>(t).ok())
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{mode} 자식 측정 출력이 없습니다: status={:?}\nstdout={stdout}\nstderr={stderr}",
                        child.status
                    )
                });
            assert!(child.status.success(), "{mode} 자식 측정 실패: {}", child.status);
            measured.insert(mode.to_string(), out.clone());
            samples.entry(mode.to_string()).or_default().push(out);
        }
        let median_us = |mode: &str, field: &str| -> u64 {
            let mut vals: Vec<u64> = samples
                .get(mode)
                .map(|v| v.iter().filter_map(|o| o[field].as_u64()).collect())
                .unwrap_or_default();
            vals.sort_unstable();
            if vals.is_empty() {
                0
            } else {
                vals[vals.len() / 2]
            }
        };
        let summary = |mode: &str| {
            json!({
                "runs": samples.get(mode).cloned().unwrap_or_default(),
                "open_us_median": median_us(mode, "open_us"),
                "store_open_us_median": median_us(mode, "store_open_us"),
                "norms_index_us_median": median_us(mode, "norms_index_us"),
                "norms_scan_us_median": median_us(mode, "norms_scan_us"),
                "norms_eager_parse_us_median": median_us(mode, "norms_eager_parse_us"),
                "rss_after_bytes_median": median_us(mode, "rss_after_bytes"),
                "index_source": measured[mode]["norms_index_source"].clone(),
            })
        };
        let idx_us = median_us("lazy", "norms_index_us");
        let scan_us = median_us("lazy", "norms_scan_us");
        let index_speedup = if idx_us == 0 {
            0.0
        } else {
            ((scan_us as f64 / idx_us as f64) * 100.0).round() / 100.0
        };
        let eager_rss = measured["eager"]["rss_after_bytes"].as_u64().unwrap_or(0);
        let lazy_rss = median_us("lazy", "rss_after_bytes");
        let pct = if eager_rss == 0 {
            0.0
        } else {
            (((eager_rss as f64 - lazy_rss as f64) * 10000.0 / eager_rss as f64).round()) / 100.0
        };
        println!(
            "BENCH528 {}",
            json!({
                "bench": "serve_norms_lazy_vs_eager",
                "laws": manifest.laws_count,
                "arts": manifest.arts_count,
                "norms": manifest.norms_count,
                "norms_bytes": norms_bytes,
                "article_laws_measured": article_laws,
                "requested_scale": {"laws": laws, "refs": refs, "norms": norms},
                "eager": measured["eager"],
                "lazy": summary("lazy"),
                "lazy_scan": summary("lazy-scan"),
                "index_open_speedup": index_speedup,
                "rss_reduction_pct": pct,
            })
        );
        if generated && std::env::var("KLAW_BENCH_KEEP_STORE").ok().as_deref() != Some("1") {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[ignore = "N3 벤치 내부: n3_bench_norms_lazy_vs_eager_startup_and_articles 이 새 프로세스에서 호출"]
    fn n3_bench_child_measure_norms() {
        let Ok(mode_env) = std::env::var("KLAW_BENCH_NORMS_MODE") else {
            return;
        };
        let store = std::env::var("KLAW_BENCH_STORE_DIR")
            .map(PathBuf::from)
            .expect("KLAW_BENCH_STORE_DIR 가 필요합니다");
        let mode = if mode_env == "eager" {
            NormLoadMode::Eager
        } else {
            NormLoadMode::Lazy
        };
        // 세대 색인 아티팩트 사용 여부(`lazy-scan` 은 끈다).
        let use_index = std::env::var("KLAW_BENCH_NORMS_INDEX").ok().as_deref() != Some("0");
        let article_laws = env_usize("KLAW_BENCH_ARTICLE_LAWS", 200);
        let rss_before = proc_rss_bytes();
        let started = Instant::now();
        let state = ServeState::load_with_serve_options(
            &store,
            None,
            None,
            ServeLoadOptions {
                norms_mode: Some(mode),
                norms_cache: Some(NormCacheLimits {
                    max_laws: 1024,
                    max_bytes: 256 * 1024 * 1024,
                }),
                norms_index: Some(use_index),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        let open_us = started.elapsed().as_micros();
        let rss_after = proc_rss_bytes();
        let norms_total = state.norms.total_count();
        let (cache_laws_after_load, cache_bytes_after_load) = state.norms.cached();

        // 기동 비용 분해: 스토어 열기+검증(아티팩트 SHA·역색인) vs 규범 색인/전량 파싱.
        let t = Instant::now();
        let (m_probe, _g_probe) =
            klaw_store::manifest::open_store_backing(&store, GraphBackingMode::View).unwrap();
        let store_open_us = t.elapsed().as_micros();
        let norms_path = m_probe
            .norms_file
            .as_ref()
            .map(|f| store.join(f))
            .unwrap();
        let idx_path = m_probe.norms_idx_file.as_ref().map(|f| store.join(f));
        let t = Instant::now();
        let indexed = klaw_store::norms::NormStore::open_indexed(
            &norms_path,
            idx_path.as_deref(),
            m_probe.norms_sha256.as_deref(),
            NormCacheLimits::default(),
        )
        .unwrap();
        let norms_index_us = t.elapsed().as_micros();
        let norms_index_source = indexed.index_source().as_str();
        assert_eq!(indexed.total_count(), norms_total);
        drop(indexed);
        let t = Instant::now();
        let scan = klaw_store::norms::NormStore::open(&norms_path, NormCacheLimits::default()).unwrap();
        let norms_scan_us = t.elapsed().as_micros();
        assert_eq!(scan.total_count(), norms_total);
        let t = Instant::now();
        let all = klaw_store::norms::NormStore::load_all(&norms_path).unwrap();
        let norms_eager_us = t.elapsed().as_micros();
        assert_eq!(all.len(), norms_total);
        drop(all);

        // 법령 i → (i * 7919) % laws 로 흩어 놓아 첫 조회가 캐시 미스가 되게 한다.
        let n_laws = state.graph.laws_len().max(1);
        let pick: Vec<String> = (0..article_laws)
            .map(|i| {
                let idx = (i.saturating_mul(7919)) % n_laws;
                state.graph.law(idx).unwrap().law_id.to_string()
            })
            .collect();
        let mut cold_us: Vec<u128> = Vec::with_capacity(pick.len());
        let mut bytes_total = 0usize;
        for lid in &pick {
            let path = format!("/v1/laws/{}/articles", url_encode(lid));
            let t = Instant::now();
            let resp = handle_request(&state, "GET", &path);
            cold_us.push(t.elapsed().as_micros());
            assert_eq!(resp.status, 200, "articles 실패: {lid}");
            bytes_total += resp.body.len();
        }
        let mut warm_us: Vec<u128> = Vec::with_capacity(pick.len());
        for lid in &pick {
            let path = format!("/v1/laws/{}/articles", url_encode(lid));
            let t = Instant::now();
            let resp = handle_request(&state, "GET", &path);
            warm_us.push(t.elapsed().as_micros());
            assert_eq!(resp.status, 200);
        }
        let pct = |v: &mut Vec<u128>, p: usize| -> u128 {
            v.sort_unstable();
            if v.is_empty() {
                return 0;
            }
            let rank = ((p as f64 / 100.0) * v.len() as f64).ceil() as usize;
            v[rank.saturating_sub(1).min(v.len() - 1)]
        };
        let cold_p50 = pct(&mut cold_us, 50);
        let cold_p95 = pct(&mut cold_us, 95);
        let warm_p50 = pct(&mut warm_us, 50);
        let warm_p95 = pct(&mut warm_us, 95);
        let (cache_laws, cache_bytes) = state.norms.cached();
        println!(
            "BENCH528_CHILD {}",
            json!({
                "mode": state.norms.mode(),
                "open_us": open_us,
                "rss_before_bytes": rss_before,
                "rss_after_bytes": rss_after,
                "norms_total": norms_total,
                "store_open_us": store_open_us,
                "norms_index_source": state.norms.index_source(),
                "norms_index_us": norms_index_us,
                "norms_index_artifact": norms_index_source,
                "norms_scan_us": norms_scan_us,
                "norms_eager_parse_us": norms_eager_us,
                "cache_laws_after_load": cache_laws_after_load,
                "cache_bytes_after_load": cache_bytes_after_load,
                "cache_laws": cache_laws,
                "cache_bytes": cache_bytes,
                "first_articles_p50_us": cold_p50,
                "first_articles_p95_us": cold_p95,
                "warm_articles_p50_us": warm_p50,
                "warm_articles_p95_us": warm_p95,
                "articles_bytes_total": bytes_total,
                "articles_requests": pick.len(),
            })
        );
    }

    #[test]
    fn graph_backing_env_value_and_fallback_switch_are_recorded_honestly() {
        // 환경변수 해석: 미설정·auto 는 기본 mmap(로드맵 S2), 알 수 없는 값은 기동 오류.
        let env_default = graph_backing_mode_from_env().unwrap();
        if std::env::var("KLAW_SERVE_GRAPH_BACKING").is_err() {
            assert_eq!(env_default, GraphBackingMode::Mmap);
        }
        assert_eq!(GraphBackingMode::parse("view"), Some(GraphBackingMode::View));
        assert_eq!(GraphBackingMode::parse("owned"), Some(GraphBackingMode::Owned));
        assert_eq!(GraphBackingMode::parse("nope"), None);
        assert_eq!(resolve_backing_env(None).unwrap(), GraphBackingMode::Mmap);
        assert_eq!(resolve_backing_env(Some(" auto ")).unwrap(), GraphBackingMode::Mmap);
        assert_eq!(resolve_backing_env(Some(" ")).unwrap(), GraphBackingMode::Mmap);
        assert_eq!(resolve_backing_env(Some("view")).unwrap(), GraphBackingMode::View);
        assert_eq!(resolve_backing_env(Some("OWNED")).unwrap(), GraphBackingMode::Owned);
        // N7: mmap 백킹도 환경변수로 고를 수 있다.
        assert_eq!(resolve_backing_env(Some("mmap")).unwrap(), GraphBackingMode::Mmap);
        assert_eq!(resolve_backing_env(Some(" Mapped ")).unwrap(), GraphBackingMode::Mmap);
        let err = resolve_backing_env(Some("nope")).unwrap_err();
        assert!(err.contains("view|owned|mmap"), "{err}");

        let manifest = StoreManifest {
            version: 1,
            snap_date: "2026-12-17".into(),
            laws_count: 1,
            arts_count: 0,
            edges_count: 0,
            ext_sentinels_count: 0,
            graph_file: "klaw.graph".into(),
            graph_sha256: String::new(),
            laws_manifest_file: "laws_manifest.jsonl".into(),
            laws_manifest_sha256: String::new(),
            provenance_file: None,
            provenance_sha256: None,
            units_pack_file: None,
            units_pack_sha256: None,
            units_idx_file: None,
            units_idx_sha256: None,
            total_units_count: 0,
            unique_units_count: 0,
            norms_file: None,
            norms_sha256: None,
            norms_count: 0,
            norms_search_idx_file: None,
            norms_search_idx_sha256: None,
            norms_idx_file: None,
            norms_idx_sha256: None,
            conflicts_file: None,
            conflicts_sha256: None,
            conflicts_count: 0,
            unit_surfaces_file: None,
            unit_surfaces_sha256: None,
            abbreviations_file: None,
            abbreviations_sha256: None,
            cases_file: None,
            cases_sha256: None,
            cases_count: 0,
            law_slices_file: None,
            law_slices_sha256: None,
            ingest_src_hash: None,
            ingest_fingerprint: None,
        };
        let graph_bytes = synthetic_law_graph(4, 6, 0x5150, false).to_bytes();
        let ok_rep = || VerifyReport {
            requested: StoreVerifyMode::Fast,
            effective: "seal",
            full_sha256: false,
            seal_note: None,
        };
        let view_store = || {
            Ok((
                manifest.clone(),
                GraphStore::view(klaw_store::graph::KlawGraphView::from_bytes(&graph_bytes).unwrap()),
                ok_rep(),
            ))
        };
        let owned_store = || {
            Ok((
                manifest.clone(),
                GraphStore::owned(KlawGraph::from_bytes(&graph_bytes).unwrap()),
                ok_rep(),
            ))
        };

        let mmap_store = || {
            Ok((
                manifest.clone(),
                GraphStore::view(klaw_store::graph::KlawGraphView::from_bytes(&graph_bytes).unwrap()),
                ok_rep(),
            ))
        };

        // view 요청이 성공하면 폴백 사유가 없다.
        let (_, g, fb, _) = open_graph_with_fallback(
            GraphBackingMode::View,
            view_store,
            owned_store,
            mmap_store,
        )
        .unwrap();
        assert_eq!(g.kind(), "view");
        assert!(fb.is_none());

        // view 가 실패하면 owned 로 폴백하고 그 이유를 남긴다(지표가 view 로 보이지 않는다).
        let (_, g, fb, _) = open_graph_with_fallback(
            GraphBackingMode::View,
            || Err("모의 view 실패".to_string()),
            owned_store,
            mmap_store,
        )
        .unwrap();
        assert_eq!(g.kind(), "owned");
        let reason = fb.expect("폴백 사유가 있어야 한다");
        assert!(reason.contains("모의 view 실패"), "{reason}");

        // owned 요청은 폴백하지 않는다.
        let (_, g, fb, _) = open_graph_with_fallback(
            GraphBackingMode::Owned,
            view_store,
            owned_store,
            mmap_store,
        )
        .unwrap();
        assert_eq!(g.kind(), "owned");
        assert!(fb.is_none());

        // mmap 요청이 실패하면 owned 로 폴백한다(N7: 매핑 불가 파일시스템·빈 파일·손상).
        let (_, g, fb, _) = open_graph_with_fallback(
            GraphBackingMode::Mmap,
            view_store,
            owned_store,
            || Err("모의 mmap 실패".to_string()),
        )
        .unwrap();
        assert_eq!(g.kind(), "owned");
        let reason = fb.expect("폴백 사유가 있어야 한다");
        assert!(reason.contains("모의 mmap 실패"), "{reason}");

        // 두 백킹 모두 실패하면 두 오류를 함께 낸다.
        let err = open_graph_with_fallback(
            GraphBackingMode::Mmap,
            || Err("view 실패".to_string()),
            || Err("owned 실패".to_string()),
            || Err("mmap 실패".to_string()),
        )
        .unwrap_err();
        assert!(err.contains("mmap 실패") && err.contains("owned 실패"), "{err}");
    }

    #[test]
    fn openapi_all_6_endpoints_route_plane1_vs_plane2_and_block_temporal_skew() {
        let root = std::env::temp_dir().join(format!("klaw_serve_test_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);

        // 1. Plane 2 미설정 상태에서 as_of 요청 시 503 반환(Plane 1 최신본 오응답 = temporal skew 원천 차단)
        let st_p1_only = ServeState::load(&store_dir, None, None).unwrap();
        let skew_resp = handle_request(&st_p1_only, "GET", "/v1/laws/law%3A001?as_of=2025-06-01");
        assert_eq!(skew_resp.status, 503);

        // 2. Plane 1 + Plane 2 모두 활성화된 상태에서 OpenAPI 6개 엔드포인트 검증
        let st = ServeState::load(
            &store_dir,
            Some(Plane2Backend::Snapshot(p2_snap)),
            None,
        )
        .unwrap();

        // (a) /v1/health
        let r_health = handle_request(&st, "GET", "/v1/health");
        assert_eq!(r_health.status, 200);
        let h: HealthStatus = serde_json::from_slice(&r_health.body).unwrap();
        assert!(h.ok);
        assert_eq!(h.plane1_generation, 1);
        assert_eq!(h.snap_date, "2026-12-14");
        assert!(h.plane2_pg_enabled);

        // (b) /v1/laws/{law_id}: 최신(Plane 1) vs 과거 2025-06-01(Plane 2 구판) vs 시행 전 2020-01-01(404)
        let r_latest = handle_request(&st, "GET", "/v1/laws/law%3A001");
        assert_eq!(r_latest.status, 200);
        let lv_now: LawVersion = serde_json::from_slice(&r_latest.body).unwrap();
        assert_eq!(lv_now.mst, "law:2001");
        assert_eq!(lv_now.effective, "2026-01-01");

        let r_past = handle_request(&st, "GET", "/v1/laws/law%3A001?as_of=2025-06-01");
        assert_eq!(r_past.status, 200);
        let lv_past: LawVersion = serde_json::from_slice(&r_past.body).unwrap();
        assert_eq!(lv_past.mst, "law:1001");
        assert_eq!(lv_past.name, "안전기본법(구판)");

        let r_before = handle_request(&st, "GET", "/v1/laws/law%3A001?as_of=2020-01-01");
        assert_eq!(r_before.status, 404);

        // (c) /v1/laws/{law_id}/articles (중복 조문 ord 포함 정렬)
        let r_arts_now = handle_request(&st, "GET", "/v1/laws/law%3A001/articles");
        assert_eq!(r_arts_now.status, 200);
        let arts_now: Vec<ArticleItem> = serde_json::from_slice(&r_arts_now.body).unwrap();
        assert_eq!(arts_now.len(), 1);
        assert!(arts_now[0].text.contains("5년간"));

        let r_arts_past =
            handle_request(&st, "GET", "/v1/laws/law%3A001/articles?as_of=2025-06-01");
        assert_eq!(r_arts_past.status, 200);
        let arts_past: Vec<ArticleItem> = serde_json::from_slice(&r_arts_past.body).unwrap();
        assert_eq!(arts_past.len(), 2);
        assert!(arts_past[0].text.contains("3년간"));
        assert_eq!(arts_past[1].ord, 1);

        // (d) /v1/laws/{law_id}/impact: Plane 1 최신 폐포(3건) vs Plane 2 2025-06-01 폐포(2건, ordin:003 미시행)
        let r_imp_p1 = handle_request(&st, "GET", "/v1/laws/law%3A001/impact");
        assert_eq!(r_imp_p1.status, 200);
        let imp_p1: ImpactClosureResponse = serde_json::from_slice(&r_imp_p1.body).unwrap();
        assert_eq!(imp_p1.plane, "plane1_csr");
        assert_eq!(
            imp_p1.impacted_law_ids,
            vec!["law:001", "law:002", "ordin:003"]
        );

        let r_imp_p2 = handle_request(&st, "GET", "/v1/laws/law%3A001/impact?as_of=2025-06-01");
        assert_eq!(r_imp_p2.status, 200);
        let imp_p2: ImpactClosureResponse = serde_json::from_slice(&r_imp_p2.body).unwrap();
        assert_eq!(imp_p2.plane, "plane2_pg");
        assert_eq!(imp_p2.impacted_law_ids, vec!["law:001", "law:002"]);

        // (e) /v1/laws/{law_id}/shortest-path: 2-hop 역영향 경로 (law:002 cite -> ordin:003 junyong)
        let r_sp = handle_request(
            &st,
            "GET",
            "/v1/laws/law%3A001/shortest-path?from_law_id=ordin%3A003&max_hops=4",
        );
        assert_eq!(r_sp.status, 200);
        let hops: Vec<ImpactHop> = serde_json::from_slice(&r_sp.body).unwrap();
        assert_eq!(
            hops,
            vec![
                ImpactHop {
                    hop: 1,
                    law_id: "law:002".into(),
                    via_kind: "cite".into()
                },
                ImpactHop {
                    hop: 2,
                    law_id: "ordin:003".into(),
                    via_kind: "junyong".into()
                }
            ]
        );
        // 과거 시점 2025-06-01에는 ordin:003 간선이 없으므로 빈 배열
        let r_sp_past = handle_request(
            &st,
            "GET",
            "/v1/laws/law%3A001/shortest-path?from_law_id=ordin%3A003&as_of=2025-06-01",
        );
        let hops_past: Vec<ImpactHop> = serde_json::from_slice(&r_sp_past.body).unwrap();
        assert!(hops_past.is_empty());

        // (f) /v1/findings + 읽기 전용 메서드 강제(POST -> 405) + 잘못된 파라미터(400)
        let r_find = handle_request(&st, "GET", "/v1/findings?grade=B&law_id=law%3A002&limit=10");
        assert_eq!(r_find.status, 200);
        let fnds: Vec<VerifyFinding> = serde_json::from_slice(&r_find.body).unwrap();
        assert_eq!(fnds.len(), 1);
        assert_eq!(fnds[0].grade, "B");
        assert_eq!(fnds[0].lean_theorem, "KLawC.Checks.C0001.clash_0");
        // #918: 충돌 조항 표기가 목록 응답에 보존된다
        assert_eq!(fnds[0].art_a, "제2조");
        assert_eq!(fnds[0].art_b, "제1조");

        // (f-2) /v1/findings/{id} 상세: 충돌 쌍 조문 원문·등급 표기 (#918)
        let r_detail = handle_request(&st, "GET", "/v1/findings/1");
        assert_eq!(r_detail.status, 200);
        let detail: FindingDetail = serde_json::from_slice(&r_detail.body).unwrap();
        assert_eq!(detail.finding.id, 1);
        assert_eq!(detail.grade_label, "등급 B · 적합 조건 해소");
        assert_eq!(detail.places.len(), 2);
        assert_eq!(detail.places[0].resolved_law_id, "law:001");
        assert_eq!(detail.places[0].art, "제2조");
        assert!(detail.places[0].quote.contains("5년간"));
        assert_eq!(detail.places[1].resolved_law_id, "law:002");
        assert!(detail.places[1].quote.contains("제출"));
        assert_eq!(handle_request(&st, "GET", "/v1/findings/999").status, 404);
        assert_eq!(handle_request(&st, "GET", "/v1/findings/abc").status, 400);
        assert_eq!(parse_art_jo("제5조 제1항"), Some((5, 0)));
        assert_eq!(parse_art_jo("제5조의2 제1항 제1호"), Some((5, 2)));
        assert_eq!(parse_art_jo(""), None);

        assert_eq!(handle_request(&st, "POST", "/v1/findings").status, 405);
        assert_eq!(
            handle_request(&st, "GET", "/v1/findings?grade=Z").status,
            400
        );
        assert_eq!(
            handle_request(&st, "GET", "/v1/laws/law%3A001?as_of=2026-02-30").status,
            400
        );
        // 멀티바이트 UTF-8 문자가 10바이트 길이를 맞추더라도 패닉 없이 400 을 반환해야 한다
        assert_eq!(
            handle_request(&st, "GET", "/v1/laws/law%3A001?as_of=01%EA%B0%8001-01").status,
            400
        );
    }

    #[test]
    fn tcp_http11_server_responds_over_loopback_socket() {
        let root = std::env::temp_dir().join(format!("klaw_serve_tcp_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);
        let state = Arc::new(
            ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(p2_snap)), None).unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let st_bg = Arc::clone(&state);
        let handle = std::thread::spawn(move || {
            let _ = serve_listener(listener, st_bg, Some(stop_bg));
        });

        let mut sock = TcpStream::connect(addr).unwrap();
        sock.write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        sock.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        let h: HealthStatus = serde_json::from_str(body).unwrap();
        assert_eq!(h.plane1_generation, 1);

        // 32KiB를 넘는 POST 본문(예: 긴 검토 노트)도 잘리지 않고 201 Created를 반환해야 한다
        let big_note = "가".repeat(15_000); // ~45 KiB UTF-8
        let post_payload = serde_json::to_vec(&json!({
            "law_id": "law:001",
            "finding_id": "1",
            "verdict": "false_positive",
            "note": big_note,
            "reviewer": "tcp-tester"
        }))
        .unwrap();
        assert!(post_payload.len() > 40 * 1024);
        let mut sock_post = TcpStream::connect(addr).unwrap();
        let req_hdr = format!(
            "POST /v1/reviews HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            post_payload.len()
        );
        sock_post.write_all(req_hdr.as_bytes()).unwrap();
        sock_post.write_all(&post_payload).unwrap();
        let mut post_resp = String::new();
        sock_post.read_to_string(&mut post_resp).unwrap();
        assert!(post_resp.starts_with("HTTP/1.1 201 Created\r\n"), "resp={post_resp}");
        let (_, post_body) = post_resp.split_once("\r\n\r\n").unwrap();
        let saved_rev: serde_json::Value = serde_json::from_str(post_body).unwrap();
        assert_eq!(saved_rev["verdict"], "false_positive");
        assert_eq!(saved_rev["note"].as_str().unwrap().chars().count(), 15_000);

        // Content-Length 보다 본문이 짧게 끊긴 연결은 400 Bad Request를 반환해야 한다
        let mut sock_trunc = TcpStream::connect(addr).unwrap();
        sock_trunc
            .write_all(b"POST /v1/reviews HTTP/1.1\r\nHost: localhost\r\nContent-Length: 200\r\n\r\n{\"law_id\":")
            .unwrap();
        let _ = sock_trunc.shutdown(std::net::Shutdown::Write);
        let mut trunc_resp = String::new();
        sock_trunc.read_to_string(&mut trunc_resp).unwrap();
        assert!(trunc_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "resp={trunc_resp}");

        stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(addr);
        let _ = handle.join();
    }

    fn read_http_response(reader: &mut BufReader<TcpStream>) -> Result<(String, Vec<u8>), String> {
        let mut headers = String::new();
        let mut content_len = 0usize;
        let mut is_304 = false;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("failed reading HTTP header line: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading HTTP headers".to_string());
            }
            if headers.is_empty() && line.starts_with("HTTP/1.1 304") {
                is_304 = true;
            }
            headers.push_str(&line);
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        let mut body = if is_304 {
            Vec::new()
        } else {
            vec![0u8; content_len]
        };
        if !body.is_empty() {
            reader
                .read_exact(&mut body)
                .map_err(|e| format!("failed reading HTTP body ({content_len} bytes): {e}"))?;
        }
        Ok((headers, body))
    }

    #[test]
    fn http11_keep_alive_handles_multiple_requests_on_single_tcp_stream() {
        let root = std::env::temp_dir().join(format!("klaw_serve_keepalive_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);
        let state = Arc::new(
            ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(p2_snap)), None).unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let st_bg = Arc::clone(&state);
        let handle = std::thread::spawn(move || {
            let _ = serve_listener(listener, st_bg, Some(stop_bg));
        });

        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());

        // Request 1: HTTP/1.1 without Connection: close -> keeps connection open
        sock.write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        sock.flush().unwrap();
        let (hdr1, body1) = read_http_response(&mut reader).unwrap();
        assert!(hdr1.starts_with("HTTP/1.1 200 OK\r\n"), "hdr1={hdr1}");
        assert!(hdr1.to_ascii_lowercase().contains("connection: keep-alive"));
        let h: HealthStatus = serde_json::from_slice(&body1).unwrap();
        assert_eq!(h.plane1_generation, 1);

        // Request 2 on the exact same TcpStream -> Connection: close
        sock.write_all(b"GET /v1/findings?limit=5 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        sock.flush().unwrap();
        let (hdr2, body2) = read_http_response(&mut reader).unwrap();
        assert!(hdr2.starts_with("HTTP/1.1 200 OK\r\n"), "hdr2={hdr2}");
        assert!(hdr2.to_ascii_lowercase().contains("connection: close"));
        let findings: Vec<VerifyFinding> = serde_json::from_slice(&body2).unwrap();
        assert_eq!(findings.len(), 1);

        stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(addr);
        let _ = handle.join();
    }

    #[test]
    fn etag_and_if_none_match_returns_304_not_modified() {
        let root = std::env::temp_dir().join(format!("klaw_serve_etag_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);
        let state = Arc::new(
            ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(p2_snap)), None).unwrap(),
        );

        // 1. Unit check: deterministic ETag + query parameter order invariance
        let r1 = handle_request(&state, "GET", "/v1/findings?limit=10&grade=B");
        assert_eq!(r1.status, 200);
        let etag1 = r1.etag.clone().expect("ETag must be present on /v1/* 200 OK");
        let r1_reordered = handle_request(&state, "GET", "/v1/findings?grade=B&limit=10");
        assert_eq!(r1_reordered.etag.as_deref(), Some(etag1.as_str()));

        // Matching If-None-Match -> 304 Not Modified with empty body
        let r_304 = handle_request_with_headers(
            &state,
            "GET",
            "/v1/findings?grade=B&limit=10",
            Some(&etag1),
        );
        assert_eq!(r_304.status, 304);
        assert!(r_304.body.is_empty());
        assert_eq!(r_304.etag.as_deref(), Some(etag1.as_str()));

        // Mismatched If-None-Match -> 200 OK with full body
        let r_miss = handle_request_with_headers(
            &state,
            "GET",
            "/v1/findings?grade=B&limit=10",
            Some("\"v999-0000000000000000\""),
        );
        assert_eq!(r_miss.status, 200);
        assert!(!r_miss.body.is_empty());

        // 2. TCP integration check for 304 over keep-alive
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let st_bg = Arc::clone(&state);
        let handle = std::thread::spawn(move || {
            let _ = serve_listener(listener, st_bg, Some(stop_bg));
        });

        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());

        let req = format!(
            "GET /v1/findings?grade=B&limit=10 HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {etag1}\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(req.as_bytes()).unwrap();
        sock.flush().unwrap();
        let (hdr, body) = read_http_response(&mut reader).unwrap();
        assert!(hdr.starts_with("HTTP/1.1 304 Not Modified\r\n"), "hdr={hdr}");
        assert!(body.is_empty());
        assert!(hdr.contains(&format!("ETag: {etag1}")));

        stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(addr);
        let _ = handle.join();
    }

    #[test]
    fn metrics_endpoint_exposes_prometheus_counters_and_latency() {
        let root = std::env::temp_dir().join(format!("klaw_serve_metrics_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);
        let state =
            ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(p2_snap)), None).unwrap();

        let h1 = handle_request(&state, "GET", "/v1/health");
        assert_eq!(h1.status, 200);
        let etag = h1.etag.unwrap();
        let h2 = handle_request_with_headers(&state, "GET", "/v1/health", Some(&etag));
        assert_eq!(h2.status, 304);
        let err_r = handle_request(&state, "GET", "/v1/does-not-exist");
        assert_eq!(err_r.status, 404);

        let m = handle_request(&state, "GET", "/metrics");
        assert_eq!(m.status, 200);
        assert_eq!(m.content_type, "text/plain; version=0.0.4; charset=utf-8");
        let text = String::from_utf8(m.body).unwrap();
        assert!(text.contains("# TYPE klaw_serve_requests_total counter"));
        assert!(text.contains("klaw_serve_requests_total{endpoint=\"/v1/health\"} 2"));
        assert!(text.contains("klaw_serve_not_modified_total{endpoint=\"/v1/health\"} 1"));
        assert!(text.contains("klaw_serve_errors_total{endpoint=\"other\"} 1"));
        assert!(text.contains("klaw_serve_request_duration_microseconds_sum{endpoint=\"/v1/health\"}"));
        assert!(text.contains("klaw_serve_request_duration_microseconds_avg{endpoint=\"/v1/health\"}"));
        assert!(text.contains("klaw_serve_plane1_generation 1"));
    }

    #[test]
    fn psql_pool_reuses_coprocess_and_respawns_on_broken_pipe() {
        let root = std::env::temp_dir().join(format!("klaw_serve_psql_pool_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // 1. 정상 영속 코프로세스(sh)로 다중 질의 시 1회만 스폰되고 이후 재사용되는지 검증
        let mock_ok = root.join("mock_psql_ok.sh");
        let spawn_log = root.join("spawns.log");
        fs::write(
            &mock_ok,
            format!(
                "#!/bin/sh\n\
                 echo \"$$\" >> \"{}\"\n\
                 while IFS= read -r line; do\n\
                   case \"$line\" in\n\
                     *\"SELECT '__KLAW_PSQL_END_\"*)\n\
                       tok=$(printf '%s' \"$line\" | sed -n \"s/.*'\\(__KLAW_PSQL_END_[0-9]*__\\)'.*/\\1/p\")\n\
                       printf '%s\\n' \"$tok\"\n\
                       ;;\n\
                     *\"FROM law_version\"*)\n\
                       printf '{{\"mst\":\"law:1001\",\"law_id\":\"law:001\",\"kind\":\"law\",\"level\":\"법률\",\"name\":\"테스트법\",\"promulgated\":\"2024-01-01\",\"effective\":\"2024-06-01\",\"valid\":\"[2024-06-01,)\"}}\\n'\n\
                       ;;\n\
                   esac\n\
                 done\n",
                spawn_log.display()
            ),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&mock_ok).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&mock_ok, perms).unwrap();
        }

        let pool = PsqlPool::with_max_size(mock_ok.to_str().unwrap(), 2);
        let backend = Plane2Backend::Psql(pool);

        for _ in 0..5 {
            let lv = backend
                .get_law("law:001", "2025-06-01")
                .unwrap()
                .expect("LawVersion must be returned");
            assert_eq!(lv.mst, "law:1001");
            assert_eq!(lv.name, "테스트법");
        }

        let Plane2Backend::Psql(ref p) = backend else {
            unreachable!();
        };
        assert_eq!(p.stats.queries.load(Ordering::Relaxed), 5);
        assert_eq!(p.stats.spawns.load(Ordering::Relaxed), 1);
        assert_eq!(p.stats.reuses.load(Ordering::Relaxed), 4);
        assert_eq!(p.stats.respawns.load(Ordering::Relaxed), 0);
        assert_eq!(p.idle_len(), 1);
        let spawn_lines = fs::read_to_string(&spawn_log).unwrap();
        assert_eq!(spawn_lines.lines().count(), 1);

        // 2. 풀에 반납된 코프로세스가 두 번째 질의 도중 예기치 않게 종료(broken pipe)될 때 자동 재스폰 및 복구 검증
        let mock_crash = root.join("mock_psql_crash.sh");
        let crash_marker = root.join("first_pid.txt");
        fs::write(
            &mock_crash,
            format!(
                "#!/bin/sh\n\
                 MARKER=\"{}\"\n\
                 while IFS= read -r line; do\n\
                   case \"$line\" in\n\
                     *\"SELECT '__KLAW_PSQL_END_\"*)\n\
                       tok=$(printf '%s' \"$line\" | sed -n \"s/.*'\\(__KLAW_PSQL_END_[0-9]*__\\)'.*/\\1/p\")\n\
                       printf '%s\\n' \"$tok\"\n\
                       ;;\n\
                     *\"FROM law_version\"*)\n\
                       if [ -f \"$MARKER\" ] && [ \"$(cat \"$MARKER\")\" = \"$$\" ]; then\n\
                         exit 1\n\
                       fi\n\
                       printf '%s' \"$$\" > \"$MARKER\"\n\
                       printf '{{\"mst\":\"law:2001\",\"law_id\":\"law:002\",\"kind\":\"law\",\"level\":\"법률\",\"name\":\"복구법\",\"promulgated\":null,\"effective\":\"2025-01-01\",\"valid\":\"[2025-01-01,)\"}}\\n'\n\
                       ;;\n\
                   esac\n\
                 done\n",
                crash_marker.display()
            ),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&mock_crash).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&mock_crash, perms).unwrap();
        }

        let crash_backend = Plane2Backend::Psql(PsqlPool::with_max_size(
            mock_crash.to_str().unwrap(),
            1,
        ));
        let lv1 = crash_backend
            .get_law("law:002", "2025-06-01")
            .unwrap()
            .unwrap();
        assert_eq!(lv1.mst, "law:2001");

        // 두 번째 질의는 풀에서 재사용된 첫 프로세스가 mid-query 종료되므로 자동 재스폰 후 성공해야 함
        let lv2 = crash_backend
            .get_law("law:002", "2025-06-01")
            .unwrap()
            .unwrap();
        assert_eq!(lv2.mst, "law:2001");

        let Plane2Backend::Psql(ref cp) = crash_backend else {
            unreachable!();
        };
        assert_eq!(cp.stats.queries.load(Ordering::Relaxed), 2);
        assert_eq!(cp.stats.spawns.load(Ordering::Relaxed), 2);
        assert!(cp.stats.respawns.load(Ordering::Relaxed) >= 1);
    }

    fn write_psql_mock(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms).unwrap();
        }
    }

    fn psql_ok_mock_body(spawn_log: &Path, mst: &str, name: &str) -> String {
        let body = r#"#!/bin/sh
echo "$$" >> "__SPAWN_LOG__"
while IFS= read -r line; do
  case "$line" in
    *"SELECT '__KLAW_PSQL_END_"*)
      tok=$(printf '%s' "$line" | sed -n "s/.*'\(__KLAW_PSQL_END_[0-9]*__\)'.*/\1/p")
      printf '%s\n' "$tok"
      ;;
    *"FROM law_version"*)
      printf '{"mst":"__MST__","law_id":"law:001","kind":"law","level":"법률","name":"__NAME__","promulgated":"2024-01-01","effective":"2024-06-01","valid":"[2024-06-01,)"}\n'
      ;;
  esac
done
"#;
        body.replace("__SPAWN_LOG__", &spawn_log.display().to_string())
            .replace("__MST__", mst)
            .replace("__NAME__", name)
    }

    fn wait_for_path(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(path.exists(), "mock marker did not appear: {}", path.display());
    }

    #[test]
    fn psql_pool_prewarms_and_reuses_workers() {
        let root = std::env::temp_dir().join(format!("klaw_serve_psql_prewarm_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let spawn_log = root.join("spawns.log");
        let mock = root.join("mock_ok.sh");
        write_psql_mock(&mock, &psql_ok_mock_body(&spawn_log, "law:1001", "사전기동법"));

        let pool = PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            2,
            Duration::from_secs(3),
            Duration::from_secs(3),
        );
        assert_eq!(pool.prewarm_count(2).unwrap(), 2);
        assert_eq!(pool.prewarm_count(2).unwrap(), 0, "이미 목표만큼 기동됨");
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 2);
        assert_eq!(pool.idle_len(), 2);
        assert_eq!(pool.in_use_len(), 0);

        let backend = Plane2Backend::Psql(pool);
        for _ in 0..3 {
            let lv = backend.get_law("law:001", "2025-06-01").unwrap().unwrap();
            assert_eq!(lv.mst, "law:1001");
        }
        let Plane2Backend::Psql(ref p) = backend else {
            unreachable!();
        };
        assert_eq!(p.stats.queries.load(Ordering::Relaxed), 3);
        assert_eq!(p.stats.spawns.load(Ordering::Relaxed), 2);
        assert_eq!(p.stats.reuses.load(Ordering::Relaxed), 3);
        assert_eq!(p.stats.respawns.load(Ordering::Relaxed), 0);
        assert_eq!(p.idle_len(), 2);
        assert_eq!(p.in_use_len(), 0);
        assert_eq!(fs::read_to_string(&spawn_log).unwrap().lines().count(), 2);
    }

    #[test]
    fn psql_pool_resets_session_after_query_failure_to_prevent_state_leak() {
        let root = std::env::temp_dir().join(format!("klaw_serve_psql_reset_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let dirty = root.join("dirty");
        let mock = root.join("mock_reset.sh");
        let body = r#"#!/bin/sh
DIRTY="__DIRTY__"
while IFS= read -r line; do
  case "$line" in
    *"RESET ALL"*)
      rm -f "$DIRTY"
      ;;
    *"POISON"*)
      printf 'ERROR: poisoned statement\n' >&2
      : > "$DIRTY"
      sleep 0.05
      ;;
    *"SELECT '__KLAW_PSQL_END_"*)
      tok=$(printf '%s' "$line" | sed -n "s/.*'\(__KLAW_PSQL_END_[0-9]*__\)'.*/\1/p")
      printf '%s\n' "$tok"
      ;;
    *"FROM law_version"*)
      if [ -f "$DIRTY" ]; then
        printf '{"mst":"law:9999","law_id":"law:001","kind":"law","level":"법률","name":"오염된세션","promulgated":null,"effective":"2024-01-01","valid":"[2024-01-01,)"}\n'
      else
        printf '{"mst":"law:1001","law_id":"law:001","kind":"law","level":"법률","name":"정상세션","promulgated":"2024-01-01","effective":"2024-06-01","valid":"[2024-06-01,)"}\n'
      fi
      ;;
  esac
done
"#
        .replace("__DIRTY__", &dirty.display().to_string());
        write_psql_mock(&mock, &body);

        let pool = PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            1,
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        let err = pool.run_json_lines("SELECT 1; /* POISON */").unwrap_err();
        assert!(err.contains("psql 쿼리 오류"), "{err}");
        assert!(
            !dirty.exists(),
            "쿼리 실패 뒤 RESET ALL로 세션 상태가 초기화되어야 한다"
        );
        assert_eq!(pool.stats.session_resets.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.discards.load(Ordering::Relaxed), 0);
        assert_eq!(pool.idle_len(), 1);

        let backend = Plane2Backend::Psql(pool);
        let lv = backend.get_law("law:001", "2025-06-01").unwrap().unwrap();
        assert_eq!(lv.name, "정상세션", "세션 상태 누수가 다음 요청으로 새면 안 된다");
        let Plane2Backend::Psql(ref p) = backend else {
            unreachable!();
        };
        assert_eq!(p.stats.queries.load(Ordering::Relaxed), 2);
        assert_eq!(p.stats.spawns.load(Ordering::Relaxed), 1);
        assert_eq!(p.stats.session_resets.load(Ordering::Relaxed), 1);
        assert_eq!(p.stats.discards.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn psql_pool_discards_worker_when_session_reset_fails() {
        let root =
            std::env::temp_dir().join(format!("klaw_serve_psql_reset_fail_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let dirty = root.join("dirty_pid");
        let spawn_log = root.join("spawns.log");
        let mock = root.join("mock_reset_fail.sh");
        let body = r#"#!/bin/sh
echo "$$" >> "__SPAWN_LOG__"
DIRTY="__DIRTY__"
while IFS= read -r line; do
  case "$line" in
    *"RESET ALL"*)
      exit 1
      ;;
    *"POISON"*)
      printf '%s' "$$" > "$DIRTY"
      printf 'ERROR: poisoned statement\n' >&2
      sleep 0.05
      ;;
    *"SELECT '__KLAW_PSQL_END_"*)
      tok=$(printf '%s' "$line" | sed -n "s/.*'\(__KLAW_PSQL_END_[0-9]*__\)'.*/\1/p")
      printf '%s\n' "$tok"
      ;;
    *"FROM law_version"*)
      if [ -f "$DIRTY" ] && [ "$(cat "$DIRTY")" = "$$" ]; then
        printf '{"mst":"law:9999","law_id":"law:001","kind":"law","level":"법률","name":"오염된세션","promulgated":null,"effective":"2024-01-01","valid":"[2024-01-01,)"}\n'
      else
        printf '{"mst":"law:1001","law_id":"law:001","kind":"law","level":"법률","name":"새세션","promulgated":"2024-01-01","effective":"2024-06-01","valid":"[2024-06-01,)"}\n'
      fi
      ;;
  esac
done
"#
        .replace("__SPAWN_LOG__", &spawn_log.display().to_string())
        .replace("__DIRTY__", &dirty.display().to_string());
        write_psql_mock(&mock, &body);

        let pool = PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            1,
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        let err = pool.run_json_lines("SELECT 1; /* POISON */").unwrap_err();
        assert!(err.contains("psql 쿼리 오류"), "{err}");
        assert_eq!(pool.stats.session_resets.load(Ordering::Relaxed), 0);
        assert_eq!(pool.stats.discards.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 1);
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.in_use_len(), 0);

        let backend = Plane2Backend::Psql(pool);
        let lv = backend.get_law("law:001", "2025-06-01").unwrap().unwrap();
        assert_eq!(lv.name, "새세션", "초기화 실패 워커는 폐기되고 새 세션이 스폰되어야 한다");
        let Plane2Backend::Psql(ref p) = backend else {
            unreachable!();
        };
        assert_eq!(p.stats.queries.load(Ordering::Relaxed), 2);
        assert_eq!(p.stats.spawns.load(Ordering::Relaxed), 2);
        assert_eq!(p.stats.reuses.load(Ordering::Relaxed), 0);
        assert_eq!(p.stats.discards.load(Ordering::Relaxed), 1);
        assert_eq!(p.idle_len(), 1);
    }

    #[test]
    fn psql_pool_enforces_query_deadline_kills_worker_and_reconnects() {
        let root =
            std::env::temp_dir().join(format!("klaw_serve_psql_timeout_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let spawn_log = root.join("spawns.log");
        let mock = root.join("mock_slow.sh");
        let body = r#"#!/bin/sh
echo "$$" >> "__SPAWN_LOG__"
while IFS= read -r line; do
  case "$line" in
    *"SELECT '__KLAW_PSQL_END_"*)
      tok=$(printf '%s' "$line" | sed -n "s/.*'\(__KLAW_PSQL_END_[0-9]*__\)'.*/\1/p")
      printf '%s\n' "$tok"
      ;;
    *"SLEEPY"*)
      sleep 1
      ;;
    *"FROM law_version"*)
      printf '{"mst":"law:2001","law_id":"law:001","kind":"law","level":"법률","name":"재연결법","promulgated":null,"effective":"2025-01-01","valid":"[2025-01-01,)"}\n'
      ;;
  esac
done
"#
        .replace("__SPAWN_LOG__", &spawn_log.display().to_string());
        write_psql_mock(&mock, &body);

        let pool = PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            1,
            Duration::from_millis(150),
            Duration::from_secs(2),
        );
        let started = Instant::now();
        let err = pool.run_json_lines("SELECT 1; /* SLEEPY */").unwrap_err();
        let elapsed = started.elapsed();
        assert!(err.contains("타임아웃"), "{err}");
        assert!(
            elapsed < Duration::from_millis(900),
            "쿼리 데드라인이 지켜져야 한다: {elapsed:?}"
        );
        assert_eq!(pool.stats.queries.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.query_timeouts.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.discards.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 1);
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.in_use_len(), 0);

        // 타임아웃 워커는 폐기되고 다음 질의가 새 워커를 스폰해 재연결한다.
        // 이 단계의 검증 대상은 데드라인 준수가 아니라 폐기 뒤 재연결이므로, 새 프로세스
        // 기동 비용이 150ms 데드라인에 섞이는지를 보지 않도록 넉넉한 한도를 준다.
        let lines = pool
            .run_json_lines_with_timeout(
                "SELECT row_to_json(t) FROM (SELECT * FROM law_version) t;",
                Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("law:2001"), "{lines:?}");
        assert_eq!(pool.stats.queries.load(Ordering::Relaxed), 2);
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 2);
        assert_eq!(pool.stats.reuses.load(Ordering::Relaxed), 0);
        assert_eq!(pool.stats.query_timeouts.load(Ordering::Relaxed), 1);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.in_use_len(), 0);
        assert_eq!(fs::read_to_string(&spawn_log).unwrap().lines().count(), 2);
    }

    fn psql_busy_mock_body(busy: &Path, spawn_log: &Path) -> String {
        let body = r#"#!/bin/sh
echo "$$" >> "__SPAWN_LOG__"
while IFS= read -r line; do
  case "$line" in
    *"SELECT '__KLAW_PSQL_END_"*)
      tok=$(printf '%s' "$line" | sed -n "s/.*'\(__KLAW_PSQL_END_[0-9]*__\)'.*/\1/p")
      printf '%s\n' "$tok"
      ;;
    *"SLEEPY"*)
      : > "__BUSY__"
      sleep 0.4
      rm -f "__BUSY__"
      ;;
    *"FROM law_version"*)
      printf '{"mst":"law:3001","law_id":"law:001","kind":"law","level":"법률","name":"대기열법","promulgated":null,"effective":"2025-01-01","valid":"[2025-01-01,)"}\n'
      ;;
  esac
done
"#;
        body.replace("__BUSY__", &busy.display().to_string())
            .replace("__SPAWN_LOG__", &spawn_log.display().to_string())
    }

    #[test]
    fn psql_pool_exhaustion_reports_wait_timeout_and_recovers() {
        let root = std::env::temp_dir().join(format!("klaw_serve_psql_exhaust_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let busy = root.join("busy");
        let spawn_log = root.join("spawns.log");
        let mock = root.join("mock_busy.sh");
        write_psql_mock(&mock, &psql_busy_mock_body(&busy, &spawn_log));

        let pool = Arc::new(PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            1,
            Duration::from_secs(2),
            Duration::from_millis(120),
        ));

        let p1 = Arc::clone(&pool);
        let slow = std::thread::spawn(move || p1.run_json_lines("SELECT 1; /* SLEEPY */"));
        wait_for_path(&busy);

        // 풀 고갈: max_size=1 워커가 점유 중이라 대기 한도(120ms) 안에 유휴 워커가 없다.
        let started = Instant::now();
        let err = pool
            .run_json_lines("SELECT row_to_json(t) FROM (SELECT * FROM law_version) t;")
            .unwrap_err();
        let waited = started.elapsed();
        assert!(err.contains("대기 시간 초과"), "{err}");
        assert!(waited >= Duration::from_millis(100), "{waited:?}");
        assert_eq!(pool.stats.queries.load(Ordering::Relaxed), 2);
        assert_eq!(pool.stats.waits.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.wait_timeouts.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 1);
        assert!(pool.stats.wait_us_total.load(Ordering::Relaxed) >= 100_000);

        assert!(slow.join().unwrap().unwrap().is_empty());

        // 점유가 풀리면 같은 워커를 재사용해 복구된다.
        let lines = pool
            .run_json_lines("SELECT row_to_json(t) FROM (SELECT * FROM law_version) t;")
            .unwrap();
        assert!(lines[0].contains("law:3001"), "{lines:?}");
        assert_eq!(pool.stats.queries.load(Ordering::Relaxed), 3);
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.reuses.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.waits.load(Ordering::Relaxed), 1);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.in_use_len(), 0);
    }

    #[test]
    fn psql_pool_waiting_request_is_served_when_worker_is_released() {
        let root = std::env::temp_dir().join(format!("klaw_serve_psql_queue_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let busy = root.join("busy");
        let spawn_log = root.join("spawns.log");
        let mock = root.join("mock_busy.sh");
        write_psql_mock(&mock, &psql_busy_mock_body(&busy, &spawn_log));

        let pool = Arc::new(PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            1,
            Duration::from_secs(2),
            Duration::from_secs(2),
        ));
        let p1 = Arc::clone(&pool);
        let slow = std::thread::spawn(move || p1.run_json_lines("SELECT 1; /* SLEEPY */"));
        wait_for_path(&busy);

        let started = Instant::now();
        let lines = pool
            .run_json_lines("SELECT row_to_json(t) FROM (SELECT * FROM law_version) t;")
            .unwrap();
        let waited = started.elapsed();
        assert!(lines[0].contains("law:3001"), "{lines:?}");
        assert!(waited >= Duration::from_millis(100), "대기 후 처리되어야 한다: {waited:?}");
        assert!(slow.join().unwrap().unwrap().is_empty());
        assert_eq!(pool.stats.queries.load(Ordering::Relaxed), 2);
        assert_eq!(pool.stats.waits.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.wait_timeouts.load(Ordering::Relaxed), 0);
        assert_eq!(pool.stats.spawns.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.reuses.load(Ordering::Relaxed), 1);
        assert!(pool.stats.wait_us_total.load(Ordering::Relaxed) > 0);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.in_use_len(), 0);
    }

    #[test]
    fn psql_pool_replaces_worker_that_died_while_idle() {
        let root = std::env::temp_dir().join(format!("klaw_serve_psql_idle_dead_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let spawn_log = root.join("spawns.log");
        let mock = root.join("mock_ok.sh");
        write_psql_mock(&mock, &psql_ok_mock_body(&spawn_log, "law:1001", "복구법"));

        let backend = Plane2Backend::Psql(PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            1,
            Duration::from_secs(2),
            Duration::from_secs(2),
        ));
        let lv1 = backend.get_law("law:001", "2025-06-01").unwrap().unwrap();
        assert_eq!(lv1.mst, "law:1001");

        let Plane2Backend::Psql(ref p) = backend else {
            unreachable!();
        };
        assert_eq!(p.idle_len(), 1);
        assert_eq!(p.stats.reuses.load(Ordering::Relaxed), 0);

        // 유휴 풀에 들어간 워커 프로세스를 외부에서 강제 종료(연결 끊김 장애 주입)
        let pid = fs::read_to_string(&spawn_log)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .trim()
            .to_string();
        let status = std::process::Command::new("sh")
            .args(["-c", &format!("kill -9 {pid}")])
            .status()
            .unwrap();
        assert!(status.success(), "idle worker kill failed pid={pid}");
        std::thread::sleep(Duration::from_millis(120));

        // 다음 요청은 죽은 워커를 폐기하고 같은 슬롯에서 재스폰해 성공한다.
        let lv2 = backend.get_law("law:001", "2025-06-01").unwrap().unwrap();
        assert_eq!(lv2.mst, "law:1001");
        assert_eq!(p.stats.queries.load(Ordering::Relaxed), 2);
        assert_eq!(p.stats.spawns.load(Ordering::Relaxed), 2);
        assert_eq!(p.stats.respawns.load(Ordering::Relaxed), 1);
        assert_eq!(p.stats.reuses.load(Ordering::Relaxed), 0);
        assert!(p.stats.discards.load(Ordering::Relaxed) >= 1);
        assert_eq!(p.idle_len(), 1);
        assert_eq!(p.in_use_len(), 0);
        assert_eq!(fs::read_to_string(&spawn_log).unwrap().lines().count(), 2);
    }

    #[test]
    fn metrics_summary_exposes_psql_pool_queue_and_timeout_fields() {
        let root =
            std::env::temp_dir().join(format!("klaw_serve_psql_metrics_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, _snap) = build_fixture_store_and_plane2(&root);
        let spawn_log = root.join("spawns.log");
        let mock = root.join("mock_metrics.sh");
        write_psql_mock(&mock, &psql_ok_mock_body(&spawn_log, "law:1001", "지표법"));

        let pool = PsqlPool::with_timeouts(
            mock.to_str().unwrap(),
            2,
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        pool.prewarm_count(1).unwrap();
        let lines = pool
            .run_json_lines("SELECT row_to_json(t) FROM (SELECT * FROM law_version) t;")
            .unwrap();
        assert_eq!(lines.len(), 1);

        let st = ServeState::load(&store_dir, Some(Plane2Backend::Psql(pool)), None).unwrap();
        let val = st.build_metrics_summary();
        let pp = &val["psql_pool"];
        assert_eq!(pp["spawns"], 1);
        assert_eq!(pp["queries"], 1);
        assert_eq!(pp["reuses"], 1);
        assert_eq!(pp["respawns"], 0);
        assert_eq!(pp["waits"], 0);
        assert_eq!(pp["wait_timeouts"], 0);
        assert_eq!(pp["query_timeouts"], 0);
        assert_eq!(pp["session_resets"], 0);
        assert_eq!(pp["discards"], 0);
        assert!(pp["wait_us_total"].is_u64());
        assert_eq!(pp["idle"], 1);
        assert_eq!(pp["in_use"], 0);
        assert_eq!(pp["max_size"], 2);
    }

    #[test]
    fn portal_endpoints_support_laws_pipeline_workers_and_reviews() {
        let root = std::env::temp_dir().join(format!("klaw_serve_portal_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);
        let st = ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(p2_snap)), None).unwrap();

        let r_opt = handle_request_with_body(&st, "OPTIONS", "/v1/workers/jobs", b"");
        assert_eq!(r_opt.status, 204);

        let r_laws = handle_request(&st, "GET", "/v1/laws?q=001");
        assert_eq!(r_laws.status, 200);
        let laws: Vec<serde_json::Value> = serde_json::from_slice(&r_laws.body).unwrap();
        assert_eq!(laws.len(), 1);

        let r_pipe = handle_request(&st, "GET", "/v1/pipeline/status");
        assert_eq!(r_pipe.status, 200);

        let job_body = br#"{"batch_kind":"gpu_cyk_batch","shard_id":"law_p01","req_gpu":true,"req_vram_mb":1536}"#;
        let r_job = handle_request_with_body(&st, "POST", "/v1/workers/jobs", job_body);
        assert_eq!(r_job.status, 201);
        let job_json: serde_json::Value = serde_json::from_slice(&r_job.body).unwrap();
        assert_eq!(job_json["batch_kind"], "gpu_cyk_batch");
        assert_eq!(job_json["state"], "queued");
        assert_eq!(job_json["req_gpu"], true);
        let job_id = job_json["job_id"].as_str().unwrap();

        let r_cancel = handle_request_with_body(
            &st,
            "POST",
            &format!("/v1/workers/jobs/{job_id}/cancel"),
            b"{}",
        );
        assert_eq!(r_cancel.status, 200);
        let r_workers_after = handle_request(&st, "GET", "/v1/workers");
        let ov_after: serde_json::Value = serde_json::from_slice(&r_workers_after.body).unwrap();
        assert_eq!(ov_after["jobs"][0]["state"], "cancelled");

        let rev_body = r#"{"law_id":"law:001","art":2000,"verdict":"false_positive","note":"원문 확인 완료","reviewer":"tester"}"#.as_bytes();
        let r_rev = handle_request_with_body(&st, "POST", "/v1/reviews", rev_body);
        assert_eq!(r_rev.status, 201);
        let r_revs = handle_request(&st, "GET", "/v1/reviews?law_id=law%3A001");
        assert_eq!(r_revs.status, 200);
        let revs: Vec<serde_json::Value> = serde_json::from_slice(&r_revs.body).unwrap();
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0]["verdict"], "false_positive");
    }

    #[test]
    fn portal_reviews_persist_to_jsonl_across_reload() {
        let root = std::env::temp_dir().join(format!("klaw_serve_rev_jsonl_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);
        let reviews_path = root.join("custom_reviews.jsonl");

        {
            let st = ServeState::load_with_options(
                &store_dir,
                Some(Plane2Backend::Snapshot(p2_snap.clone())),
                None,
                Some(reviews_path.clone()),
                true,
                None,
            )
            .unwrap();

            let r1 = handle_request_with_body(
                &st,
                "POST",
                "/v1/reviews",
                r#"{"law_id":"law:001","art":10,"status":"confirmed","note":"첫번째 검토","reviewer":"alice"}"#.as_bytes(),
            );
            assert_eq!(r1.status, 201);
            let r2 = handle_request_with_body(
                &st,
                "POST",
                "/v1/reviews",
                r#"{"law_id":"law:002","art":20,"status":"needs_discussion","note":"두번째 검토","reviewer":"bob"}"#.as_bytes(),
            );
            assert_eq!(r2.status, 201);
        }

        // Reload ServeState from the same JSONL file
        let st_reloaded = ServeState::load_with_options(
            &store_dir,
            Some(Plane2Backend::Snapshot(p2_snap)),
            None,
            Some(reviews_path.clone()),
            true,
            None,
        )
        .unwrap();

        let r_all = handle_request(&st_reloaded, "GET", "/v1/reviews");
        assert_eq!(r_all.status, 200);
        let revs: Vec<serde_json::Value> = serde_json::from_slice(&r_all.body).unwrap();
        assert_eq!(revs.len(), 2);
        // Newest-first order preserved across reload
        assert_eq!(revs[0]["id"], "rev-0002");
        assert_eq!(revs[0]["law_id"], "law:002");
        assert_eq!(revs[1]["id"], "rev-0001");
        assert_eq!(revs[1]["law_id"], "law:001");

        // Subsequent POST continues ID sequence without collision
        let r3 = handle_request_with_body(
            &st_reloaded,
            "POST",
            "/v1/reviews",
            r#"{"law_id":"law:001","status":"dismissed","note":"세번째","reviewer":"carol"}"#.as_bytes(),
        );
        assert_eq!(r3.status, 201);
        let rev3: serde_json::Value = serde_json::from_slice(&r3.body).unwrap();
        assert_eq!(rev3["id"], "rev-0003");
    }

    #[test]
    fn worker_heartbeat_and_coordinator_state_report_real_nodes() {
        let root = std::env::temp_dir().join(format!("klaw_serve_workers_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);

        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);
        let coord_path = root.join("coord_state.json");
        let now = now_unix_secs_f64();
        let coord_json = json!({
            "jobs": {
                "coord-job-1": {
                    "id": "coord-job-1",
                    "kind": "law_p00",
                    "batch_kind": "gpu_earley_batch",
                    "req_gpu": true,
                    "req_vram_mb": 2048,
                    "state": "leased",
                    "attempts": 1,
                    "updated_at": now,
                    "lease": {
                        "worker": "coord-cpu-01",
                        "token": "tok",
                        "leased_at": now,
                        "last_heartbeat": now,
                        "expires_at": now + 60.0
                    }
                }
            },
            "workers": {
                "coord-cpu-01": {
                    "alias": "coord-cpu-01",
                    "cpu": 35.5,
                    "mem_mb": 16384,
                    "gpu": false,
                    "gpu_busy": false,
                    "vram_free_mb": 0,
                    "pin": null,
                    "idle_reason": "busy",
                    "buffered": 0,
                    "last_seen": now
                }
            }
        });
        fs::write(&coord_path, serde_json::to_string(&coord_json).unwrap()).unwrap();

        let st = ServeState::load_with_options(
            &store_dir,
            Some(Plane2Backend::Snapshot(p2_snap)),
            None,
            None,
            false,
            Some(coord_path),
        )
        .unwrap();

        // Register a live GPU worker via POST /v1/workers/heartbeat
        let hb_body = br#"{
            "worker_id": "gpu-win-node-01",
            "gpu": true,
            "gpu_name": "AMD Radeon RX 9070 XT",
            "gpu_backend": "rocm",
            "gpu_busy": true,
            "vram_free_mb": 6144,
            "cpu_pct": 22.5,
            "free_disk_gb": 180.0,
            "active_leases": 1,
            "completed_jobs": 14,
            "audit_sample_bps": 250,
            "determinism_failures": 0
        }"#;
        let r_hb = handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", hb_body);
        assert_eq!(r_hb.status, 200);

        // Enqueue a portal job too
        let r_job = handle_request_with_body(
            &st,
            "POST",
            "/v1/workers/jobs",
            br#"{"kind":"gpu_earley_batch","shard_id":"law_p02","vram_mb":1024}"#,
        );
        assert_eq!(r_job.status, 201);

        let r_workers = handle_request(&st, "GET", "/v1/workers");
        assert_eq!(r_workers.status, 200);
        let ov: serde_json::Value = serde_json::from_slice(&r_workers.body).unwrap();
        assert_eq!(ov["audit_sample_bps"], 250);
        assert_eq!(ov["determinism_failures"], 0);

        let nodes = ov["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        let coord_node = nodes.iter().find(|n| n["worker_id"] == "coord-cpu-01").unwrap();
        assert_eq!(coord_node["online"], true);
        assert_eq!(coord_node["active_leases"], 1);
        assert_eq!(coord_node["gpu_busy"], false);

        let gpu_node = nodes.iter().find(|n| n["worker_id"] == "gpu-win-node-01").unwrap();
        assert_eq!(gpu_node["worker"], "gpu-win-node-01");
        assert_eq!(gpu_node["gpu"], true);
        assert_eq!(gpu_node["gpu_name"], "AMD Radeon RX 9070 XT");
        assert_eq!(gpu_node["gpu_backend"], "rocm");
        assert_eq!(gpu_node["gpu_busy"], true);
        assert_eq!(gpu_node["vram_free_mb"], 6144);
        assert_eq!(gpu_node["completed_jobs"], 14);

        let jobs = ov["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 2);
    }

    #[test]
    fn test_portal_workers_config_endpoint() {
        let root = std::env::temp_dir().join(format!("klaw_serve_workers_cfg_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);

        let st = ServeState::load_with_options(
            &store_dir,
            Some(Plane2Backend::Snapshot(p2_snap)),
            None,
            None,
            false,
            None,
        )
        .unwrap();

        let r_init = handle_request(&st, "GET", "/v1/workers");
        assert_eq!(r_init.status, 200);
        let init_ov: serde_json::Value = serde_json::from_slice(&r_init.body).unwrap();
        assert_eq!(init_ov["min_idle_vram_mb"], 2048);
        assert_eq!(init_ov["heartbeat_interval_sec"], 30);
        assert_eq!(init_ov["audit_sample_bps"], 100);

        let cfg_body = br#"{
            "min_idle_vram_mb": 4096,
            "heartbeat_interval_sec": 15,
            "audit_sample_bps": 200
        }"#;
        let r_cfg = handle_request_with_body(&st, "POST", "/v1/workers/config", cfg_body);
        assert_eq!(r_cfg.status, 200);
        let cfg_res: serde_json::Value = serde_json::from_slice(&r_cfg.body).unwrap();
        assert_eq!(cfg_res["ok"], true);
        assert_eq!(cfg_res["min_idle_vram_mb"], 4096);
        assert_eq!(cfg_res["heartbeat_interval_sec"], 15);
        assert_eq!(cfg_res["audit_sample_bps"], 200);

        let r_after = handle_request(&st, "GET", "/v1/workers");
        assert_eq!(r_after.status, 200);
        let after_ov: serde_json::Value = serde_json::from_slice(&r_after.body).unwrap();
        assert_eq!(after_ov["min_idle_vram_mb"], 4096);
        assert_eq!(after_ov["heartbeat_interval_sec"], 15);
        assert_eq!(after_ov["audit_sample_bps"], 200);
    }

    #[test]
    fn test_worker_job_claim_and_result_closed_loop_with_rwlock_vecdeque() {
        let root = std::env::temp_dir().join(format!("klaw_serve_claim_loop_{}", std::process::id()));
        let _guard = TempCleanup(root.clone());
        let _ = fs::remove_dir_all(&root);
        let (store_dir, p2_snap) = build_fixture_store_and_plane2(&root);

        let st = ServeState::load_with_options(
            &store_dir,
            Some(Plane2Backend::Snapshot(p2_snap)),
            None,
            None,
            false,
            None,
        )
        .unwrap();

        // Register worker via heartbeat
        let hb_body = br#"{
            "worker_id": "gpu-loop-01",
            "gpu": true,
            "gpu_backend": "vulkan",
            "gpu_busy": false,
            "vram_free_mb": 4096,
            "active_leases": 0,
            "completed_jobs": 2
        }"#;
        let r_hb = handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", hb_body);
        assert_eq!(r_hb.status, 200);

        // Enqueue 2 jobs: job-0001 (1024MB, earley) and job-0002 (8192MB, cyk)
        let r_j1 = handle_request_with_body(
            &st,
            "POST",
            "/v1/workers/jobs",
            br#"{"kind":"gpu_earley_batch","shard_id":"law_p01","req_vram_mb":1024,"payload_b64":"QUJD"}"#,
        );
        assert_eq!(r_j1.status, 201);
        let j1_val: serde_json::Value = serde_json::from_slice(&r_j1.body).unwrap();
        assert_eq!(j1_val["payload_b64"], "QUJD");
        let r_j2 = handle_request_with_body(
            &st,
            "POST",
            "/v1/workers/jobs",
            br#"{"kind":"gpu_cyk_batch","shard_id":"law_p02","req_vram_mb":8192}"#,
        );
        assert_eq!(r_j2.status, 201);

        // Verify VecDeque push_front ordering (newest first)
        {
            let jobs_guard = st.portal_jobs.read().unwrap();
            assert_eq!(jobs_guard.len(), 2);
            assert_eq!(jobs_guard[0]["job_id"], "job-0002");
            assert_eq!(jobs_guard[1]["job_id"], "job-0001");
        }

        // Claim with 4096MB VRAM -> claims job-0001 (job-0002 requires 8192MB)
        let claim_body = br#"{
            "worker_id": "gpu-loop-01",
            "allowed_job_kinds": ["gpu_earley_batch", "gpu_cyk_batch"],
            "vram_free_mb": 4096
        }"#;
        let r_claim = handle_request_with_body(&st, "POST", "/v1/workers/jobs/claim", claim_body);
        assert_eq!(r_claim.status, 200);
        let claim_res: serde_json::Value = serde_json::from_slice(&r_claim.body).unwrap();
        assert_eq!(claim_res["ok"], true);
        assert_eq!(claim_res["job"]["job_id"], "job-0001");
        assert_eq!(claim_res["job"]["status"], "running");
        assert_eq!(claim_res["job"]["worker"], "gpu-loop-01");
        assert_eq!(claim_res["job"]["attempts"], 1);
        assert_eq!(claim_res["job"]["payload_b64"], "QUJD");

        // Verify active_leases incremented to 1
        {
            let workers_guard = st.portal_workers.read().unwrap();
            assert_eq!(workers_guard["gpu-loop-01"].active_leases, 1);
            assert_eq!(workers_guard["gpu-loop-01"].completed_jobs, 2);
        }

        // Second claim with 4096MB -> returns null (job-0002 needs 8192MB)
        let r_claim2 = handle_request_with_body(&st, "POST", "/v1/workers/jobs/claim", claim_body);
        assert_eq!(r_claim2.status, 200);
        let claim2_res: serde_json::Value = serde_json::from_slice(&r_claim2.body).unwrap();
        assert_eq!(claim2_res["ok"], true);
        assert!(claim2_res["job"].is_null());

        // Report result for job-0001
        let res_body = br#"{
            "worker_id": "gpu-loop-01",
            "status": "completed",
            "summary": "processed law_p01",
            "duration_ms": 42,
            "result_b64": "S05SMQ==",
            "backend": "gpu"
        }"#;
        let r_res = handle_request_with_body(&st, "POST", "/v1/workers/jobs/job-0001/result", res_body);
        assert_eq!(r_res.status, 200);
        let res_val: serde_json::Value = serde_json::from_slice(&r_res.body).unwrap();
        assert_eq!(res_val["ok"], true);
        assert_eq!(res_val["job"]["status"], "completed");
        assert_eq!(res_val["job"]["summary"], "processed law_p01");
        assert_eq!(res_val["job"]["duration_ms"], 42);
        assert_eq!(res_val["job"]["result_b64_len"], 8);
        assert_eq!(res_val["job"]["backend"], "gpu");

        // Verify active_leases decremented to 0 and completed_jobs incremented to 3
        let r_workers = handle_request(&st, "GET", "/v1/workers");
        assert_eq!(r_workers.status, 200);
        let ov: serde_json::Value = serde_json::from_slice(&r_workers.body).unwrap();
        let node = ov["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["worker_id"] == "gpu-loop-01")
            .unwrap();
        assert_eq!(node["active_leases"], 0);
        assert_eq!(node["completed_jobs"], 3);
    }

    #[test]
    fn metrics_summary_returns_json_telemetry_and_pool_worker_counts() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_metrics_summary_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, snap) = build_fixture_store_and_plane2(&dir);
        let st = ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(snap)), None).unwrap();

        // Trigger a few requests including a 304 ETag hit and a worker + job
        let h1 = handle_request(&st, "GET", "/v1/health");
        assert_eq!(h1.status, 200);
        let etag = h1.etag.unwrap();
        let h2 = handle_request_with_headers(&st, "GET", "/v1/health", Some(&etag));
        assert_eq!(h2.status, 304);

        let hb_body = br#"{"worker_id":"summary-gpu-01","gpu":true,"gpu_busy":false,"vram_free_mb":4096,"cpu_pct":12.0,"free_disk_gb":50.0}"#;
        assert_eq!(
            handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", hb_body).status,
            200
        );
        let job_body = br#"{"shard_id":"s1","batch_kind":"gpu_earley_batch","req_gpu":true,"req_vram_mb":1024}"#;
        assert_eq!(
            handle_request_with_body(&st, "POST", "/v1/workers/jobs", job_body).status,
            201
        );

        let r_sum = handle_request(&st, "GET", "/v1/metrics/summary");
        assert_eq!(r_sum.status, 200);
        let val: serde_json::Value = serde_json::from_slice(&r_sum.body).unwrap();
        assert!(val["uptime_sec"].as_f64().is_some());
        assert!(val["requests_total"].as_u64().unwrap() >= 4);
        assert_eq!(val["cache_304_hits"], 1);
        assert!(val["etag_hit_rate_pct"].as_f64().unwrap() > 0.0);
        assert!(val["endpoints"].as_array().unwrap().len() >= 9);
        assert!(val["psql_pool"]["spawns"].is_u64());
        assert!(val["psql_pool"]["reuses"].is_u64());
        assert!(val["psql_pool"]["respawns"].is_u64());
        assert!(val["psql_pool"]["queries"].is_u64());
        assert!(val["psql_pool"]["waits"].is_u64());
        assert!(val["psql_pool"]["wait_timeouts"].is_u64());
        assert!(val["psql_pool"]["query_timeouts"].is_u64());
        assert!(val["psql_pool"]["session_resets"].is_u64());
        assert!(val["psql_pool"]["discards"].is_u64());
        assert!(val["psql_pool"]["wait_us_total"].is_u64());
        assert!(val["psql_pool"]["idle"].is_u64());
        assert!(val["psql_pool"]["in_use"].is_u64());
        assert!(val["psql_pool"]["max_size"].is_u64());
        assert_eq!(val["workers"]["total"], 1);
        assert_eq!(val["workers"]["online"], 1);
        assert_eq!(val["workers"]["gpu_idle"], 1);
        assert_eq!(val["workers"]["queued_jobs"], 1);
        assert_eq!(val["workers"]["running_jobs"], 0);
    }

    #[test]
    fn workers_stream_sse_pushes_initial_snapshot_updates_and_enforces_503_backpressure() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_sse_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, snap) = build_fixture_store_and_plane2(&dir);
        let mut st_raw =
            ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(snap)), None).unwrap();
        st_raw.sse_max_clients = 1;
        let st = Arc::new(st_raw);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));

        let st_srv = Arc::clone(&st);
        let stop_srv = Arc::clone(&stop);
        let srv_handle = std::thread::spawn(move || {
            let _ = serve_listener(listener, st_srv, Some(stop_srv));
        });

        // 1. Connect first SSE client
        let mut sse_client = std::net::TcpStream::connect(addr).unwrap();
        sse_client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        sse_client
            .write_all(b"GET /v1/workers/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        sse_client.flush().unwrap();

        let mut sse_reader = BufReader::new(sse_client.try_clone().unwrap());
        let mut status_line = String::new();
        sse_reader.read_line(&mut status_line).unwrap();
        assert!(status_line.contains("200 OK"), "status={status_line}");

        let mut got_event = false;
        let mut got_data = String::new();
        for _ in 0..20 {
            let mut line = String::new();
            sse_reader.read_line(&mut line).unwrap();
            if line.starts_with("event: workers_snapshot") {
                got_event = true;
            } else if line.starts_with("data: ") {
                got_data = line;
            } else if line == "\n" && got_event && !got_data.is_empty() {
                break;
            }
        }
        assert!(got_event);
        assert!(got_data.contains("\"nodes\""));

        // 2. While first SSE client is active, second SSE client gets 503 backpressure
        let mut second = std::net::TcpStream::connect(addr).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        second
            .write_all(b"GET /v1/workers/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        second.flush().unwrap();
        let mut second_reader = BufReader::new(second);
        let (hdr2, _body2) = read_http_response(&mut second_reader).unwrap();
        assert!(hdr2.contains("503 Service Unavailable"), "hdr2={hdr2}");

        // 3. Mutate worker state -> first SSE client receives pushed update
        let hb_body = br#"{"worker_id":"sse-node-01","gpu":true,"vram_free_mb":8192,"cpu_pct":10.0,"free_disk_gb":100.0}"#;
        let r_hb = handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", hb_body);
        assert_eq!(r_hb.status, 200);

        let mut pushed_data = String::new();
        for _ in 0..20 {
            let mut line = String::new();
            sse_reader.read_line(&mut line).unwrap();
            if line.starts_with("data: ") {
                pushed_data = line;
            } else if line == "\n" && !pushed_data.is_empty() {
                break;
            }
        }
        assert!(
            pushed_data.contains("sse-node-01"),
            "expected pushed sse-node-01, got: {pushed_data}"
        );

        // 4. Close SSE client & shut down server cleanly
        drop(sse_reader);
        drop(sse_client);
        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = srv_handle.join();
    }

    #[test]
    fn v1_laws_search_index_filters_without_per_candidate_allocations() {
        let tmp = std::env::temp_dir().join(format!(
            "klaw_serve_law_idx_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let (store_dir, _snap) = build_fixture_store_and_plane2(&tmp);
        let st = ServeState::load(&store_dir, None, None).unwrap();

        assert!(!st.law_search_index().unwrap().is_empty());
        assert_eq!(st.law_search_index().unwrap().len(), st.manifest_by_id().unwrap().len());
        // Sorted by law_id
        for w in st.law_search_index().unwrap().windows(2) {
            assert!(w[0].version.law_id <= w[1].version.law_id);
        }

        // Case-insensitive search on law_id / name / kind
        let all = st.search_laws("", "all", 50).unwrap();
        assert_eq!(all.len(), st.law_search_index().unwrap().len());

        let first = all[0];
        let by_id = st.search_laws(&first.law_id.to_ascii_uppercase(), "", 50).unwrap();
        assert!(by_id.iter().any(|v| v.law_id == first.law_id));

        let by_kind = st.search_laws("", &first.kind.to_ascii_uppercase(), 50).unwrap();
        assert!(!by_kind.is_empty());
        assert!(by_kind.iter().all(|v| v.kind.eq_ignore_ascii_case(&first.kind)));

        let r = handle_request(
            &st,
            "GET",
            &format!("/v1/laws?q={}&kind={}&limit=10", first.law_id, first.kind),
        );
        assert_eq!(r.status, 200);
        let parsed: Vec<LawVersion> = serde_json::from_slice(&r.body).unwrap();
        assert!(parsed.iter().any(|v| v.law_id == first.law_id));

        let _ = fs::remove_dir_all(&tmp);
    }

    /// S3 시험용 최소 `StoreManifest`(색인·파생 동치 시험은 스냅 날짜만 있으면 된다).
    fn test_manifest_for_law_index(snap: &str) -> StoreManifest {
        StoreManifest {
            version: 1,
            snap_date: snap.into(),
            laws_count: 0,
            arts_count: 0,
            edges_count: 0,
            ext_sentinels_count: 0,
            graph_file: "klaw.graph".into(),
            graph_sha256: String::new(),
            laws_manifest_file: "laws_manifest.jsonl".into(),
            laws_manifest_sha256: String::new(),
            provenance_file: None,
            provenance_sha256: None,
            units_pack_file: None,
            units_pack_sha256: None,
            units_idx_file: None,
            units_idx_sha256: None,
            total_units_count: 0,
            unique_units_count: 0,
            norms_file: None,
            norms_sha256: None,
            norms_count: 0,
            norms_search_idx_file: None,
            norms_search_idx_sha256: None,
            norms_idx_file: None,
            norms_idx_sha256: None,
            conflicts_file: None,
            conflicts_sha256: None,
            conflicts_count: 0,
            unit_surfaces_file: None,
            unit_surfaces_sha256: None,
            abbreviations_file: None,
            abbreviations_sha256: None,
            cases_file: None,
            cases_sha256: None,
            cases_count: 0,
            law_slices_file: None,
            law_slices_sha256: None,
            ingest_src_hash: None,
            ingest_fingerprint: None,
        }
    }

    /// S3 동치: 합쳐 훑는 검색 색인 구축(merge walk)이 법령마다 별칭 해석과 이분 탐색을
    /// 반복하던 참조 구현과 같은 결과를 낸다. 그래프 법령 순서와 다른 매니페스트 순서,
    /// 대체된 행, 그래프에 없는 법령, 그래프에 없는 키가 별칭으로 풀리는 경우,
    /// 대문자 이름의 소문자 사본까지 포함한다.
    #[test]
    fn s3_merge_walk_search_index_matches_reference_loop() {
        let laws = vec![
            LawNode {
                law_id: "law:001".into(),
                name: "Alpha Act".into(),
                kind: "법률".into(),
                mst: "mst:1".into(),
                effective: "20260101".into(),
            },
            LawNode {
                law_id: "law:002".into(),
                name: "Beta 시행령".into(),
                kind: "대통령령".into(),
                mst: String::new(),
                effective: "20260201".into(),
            },
            LawNode {
                law_id: "law:004".into(),
                name: "Gamma 시행규칙".into(),
                kind: "총리령".into(),
                mst: "mst:4".into(),
                effective: "20260301".into(),
            },
            LawNode {
                law_id: "law:006".into(),
                name: "Delta 조례".into(),
                kind: "조례".into(),
                mst: "mst:6".into(),
                effective: String::new(),
            },
        ];
        let graph = GraphStore::owned(KlawGraph::build("2026-12-17", laws, vec![], vec![]));
        let manifest = test_manifest_for_law_index("2026-12-17");
        let row = |kind: &str,
                   bare: &str,
                   law_id: &str,
                   mst: &str,
                   eff: &str,
                   prom: &str,
                   sup: bool| {
            LawManifestRow {
                kind: kind.into(),
                bare_id: bare.into(),
                law_id: law_id.into(),
                mst: mst.into(),
                effective: eff.into(),
                promulgated: prom.into(),
                sha256: format!("sha-{law_id}"),
                ordin_shard: None,
                superseded: sup,
            }
        };
        let rows = vec![
            row("대통령령", "002", "law:002", "mst:m2", "2026-02-01", "2026-01-01", false),
            row("법률", "001", "law:001", "mst:m1", "2026-01-01", "2025-12-01", false),
            row("법률", "009", "law:009", "mst:m9", "2026-09-01", "2026-08-01", false),
            row("법률", "001", "law:001", "mst:old", "2025-01-01", "2024-12-01", true),
            row("총리령", "004", "law:004", "mst:m4", "2026-03-01", "2026-02-01", false),
            row("조례", "006", "law:006", "mst:m6", "", "", false),
            // 그래프에 없는 키지만 약칭으로 law:001 에 풀리는 행(참조 구현의 느린 길).
            row("법률", "x1", "민법", "mst:x", "2026-01-01", "2025-12-01", false),
        ];
        let mut manifest_by_id = BTreeMap::new();
        let mut bare_to_law_id = BTreeMap::new();
        for r in rows {
            if !r.superseded {
                bare_to_law_id
                    .entry(r.bare_id.clone())
                    .or_insert_with(|| r.law_id.clone());
                manifest_by_id.insert(r.law_id.clone(), r);
            }
        }
        let abrv_to_law_id: BTreeMap<String, String> =
            [("민법".to_string(), "law:001".to_string())].into_iter().collect();

        // 참조 구현: 법령마다 별칭 해석 + 이분 탐색. (종전 build_law_search_index 와 같은 모양)
        let mut reference: Vec<LawSearchEntry> = Vec::new();
        for law_id in manifest_by_id.keys() {
            let Some(version) = plane1_law_version_in(
                &manifest,
                &graph,
                &manifest_by_id,
                &bare_to_law_id,
                &abrv_to_law_id,
                law_id,
            ) else {
                continue;
            };
            let name_lc = version.name.to_ascii_lowercase();
            let law_id_lc = version.law_id.to_ascii_lowercase();
            let level_lc = version.level.to_ascii_lowercase();
            let kind_lc = version.kind.to_ascii_lowercase();
            reference.push(LawSearchEntry {
                version,
                name_lc,
                law_id_lc,
                level_lc,
                kind_lc,
            });
        }
        let fast = build_law_search_index_in(
            &manifest,
            &graph,
            &manifest_by_id,
            &bare_to_law_id,
            &abrv_to_law_id,
        );
        assert_eq!(fast, reference, "merge walk 색인이 참조 구현과 다르다");
        // law:009(그래프 노드 없음)와 대체 행은 빠지고, law:001·002·004·006 + 민법(→law:001) = 5.
        assert_eq!(fast.len(), 5, "색인 항목 수: {:?}", fast.iter().map(|e| &e.version.law_id).collect::<Vec<_>>());
        assert!(fast.iter().any(|e| e.name_lc == "alpha act"));
        // 매니페스트에 없는 키(law:009)는 그래프에 있어도 색인하지 않는다(종전과 같음).
        assert!(!fast.iter().any(|e| e.version.law_id == "law:009"));
    }

    /// S3: 파생 상태(매니페스트 맵·검색 색인)는 기동 직후 비어 있고, 그래프 id 를 그대로 쓰는
    /// 조회는 깨우지 않으며, 첫 검색이 만든 결과는 종전 계산과 같고 동시 호출에도 한 번만 만들어진다.
    #[test]
    fn s3_lazy_derived_initializes_once_matches_reference_and_direct_paths_stay_lazy() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_s3_lazy_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, _snap) = build_fixture_store_and_plane2(&dir);
        let st = ServeState::load(&store_dir, None, None).unwrap();
        assert!(!st.law_derived_initialized(), "기동 직후 파생 상태는 아직 없어야 한다");

        // 그래프에 그대로 있는 law_id 의 조문 조회는 파생 상태를 만들지 않는다.
        let r_art = handle_request(&st, "GET", "/v1/laws/law%3A001/articles");
        assert_eq!(r_art.status, 200);
        assert!(
            !st.law_derived_initialized(),
            "직접 맞는 law_id 조회가 파생 상태를 깨웠다"
        );
        let r_health = handle_request(&st, "GET", "/v1/health");
        assert_eq!(r_health.status, 200);
        assert!(!st.law_derived_initialized());

        // /v1/laws 검색이 파생 상태를 만들고, 그 내용은 종전 계산과 같다.
        let r_laws = handle_request(&st, "GET", "/v1/laws?limit=10");
        assert_eq!(r_laws.status, 200);
        assert!(st.law_derived_initialized());
        let rows: Vec<LawManifestRow> =
            load_jsonl_vec(&store_dir.join(&st.manifest.laws_manifest_file)).unwrap();
        let mut exp_by_id = BTreeMap::new();
        let mut exp_bare = BTreeMap::new();
        for r in rows {
            if !r.superseded {
                exp_bare
                    .entry(r.bare_id.clone())
                    .or_insert_with(|| r.law_id.clone());
                exp_by_id.insert(r.law_id.clone(), r);
            }
        }
        let idx_len = {
            let d = st.law_derived().unwrap();
            assert_eq!(d.manifest_by_id, exp_by_id);
            assert_eq!(d.bare_to_law_id, exp_bare);
            assert_eq!(d.law_search_index.len(), d.manifest_by_id.len());
            // 법령 버전 조회(파생 매니페스트 레코드 사용)도 같은 응답이다.
            let r_v = handle_request(&st, "GET", "/v1/laws/law%3A001");
            assert_eq!(r_v.status, 200);
            let v: LawVersion = serde_json::from_slice(&r_v.body).unwrap();
            assert_eq!(v.law_id, "law:001");
            assert_eq!(v.mst, "law:2001");
            // bare id 도 별칭 맵으로 풀린다(파생 상태 사용).
            let r_b = handle_request(&st, "GET", "/v1/laws/001");
            assert_eq!(r_b.status, 200);
            let vb: LawVersion = serde_json::from_slice(&r_b.body).unwrap();
            assert_eq!(vb.law_id, "law:001");
            d.law_search_index.len()
        };
        let all = st.search_laws("", "all", 50).unwrap();
        assert_eq!(all.len(), exp_by_id.len());

        // 동시 첫 사용: 모두 같은 결과를 돌려주고 한 번만 만들어진다.
        let st = Arc::new(st);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&st);
            handles.push(std::thread::spawn(move || {
                s.search_laws("law", "", 50).unwrap().len()
            }));
        }
        let mut results: Vec<usize> = Vec::new();
        for h in handles {
            results.push(h.join().unwrap());
        }
        assert!(results.iter().all(|n| *n == results[0]), "동시 호출 결과가 다르다: {results:?}");
        assert_eq!(st.law_search_index().unwrap().len(), idx_len);
    }

    /// #23 빌드 모드: 스토어 의존 질의는 503 으로 막히고 파생 상태가 만들어지지 않으며,
    /// 워커·상태 경로는 그대로 서빙한다. 기본 모드 대조군은 같은 질의가 200 이다(INV-10).
    #[test]
    fn defer_store_blocks_store_queries_but_serves_workers_and_status() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_defer_store_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, snap) = build_fixture_store_and_plane2(&dir);

        // Plane 2 스냅샷을 넘겨도 빌드 모드는 보유하지 않는다 (#23).
        let st = ServeState::load_with_serve_options(
            &store_dir,
            Some(Plane2Backend::Snapshot(snap.clone())),
            None,
            ServeLoadOptions {
                defer_store: Some(true),
                ..ServeLoadOptions::default()
            },
        )
        .unwrap();
        assert!(st.store_deferred);
        assert!(st.plane2.is_none(), "빌드 모드는 Plane 2 를 보유하지 않는다");
        assert!(st.findings.is_empty(), "빌드 모드는 발견 적재를 건너뛴다");

        for path in [
            "/v1/laws?limit=5",
            "/v1/laws/law%3A001",
            "/v1/laws/law%3A001/articles",
            "/v1/cases",
            "/v1/cases/law%3A001",
            "/v1/findings",
            "/v1/findings/1",
            "/v1/findings/summary",
            "/v1/laws/law%3A001/impact",
            "/v1/laws/law%3A001/shortest-path?from_law_id=law%3A002",
            "/v1/laws/law%3A001/graph",
            "/v1/laws/law%3A001/citations",
            "/v1/laws/law%3A001/delegations",
            "/v1/laws/law%3A001/norms",
            "/v1/laws/law%3A001/timeline",
        ] {
            let r = handle_request(&st, "GET", path);
            assert_eq!(r.status, 503, "{path} 는 빌드 모드에서 503 이어야 한다");
            assert!(
                String::from_utf8_lossy(&r.body).contains("store_deferred"),
                "{path} 응답에 store_deferred 가 없다"
            );
        }
        assert!(
            !st.law_derived_initialized(),
            "막힌 질의가 파생 상태를 만들었다"
        );

        // 워커·상태 경로는 빌드 모드에서도 동작한다.
        let r_health = handle_request(&st, "GET", "/v1/health");
        assert_eq!(r_health.status, 200);
        let health: HealthStatus = serde_json::from_slice(&r_health.body).unwrap();
        assert!(health.store_deferred);
        assert!(
            !health.plane2_pg_enabled,
            "차단 중인데 Plane 2 활성으로 보고하면 안 된다"
        );
        // OPTIONS 도 스토어 경로는 503, 상태 경로는 204 다 (#23 계약).
        assert_eq!(handle_request(&st, "OPTIONS", "/v1/laws").status, 503);
        assert_eq!(handle_request(&st, "OPTIONS", "/v1/health").status, 204);
        // metrics summary 만 봐도 빌드 모드를 알 수 있어야 한다.
        let summary = st.build_metrics_summary();
        assert_eq!(summary["store_deferred"], json!(true));
        assert_eq!(summary["observability"]["store_deferred"], json!(true));
        assert_eq!(handle_request(&st, "GET", "/v1/metrics/summary").status, 200);
        assert_eq!(handle_request(&st, "GET", "/v1/workers").status, 200);
        assert_eq!(handle_request(&st, "GET", "/v1/pipeline/status").status, 200);
        assert_eq!(handle_request(&st, "GET", "/metrics").status, 200);
        assert!(st
            .build_prometheus()
            .contains("klaw_serve_store_deferred 1"));
        assert!(!st.law_derived_initialized());

        // 대조군: 기본 모드는 같은 스토어 질의가 200 이고, 발견을 실제로 적재하며 지표가 0 이다.
        // (적재 건너뜀 단언이 공허하지 않도록 대조군의 비어 있지 않음을 고정한다 — INV-03/10)
        let st2 =
            ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(snap)), None).unwrap();
        assert!(!st2.store_deferred);
        assert!(st2.plane2.is_some(), "대조군 기본 모드는 Plane 2 를 보유한다");
        assert_eq!(handle_request(&st2, "OPTIONS", "/v1/laws").status, 204);
        let summary2 = st2.build_metrics_summary();
        assert_eq!(summary2["store_deferred"], json!(false));
        assert_eq!(summary2["observability"]["store_deferred"], json!(false));
        assert!(
            !st2.findings.is_empty(),
            "대조군 기본 모드는 발견을 적재해야 한다"
        );
        assert_eq!(handle_request(&st2, "GET", "/v1/laws?limit=5").status, 200);
        assert!(st2
            .build_prometheus()
            .contains("klaw_serve_store_deferred 0"));
    }

    /// #23: `KLAW_SERVE_DEFER_STORE` 해석 — 기본 꺼짐, on 계열만 켜짐, 오타는 기동 오류.
    #[test]
    fn defer_store_env_resolver_defaults_off_and_rejects_typos() {
        assert_eq!(resolve_defer_store_env(None), Ok(false));
        assert_eq!(resolve_defer_store_env(Some("")), Ok(false));
        assert_eq!(resolve_defer_store_env(Some("off")), Ok(false));
        assert_eq!(resolve_defer_store_env(Some("on")), Ok(true));
        assert_eq!(resolve_defer_store_env(Some(" TRUE ")), Ok(true));
        assert!(resolve_defer_store_env(Some("deferred")).is_err());
        assert!(is_store_dependent_path("/v1/laws"));
        assert!(is_store_dependent_path("/v1/cases/law%3A001"));
        assert!(!is_store_dependent_path("/v1/workers"));
        assert!(!is_store_dependent_path("/v1/health"));
        assert!(!is_store_dependent_path("/v1/pipeline/status"));
    }

    /// S3: 파생 상태를 만들다 실패하면(매니페스트 JSONL 파싱 불가·파일 누락) 숨기지 않고
    /// `law_derived_error` 500 으로 드러낸다. 빈 목록이나 404 로 위장하지 않는다.
    #[test]
    fn s3_corrupt_or_missing_manifest_rows_surface_as_500_law_derived_error() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_s3_bad_manifest_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, _snap) = build_fixture_store_and_plane2(&dir);
        let bad_dir = dir.join("bad_manifest_dir");
        fs::create_dir_all(&bad_dir).unwrap();

        // (1) 매니페스트 JSONL 이 깨진 경우
        fs::write(bad_dir.join("laws_manifest.v1.jsonl"), "{not json}\n").unwrap();
        let mut st = ServeState::load(&store_dir, None, None).unwrap();
        st.store_dir = bad_dir.clone();
        let r_laws = handle_request(&st, "GET", "/v1/laws?limit=5");
        assert_eq!(r_laws.status, 500, "깨진 매니페스트는 500 이어야 한다");
        assert!(
            String::from_utf8_lossy(&r_laws.body).contains("law_derived_error"),
            "응답에 law_derived_error 가 없다: {}",
            String::from_utf8_lossy(&r_laws.body)
        );
        let r_ver = handle_request(&st, "GET", "/v1/laws/law%3A001");
        assert_eq!(r_ver.status, 500);
        assert!(String::from_utf8_lossy(&r_ver.body).contains("law_derived_error"));
        // 무관한 엔드포인트는 그대로 동작한다(기동 자체가 죽은 것은 아니다).
        assert_eq!(handle_request(&st, "GET", "/v1/health").status, 200);

        // (2) 매니페스트 파일이 사라진 경우에도 빈 목록이 아니라 오류다.
        fs::remove_file(bad_dir.join("laws_manifest.v1.jsonl")).unwrap();
        let mut st2 = ServeState::load(&store_dir, None, None).unwrap();
        st2.store_dir = bad_dir.clone();
        let r_missing = handle_request(&st2, "GET", "/v1/laws?limit=5");
        assert_eq!(r_missing.status, 500, "파일 누락은 500 이어야 한다");
        assert!(String::from_utf8_lossy(&r_missing.body).contains("law_derived_error"));
    }

    // ---------------------------------------------------------------
    // N1: 조회 경로의 전역 간선 복제 제거 — 기존 구현과 결과 동치
    // ---------------------------------------------------------------

    fn reference_edge_list(graph: &KlawGraph) -> Vec<(String, String, String)> {
        let mut edges = Vec::new();
        for (u, law) in graph.laws.iter().enumerate() {
            for (v, meta) in graph.cites(u as u32) {
                if (v as usize) < graph.laws.len() {
                    edges.push((
                        law.law_id.clone(),
                        graph.laws[v as usize].law_id.clone(),
                        edge_kind_str(meta.kind).to_string(),
                    ));
                }
            }
        }
        edges
    }

    /// 결정적 의사난수(LCG)로 합성 그래프를 만든다. `extra_ties` 는 같은 (원천, 대상)
    /// 초에 다른 종류 간선을 더해 `via_kind` 선택 규칙을 시험한다.
    fn synthetic_law_graph(n_laws: usize, n_edges: usize, seed: u64, extra_ties: bool) -> KlawGraph {
        let mut laws = Vec::with_capacity(n_laws);
        for i in 0..n_laws {
            laws.push(klaw_store::graph::LawNode {
                law_id: format!("law:{i:05}"),
                name: format!("합성법 {i}"),
                kind: "법률".into(),
                mst: format!("mst:{i:05}"),
                effective: "20260101".into(),
            });
        }
        let mut state = seed | 1;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        let kinds = [EdgeKind::Cite, EdgeKind::Junyong, EdgeKind::Delegate, EdgeKind::Amend];
        let mut edges = Vec::with_capacity(n_edges);
        for i in 0..n_edges {
            let src = next() % n_laws;
            let mut dst = next() % n_laws;
            if dst == src {
                dst = (src + 1) % n_laws;
            }
            let kind = kinds[next() % kinds.len()];
            edges.push(EdgeInput {
                src_law: laws[src].law_id.clone(),
                dst_law: laws[dst].law_id.clone(),
                kind,
                src_art_jo: (i % 1000) as u32,
                dst_art_jo: ((i * 7) % 1000) as u32,
                is_external: false,
            });
            if extra_ties && i % 5 == 0 {
                edges.push(EdgeInput {
                    src_law: laws[src].law_id.clone(),
                    dst_law: laws[dst].law_id.clone(),
                    kind: kinds[next() % kinds.len()],
                    src_art_jo: 1,
                    dst_art_jo: 2,
                    is_external: false,
                });
            }
        }
        KlawGraph::build("2026-12-14", laws, Vec::new(), edges)
    }

    #[test]
    fn shortest_reverse_path_matches_reference_for_every_pair_and_hop_limit() {
        for (label, extra_ties) in [("plain", false), ("tied", true)] {
            let graph = synthetic_law_graph(24, 90, 0x5eed_0001, extra_ties);
            let store = GraphStore::owned(graph.clone());
            let edges = reference_edge_list(&graph);
            let n = graph.laws.len();
            let mut compared = 0usize;
            let mut non_empty = 0usize;
            for t in 0..n {
                for f in 0..n {
                    for max_hops in 1..=4usize {
                        let target = &graph.laws[t].law_id;
                        let from = &graph.laws[f].law_id;
                        let mut edge_arg = edges.clone();
                        let expected = bfs_shortest_reverse_path(target, from, max_hops, &mut edge_arg);
                        let got = bfs_shortest_reverse_path_graph(
                            &store,
                            t as u32,
                            f as u32,
                            max_hops,
                        );
                        assert_eq!(
                            got, expected,
                            "{label}: target={target} from={from} max_hops={max_hops}"
                        );
                        compared += 1;
                        if !expected.is_empty() {
                            non_empty += 1;
                        }
                    }
                }
            }
            assert!(compared > 2000, "비교 횟수가 너무 적다: {compared}");
            assert!(non_empty > 200, "{label}: 경로가 나온 경우가 너무 적다: {non_empty}");
        }
    }

    #[test]
    fn shortest_reverse_path_handles_cycles_and_missing_nodes() {
        // law:000 -> law:001 -> law:002 -> law:000 순환
        let laws: Vec<klaw_store::graph::LawNode> = (0..3)
            .map(|i| klaw_store::graph::LawNode {
                law_id: format!("law:{i:03}"),
                name: format!("순환법 {i}"),
                kind: "법률".into(),
                mst: format!("mst:{i:03}"),
                effective: "20260101".into(),
            })
            .collect();
        let mut edges = Vec::new();
        for i in 0..3u32 {
            let j = (i + 1) % 3;
            edges.push(EdgeInput {
                src_law: format!("law:{i:03}"),
                dst_law: format!("law:{j:03}"),
                kind: EdgeKind::Cite,
                src_art_jo: 1,
                dst_art_jo: 1,
                is_external: false,
            });
        }
        let graph = KlawGraph::build("2026-12-14", laws, Vec::new(), edges);
        let target = graph.find_law_idx("law:000").unwrap();
        let two = graph.find_law_idx("law:001").unwrap();
        let one = graph.find_law_idx("law:002").unwrap();
        let store = GraphStore::owned(graph.clone());
        // 순환 그래프에서도 역방향으로 한 홉씩 깊이만 본다.
        let direct = bfs_shortest_reverse_path_graph(&store, target, one, 4);
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].law_id, "law:002");
        assert_eq!(direct[0].via_kind, "cite");
        let hops = bfs_shortest_reverse_path_graph(&store, target, two, 4);
        // 반환 순서는 대상에 가까운 쪽부터다(기존 구현과 같다).
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].law_id, "law:002");
        assert_eq!(hops[1].law_id, "law:001");
        // 자기 자신/0홉
        assert!(bfs_shortest_reverse_path_graph(&store, target, target, 4).is_empty());
        assert!(bfs_shortest_reverse_path_graph(&store, target, one, 0).is_empty());
    }

    /// N1 측정: 전역 간선 목록을 만드는 기존 방식과 슬라이스 순회를 같은 합성
    /// 그래프에서 비교한다. `#[ignore]` 이므로 일반 테스트 시간에 들지 않는다.
    ///
    /// ```bash
    /// cargo test --manifest-path db/klaw-serve/Cargo.toml -j 2 \
    ///   shortest_path_synthetic_bench -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore]
    fn shortest_path_synthetic_bench() {
        let n_laws: usize = std::env::var("KLAW_BENCH_LAWS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20_000);
        let n_edges: usize = std::env::var("KLAW_BENCH_EDGES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60_000);
        let graph = synthetic_law_graph(n_laws, n_edges, 0x5eed_00aa, true);
        let store = GraphStore::owned(graph.clone());

        // 경로가 실제로 나오는 쌍을 몇 개 고른다.
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        let mut probe = 0u32;
        while pairs.len() < 8 && probe < 2_000 {
            let t = probe % n_laws as u32;
            let f = (probe * 37 + 11) % n_laws as u32;
            probe += 1;
            if t == f {
                continue;
            }
            if !bfs_shortest_reverse_path_graph(&store, t, f, 3).is_empty() {
                pairs.push((t, f));
            }
        }
        assert!(!pairs.is_empty(), "합성 그래프에서 3홉 역경로를 못 찾았다");

        let edges = reference_edge_list(&graph);
        let started = Instant::now();
        let mut ref_hops = 0usize;
        for &(t, f) in &pairs {
            ref_hops += bfs_shortest_reverse_path(
                &graph.laws[t as usize].law_id,
                &graph.laws[f as usize].law_id,
                3,
                &mut edges.clone(),
            )
            .len();
        }
        let ref_us = started.elapsed().as_micros() / pairs.len() as u128;

        let started = Instant::now();
        let mut new_hops = 0usize;
        for &(t, f) in &pairs {
            new_hops += bfs_shortest_reverse_path_graph(&store, t, f, 3).len();
        }
        let new_us = started.elapsed().as_micros() / pairs.len() as u128;
        assert_eq!(ref_hops, new_hops, "경로 길이 합이 다르다");
        eprintln!(
            "BENCH528 {{\"bench\":\"serve_shortest_path\",\"laws\":{n_laws},\"edges\":{},\"pairs\":{},\"reference_us_per_call\":{},\"graph_slice_us_per_call\":{}}}",
            graph.edge_count(),
            pairs.len(),
            ref_us,
            new_us
        );
    }

    // ---------------------------------------------------------------
    // #528 Phase 5E: 통합 검증(동시성·부하)과 관측 일관성
    // ---------------------------------------------------------------

    /// Prometheus 본문을 `지표 이름(라벨 포함) -> 값` 으로 루다.
    fn prometheus_values(text: &str) -> BTreeMap<String, f64> {
        let mut out = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.rsplit_once(' ') {
                if let Ok(f) = v.trim().parse::<f64>() {
                    out.insert(k.to_string(), f);
                }
            }
        }
        out
    }

    fn wait_until(mut cond: impl FnMut() -> bool, deadline: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        cond()
    }

    fn load_state_with_snapshot(root: &Path, sse_max_clients: usize) -> Arc<ServeState> {
        let (store_dir, snap) = build_fixture_store_and_plane2(root);
        let mut st = ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(snap)), None).unwrap();
        st.sse_max_clients = sse_max_clients;
        Arc::new(st)
    }

    fn spawn_server(st: &Arc<ServeState>) -> (std::net::SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let st_srv = Arc::clone(st);
        let stop_srv = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let _ = serve_listener(listener, st_srv, Some(stop_srv));
        });
        (addr, stop, handle)
    }

    fn stop_server(addr: std::net::SocketAddr, stop: &Arc<AtomicBool>, handle: std::thread::JoinHandle<()>) {
        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();
    }

    /// SSE 스트림을 열고 첫 프레임까지 받은 뒤 핸들을 돌려준다.
    fn open_sse(addr: std::net::SocketAddr, expect_ok: bool) -> (TcpStream, Option<BufReader<TcpStream>>) {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(b"GET /v1/workers/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        c.flush().unwrap();
        let mut reader = BufReader::new(c.try_clone().unwrap());
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        if expect_ok {
            assert!(status.contains("200 OK"), "status={status}");
        } else {
            assert!(status.contains("503"), "status={status}");
            return (c, None);
        }
        // 헤더 블록 + 초기 프레임을 읽어 핸드셰이크를 끝낸다.
        let mut blank = 0;
        while blank < 2 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            if line == "\n" || line == "\r\n" {
                blank += 1;
            }
        }
        (c, Some(reader))
    }

    #[test]
    fn observability_summary_and_prometheus_report_same_5b_5c_5d_values() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_obs_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, snap) = build_fixture_store_and_plane2(&dir);
        let st = ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(snap)), None).unwrap();

        // 알려진 상태를 하나씩 만든다: SSE 1건 열기, 작업 1건 적재, 워커 1개 heartbeat.
        let sse_guard = try_acquire_sse_slot(&st);
        assert!(sse_guard.is_some());
        assert_eq!(
            handle_request_with_body(
                &st,
                "POST",
                "/v1/workers/heartbeat",
                br#"{"worker_id":"obs-01","gpu":true,"vram_free_mb":2048,"completed_jobs":3}"#
            )
            .status,
            200
        );
        assert_eq!(
            handle_request_with_body(
                &st,
                "POST",
                "/v1/workers/jobs",
                br#"{"kind":"gpu_earley_batch","shard_id":"s1","req_vram_mb":512}"#
            )
            .status,
            201
        );

        let summary: serde_json::Value =
            serde_json::from_slice(&handle_request(&st, "GET", "/v1/metrics/summary").body).unwrap();
        let prom = st.build_prometheus();
        let p = prometheus_values(&prom);
        let ob = &summary["observability"];

        let as_f = |v: &serde_json::Value| v.as_u64().expect("u64") as f64;
        let pairs: Vec<(&str, f64)> = vec![
            ("klaw_serve_http_pool_size", as_f(&ob["http"]["pool_size"])),
            ("klaw_serve_sse_configured_max_connections", as_f(&ob["http"]["sse_configured_max"])),
            ("klaw_serve_sse_max_connections", as_f(&ob["http"]["sse_max"])),
            ("klaw_serve_sse_active_connections", as_f(&ob["sse"]["active"])),
            ("klaw_serve_sse_opened_total", as_f(&ob["sse"]["opened_total"])),
            ("klaw_serve_sse_closed_total", as_f(&ob["sse"]["closed_total"])),
            ("klaw_serve_sse_rejected_total", as_f(&ob["sse"]["rejected_total"])),
            ("klaw_serve_sse_counter_underflows_total", as_f(&ob["sse"]["counter_underflows_total"])),
            ("klaw_serve_workers_total", as_f(&ob["workers"]["total"])),
            ("klaw_serve_workers_online", as_f(&ob["workers"]["online"])),
            ("klaw_serve_workers_gpu_idle", as_f(&ob["workers"]["gpu_idle"])),
            ("klaw_serve_worker_leases_active", as_f(&ob["workers"]["leases_active"])),
            ("klaw_serve_worker_jobs_completed_reported", as_f(&ob["workers"]["jobs_completed_reported"])),
            ("klaw_serve_worker_jobs_failed_reported", as_f(&ob["workers"]["jobs_failed_reported"])),
            ("klaw_serve_jobs_queued", as_f(&ob["workers"]["queued_jobs"])),
            ("klaw_serve_jobs_running", as_f(&ob["workers"]["running_jobs"])),
            ("klaw_serve_jobs_claimed_total", as_f(&ob["workers"]["jobs_claimed_total"])),
            ("klaw_serve_jobs_completed_total", as_f(&ob["workers"]["jobs_completed_total"])),
            ("klaw_serve_jobs_failed_total", as_f(&ob["workers"]["jobs_failed_total"])),
            ("klaw_serve_jobs_result_duplicate_total", as_f(&ob["workers"]["result_duplicate_total"])),
            ("klaw_serve_jobs_result_unleased_total", as_f(&ob["workers"]["result_unleased_total"])),
            ("klaw_serve_jobs_result_owner_mismatch_total", as_f(&ob["workers"]["result_owner_mismatch_total"])),
            ("klaw_serve_worker_leases_acquired_total", as_f(&ob["workers"]["leases_acquired_total"])),
            ("klaw_serve_worker_leases_released_total", as_f(&ob["workers"]["leases_released_total"])),
            ("klaw_serve_psql_pool_spawns_total", as_f(&ob["plane2"]["psql_pool"]["spawns"])),
            ("klaw_serve_psql_pool_waits_total", as_f(&ob["plane2"]["psql_pool"]["waits"])),
            ("klaw_serve_psql_pool_wait_microseconds_total", as_f(&ob["plane2"]["psql_pool"]["wait_us_total"])),
            ("klaw_serve_psql_pool_max_size", as_f(&ob["plane2"]["psql_pool"]["max_size"])),
            ("klaw_serve_graph_laws", as_f(&ob["graph"]["laws"])),
            ("klaw_serve_graph_articles", as_f(&ob["graph"]["articles"])),
            ("klaw_serve_graph_edges", as_f(&ob["graph"]["edges"])),
            ("klaw_serve_graph_ext_sentinels", as_f(&ob["graph"]["ext_sentinels"])),
        ];
        for (metric, expected) in pairs {
            let got = *p
                .get(metric)
                .unwrap_or_else(|| panic!("prometheus 에 {metric} 없음"));
            assert_eq!(got, expected, "{metric} 에서 summary 와 /metrics 값이 다름");
        }

        // 5E: SSE 1건이 열려 있고 summary 의 active 와 일치한다.
        assert_eq!(ob["sse"]["active"], 1);
        assert_eq!(ob["sse"]["opened_total"], 1);
        assert_eq!(p["klaw_serve_sse_active_connections"], 1.0);

        // 5B/N2/S2: 실제 그래프 백킹이 라벨로 노출된다(기본 요청 mmap → 실제 백킹은 제로카피 뷰).
        let default_req = if std::env::var("KLAW_SERVE_GRAPH_BACKING").is_ok() {
            ob["graph"]["requested_backing"].as_str().unwrap().to_string()
        } else {
            "mmap".to_string()
        };
        assert_eq!(ob["graph"]["backing"], "view");
        assert_eq!(ob["graph"]["requested_backing"], default_req);
        assert_eq!(ob["graph"]["backing_fallback"], false);
        assert!(prom.contains("klaw_serve_graph_backing_info{kind=\"view\"} 1"));
        assert!(prom.contains(&format!(
            "klaw_serve_graph_backing_fallback{{requested=\"{default_req}\"}} 0"
        )));

        // 5C: 이중 읽기 상태(v1 만 읽기 가능)가 두 엔드포인트에 같은 값으로 나온다.
        for (name, readable) in klaw_store::pack::supported_pack_formats() {
            let key = format!("klaw_serve_store_pack_format_readable{{format=\"{name}\"}}");
            assert_eq!(
                p.get(&key).copied(),
                Some(f64::from(u8::from(*readable))),
                "{key} 누락 또는 값 불일치"
            );
            assert_eq!(
                ob["storage"]["pack_format_readable"][*name].as_u64(),
                Some(u64::from(u8::from(*readable)))
            );
        }
        assert_eq!(
            ob["storage"]["pack_format_readable"]["v2_zstd"].as_u64(),
            Some(0),
            "v2(zstd) 는 이중 읽기 전까지 읽기 불가로 노출돼야 한다"
        );

        // 5D: Plane 2 백엔드 모드와 psql_pool 블록이 summary 와 /metrics 에서 일치한다.
        assert_eq!(ob["plane2"]["mode"], "snapshot");
        assert_eq!(p["klaw_serve_plane2_backend{mode=\"snapshot\"}"], 1.0);
        assert_eq!(p["klaw_serve_plane2_backend{mode=\"psql_pool\"}"], 0.0);
        for key in [
            "spawns",
            "reuses",
            "respawns",
            "queries",
            "waits",
            "wait_timeouts",
            "query_timeouts",
            "session_resets",
            "discards",
            "wait_us_total",
            "idle",
            "in_use",
            "max_size",
        ] {
            assert_eq!(
                summary["psql_pool"][key], ob["plane2"]["psql_pool"][key],
                "psql_pool.{key} 가 summary 두 위치에서 다름"
            );
        }
        for (old_key, new_key) in [
            ("total", "total"),
            ("online", "online"),
            ("gpu_idle", "gpu_idle"),
            ("queued_jobs", "queued_jobs"),
            ("running_jobs", "running_jobs"),
        ] {
            assert_eq!(
                summary["workers"][old_key], ob["workers"][new_key],
                "workers.{old_key} 가 summary 두 위치에서 다름"
            );
        }
    }

    #[test]
    fn sse_slots_are_recycled_after_disconnect_and_never_go_negative() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_sse_recycle_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 4);
        let (addr, stop, handle) = spawn_server(&st);

        const ROUNDS: u64 = 5;
        for round in 0..ROUNDS {
            let (client, reader) = open_sse(addr, true);
            assert!(wait_until(
                || st.sse_active_clients.load(Ordering::Acquire) == 1,
                Duration::from_secs(3)
            ));
            drop(reader);
            drop(client);
            assert!(
                wait_until(
                    || st.sse_active_clients.load(Ordering::Acquire) == 0,
                    Duration::from_secs(3)
                ),
                "{round}회차: 끊긴 SSE 슬롯이 반납되지 않음 (active={})",
                st.sse_active_clients.load(Ordering::Acquire)
            );
        }

        stop_server(addr, &stop, handle);
        assert_eq!(st.metrics.sse_opened_total.load(Ordering::Relaxed), ROUNDS);
        assert_eq!(st.metrics.sse_closed_total.load(Ordering::Relaxed), ROUNDS);
        assert_eq!(
            st.metrics.sse_underflows_total.load(Ordering::Relaxed),
            0,
            "SSE 정리 경로가 카운터를 음수로 내리려 했다"
        );
        assert_eq!(st.sse_active_clients.load(Ordering::Acquire), 0);
        // 열림/닫힘 카운터가 active 와 회계상 맞는다.
        assert_eq!(
            st.metrics.sse_opened_total.load(Ordering::Relaxed)
                - st.metrics.sse_closed_total.load(Ordering::Relaxed),
            st.sse_active_clients.load(Ordering::Acquire) as u64
        );
        let ob = st.build_observability();
        assert_eq!(ob.sse_active, 0);
        assert_eq!(ob.sse_underflows_total, 0);
    }

    /// #528 §2A 계약: 503 본문·`Retry-After`, 200 헤더, `KLAW_SSE_KEEPALIVE_SEC` 해석.
    #[test]
    fn sse_stream_matches_528_2a_wire_contract() {
        assert_eq!(resolve_sse_keepalive(None).unwrap(), Duration::from_secs(15));
        assert_eq!(resolve_sse_keepalive(Some("")).unwrap(), Duration::from_secs(15));
        assert_eq!(resolve_sse_keepalive(Some(" 5 ")).unwrap(), Duration::from_secs(5));
        assert_eq!(resolve_sse_keepalive(Some("3600")).unwrap(), Duration::from_secs(3600));
        for bad in ["0", "3601", "-1", "abc"] {
            assert!(resolve_sse_keepalive(Some(bad)).is_err(), "{bad} 는 거부해야 한다");
        }

        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_sse_2a_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 1);
        let (addr, stop, handle) = spawn_server(&st);

        let (client, reader) = open_sse(addr, true);
        let reader = reader.unwrap();
        // 200 응답 헤더: 프록시 버퍼링을 끄고 SSE content-type 을 지킨다.
        // (open_sse 가 상태 줄과 초기 프레임까지 읽었으므로 헤더는 다시 열어 확인한다.)
        drop(reader);
        drop(client);
        assert!(wait_until(
            || st.sse_active_clients.load(Ordering::Acquire) == 0,
            Duration::from_secs(3)
        ));

        let mut raw = std::net::TcpStream::connect(addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        raw.write_all(b"GET /v1/workers/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut hdr = String::new();
        let mut byte = [0u8; 1];
        while !hdr.ends_with("\r\n\r\n") {
            match raw.read(&mut byte) {
                Ok(1) => hdr.push(byte[0] as char),
                _ => break,
            }
        }
        assert!(hdr.contains("200 OK"), "{hdr}");
        assert!(hdr.contains("Content-Type: text/event-stream; charset=utf-8"), "{hdr}");
        assert!(hdr.contains("Cache-Control: no-cache"), "{hdr}");
        assert!(hdr.contains("X-Accel-Buffering: no"), "{hdr}");
        drop(raw);
        assert!(wait_until(
            || st.sse_active_clients.load(Ordering::Acquire) == 0,
            Duration::from_secs(3)
        ));

        // 상한 초과: 503 + Retry-After + §2A 본문.
        let (hold, hold_reader) = open_sse(addr, true);
        let mut second = std::net::TcpStream::connect(addr).unwrap();
        second.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        second
            .write_all(b"GET /v1/workers/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut reader2 = BufReader::new(second);
        let (headers, body) = read_http_response(&mut reader2).unwrap();
        assert!(headers.contains("503 Service Unavailable"), "{headers}");
        assert!(headers.contains("Retry-After: 5"), "Retry-After 누락: {headers}");
        assert!(
            headers.to_ascii_lowercase().contains("content-type: application/json"),
            "{headers}"
        );
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"], "sse_max_clients_reached");
        assert_eq!(val["max_clients"], 1);
        assert!(val.get("message").is_none(), "§2A 본문에 message 필드는 없다");
        // 핸드셰이크용 복제 핸들까지 닫아야 서버가 EOF 를 본다.
        drop(hold_reader);
        drop(hold);
        assert!(wait_until(
            || st.sse_active_clients.load(Ordering::Acquire) == 0,
            Duration::from_secs(3)
        ));
        stop_server(addr, &stop, handle);
    }

    /// `KLAW_SSE_KEEPALIVE_SEC` 로 줄인 주기만큼 유휴 `: ping` 이 나가는지 확인한다.
    #[test]
    fn sse_keepalive_interval_comes_from_state() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_sse_ping_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let (store_dir, snap) = build_fixture_store_and_plane2(&dir);
        let mut st_raw =
            ServeState::load(&store_dir, Some(Plane2Backend::Snapshot(snap)), None).unwrap();
        st_raw.sse_max_clients = 4;
        st_raw.sse_keepalive = Duration::from_millis(300);
        let st = Arc::new(st_raw);
        let (addr, stop, handle) = spawn_server(&st);

        let (client, reader) = open_sse(addr, true);
        let mut reader = reader.unwrap();
        let mut got_ping = false;
        for _ in 0..12 {
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                break;
            }
            if line.starts_with(": ping") {
                got_ping = true;
                break;
            }
        }
        assert!(got_ping, "축소한 keepalive 주기로 ping 이 오지 않았다");
        drop(reader);
        drop(client);
        stop_server(addr, &stop, handle);
    }

    fn proc_fd_count() -> usize {
        fs::read_dir("/proc/self/fd")
            .map(|d| d.count())
            .unwrap_or(0)
    }

    fn proc_thread_count() -> usize {
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|l| {
                    l.strip_prefix("Threads:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
            })
            .unwrap_or(0)
    }

    /// `#528 §2A` 스트레스: 연결·강제 종료 100회 뒤 슬롯·FD·스레드가 시작값으로 돌아온다.
    ///
    /// FD/스레드 수치는 프로세스 전역이라 다른 시험과 겹치지 않게 `--test-threads=1` 로 돌린다.
    #[test]
    #[ignore = "#528 N6 스트레스: cargo test --release --manifest-path db/klaw-serve/Cargo.toml sse_stress_100 -- --ignored --nocapture --test-threads=1"]
    fn sse_stress_100_connections_return_fd_thread_and_slot_counters_to_zero() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_sse_stress_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 64);
        let (addr, stop, handle) = spawn_server(&st);

        // 워커 풀·리스너 스레드가 자리 잡은 뒤의 값을 기준선으로 쓴다.
        assert!(wait_until(
            || st.http_pool_size.load(Ordering::Acquire) > 0,
            Duration::from_secs(3)
        ));
        let _warm = open_sse(addr, true);
        drop(_warm.1);
        drop(_warm.0);
        assert!(wait_until(
            || st.sse_active_clients.load(Ordering::Acquire) == 0,
            Duration::from_secs(3)
        ));
        let fd_before = proc_fd_count();
        let threads_before = proc_thread_count();

        let rounds = env_usize("KLAW_SSE_STRESS_ROUNDS", 100);
        let mut ok_frames = 0u64;
        for round in 0..rounds {
            if round % 10 == 0 && round > 0 {
                eprintln!(
                    "SSE_STRESS round {round}/{rounds} active={}",
                    st.sse_active_clients.load(Ordering::Acquire)
                );
            }
            let (client, reader) = open_sse(addr, true);
            // open_sse 가 상태 줄·헤더·초기 `workers_snapshot` 프레임까지 받았으므로
            // 서버는 슬롯을 잡고 스트림을 쓰고 있다.
            assert!(
                st.sse_active_clients.load(Ordering::Acquire) >= 1,
                "{round}회차: SSE 슬롯이 잡히지 않았다"
            );
            ok_frames += 1;
            // 홀수 회차는 RST(SO_LINGER 0)로 강제 종료한다.
            drop(reader);
            if round % 2 == 1 {
                reset_tcp_hard(client);
            } else {
                drop(client);
            }
            assert!(
                wait_until(
                    || st.sse_active_clients.load(Ordering::Acquire) == 0,
                    Duration::from_secs(5)
                ),
                "{round}회차: 슬롯이 반납되지 않았다 (active={})",
                st.sse_active_clients.load(Ordering::Acquire)
            );
        }
        assert_eq!(ok_frames, rounds as u64, "초기 프레임을 받은 연결 수가 모자란다");

        // 마무리 대기: 서버 스레드가 소켓을 정리할 시간을 준다.
        assert!(wait_until(
            || proc_fd_count() <= fd_before,
            Duration::from_secs(5)
        ));
        let fd_after = proc_fd_count();
        let threads_after = proc_thread_count();
        assert_eq!(st.sse_active_clients.load(Ordering::Acquire), 0);
        assert_eq!(
            st.metrics.sse_opened_total.load(Ordering::Relaxed),
            rounds as u64 + 1
        );
        assert_eq!(
            st.metrics.sse_closed_total.load(Ordering::Relaxed),
            rounds as u64 + 1
        );
        assert_eq!(
            st.metrics.sse_opened_total.load(Ordering::Relaxed)
                - st.metrics.sse_closed_total.load(Ordering::Relaxed),
            0
        );
        assert_eq!(st.metrics.sse_underflows_total.load(Ordering::Relaxed), 0);
        assert!(
            fd_after <= fd_before,
            "FD 가 늘었다: {fd_before} -> {fd_after}"
        );
        assert_eq!(
            threads_after, threads_before,
            "스레드 수가 변했다: {threads_before} -> {threads_after}"
        );

        stop_server(addr, &stop, handle);
        let ob = st.build_observability();
        assert_eq!(ob.sse_active, 0);
        eprintln!(
            "BENCH528 {{\"bench\":\"sse_stress_100\",\"rounds\":{rounds},\"fd_before\":{fd_before},\"fd_after\":{fd_after},\"threads_before\":{threads_before},\"threads_after\":{threads_after},\"sse_active\":0,\"sse_opened\":{},\"sse_closed\":{},\"sse_rejected\":{},\"sse_underflows\":{}}}",
            st.metrics.sse_opened_total.load(Ordering::Relaxed),
            st.metrics.sse_closed_total.load(Ordering::Relaxed),
            st.metrics.sse_rejected_total.load(Ordering::Relaxed),
            st.metrics.sse_underflows_total.load(Ordering::Relaxed)
        );
    }

    /// 소켓을 RST 로 끊는다(SO_LINGER 0). 지원하지 않는 플랫폼에서는 그냥 닫는다.
    fn reset_tcp_hard(stream: std::net::TcpStream) {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            #[repr(C)]
            struct Linger {
                l_onoff: i32,
                l_linger: i32,
            }
            extern "C" {
                fn setsockopt(
                    fd: i32,
                    level: i32,
                    name: i32,
                    value: *const u8,
                    len: u32,
                ) -> i32;
            }
            const SOL_SOCKET: i32 = 1;
            const SO_LINGER: i32 = 13;
            let l = Linger {
                l_onoff: 1,
                l_linger: 0,
            };
            unsafe {
                let _ = setsockopt(
                    stream.as_raw_fd(),
                    SOL_SOCKET,
                    SO_LINGER,
                    &l as *const Linger as *const u8,
                    std::mem::size_of::<Linger>() as u32,
                );
            }
        }
        drop(stream);
    }

    #[test]
    fn sse_cap_leaves_half_the_http_pool_for_api_requests() {
        // 순수 계산: 설정값이 풀보다 커도 풀의 절반을 넘지 않는다.
        assert_eq!(resolve_sse_effective_max(64, 16), 8);
        assert_eq!(resolve_sse_effective_max(64, 4), 2);
        assert_eq!(resolve_sse_effective_max(1, 64), 1);
        assert_eq!(resolve_sse_effective_max(0, 8), 1);

        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_sse_pool_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        // 설정 상한을 크게 두어도 풀 크기 기준으로 깎이는지 본다.
        let st = load_state_with_snapshot(&dir, 64);
        let (addr, stop, handle) = spawn_server(&st);

        let pool = {
            assert!(wait_until(
                || st.http_pool_size.load(Ordering::Acquire) > 0,
                Duration::from_secs(3)
            ));
            st.http_pool_size.load(Ordering::Acquire)
        };
        let cap = st.sse_effective_max();
        assert!(pool >= 2, "pool={pool}");
        assert_eq!(cap, resolve_sse_effective_max(64, pool));
        assert!(cap <= (pool / 2).max(1), "cap={cap} pool={pool}");

        // 상한까지 SSE 를 열고, 그 다음 연결은 503 으로 거절된다.
        let mut held = Vec::new();
        for _ in 0..cap {
            held.push(open_sse(addr, true));
            assert!(wait_until(
                || st.sse_active_clients.load(Ordering::Acquire) >= 1,
                Duration::from_secs(3)
            ));
        }
        assert_eq!(st.sse_active_clients.load(Ordering::Acquire), cap);
        let (rejected_client, _) = open_sse(addr, false);
        drop(rejected_client);
        assert_eq!(st.metrics.sse_rejected_total.load(Ordering::Relaxed), 1);

        // SSE 가 풀의 절반을 점유한 상태에서도 일반 API 는 계속 응답해야 한다.
        for _ in 0..4 {
            let started = Instant::now();
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c.write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            c.flush().unwrap();
            let mut reader = BufReader::new(c);
            let (hdr, _body) = read_http_response(&mut reader).unwrap();
            assert!(hdr.contains("200 OK"), "hdr={hdr}");
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "SSE 점유 중 API 응답이 {:?} 걸렸다",
                started.elapsed()
            );
        }

        drop(held);
        assert!(wait_until(
            || st.sse_active_clients.load(Ordering::Acquire) == 0,
            Duration::from_secs(5)
        ));
        stop_server(addr, &stop, handle);
    }

    #[test]
    fn concurrent_claim_hands_each_job_to_exactly_one_worker() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_claim_race_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 4);

        const JOBS: usize = 24;
        for i in 0..JOBS {
            let body = format!(
                "{{\"kind\":\"gpu_earley_batch\",\"shard_id\":\"race-{i}\",\"req_vram_mb\":256}}"
            );
            assert_eq!(
                handle_request_with_body(&st, "POST", "/v1/workers/jobs", body.as_bytes()).status,
                201
            );
        }

        // 워커 4명이 동시에 claim 을 돌린다.
        let workers = ["race-w0", "race-w1", "race-w2", "race-w3"];
        for w in workers {
            let body = format!("{{\"worker_id\":\"{w}\",\"vram_free_mb\":4096}}");
            assert_eq!(
                handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", body.as_bytes())
                    .status,
                200
            );
        }

        let mut handles = Vec::new();
        for w in workers {
            let st_c = Arc::clone(&st);
            handles.push(std::thread::spawn(move || {
                let mut got: Vec<String> = Vec::new();
                let body = format!("{{\"worker_id\":\"{w}\",\"vram_free_mb\":4096}}");
                for _ in 0..(JOBS + 4) {
                    let r = handle_request_with_body(
                        &st_c,
                        "POST",
                        "/v1/workers/jobs/claim",
                        body.as_bytes(),
                    );
                    assert_eq!(r.status, 200);
                    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                    match v["job"]["job_id"].as_str() {
                        Some(id) => got.push(id.to_string()),
                        None => break,
                    }
                }
                got
            }));
        }

        let mut all: Vec<String> = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        assert_eq!(all.len(), JOBS, "claim 총 수가 적재 수와 다름: {all:?}");
        let mut uniq = all.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), JOBS, "같은 작업이 두 워커에게 중복 배정됨");

        // 회계: 서버 카운터와 워커별 lease 합이 맞는다.
        assert_eq!(st.metrics.jobs_claimed_total.load(Ordering::Relaxed), JOBS as u64);
        assert_eq!(
            st.metrics.worker_leases_acquired_total.load(Ordering::Relaxed),
            JOBS as u64
        );
        let ob = st.build_observability();
        assert_eq!(ob.worker_leases_active, JOBS as u64);
        assert_eq!(ob.jobs_running, JOBS as u64);
        assert_eq!(ob.jobs_queued, 0);
    }

    /// heartbeat(워커들) → 작업 하나 등록 → `owner` 가 클레임. 작업 id 를 돌려준다.
    fn lease_fixture(st: &ServeState, owner: &str, others: &[&str], shard: &str) -> String {
        for w in std::iter::once(&owner).chain(others.iter()) {
            let hb = format!(r#"{{"worker_id":"{w}","gpu":true,"vram_free_mb":4096}}"#);
            assert_eq!(
                handle_request_with_body(st, "POST", "/v1/workers/heartbeat", hb.as_bytes()).status,
                200
            );
        }
        let job = format!(r#"{{"kind":"gpu_earley_batch","shard_id":"{shard}","req_vram_mb":256}}"#);
        assert_eq!(
            handle_request_with_body(st, "POST", "/v1/workers/jobs", job.as_bytes()).status,
            201
        );
        let claim = format!(r#"{{"worker_id":"{owner}","vram_free_mb":4096}}"#);
        let r = handle_request_with_body(st, "POST", "/v1/workers/jobs/claim", claim.as_bytes());
        assert_eq!(r.status, 200);
        serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["job"]["job_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn job_field(st: &ServeState, job_id: &str, key: &str) -> serde_json::Value {
        st.build_workers_snapshot()["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["job_id"] == job_id)
            .map(|j| j[key].clone())
            .unwrap()
    }

    #[test]
    fn cancel_running_job_releases_lease_and_keeps_finished_jobs() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_cancel_lease_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 4);

        let job_id = lease_fixture(&st, "cancel-01", &[], "cancel-a");
        assert_eq!(st.build_observability().worker_leases_active, 1);
        let r = handle_request_with_body(&st, "POST", &format!("/v1/workers/jobs/{job_id}/cancel"), b"");
        assert_eq!(r.status, 200);
        let ob = st.build_observability();
        assert_eq!(ob.worker_leases_active, 0, "취소가 lease 를 반납하지 않았다 (#939)");
        assert_eq!(ob.worker_leases_released_total, 1);

        // 뒤늦은 결과 보고는 멱등이고 lease 를 두 번 반납하지 않는다.
        let late = br#"{"worker_id":"cancel-01","status":"completed"}"#;
        let r = handle_request_with_body(&st, "POST", &format!("/v1/workers/jobs/{job_id}/result"), late);
        assert_eq!(r.status, 200);
        assert_eq!(job_field(&st, &job_id, "status"), "cancelled");
        assert_eq!(st.build_observability().worker_leases_released_total, 1);

        // 다시 취소하면 멱등 200.
        let r = handle_request_with_body(&st, "POST", &format!("/v1/workers/jobs/{job_id}/cancel"), b"");
        assert_eq!(r.status, 200);

        // 완료된 작업은 취소로 덮지 않는다.
        let done_id = lease_fixture(&st, "cancel-01", &[], "cancel-b");
        let ok = br#"{"worker_id":"cancel-01","status":"completed","result_b64":"AA=="}"#;
        assert_eq!(
            handle_request_with_body(&st, "POST", &format!("/v1/workers/jobs/{done_id}/result"), ok).status,
            200
        );
        let r = handle_request_with_body(&st, "POST", &format!("/v1/workers/jobs/{done_id}/cancel"), b"");
        assert_eq!(r.status, 409);
        assert_eq!(job_field(&st, &done_id, "status"), "completed");
        // 목록 스냅샷에는 본문 대신 크기만 싣고, 본문은 단건 조회로 가져온다.
        assert!(job_field(&st, &done_id, "result_b64").is_null());
        assert_eq!(job_field(&st, &done_id, "result_b64_len"), 4);
        let one = handle_request(&st, "GET", &format!("/v1/workers/jobs/{done_id}"));
        assert_eq!(one.status, 200);
        let one_v: serde_json::Value = serde_json::from_slice(&one.body).unwrap();
        assert_eq!(one_v["result_b64"], "AA==");
        assert_eq!(handle_request(&st, "GET", "/v1/workers/jobs/no-such-job").status, 404);

        let mut dq: VecDeque<serde_json::Value> = VecDeque::new();
        for i in 0..5 {
            dq.push_back(json!({"job_id": format!("j{i}"), "status": if i == 4 { "queued" } else { "completed" }}));
        }
        prune_finished_jobs(&mut dq, 2);
        let ids: Vec<&str> = dq.iter().map(|j| j["job_id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec!["j0", "j4"], "오래된 끝난 작업부터 버리고 대기 작업은 남긴다");

        // lease 수가 이미 0이면 취소해도 반납 메트릭을 올리지 않는다.
        let zero_id = lease_fixture(&st, "cancel-01", &[], "cancel-c");
        let released_before = st.build_observability().worker_leases_released_total;
        let hb = br#"{"worker_id":"cancel-01","gpu":true,"vram_free_mb":4096,"active_leases":0}"#;
        assert_eq!(
            handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", hb).status,
            200
        );
        assert_eq!(st.build_observability().worker_leases_active, 0);
        let r = handle_request_with_body(
            &st,
            "POST",
            &format!("/v1/workers/jobs/{zero_id}/cancel"),
            b"",
        );
        assert_eq!(r.status, 200);
        assert_eq!(
            st.build_observability().worker_leases_released_total,
            released_before
        );
    }

    #[test]
    fn foreign_worker_result_is_rejected_without_touching_lease() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_foreign_result_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 4);

        let job_id = lease_fixture(&st, "owner-01", &["thief-01"], "foreign-a");
        let target = format!("/v1/workers/jobs/{job_id}/result");
        let r = handle_request_with_body(
            &st,
            "POST",
            &target,
            br#"{"worker_id":"thief-01","status":"completed","summary":"x"}"#,
        );
        assert_eq!(r.status, 409, "소유자가 아닌 워커의 결과를 받아들였다 (#939)");
        assert_eq!(job_field(&st, &job_id, "status"), "running");
        assert_eq!(job_field(&st, &job_id, "worker"), "owner-01");
        let ob = st.build_observability();
        assert_eq!(ob.jobs_result_owner_mismatch_total, 1);
        assert_eq!(ob.jobs_completed_total, 0);
        assert_eq!(ob.worker_leases_active, 1);

        // worker_id 를 생략한 보고도 소유자 불일치로 거부한다.
        let r = handle_request_with_body(
            &st,
            "POST",
            &target,
            br#"{"status":"completed","summary":"anon"}"#,
        );
        assert_eq!(r.status, 409, "worker_id 없는 결과를 받아들였다");
        assert_eq!(job_field(&st, &job_id, "status"), "running");
        assert_eq!(job_field(&st, &job_id, "worker"), "owner-01");
        let ob = st.build_observability();
        assert_eq!(ob.jobs_result_owner_mismatch_total, 2);
        assert_eq!(ob.jobs_completed_total, 0);
        assert_eq!(ob.worker_leases_active, 1);

        // 소유자의 진짜 결과는 그대로 받아 lease 를 반납한다.
        let r = handle_request_with_body(
            &st,
            "POST",
            &target,
            br#"{"worker_id":"owner-01","status":"completed","summary":"ok"}"#,
        );
        assert_eq!(r.status, 200);
        let ob = st.build_observability();
        assert_eq!(ob.jobs_completed_total, 1);
        assert_eq!(ob.worker_leases_active, 0);
        assert_eq!(job_field(&st, &job_id, "summary"), "ok");
    }

    #[test]
    fn duplicate_and_unleased_results_do_not_double_count_jobs() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_result_idem_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 4);

        assert_eq!(
            handle_request_with_body(
                &st,
                "POST",
                "/v1/workers/heartbeat",
                br#"{"worker_id":"idem-01","gpu":true,"vram_free_mb":4096,"completed_jobs":5,"active_leases":0}"#
            )
            .status,
            200
        );
        assert_eq!(
            handle_request_with_body(
                &st,
                "POST",
                "/v1/workers/jobs",
                br#"{"kind":"gpu_earley_batch","shard_id":"idem-a","req_vram_mb":256}"#
            )
            .status,
            201
        );
        let claim = handle_request_with_body(
            &st,
            "POST",
            "/v1/workers/jobs/claim",
            br#"{"worker_id":"idem-01","vram_free_mb":4096}"#,
        );
        assert_eq!(claim.status, 200);
        let job_id = serde_json::from_slice::<serde_json::Value>(&claim.body).unwrap()["job"]
            ["job_id"].as_str().unwrap().to_string();

        let done = br#"{"worker_id":"idem-01","status":"completed","summary":"ok","duration_ms":7}"#;
        let target = format!("/v1/workers/jobs/{job_id}/result");
        let r1 = handle_request_with_body(&st, "POST", &target, done);
        assert_eq!(r1.status, 200);
        assert!(serde_json::from_slice::<serde_json::Value>(&r1.body).unwrap()["idempotent"].is_null());

        let ob = st.build_observability();
        assert_eq!(ob.jobs_completed_total, 1);
        assert_eq!(ob.worker_leases_released_total, 1);
        assert_eq!(ob.worker_leases_active, 0);
        assert_eq!(ob.worker_jobs_completed_reported, 6);

        // 같은 결과를 다시 보고해도 완료·lease 카운터가 늘지 않는다.
        let r2 = handle_request_with_body(&st, "POST", &target, done);
        assert_eq!(r2.status, 200);
        let r2v: serde_json::Value = serde_json::from_slice(&r2.body).unwrap();
        assert_eq!(r2v["idempotent"], true);
        let ob = st.build_observability();
        assert_eq!(ob.jobs_completed_total, 1);
        assert_eq!(ob.worker_leases_released_total, 1);
        assert_eq!(ob.jobs_result_duplicate_total, 1);
        assert_eq!(ob.worker_jobs_completed_reported, 6);

        // lease 없이 도착한 결과는 상태만 기록하고 완료 회계에 넣지 않는다.
        assert_eq!(
            handle_request_with_body(
                &st,
                "POST",
                "/v1/workers/jobs",
                br#"{"kind":"gpu_earley_batch","shard_id":"idem-b","req_vram_mb":256}"#
            )
            .status,
            201
        );
        let jobs_snapshot = st.build_workers_snapshot();
        let pending_id = jobs_snapshot["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["shard_id"] == "idem-b")
            .and_then(|j| j["job_id"].as_str())
            .unwrap()
            .to_string();
        let r3 = handle_request_with_body(
            &st,
            "POST",
            &format!("/v1/workers/jobs/{pending_id}/result"),
            done,
        );
        assert_eq!(r3.status, 200);
        let ob = st.build_observability();
        assert_eq!(ob.jobs_result_unleased_total, 1);
        assert_eq!(ob.worker_jobs_completed_reported, 6, "lease 없는 완료가 워커 카운터를 올렸다");
        assert_eq!(ob.worker_leases_active, 0);

        // 실패 결과는 완료가 아니라 실패로 센다.
        assert_eq!(
            handle_request_with_body(
                &st,
                "POST",
                "/v1/workers/jobs",
                br#"{"kind":"gpu_earley_batch","shard_id":"idem-c","req_vram_mb":256}"#
            )
            .status,
            201
        );
        let claim_c = handle_request_with_body(
            &st,
            "POST",
            "/v1/workers/jobs/claim",
            br#"{"worker_id":"idem-01","vram_free_mb":4096}"#,
        );
        let job_c = serde_json::from_slice::<serde_json::Value>(&claim_c.body).unwrap()["job"]
            ["job_id"].as_str().unwrap().to_string();
        let rf = handle_request_with_body(
            &st,
            "POST",
            &format!("/v1/workers/jobs/{job_c}/result"),
            br#"{"worker_id":"idem-01","status":"failed","summary":"oom"}"#,
        );
        assert_eq!(rf.status, 200);
        let ob = st.build_observability();
        assert_eq!(ob.jobs_failed_total, 1);
        assert_eq!(ob.worker_jobs_failed_reported, 1);
        assert_eq!(ob.worker_jobs_completed_reported, 6);
        assert_eq!(ob.worker_leases_active, 0);

        // 필드를 생략한 heartbeat 가 서버 회계를 0 으로 되돌리지 않는다.
        assert_eq!(
            handle_request_with_body(
                &st,
                "POST",
                "/v1/workers/heartbeat",
                br#"{"worker_id":"idem-01","gpu":true,"vram_free_mb":4096}"#
            )
            .status,
            200
        );
        let ob = st.build_observability();
        assert_eq!(ob.worker_jobs_completed_reported, 6);
        assert_eq!(ob.worker_jobs_failed_reported, 1);
    }

    #[test]
    fn metrics_endpoints_respond_quickly_under_concurrent_load_with_sse() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_metrics_load_{}_{}",
            std::process::id(),
            now_unix_secs_f64().to_bits()
        ));
        let _cleanup = TempCleanup(dir.clone());
        let st = load_state_with_snapshot(&dir, 8);
        let (addr, stop, handle) = spawn_server(&st);

        // SSE 스트림 하나를 유지한 채로 메트릭을 두드린다.
        let sse = open_sse(addr, true);
        assert!(wait_until(
            || st.sse_active_clients.load(Ordering::Acquire) == 1,
            Duration::from_secs(3)
        ));

        const THREADS: usize = 4;
        const PER_THREAD: usize = 12;
        let mut handles = Vec::new();
        for t in 0..THREADS {
            handles.push(std::thread::spawn(move || {
                let mut latencies = Vec::with_capacity(PER_THREAD);
                for i in 0..PER_THREAD {
                    let path = if (t + i) % 2 == 0 {
                        "/v1/metrics/summary"
                    } else {
                        "/metrics"
                    };
                    let started = Instant::now();
                    let mut c = TcpStream::connect(addr).unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                    c.write_all(
                        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
                    )
                    .unwrap();
                    c.flush().unwrap();
                    let mut reader = BufReader::new(c);
                    let (hdr, body) = read_http_response(&mut reader).unwrap();
                    assert!(hdr.contains("200 OK"), "{path}: {hdr}");
                    assert!(!body.is_empty(), "{path} 빈 본문");
                    latencies.push(started.elapsed());
                }
                latencies
            }));
        }

        let mut all: Vec<Duration> = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all.sort();
        let n = all.len();
        assert_eq!(n, THREADS * PER_THREAD);
        let p95 = all[n * 95 / 100];
        let max = all[n - 1];
        assert!(p95 < Duration::from_millis(500), "p95={p95:?} max={max:?}");
        assert!(max < Duration::from_secs(3), "max={max:?}");
        eprintln!(
            "BENCH5E metrics_load n={n} p50={:?} p95={p95:?} max={max:?}",
            all[n / 2]
        );

        let summary: serde_json::Value =
            serde_json::from_slice(&handle_request(&st, "GET", "/v1/metrics/summary").body).unwrap();
        assert!(
            summary["requests_total"].as_u64().unwrap() >= (THREADS * PER_THREAD) as u64,
            "requests_total={}",
            summary["requests_total"]
        );
        let metrics_slot = summary["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["endpoint"] == "/v1/metrics/summary")
            .cloned()
            .unwrap();
        assert_eq!(metrics_slot["errors"], 0);
        // claim/result 는 별도 엔드포인트 지표로 나뉘어 잡힌다.
        let labels: Vec<&str> = summary["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["endpoint"].as_str())
            .collect();
        assert!(labels.contains(&"/v1/workers/jobs/claim"));
        assert!(labels.contains(&"/v1/workers/jobs/{job_id}/result"));
        let prom = st.build_prometheus();
        assert!(prom.contains("klaw_serve_jobs_claimed_total"));
        assert!(prom.contains("klaw_serve_store_pack_format_readable{format=\"v1_deflate\"} 1"));

        drop(sse);
        stop_server(addr, &stop, handle);
    }

    #[test]
    fn delete_worker_node_removes_registry_and_state_file_record() {
        let root = std::env::temp_dir().join(format!("klaw_serve_worker_delete_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (store_dir, _snap) = build_fixture_store_and_plane2(&root);
        // 코디네이터 상태 파일에 워커 2건 등록
        let coord_dir = store_dir.join("remote_coord");
        fs::create_dir_all(&coord_dir).unwrap();
        let coord_path = coord_dir.join("state.json");
        fs::write(
            &coord_path,
            json!({
                "workers": {
                    "coord-node-01": {"last_seen": 1.0, "gpu": true, "vram_free_mb": 4096},
                    "coord-node-02": {"last_seen": 1.0, "gpu": false, "vram_free_mb": 0}
                },
                "jobs": {}
            })
            .to_string(),
        )
        .unwrap();
        let st = ServeState::load(&store_dir, None, None).unwrap();
        // heartbeat 로 라이브 워커 등록
        let hb = br#"{"worker_id":"live-node-01","gpu":true,"vram_free_mb":8192,"cpu_pct":10.0,"free_disk_gb":100.0}"#;
        assert_eq!(handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", hb).status, 200);
        let ov = st.build_workers_snapshot();
        assert_eq!(ov["nodes"].as_array().unwrap().len(), 3);

        // 확인 없는 삭제 거부
        assert_eq!(
            handle_request_with_body(&st, "DELETE", "/v1/workers/live-node-01", b"{}").status,
            400
        );
        // 없는 워커 404
        assert_eq!(
            handle_request_with_body(&st, "DELETE", "/v1/workers/nope", br#"{"confirm":true}"#).status,
            404
        );

        // 라이브 워커 삭제: 레지스트리에서 제거
        let r = handle_request_with_body(
            &st,
            "DELETE",
            "/v1/workers/live-node-01",
            br#"{"confirm":true}"#,
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["deleted"], true);
        assert_eq!(v["removed_from_registry"], true);

        // 코디네이터 상태 파일 워커 삭제: 파일에서도 제거, 다른 워커 유지
        let r = handle_request_with_body(
            &st,
            "DELETE",
            "/v1/workers/coord-node-01",
            br#"{"confirm":true}"#,
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["removed_from_state_file"], true);
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&coord_path).unwrap()).unwrap();
        assert!(saved["workers"].get("coord-node-01").is_none());
        assert!(saved["workers"].get("coord-node-02").is_some());

        let ov = st.build_workers_snapshot();
        let ids: Vec<&str> = ov["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["worker_id"].as_str())
            .collect();
        assert_eq!(ids, vec!["coord-node-02"]);

        // heartbeat 재등록하면 다시 나타난다
        assert_eq!(handle_request_with_body(&st, "POST", "/v1/workers/heartbeat", hb).status, 200);
        let ov = st.build_workers_snapshot();
        assert!(ov["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["worker_id"] == "live-node-01"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mechanical_signal_kinds_are_preserved_and_separable() {
        // 결함 종류가 fault로 뭉개지지 않아야 신호를 분리할 수 있다.
        assert_eq!(normalize_finding_kind("paraJump"), "paraJump");
        assert_eq!(normalize_finding_kind("itemJump"), "itemJump");
        assert_eq!(normalize_finding_kind("delegationUnreceived"), "delegationUnreceived");
        assert_eq!(normalize_finding_kind("danglingPara"), "danglingPara");
        assert!(is_mechanical_signal_kind("paraJump"));
        assert!(is_mechanical_signal_kind("itemJump"));
        assert!(is_mechanical_signal_kind("delegationUnreceived"));
        assert!(!is_mechanical_signal_kind("danglingPara"));
        assert!(!is_mechanical_signal_kind("conflict"));
    }

    #[test]
    fn m2s3c_normalize_finding_kind_preserves_ultra_vires_and_expc_conflict_kinds() {
        // klaw-verify 교차 검증이 방출하는 kind(대법원 위임입법 무효 판시 계열·
        // 유권해석↔현행 행정규칙 충돌 계열, 해석일자 미상 포함)이 fault 폴백으로 뭉개지지 않아야 한다.
        let known = [
            "ultraViresInForce",
            "ultraViresAmendedAfter",
            "expcConflictInForce",
            "expcConflictAmendedAfter",
            "expcConflictDateUnknown",
        ];
        for k in known {
            assert_eq!(normalize_finding_kind(k), k, "normalize_finding_kind({k})");
        }
        // 음성 대조: 대소문자 드리프트·미지 kind 는 기존 fault 폴백을 유지한다.
        assert_eq!(normalize_finding_kind("ultraviresInForce"), "fault");
        assert_eq!(normalize_finding_kind("expcConflictInforce"), "fault");
        assert_eq!(normalize_finding_kind("ultraViresInForcex"), "fault");
        assert_eq!(normalize_finding_kind("unknownKind"), "fault");
        // 기존 위헌 결정 계열 보존과 기계 신호 분리는 그대로다.
        assert_eq!(
            normalize_finding_kind("unconstitutionalInForce"),
            "unconstitutionalInForce"
        );
        assert_eq!(
            normalize_finding_kind("unconstitutionalAmendedAfter"),
            "unconstitutionalAmendedAfter"
        );
        for k in known {
            assert!(!is_mechanical_signal_kind(k), "{k}");
        }
    }

    #[test]
    fn m2s3c_findings_preserve_ultra_vires_and_expc_conflict_kinds_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_m2s3c_kinds_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (store_dir, _snap) = build_fixture_store_and_plane2(&dir);
        let known = [
            "ultraViresInForce",
            "ultraViresAmendedAfter",
            "expcConflictInForce",
            "expcConflictAmendedAfter",
            "expcConflictDateUnknown",
        ];
        let mut lines = String::new();
        for k in known {
            let row = serde_json::json!({
                "law_a": "안전기본법",
                "conflict_kind": k,
                "grade": "M",
                "lean_theorem": "",
                "summary": format!("m2s3c {k}"),
                "art_a": "제2조"
            });
            lines.push_str(&format!("{row}\n"));
        }
        // 음성 대조: 미지 kind 는 fault 폴백으로 남는다.
        let unknown = serde_json::json!({
            "law_a": "안전기본법",
            "conflict_kind": "ultraviresInForce",
            "grade": "M",
            "lean_theorem": "",
            "summary": "m2s3c unknown",
            "art_a": "제2조"
        });
        lines.push_str(&format!("{unknown}\n"));
        fs::write(store_dir.join("structural_findings.jsonl"), lines).unwrap();

        let state = ServeState::load(&store_dir, None, None).unwrap();
        let resp = handle_request(&state, "GET", "/v1/findings?law_id=law:001");
        assert_eq!(resp.status, 200);
        let items: Vec<VerifyFinding> = serde_json::from_slice(&resp.body).unwrap();
        for k in known {
            assert!(
                items.iter().any(|f| f.finding_kind == k),
                "{k} 보존 실패: {:?}",
                items.iter().map(|f| f.finding_kind.as_str()).collect::<Vec<_>>()
            );
        }
        assert!(items.iter().any(|f| f.finding_kind == "fault"));
        assert!(!items
            .iter()
            .any(|f| f.finding_kind == "ultraviresInForce"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m2s3c_faults_jsonl_ingest_raw_conflicts_preserves_ultra_vires_and_expc_conflict_kinds() {
        // 주경로(faults.jsonl -> ingest_build_dir -> manifest.conflicts_file -> raw_conflicts ->
        // ServeState::load -> GET /v1/findings)에서 보조 structural_findings.jsonl 없이도
        // 5종 교차 검증 finding_kind 가 그대로 보존되고, 중복 증인은 merged_count 로 병합되며,
        // 대소문자 드리프트·미지 kind 는 fault 폴백으로 남는지 직접 단언한다 (INV-10, M51_8).
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_m2s3c_primary_faults_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (_aux_store, _snap) = build_fixture_store_and_plane2(&dir);
        let build_out = dir.join("build_out");
        let store_primary = dir.join("store_primary");

        let known = [
            "ultraViresInForce",
            "ultraViresAmendedAfter",
            "expcConflictInForce",
            "expcConflictAmendedAfter",
            "expcConflictDateUnknown",
        ];
        let mut fault_lines = String::new();
        for (i, k) in known.iter().enumerate() {
            let law_ref = if i % 2 == 0 { "001" } else { "law:001" };
            let row = serde_json::json!({
                "kind": k,
                "grade": "M",
                "law": law_ref,
                "dst": "002",
                "art": 2000,
                "msg": format!("m2s3c primary {k}"),
                "lean": ""
            });
            fault_lines.push_str(&format!("{row}\n"));
        }
        // 동일 표시 행 중복 증인 -> dedup_findings merged_count == 2 병합 확인
        let dup_witness = serde_json::json!({
            "kind": "ultraViresInForce",
            "grade": "M",
            "law": "law:001",
            "dst": "law:002",
            "art": 2000,
            "msg": "m2s3c primary ultraViresInForce",
            "lean": "KLawC.Checks.Prec.uv_1"
        });
        fault_lines.push_str(&format!("{dup_witness}\n"));
        // 음성 대조: 대소문자 드리프트·미지 kind 는 fault 폴백으로 정규화된다.
        for bad in ["ultraviresInForce", "unknownPrimaryFaultKind"] {
            let neg = serde_json::json!({
                "kind": bad,
                "grade": "M",
                "law": "001",
                "dst": "",
                "art": 2000,
                "msg": format!("m2s3c primary neg {bad}"),
                "lean": ""
            });
            fault_lines.push_str(&format!("{neg}\n"));
        }
        fs::write(build_out.join("faults.jsonl"), fault_lines).unwrap();
        ingest_build_dir(&build_out, &store_primary, Some("2026-12-14")).unwrap();
        assert!(
            !store_primary.join("structural_findings.jsonl").exists(),
            "주경로 단독 검증이므로 보조 structural_findings.jsonl 이 존재하면 안 됨"
        );

        let state = ServeState::load(&store_primary, None, None).unwrap();
        let cf_name = state
            .manifest
            .conflicts_file
            .as_deref()
            .expect("manifest.conflicts_file must be populated by ingest_build_dir");
        let raw_ingested: Vec<StoredConflict> =
            load_jsonl_vec(&store_primary.join(cf_name)).unwrap();
        for k in known {
            assert!(
                raw_ingested.iter().any(|c| c.conflict_kind == k),
                "ingest_build_dir raw_conflicts 에 {k} 누락"
            );
        }

        let resp = handle_request(&state, "GET", "/v1/findings?law_id=law:001");
        assert_eq!(resp.status, 200);
        let items: Vec<VerifyFinding> = serde_json::from_slice(&resp.body).unwrap();
        for k in known {
            let hit = items
                .iter()
                .find(|f| f.finding_kind == k)
                .unwrap_or_else(|| {
                    panic!(
                        "주경로 {k} 보존 실패: {:?}",
                        items.iter().map(|f| f.finding_kind.as_str()).collect::<Vec<_>>()
                    )
                });
            assert_eq!(hit.law_id, "law:001");
            assert_eq!(hit.peer_law_id.as_deref(), Some("law:002"));
            assert_eq!(hit.art_a, "제2조");
            let expected_merged = if k == "ultraViresInForce" { 2 } else { 1 };
            assert_eq!(hit.merged_count, expected_merged, "{k} merged_count");
        }
        // 기존 conflicts.jsonl 항목과 음성 대조 fault 폴백 공존 확인
        assert!(items.iter().any(|f| f.finding_kind == "conflict"));
        assert_eq!(
            items.iter().filter(|f| f.finding_kind == "fault").count(),
            2,
            "음성 대조 2건은 각각 fault 로 정규화되어야 함"
        );
        assert!(!items.iter().any(|f| f.finding_kind == "ultraviresInForce"));
        assert!(!items
            .iter()
            .any(|f| f.finding_kind == "unknownPrimaryFaultKind"));

        // 기계 신호 전용 필터(signal=only)에는 5종 실질 결함이 섞이지 않아야 한다.
        let sig_resp = handle_request(&state, "GET", "/v1/findings?law_id=law:001&signal=only");
        assert_eq!(sig_resp.status, 200);
        let sig_items: Vec<VerifyFinding> = serde_json::from_slice(&sig_resp.body).unwrap();
        for k in known {
            assert!(
                !sig_items.iter().any(|f| f.finding_kind == k),
                "signal=only 에 실질 결함 {k} 가 노출되면 안 됨"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dedup_findings_merges_identical_display_rows_930() {
        let mk = |id: u64, theorem: &str, art_b: &str| VerifyFinding {
            id,
            snap_date: "2026-12-14".into(),
            law_id: "방위산업기술 보호지침".into(),
            peer_law_id: Some("방위산업기술 보호지침".into()),
            finding_kind: "conflict".into(),
            grade: "C".into(),
            lean_theorem: theorem.into(),
            summary: "허용-금지".into(),
            art_a: "제28조 제1항".into(),
            art_b: art_b.into(),
            merged_count: 1,
            law_name: None,
        };
        let out = dedup_findings(vec![
            mk(46, "KLawC.Checks.C0000.c45_witness", "제28조 제2항"),
            mk(47, "KLawC.Checks.C0000.c46_witness", "제28조 제2항"),
            mk(48, "KLawC.Checks.C0000.c47_witness", "제28조 제3항"),
        ]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].id, 1);
        assert_eq!(out[0].merged_count, 2);
        assert_eq!(out[1].id, 2);
        assert_eq!(out[1].merged_count, 1);
    }

    #[test]
    fn dedup_findings_normalizes_zero_and_saturates_huge_counts_930() {
        let mk = |id: u64, merged_count: u64, snap_date: &str| VerifyFinding {
            id,
            snap_date: snap_date.into(),
            law_id: "법".into(),
            peer_law_id: None,
            finding_kind: "conflict".into(),
            grade: "C".into(),
            lean_theorem: "T".into(),
            summary: "허용-금지".into(),
            art_a: "제1조".into(),
            art_b: "제2조".into(),
            merged_count,
            law_name: None,
        };
        // 0은 단독이어도 1로 정규화되고, 0+0 합침도 2로 센다.
        let out = dedup_findings(vec![mk(1, 0, "2026-12-14")]);
        assert_eq!(out[0].merged_count, 1);
        let out = dedup_findings(vec![mk(1, 0, "2026-12-14"), mk(2, 0, "2026-12-14")]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].merged_count, 2);
        // 거대값 누적은 랩·패닉 없이 포화한다.
        let out = dedup_findings(vec![mk(1, u64::MAX, "2026-12-14"), mk(2, 1, "2026-12-14")]);
        assert_eq!(out[0].merged_count, u64::MAX);
        // 스냅샷 날짜가 다르면 표시가 같아도 합치지 않는다.
        let out = dedup_findings(vec![mk(1, 1, "2026-12-14"), mk(2, 1, "2026-12-15")]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].snap_date, "2026-12-14");
        assert_eq!(out[1].snap_date, "2026-12-15");
    }

    #[test]
    fn normalize_date_str_converts_dangi_years_to_gregorian() {
        assert_eq!(normalize_date_str("42931228").as_deref(), Some("1960-12-28"));
        assert_eq!(normalize_date_str("4293-12-28").as_deref(), Some("1960-12-28"));
        assert_eq!(normalize_date_str("20260315").as_deref(), Some("2026-03-15"));
        assert_eq!(normalize_date_str("2026-03-15").as_deref(), Some("2026-03-15"));
    }

    #[test]
    fn findings_law_name_resolution_defective_laws_and_law_graph_work() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_defect_graph_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (store_dir, _snap) = build_fixture_store_and_plane2(&dir);
        // 보조 파일 structural_findings.jsonl 및 citation_edges.jsonl 추가
        let structural_line = serde_json::json!({
            "law_a": "안전기본법",
            "law_b": "안전기본법 시행령",
            "conflict_kind": "conflict",
            "grade": "A",
            "lean_theorem": "KLawC.Test.t1",
            "summary": "시행령 위임 범위 충돌",
            "art_a": "제2조",
            "art_b": "제1조"
        });
        fs::write(
            store_dir.join("structural_findings.jsonl"),
            format!("{structural_line}\n"),
        )
        .unwrap();
        let edge_line = serde_json::json!({
            "src_law_id": "law:001",
            "dst_law_id": "ordin:003",
            "art_ref": "제2조",
            "count": 2,
            "has_dangling": true
        });
        fs::write(
            store_dir.join("citation_edges.jsonl"),
            format!("{edge_line}\n"),
        )
        .unwrap();

        let state = ServeState::load(&store_dir, None, None).unwrap();

        // 1) 숫자/ID law_id 와 한글 법령명 양쪽으로 /v1/findings 조회 가능 + law_name 채워짐
        let resp_by_id = handle_request(&state, "GET", "/v1/findings?law_id=law:001");
        assert_eq!(resp_by_id.status, 200);
        let items_by_id: Vec<VerifyFinding> = serde_json::from_slice(&resp_by_id.body).unwrap();
        assert!(!items_by_id.is_empty());
        assert!(items_by_id.iter().any(|f| f.summary == "시행령 위임 범위 충돌"));
        assert!(items_by_id.iter().all(|f| f.law_name.is_some()));

        let resp_by_name = handle_request(
            &state,
            "GET",
            "/v1/findings?law_id=%EC%95%88%EC%A0%84%EA%B8%B0%EB%B3%B8%EB%B2%95",
        );
        assert_eq!(resp_by_name.status, 200);
        let items_by_name: Vec<VerifyFinding> = serde_json::from_slice(&resp_by_name.body).unwrap();
        assert_eq!(items_by_id.len(), items_by_name.len());

        // 2) /v1/laws?defective_only=true&grade=A 필터 및 defect_count 반환
        let resp_laws = handle_request(&state, "GET", "/v1/laws?defective_only=true&grade=A");
        assert_eq!(resp_laws.status, 200);
        let defective_laws: Vec<LawVersion> = serde_json::from_slice(&resp_laws.body).unwrap();
        assert!(!defective_laws.is_empty());
        assert!(defective_laws.iter().all(|l| l.defect_count > 0));
        assert!(defective_laws
            .iter()
            .any(|l| l.law_id == "law:001" && l.grade_counts.get("A").copied().unwrap_or(0) >= 1));

        // 3) /v1/laws/law:001/graph?defective_only=true
        let resp_graph = handle_request(&state, "GET", "/v1/laws/law:001/graph?defective_only=true");
        assert_eq!(resp_graph.status, 200);
        let graph_resp: LawGraphResponse = serde_json::from_slice(&resp_graph.body).unwrap();
        assert_eq!(graph_resp.center.law_id, "law:001");
        assert!(graph_resp.total_neighbors >= 1);
        assert!(graph_resp.defective_neighbors >= 1);
        assert!(graph_resp.edges.iter().any(|e| e.has_defect));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn case_dangi_sort_and_statutory_audit_with_divergent_peer() {
        let dir = std::env::temp_dir().join(format!(
            "klaw_serve_case_audit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let build_out = dir.join("build_out");
        let store_dir = dir.join("store");
        fs::create_dir_all(build_out.join("shards")).unwrap();

        let laws_lines = [
            json!({"law_id":"000001","bare_id":"000001","mst":"100","kind":"법률","promulgated":"20260101","effective":"20260101","ordin_shard":null,"superseded":false,"sha256":"a"}),
            json!({"law_id":"000002","bare_id":"000002","mst":"101","kind":"대통령령","promulgated":"20260101","effective":"20260101","ordin_shard":null,"superseded":false,"sha256":"b"}),
            json!({"law_id":"prec:001","bare_id":"prec:001","mst":"201","kind":"판례","promulgated":"20260301","effective":"20260301","ordin_shard":null,"superseded":false,"sha256":"c"}),
            json!({"law_id":"prec:002","bare_id":"prec:002","mst":"202","kind":"판례","promulgated":"19601228","effective":"19601228","ordin_shard":null,"superseded":false,"sha256":"d"}),
        ];
        fs::write(
            build_out.join("laws_manifest.jsonl"),
            laws_lines.iter().map(|v| format!("{v}\n")).collect::<String>(),
        )
        .unwrap();
        let refs_lines = [
            json!({"src":"000002","src_name":"테스트법 시행령","src_art":1000,"dst":"000001","dst_name":"테스트법","dst_art":5000}),
            json!({"src":"prec:001","src_name":"판례 2026다1001","src_art":100000,"dst":"000001","dst_name":"테스트법","dst_art":5000}),
            json!({"src":"prec:002","src_name":"판례 4293민상10","src_art":100000,"dst":"000001","dst_name":"테스트법","dst_art":5000}),
        ];
        fs::write(
            build_out.join("refs.jsonl"),
            refs_lines.iter().map(|v| format!("{v}\n")).collect::<String>(),
        )
        .unwrap();
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            format!(
                "{}\n{}\n",
                json!({
                    "law": "000001", "law_name": "테스트법", "art": 5000, "para": 1, "item": 0,
                    "sent": 0, "idx": 0, "mod": "OBL", "subj": "사업자", "act": "신고",
                    "text": "사업자는 신고하여야 한다. 다만 대통령령으로 정하는 경우는 예외로 한다."
                }),
                json!({
                    "law": "000001", "law_name": "테스트법", "art": 5002, "para": 1, "item": 0,
                    "sent": 0, "idx": 1, "mod": "OBL", "subj": "사업자", "act": "특례",
                    "text": "제5조의 특례에 관한 규정"
                })
            ),
        )
        .unwrap();
        fs::write(build_out.join("conflicts.jsonl"), "").unwrap();

        ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();

        // 판례 메타데이터 파일 기록 및 state.manifest.cases_file 연결
        let cases_lines = [
            json!({
                "law_id": "prec:001",
                "case_no": "2026다1001",
                "case_name": "손해배상",
                "court": "대법원",
                "decided_on": "20260301",
                "judgment_type": "판결",
                "case_type": "민사",
                "holding": "원심판결을 파기하고 환송한다(적극).",
                "cited_statutes": "테스트법 제5조",
                "cited_cases": ""
            }),
            json!({
                "law_id": "prec:002",
                "case_no": "4293민상10",
                "case_name": "손해배상",
                "court": "대법원",
                "decided_on": "42931228",
                "judgment_type": "판결",
                "case_type": "민사",
                "holding": "상고를 기각한다(소극).",
                "cited_statutes": "테스트법 제5조",
                "cited_cases": ""
            }),
        ];
        fs::write(
            store_dir.join("cases.v1.jsonl"),
            cases_lines.iter().map(|v| format!("{v}\n")).collect::<String>(),
        )
        .unwrap();

        let mut state = ServeState::load(&store_dir, None, None).unwrap();
        state.manifest.cases_file = Some("cases.v1.jsonl".into());

        // 1) 단기 42931228 -> 1960-12-28 변환으로 2026 판례가 최상단에 정렬됨
        let list = state.search_cases("", 10, 0).unwrap();
        assert_eq!(list.items.len(), 2);
        assert_eq!(list.items[0].law_id, "prec:001");
        assert_eq!(list.items[0].decided_on.as_deref(), Some("2026-03-01"));
        assert_eq!(list.items[1].law_id, "prec:002");
        assert_eq!(list.items[1].decided_on.as_deref(), Some("1960-12-28"));

        // 2) case_detail statutory_audit: 단서/가지조문/시행령 힌트 + 상반 판례 비교
        let detail = state.case_detail("prec:001").unwrap().unwrap();
        let audit = &detail.statutory_audit;
        assert_eq!(audit.this_case_outcome, "positive");
        assert_eq!(audit.overall_verdict, "defect_or_divergence");
        assert_eq!(audit.statute_checks.len(), 1);
        assert_eq!(audit.statute_checks[0].status, "valid");
        assert!(audit.statute_checks[0].omitted_related.iter().any(|h| h.kind == "proviso"));
        assert!(audit.statute_checks[0].omitted_related.iter().any(|h| h.kind == "adjacent_article"));
        assert!(audit.statute_checks[0].omitted_related.iter().any(|h| h.kind == "delegated_decree"));
        assert_eq!(audit.peer_comparisons.divergent_outcome_count, 1);
        assert_eq!(audit.peer_comparisons.peers.len(), 1);
        assert!(audit.peer_comparisons.peers[0].is_divergent);
        assert_eq!(audit.peer_comparisons.peers[0].law_id, "prec:002");

        let _ = fs::remove_dir_all(&dir);
    }
}
