//! 법령 XML 스냅샷 → PostgreSQL 적재기 (`db/loader.py` Rust 포팅, #147, #366).

use anyhow::{bail, Result};
use chrono::{NaiveDate, Utc};
use klaw_xml::{parse_law_bytes, Art};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::pg_client::{sql_array_text, sql_quote_bytes, sql_quote_str, PgClient};
use crate::ES_KEYWORD_MAX_BYTES;

/// 날짜 값 전체가 `YYYYMMDD` 또는 같은 구분자를 쓴 `YYYY-MM-DD`·`YYYY.MM.DD`·`YYYY/MM/DD`
/// 일 때만 받는다. 앵커 없는 검색으로 `202501011`·`x2025-01-01y`·`2025a01b01` 같은
/// 오타를 절삭·통과시키지 않는다 (#745).
pub fn parse_date(raw: &str) -> Option<NaiveDate> {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| {
        Regex::new(r"^(?:(\d{4})(\d{2})(\d{2})|(\d{4})([-./])(\d{2})([-./])(\d{2}))$").unwrap()
    });
    let c = rx.captures(raw.trim())?;
    let (y, m, d): (&str, &str, &str) = if let Some(y) = c.get(1) {
        (y.as_str(), &c[2], &c[3])
    } else {
        if c[5] != c[7] {
            return None;
        }
        (&c[4], &c[6], &c[8])
    };
    let y: i32 = y.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    let d: u32 = d.parse().ok()?;
    // 근대 법령 연혁에는 1900년 이전(예: 1899년) 시행일도 있다 (#637).
    if !(1800..=2200).contains(&y) {
        return None;
    }
    NaiveDate::from_ymd_opt(y, m, d)
}

/// 폴더 이름처럼 날짜가 다른 글자와 섞인 이름에서, 숫자 경계가 분명한 날짜 토큰만 뽑는다.
/// 경계가 없는 숫자열(`202501011`)은 절삭하지 않고 날짜 없음으로 본다 (#745).
/// 서로 다른 유효 날짜 토큰이 둘 이상이면 첫째를 침묵으로 집지 않고 오류로 돌린다
/// (klaw-lean4#929). 같은 날짜의 반복은 하나로 본다.
fn extract_date_from_name(name: &str) -> Result<Option<NaiveDate>, String> {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| {
        Regex::new(r"(?:^|\D)(\d{4}-\d{2}-\d{2}|\d{4}\.\d{2}\.\d{2}|\d{4}/\d{2}/\d{2}|\d{8})(?:\D|$)").unwrap()
    });
    // 무효 날짜 후보는 건너뛰고 뒤 후보를 계속 찾는다 (#745).
    let mut found: Vec<NaiveDate> = Vec::new();
    let mut pos = 0usize;
    while pos < name.len() {
        let Some(c) = rx.captures(&name[pos..]) else {
            break;
        };
        let tok = c.get(1).unwrap();
        match parse_date(tok.as_str()) {
            Some(d) => {
                if !found.contains(&d) {
                    found.push(d);
                }
                pos += tok.end();
            }
            None => pos += tok.start() + 1,
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found[0])),
        _ => Err(format!(
            "이름 {name:?}에 서로 다른 날짜 토큰이 {}개 있어 수집일을 정할 수 없음: {}",
            found.len(),
            found
                .iter()
                .map(|d| d.format("%Y-%m-%d").to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn is_known_raw_kind_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "law"
            | "eflaw"
            | "eflaw_history"
            | "eflaw_current"
            | "eflaw_upcoming"
            | "ls"
            | "admrul"
            | "ordin"
            | "school"
            | "public"
            | "pi"
            | "prec"
            | "detc"
            | "expc"
            | "decc"
            | "trty"
            | "lstrm"
            | "lstrm_rlt"
            | "dlytrm"
            | "cgm_expc"
            | "moleg_expc"
            | "ppc"
            | "ftc"
            | "acr"
            | "fsc"
            | "nlrc"
            | "kcc"
            | "nhrck"
            | "eiac"
            | "ecc"
            | "sfc"
            | "iaciac"
    )
}

#[derive(Clone, Debug)]
struct RawDirFrame {
    real_path: PathBuf,
    names: Vec<String>,
}

impl RawDirFrame {
    fn push_name(&mut self, name: String) {
        if !name.is_empty() && !self.names.contains(&name) {
            self.names.push(name);
        }
    }

    fn has_name(&self, pred: fn(&str) -> bool) -> bool {
        self.names.iter().any(|n| pred(n))
    }
}

fn walk_raw_path_frames(
    raw_for_err: &Path,
    step_path: &Path,
    root_base: &mut PathBuf,
    stack: &mut Vec<RawDirFrame>,
    hops_left: &mut usize,
) -> Result<(), (i32, String)> {
    use std::path::Component;
    for comp in step_path.components() {
        match comp {
            Component::Prefix(p) => {
                *root_base = PathBuf::from(p.as_os_str());
                stack.clear();
            }
            Component::RootDir => {
                if !root_base.has_root() {
                    root_base.push(comp.as_os_str());
                }
                stack.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(os) => {
                let name_str = os.to_string_lossy().into_owned();
                let base = stack
                    .last()
                    .map(|f| f.real_path.clone())
                    .unwrap_or_else(|| root_base.clone());
                let entry = base.join(os);
                let sym_md = fs::symlink_metadata(&entry).map_err(|e| {
                    (
                        1,
                        format!("--raw 경로를 정규화할 수 없음: {}: {e}", raw_for_err.display()),
                    )
                })?;
                if sym_md.file_type().is_symlink() {
                    if *hops_left == 0 {
                        return Err((
                            1,
                            format!(
                                "--raw 심볼릭 링크 깊이 상한(64) 초과: {}",
                                raw_for_err.display()
                            ),
                        ));
                    }
                    *hops_left -= 1;
                    let target = fs::read_link(&entry).map_err(|e| {
                        (
                            1,
                            format!("--raw 경로를 정규화할 수 없음: {}: {e}", raw_for_err.display()),
                        )
                    })?;
                    walk_raw_path_frames(raw_for_err, &target, root_base, stack, hops_left)?;
                    if let Some(top) = stack.last_mut() {
                        top.push_name(name_str);
                    }
                } else {
                    stack.push(RawDirFrame {
                        real_path: entry,
                        names: vec![name_str],
                    });
                }
            }
        }
    }
    Ok(())
}

fn collect_dates_from_names(names: &[String]) -> Result<Option<NaiveDate>, (i32, String)> {
    let mut dates: Vec<NaiveDate> = Vec::new();
    for name in names {
        if let Some(d) = extract_date_from_name(name).map_err(|e| (2, e))? {
            if !dates.contains(&d) {
                dates.push(d);
            }
        }
    }
    match dates.len() {
        0 => Ok(None),
        1 => Ok(Some(dates[0])),
        _ => Err((
            2,
            format!(
                "--raw 이름·심볼릭 링크 체인의 날짜({})가 서로 달라 수집일을 정할 수 없음",
                dates
                    .iter()
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

fn dir_has_known_kind_child(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        if is_known_raw_kind_dir(&name.to_string_lossy())
            && fs::metadata(entry.path()).is_ok_and(|m| m.is_dir())
        {
            return true;
        }
    }
    false
}

fn push_lexical_components(path: &Path, out: &mut Vec<String>) {
    use std::path::Component;
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => out.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(os) => {
                out.push(os.to_string_lossy().into_owned());
            }
        }
    }
}

/// `--raw` 경로에서 수집일을 도출한다 (klaw-lean4#929, #62).
///
/// 어휘 경로 성분, 다중 홉 심볼릭 링크 체인(`fs::read_link`), 후행 `..` 해소 뒤의
/// 대상 디렉터리 이름, 그리고 리프 하위 폴더(`--raw <snap>/<kind>[/...]`·`--raw <snap>/<subkind>/body[/...]`)의
/// 스냅샷 루트부터 리프까지의 모든 참여 프레임을 한 번에 대조한다. 파생에 쓰이지 않는 상위 조상
/// 디렉터리 이름은 검사하지 않으며, 참여 프레임·체인에 서로 다른 날짜가 둘 이상 나타나면 침묵으로
/// 한쪽을 고르지 않고 종료 코드 2로 거부해 `--date` 명시를 요구한다. 한 이름 안에 서로 다른 날짜
/// 토큰이 여럿인 경우도 종료 코드 2, 경로 정규화 자체가 실패하면 종료 코드 1과 함께 오류를 돌린다.
fn derive_fetched_on_from_raw(raw: &Path) -> Result<Option<NaiveDate>, (i32, String)> {
    let cwd_opt = if !raw.is_absolute() {
        Some(std::env::current_dir().map_err(|e| {
            (
                1,
                format!("--raw 기준 작업 디렉터리를 확인할 수 없음: {}: {e}", raw.display()),
            )
        })?)
    } else {
        None
    };

    let mut lexical_norm: Vec<String> = Vec::new();
    if let Some(ref cwd) = cwd_opt {
        push_lexical_components(cwd, &mut lexical_norm);
    }
    push_lexical_components(raw, &mut lexical_norm);
    if let Some(lex_last) = lexical_norm.last() {
        let _ = extract_date_from_name(lex_last).map_err(|e| (2, e))?;
    }

    let canon = fs::canonicalize(raw).map_err(|e| {
        (
            1,
            format!("--raw 경로를 정규화할 수 없음: {}: {e}", raw.display()),
        )
    })?;

    let mut root_base = PathBuf::new();
    let mut stack: Vec<RawDirFrame> = Vec::new();
    let mut hops_left: usize = 64;
    if let Some(ref cwd) = cwd_opt {
        walk_raw_path_frames(raw, cwd, &mut root_base, &mut stack, &mut hops_left)?;
    }
    walk_raw_path_frames(raw, raw, &mut root_base, &mut stack, &mut hops_left)?;

    if let Some(canon_name) = canon.file_name() {
        let cname = canon_name.to_string_lossy().into_owned();
        if let Some(top) = stack.last_mut() {
            top.push_name(cname);
        } else {
            stack.push(RawDirFrame {
                real_path: canon,
                names: vec![cname],
            });
        }
    }

    let n = stack.len();
    if n == 0 {
        return Ok(None);
    }
    let m = lexical_norm.len();

    let is_snapshot_root = !stack[n - 1].has_name(is_known_raw_kind_dir)
        && !stack[n - 1].has_name(|s| s.eq_ignore_ascii_case("body"))
        && dir_has_known_kind_child(&stack[n - 1].real_path);

    let (stack_start, lex_start) = if is_snapshot_root {
        (n - 1, m.saturating_sub(1))
    } else {
        let k_stack = (n.saturating_sub(6)..n)
            .rev()
            .find(|&i| stack[i].has_name(is_known_raw_kind_dir));
        let k_lex = (m.saturating_sub(6)..m)
            .rev()
            .find(|&i| is_known_raw_kind_dir(&lexical_norm[i]));

        if let Some(ks) = k_stack {
            let rel_from_leaf = (n - 1) - ks;
            let kl = k_lex.or_else(|| m.checked_sub(1 + rel_from_leaf));
            (
                ks.saturating_sub(1),
                kl.map_or(m, |idx| idx.saturating_sub(1)),
            )
        } else if let Some(kl) = k_lex {
            let rel_from_leaf = (m - 1) - kl;
            (n.saturating_sub(2 + rel_from_leaf), kl.saturating_sub(1))
        } else if let Some(bs) = (n.saturating_sub(5)..n)
            .rev()
            .find(|&i| stack[i].has_name(|s| s.eq_ignore_ascii_case("body")))
        {
            let bl = (m.saturating_sub(5)..m)
                .rev()
                .find(|&i| lexical_norm[i].eq_ignore_ascii_case("body"));
            if bs >= 1 && dir_has_known_kind_child(&stack[bs - 1].real_path) {
                let s_start = bs - 1;
                let l_start = bl
                    .map(|idx| idx.saturating_sub(1))
                    .unwrap_or_else(|| m.saturating_sub(n - s_start));
                (s_start, l_start)
            } else {
                let s_start = bs.saturating_sub(2);
                let l_start = bl
                    .map(|idx| idx.saturating_sub(2))
                    .unwrap_or_else(|| m.saturating_sub(n - s_start));
                (s_start, l_start)
            }
        } else if n >= 2 && dir_has_known_kind_child(&stack[n - 2].real_path) {
            (n - 2, m.saturating_sub(2))
        } else {
            (n - 1, m.saturating_sub(1))
        }
    };

    let mut candidate_names: Vec<String> = Vec::new();
    for frame in &stack[stack_start..n] {
        for name in &frame.names {
            if !candidate_names.contains(name) {
                candidate_names.push(name.clone());
            }
        }
    }
    for lex_name in &lexical_norm[lex_start..m] {
        if !candidate_names.contains(lex_name) {
            candidate_names.push(lex_name.clone());
        }
    }

    collect_dates_from_names(&candidate_names)
}

pub fn canonical_db_kind(kind: &str) -> Result<&'static str> {
    match kind.trim() {
        "law" | "eflaw_history" | "eflaw_current" | "eflaw_upcoming" => Ok("law"),
        "admrul" => Ok("admrul"),
        "ordin" => Ok("ordin"),
        other => Err(anyhow::anyhow!(
            "지원하지 않는 kind: {other} (지원: law, admrul, ordin, eflaw_history, eflaw_current, eflaw_upcoming)"
        )),
    }
}

/// 위계를 침묵 기본값으로 채우지 않는다. 빈 종류를 `법률`·`조례`로 접으면
/// 원문 종류를 잃은 채 적재되므로 명시 오류로 돌린다 (#745).
pub fn normalize_level(kind: &str, raw_kind: &str) -> Result<String> {
    let rk = raw_kind.trim();
    if kind == "admrul" {
        if rk.is_empty() {
            bail!("행정규칙 종류가 비어 있어 위계를 정할 수 없음");
        }
        let is_statute_or_ordin = rk == "헌법"
            || [
                "법률",
                "대통령령",
                "긴급명령",
                "긴급재정",
                "총리령",
                "부령",
                "조례",
                "대법원규칙",
                "국회규칙",
                "헌법재판소규칙",
                "중앙선거관리위원회규칙",
                "감사원규칙",
            ]
            .iter()
            .any(|kw| rk.contains(kw));
        // `klaw-xml` `kdocs::level_of` 가 `학칙`·`학교*`·`공단`·`공공기관` 을 행정규칙(4)으로
        // 분류하는 것과 정합화한다 (`klaw-db-load` 는 school/public/pi 스냅샷을 admrul 로 매핑, #45).
        let is_admrul = [
            "행정규칙", "훈령", "예규", "고시", "지침", "공고", "지시", "규정", "규칙", "세칙",
            "요령", "기준", "내규", "준칙", "편람", "안내", "가이드", "매뉴얼", "학칙", "학교",
            "공단", "공공기관",
        ]
        .iter()
        .any(|kw| rk.contains(kw));
        if is_statute_or_ordin || !is_admrul {
            bail!("행정규칙 종류로 판정할 수 없음: {rk:?}");
        }
        return Ok("행정규칙".into());
    }
    if kind == "ordin" {
        return match (rk.contains("조례"), rk.contains("규칙")) {
            (true, false) => Ok("조례".into()),
            (false, true) => Ok("규칙".into()),
            (true, true) => {
                if rk.ends_with("폐지조례") || rk.ends_with("개정조례") || rk.ends_with("제정조례") {
                    Ok("조례".into())
                } else if rk.ends_with("시행규칙")
                    || rk.ends_with("폐지규칙")
                    || rk.ends_with("개정규칙")
                    || rk.ends_with("제정규칙")
                {
                    Ok("규칙".into())
                } else {
                    Err(anyhow::anyhow!("자치법규 종류를 조례·규칙으로 판정할 수 없음: {rk:?}"))
                }
            }
            (false, false) => Err(anyhow::anyhow!("자치법규 종류를 조례·규칙으로 판정할 수 없음: {rk:?}")),
        };
    }
    if rk.is_empty() {
        bail!("법종구분이 비어 있어 위계를 정할 수 없음");
    }
    for org_rule in [
        "대법원규칙",
        "국회규칙",
        "헌법재판소규칙",
        "중앙선거관리위원회규칙",
        "감사원규칙",
    ] {
        if rk.contains(org_rule) {
            return Ok(org_rule.into());
        }
    }
    // 구체적인 표기를 먼저 본다. `법률` 부분 문자열이 대통령령·긴급명령보다
    // 먼저 걸리면 복합 표기의 위계가 뒤집힌다 (#745). 미지 종류는 침묵 통과시키지 않는다 (#45).
    let level = if rk.contains("대통령령") || rk.contains("긴급명령") || rk.contains("긴급재정") {
        "대통령령"
    } else if rk.contains("총리령") || rk.contains("부령") {
        "총리령·부령"
    } else if rk == "헌법" {
        "헌법"
    } else if rk.contains("법률") {
        "법률"
    } else if rk.contains("헌법") {
        "헌법"
    } else {
        bail!("알 수 없는 법종구분 위계: {rk:?}");
    };
    Ok(level.into())
}

/// `i64` 범위를 넘는 큰 정수를 0으로 접지 않는다. 0으로 접히면 본조와 합쳐진다 (#745).
fn int_to_i64(n: &klaw_xml::py::Int) -> Result<i64> {
    match n {
        klaw_xml::py::Int::Small(v) => Ok(*v),
        klaw_xml::py::Int::Big(s) => s
            .parse::<i64>()
            .map_err(|_| anyhow::anyhow!("정수 값이 i64 범위를 벗어남: {s}")),
    }
}

pub fn article_plain_text(art: &Art) -> String {
    let mut parts = Vec::new();
    if !art.text.trim().is_empty() {
        parts.push(art.text.trim().to_string());
    }
    for p in &art.paras {
        if !p.text.trim().is_empty() {
            parts.push(p.text.trim().to_string());
        }
        for it in &p.items {
            if !it.text.trim().is_empty() {
                parts.push(it.text.trim().to_string());
            }
            for sub in &it.subs {
                if !sub.text.trim().is_empty() {
                    parts.push(sub.text.trim().to_string());
                }
            }
        }
    }
    parts.join("\n")
}

pub fn format_daterange(start: NaiveDate, end: Option<NaiveDate>) -> String {
    match end {
        None => format!("[{},)", start.format("%Y-%m-%d")),
        Some(e) => format!("[{},{})", start.format("%Y-%m-%d"), e.format("%Y-%m-%d")),
    }
}

/// Elasticsearch keyword 필드(mst·law_id·kind·level·part 등)의 UTF-8 바이트 상한.
/// 스키마의 CHECK, 적재기 검증, db/es_index_template.json 의 ignore_above 가 같은 값을 쓴다 (#695).
fn abbreviate(value: &str) -> String {
    let mut s: String = value.chars().take(40).collect();
    if s.len() < value.len() {
        s.push('…');
    }
    s
}

fn check_keyword_len(what: &str, value: &str) -> Result<()> {
    let bytes = value.len();
    if bytes == 0 || bytes > ES_KEYWORD_MAX_BYTES {
        bail!(
            "{what} 길이가 1..{ES_KEYWORD_MAX_BYTES}바이트를 벗어남({bytes}바이트): {:?}",
            abbreviate(value)
        );
    }
    Ok(())
}

/// 적재기가 만드는 유효 구간 문자열(`[하한,상한)` / `[하한,)`)만 받아들인다.
/// 하한이 비었거나 구간이 비면(상한 <= 하한) 저장 전에 거부한다 (#695).
fn parse_generated_valid_range(valid: &str) -> Option<(NaiveDate, Option<NaiveDate>)> {
    let v = valid.trim();
    let rest = v.strip_prefix('[')?.strip_suffix(')')?;
    let (lo, hi) = rest.split_once(',')?;
    let lo = NaiveDate::parse_from_str(lo.trim(), "%Y-%m-%d").ok()?;
    let hi_trim = hi.trim();
    let hi = if hi_trim.is_empty() {
        None
    } else {
        Some(NaiveDate::parse_from_str(hi_trim, "%Y-%m-%d").ok()?)
    };
    Some((lo, hi))
}

/// 적재 전에 스키마 계약(길이·구간·음수)을 먼저 검사한다.
/// DB CHECK 에 닿기 전에 어떤 판본·조문이 계약을 어겼는지 보고한다 (#695).
pub fn validate_version_records(records: &[VersionRecord]) -> Result<()> {
    // 같은 mst 가 서로 다른 법령을 가리키면 적재 SQL 의 판본 upsert 가 law_id 를
    // 갱신하지 않아 조문 복합 외래 키에서 전체 적재가 실패한다. 충돌 쌍을 먼저 보고한다 (#745).
    let mut mst_owner: HashMap<&str, &str> = HashMap::new();
    for r in records {
        match mst_owner.get(r.mst.as_str()) {
            Some(owner) if *owner != r.law_id => {
                bail!("mst 충돌: {} 가 law_id {} 와 {} 양쪽에 쓰임", r.mst, owner, r.law_id)
            }
            Some(_) => bail!("mst 중복: {} (law_id {}) 판본이 둘 이상임", r.mst, r.law_id),
            None => {
                mst_owner.insert(r.mst.as_str(), r.law_id.as_str());
            }
        }
        if r.law_id.split_once(':').is_none_or(|(_, id)| id.trim().is_empty()) {
            bail!("law_id 의 법령 id 가 비어 있음: {:?}", r.law_id);
        }
        if r.articles.is_empty() {
            bail!("판본 {} (law_id {}) 에 조문이 0건임", r.mst, r.law_id);
        }
    }
    for r in records {
        check_keyword_len("law_version.mst", &r.mst)?;
        check_keyword_len("law_version.law_id", &r.law_id)?;
        check_keyword_len("law_version.kind", &r.kind)?;
        check_keyword_len("law.level", &r.level)?;
        if r.name.trim().is_empty() || r.name.chars().any(char::is_control) {
            bail!(
                "law_version.name 이 비어 있거나 제어문자를 포함함 (판본 {}): {:?}",
                r.mst,
                abbreviate(&r.name)
            );
        }
        if r.promul_no.chars().any(char::is_control) {
            bail!(
                "law_version.promul_no 에 제어문자가 포함됨 (판본 {}): {:?}",
                r.mst,
                abbreviate(&r.promul_no)
            );
        }
        if r.raw_hash.len() != 64
            || !r
                .raw_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            bail!(
                "raw_doc.hash 가 64자 소문자 16진 SHA-256 형식이 아님 (판본 {}): {:?}",
                r.mst,
                abbreviate(&r.raw_hash)
            );
        }
        if r.mst.contains("$$") || r.mst.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!(
                "law_version.mst 에 허용되지 않는 제어·공백·달러 인용 구분자가 포함됨: {:?}",
                abbreviate(&r.mst)
            );
        }
        if r.law_id.contains("$$") || r.law_id.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!(
                "law_version.law_id 에 허용되지 않는 제어·공백·달러 인용 구분자가 포함됨: {:?}",
                abbreviate(&r.law_id)
            );
        }
        let Some((lo, hi)) = parse_generated_valid_range(&r.valid) else {
            bail!("판본 {} 의 유효 구간 형식이 잘못됨: {:?}", r.mst, r.valid);
        };
        if lo != r.effective {
            bail!(
                "판본 {} 의 유효 구간 하한({})이 시행일({})과 다름",
                r.mst,
                lo.format("%Y-%m-%d"),
                r.effective.format("%Y-%m-%d")
            );
        }
        if hi.is_some_and(|h| h <= lo) {
            bail!("판본 {} 의 유효 구간이 비어 있음: {:?}", r.mst, r.valid);
        }
        let mut art_pks: HashSet<(&str, i64, i64, i64)> = HashSet::new();
        for a in &r.articles {
            if a.mst != r.mst || a.law_id != r.law_id {
                bail!(
                    "조문 {}/{}/{} 의 소속({}, {})이 판본({}, {})과 일치하지 않음",
                    a.part,
                    a.jo,
                    a.jo_br,
                    a.mst,
                    a.law_id,
                    r.mst,
                    r.law_id
                );
            }
            if !art_pks.insert((a.part.as_str(), a.jo, a.jo_br, a.ord)) {
                bail!(
                    "판본 {} 안에 조문 기본키 중복이 있음: ({}, {}, {}, {})",
                    r.mst,
                    a.part,
                    a.jo,
                    a.jo_br,
                    a.ord
                );
            }
            check_keyword_len("article.part", &a.part)?;
            // DB 열은 int(i32)다. 범위를 넘으면 적재 SQL 까지 가서 전체 트랜잭션이 실패한다 (#745).
            if !(0..=i32::MAX as i64).contains(&a.jo)
                || !(0..=i32::MAX as i64).contains(&a.jo_br)
                || !(0..=i32::MAX as i64).contains(&a.ord)
            {
                bail!(
                    "조문 {}/{}/{} (판본 {}) 의 jo·jo_br·ord 가 DB int 범위를 벗어남",
                    a.part, a.jo, a.jo_br, a.mst
                );
            }
            let Some((alo, ahi)) = parse_generated_valid_range(&a.valid) else {
                bail!("조문 {}/{} (판본 {}) 의 유효 구간 형식이 잘못됨: {:?}", a.part, a.jo, a.mst, a.valid);
            };
            if alo < r.effective {
                bail!(
                    "조문 {}/{} (판본 {}) 의 유효 구간 하한({})이 판 시행일({})보다 이름",
                    a.part,
                    a.jo,
                    a.mst,
                    alo.format("%Y-%m-%d"),
                    r.effective.format("%Y-%m-%d")
                );
            }
            if ahi.is_some_and(|h| h <= alo) {
                bail!("조문 {}/{} (판본 {}) 의 유효 구간이 비어 있음: {:?}", a.part, a.jo, a.mst, a.valid);
            }
        }
    }
    Ok(())
}

/// XML 주석을 제거한 사본을 만든다. CDATA·태그 속성 따옴표 안의 `<!--`는 주석이 아니며,
/// 닫히지 않은 `<!--`·`<![CDATA[`·`<?` 는 침묵 절단하지 않고 오류로 거부한다 (#637, #11).
fn strip_xml_comments(xml: &str) -> Result<String> {
    let mut out = String::with_capacity(xml.len());
    let mut i = 0usize;
    let mut in_tag = false;
    let mut quote: Option<char> = None;
    while i < xml.len() {
        let rest = &xml[i..];
        if let Some(q) = quote {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            if ch == q {
                quote = None;
            }
            i += ch.len_utf8();
        } else if in_tag {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            if ch == '"' || ch == '\'' {
                quote = Some(ch);
            } else if ch == '>' {
                in_tag = false;
            }
            i += ch.len_utf8();
        } else if rest.starts_with("<![CDATA[") {
            if let Some(p) = rest[9..].find("]]>") {
                let end = i + 9 + p + 3;
                out.push_str(&xml[i..end]);
                i = end;
            } else {
                bail!("닫히지 않은 CDATA 구간");
            }
        } else if rest.starts_with("<!--") {
            if let Some(p) = rest[4..].find("-->") {
                i += 4 + p + 3;
            } else {
                bail!("닫히지 않은 XML 주석");
            }
        } else if rest.starts_with("<?") {
            if let Some(p) = rest[2..].find("?>") {
                let end = i + 2 + p + 2;
                out.push_str(&xml[i..end]);
                i = end;
            } else {
                bail!("닫히지 않은 XML 처리 지시문");
            }
        } else {
            let ch = rest.chars().next().unwrap();
            if ch == '<' && !rest.starts_with("<!") {
                in_tag = true;
            }
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// 태그 블록 하나의 전체 구간과 내부 구간.
struct TagBlock<'a> {
    start: usize,
    end: usize,
    content: &'a str,
}

fn is_valid_xml_ncname(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '.')
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// `<` 바로 뒤 문자열에서 `local_tag` 또는 `<prefix>:<local_tag>` 여는 태그의 정규화 이름(qname)을 찾는다.
fn match_open_qname<'a>(after_lt: &'a str, local_tag: &str) -> Option<&'a str> {
    if after_lt.starts_with(['/', '!', '?']) {
        return None;
    }
    let end = after_lt
        .find(|c: char| matches!(c, '>' | '/' | ' ' | '\t' | '\n' | '\r' | '<' | '"' | '\''))
        .unwrap_or(after_lt.len());
    let qname = &after_lt[..end];
    if qname.is_empty() {
        return None;
    }
    let matches_tag = if qname == local_tag {
        true
    } else if let Some((prefix, local)) = qname.split_once(':') {
        is_valid_xml_ncname(prefix) && local == local_tag
    } else {
        false
    };
    if !matches_tag {
        return None;
    }
    match after_lt[end..].chars().next() {
        None | Some('>' | '/' | ' ' | '\t' | '\n' | '\r') => Some(qname),
        _ => None,
    }
}

/// `</qname` 뒤에 선택적 XML 공백과 `>` 가 오는 닫힘 태그의 바이트 길이를 돌려준다 (#45).
fn match_close_qname(rest: &str, open_qname: &str) -> Result<Option<usize>> {
    let Some(after_name) = rest.strip_prefix("</").and_then(|r| r.strip_prefix(open_qname)) else {
        return Ok(None);
    };
    match after_name.chars().next() {
        Some('>') => Ok(Some(2 + open_qname.len() + 1)),
        Some(' ' | '\t' | '\n' | '\r') => {
            let ws_trimmed = after_name.trim_start_matches([' ', '\t', '\n', '\r']);
            if ws_trimmed.starts_with('>') {
                let ws_len = after_name.len() - ws_trimmed.len();
                Ok(Some(2 + open_qname.len() + ws_len + 1))
            } else {
                bail!("닫히지 않았거나 잘못된 </{open_qname}> 닫힘 태그");
            }
        }
        None => bail!("닫히지 않은 </{open_qname}> 닫힘 태그"),
        Some(_) => Ok(None),
    }
}

/// `<tag ...>...</tag>`(네임스페이스 접두어 `<ns:tag>` 및 닫힘 태그 공백 `</tag >` 포함) 블록을 모두 찾는다.
/// 속성값 안의 `>`·따옴표, CDATA 속 닫힘 태그 문자열, 같은 태그 중첩을 구분하고,
/// 미닫힘 블록은 침묵 소실 대신 오류로 돌린다 (#745, #45).
fn xml_tag_block_spans<'a>(xml: &'a str, tag: &str) -> Result<Vec<TagBlock<'a>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(rel) = xml[pos..].find('<') else { break };
        let lt = pos + rel;
        let rest = &xml[lt..];
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            let Some(e) = cdata.find("]]>") else {
                bail!("닫히지 않은 CDATA 구간");
            };
            pos = lt + 9 + e + 3;
            continue;
        }
        let Some(open_qname) = rest
            .strip_prefix('<')
            .and_then(|after_lt| match_open_qname(after_lt, tag))
        else {
            pos = lt + 1;
            continue;
        };
        let name_end = lt + 1 + open_qname.len();
        // 속성 따옴표를 존중하며 여는 태그의 `>` 를 찾는다.
        let mut i = name_end;
        let mut quote: Option<char> = None;
        let open_end = loop {
            if i >= xml.len() {
                bail!("닫히지 않은 <{open_qname}> 여는 태그");
            }
            let ch = xml[i..].chars().next().unwrap();
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => {}
                None if ch == '"' || ch == '\'' => quote = Some(ch),
                None if ch == '>' => break i,
                None => {}
            }
            i += ch.len_utf8();
        };
        let content_start = open_end + 1;
        if xml[name_end..open_end].trim_end().ends_with('/') {
            out.push(TagBlock { start: lt, end: content_start, content: "" });
            pos = content_start;
            continue;
        }
        // 같은 qname 중첩 깊이를 세며 짝 닫힘을 찾는다. CDATA 안은 세지 않는다.
        let mut depth = 1usize;
        let mut scan = content_start;
        let (content_end, close_len) = loop {
            if scan >= xml.len() {
                bail!("닫히지 않은 <{open_qname}> 블록");
            }
            let Some(rel) = xml[scan..].find('<') else {
                bail!("닫히지 않은 <{open_qname}> 블록");
            };
            let lt2 = scan + rel;
            let rest2 = &xml[lt2..];
            if let Some(cdata) = rest2.strip_prefix("<![CDATA[") {
                let Some(e) = cdata.find("]]>") else {
                    bail!("닫히지 않은 CDATA 구간");
                };
                scan = lt2 + 9 + e + 3;
                continue;
            }
            if let Some(clen) = match_close_qname(rest2, open_qname)? {
                depth -= 1;
                if depth == 0 {
                    break (lt2, clen);
                }
                scan = lt2 + clen;
                continue;
            }
            // 같은 qname 의 중첩 여는 태그(자가 종료 제외)면 깊이를 올린다.
            if let Some(r) = rest2.strip_prefix('<').and_then(|r| r.strip_prefix(open_qname)) {
                if matches!(r.chars().next(), None | Some('>' | ' ' | '\t' | '\n' | '\r' | '/')) {
                    let mut j = lt2 + 1 + open_qname.len();
                    let mut q: Option<char> = None;
                    let mut gt = None;
                    while j < xml.len() {
                        let ch = xml[j..].chars().next().unwrap();
                        match q {
                            Some(qq) if ch == qq => q = None,
                            Some(_) => {}
                            None if ch == '"' || ch == '\'' => q = Some(ch),
                            None if ch == '>' => {
                                gt = Some(j);
                                break;
                            }
                            None => {}
                        }
                        j += ch.len_utf8();
                    }
                    let Some(gt) = gt else { bail!("닫히지 않은 <{open_qname}> 여는 태그") };
                    if !xml[lt2 + 1 + open_qname.len()..gt].trim_end().ends_with('/') {
                        depth += 1;
                    }
                    scan = gt + 1;
                    continue;
                }
            }
            scan = lt2 + 1;
        };
        out.push(TagBlock {
            start: lt,
            end: content_end + close_len,
            content: &xml[content_start..content_end],
        });
        pos = content_end + close_len;
    }
    Ok(out)
}

fn xml_tag_blocks<'a>(xml: &'a str, tag: &str) -> Result<Vec<&'a str>> {
    Ok(xml_tag_block_spans(xml, tag)?.into_iter().map(|b| b.content).collect())
}

/// 엔티티를 한 번만 해석한다. 숫자 엔티티(`&#55;`·`&#x37;`)도 포함한다 (#745).
fn decode_xml_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let Some(semi) = tail.find(';').filter(|&i| i <= 64) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..semi];
        let decoded: Option<String> = match ent {
            "lt" => Some("<".into()),
            "gt" => Some(">".into()),
            "quot" => Some("\"".into()),
            "apos" => Some("'".into()),
            "amp" => Some("&".into()),
            "nbsp" => Some("\u{00a0}".into()),
            _ => ent
                .strip_prefix("#x")
                .or_else(|| ent.strip_prefix("#X"))
                .and_then(|h| {
                    if h.is_empty() || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    let trimmed = h.trim_start_matches('0');
                    let cp = if trimmed.is_empty() {
                        0
                    } else {
                        u32::from_str_radix(trimmed, 16).ok()?
                    };
                    char::from_u32(cp)
                })
                .or_else(|| {
                    ent.strip_prefix('#').and_then(|d| {
                        if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
                            return None;
                        }
                        let trimmed = d.trim_start_matches('0');
                        let cp = if trimmed.is_empty() {
                            0
                        } else {
                            trimmed.parse::<u32>().ok()?
                        };
                        char::from_u32(cp)
                    })
                })
                .filter(|&c| c != '\0')
                .map(|c| c.to_string()),
        };
        match decoded {
            Some(s) => {
                out.push_str(&s);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn is_block_break_tag(local: &str) -> bool {
    matches!(
        local,
        "p" | "div"
            | "tr"
            | "li"
            | "ul"
            | "ol"
            | "table"
            | "thead"
            | "tbody"
            | "tfoot"
            | "blockquote"
            | "pre"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "dl"
            | "dt"
            | "dd"
            | "hr"
            | "항"
            | "호"
            | "목"
            | "조문단위"
            | "조문내용"
            | "항내용"
            | "호내용"
            | "목내용"
    )
}

/// XML 조각의 텍스트만 뽑는다. CDATA 는 문자 그대로, `<br>` 및 문단·블록 경계(`<p>`·`<div>` 등)는
/// 줄바꿈으로 분리하고 인라인 태그(`<b>`·`<span>` 등)는 걷어낸다. 미닫힘 `<`·CDATA 는 침묵 절단하지 않는다 (#745, #45).
fn xml_text_content(raw: &str) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let rest = &raw[pos..];
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            match cdata.find("]]>") {
                Some(e) => {
                    out.push_str(&cdata[..e]);
                    pos += 9 + e + 3;
                }
                None => bail!("닫히지 않은 CDATA 구간"),
            }
        } else if rest.starts_with("<!--") {
            let Some(e) = rest[4..].find("-->") else {
                bail!("닫히지 않은 XML 주석");
            };
            pos += 4 + e + 3;
        } else if rest.starts_with("<?") {
            let Some(e) = rest[2..].find("?>") else {
                bail!("닫히지 않은 XML 처리 지시문");
            };
            pos += 2 + e + 2;
        } else if rest.starts_with('<') {
            // 태그 끝(속성 따옴표 존중)까지 건너뛴다.
            let mut i = 1usize;
            let mut quote: Option<char> = None;
            let mut gt = None;
            while i < rest.len() {
                let ch = rest[i..].chars().next().unwrap();
                match quote {
                    Some(q) if ch == q => quote = None,
                    Some(_) => {}
                    None if ch == '"' || ch == '\'' => quote = Some(ch),
                    None if ch == '>' => {
                        gt = Some(i);
                        break;
                    }
                    None => {}
                }
                i += ch.len_utf8();
            }
            let Some(gt) = gt else {
                bail!("닫히지 않은 XML 태그");
            };
            let tag_body = rest[1..gt].trim().trim_start_matches('/').trim();
            let raw_name = tag_body
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            let local = raw_name
                .rsplit_once(':')
                .map_or(raw_name, |(_, l)| l)
                .to_ascii_lowercase();
            if local == "br" {
                out.push('\n');
            } else if is_block_break_tag(&local) && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            pos += gt + 1;
        } else {
            let next = rest.find('<').unwrap_or(rest.len());
            out.push_str(&decode_xml_entities(&rest[..next]));
            pos += next;
        }
    }
    Ok(out.trim().to_string())
}

fn strip_cdata_and_entities(raw: &str) -> Result<String> {
    xml_text_content(raw)
}

/// 태그들의 첫 비어 있지 않은 값. 속성 있는 태그도 찾고, 빈 첫 태그가 뒤의
/// 채워진 같은 태그를 가리지 않으며, CDATA 속 가짜 태그는 보지 않는다 (#745).
fn xml_first_tag(xml: &str, tags: &[&str]) -> Result<String> {
    for t in tags {
        for block in xml_tag_blocks(xml, t)? {
            let val = xml_text_content(block)?;
            if !val.is_empty() {
                return Ok(val);
            }
        }
    }
    Ok(String::new())
}

/// 부칙 본문 행이 인용·개정 지시문이 아닌 실제 부칙 조문 표제인지 판별한다 (#602).
fn starts_with_addendum_citation_token(rest_trim: &str) -> bool {
    static CITE_HEAD_RX: OnceLock<Regex> = OnceLock::new();
    let rx = CITE_HEAD_RX.get_or_init(|| {
        Regex::new(
            r"^(?:,|·|ㆍ|~|제\s*\d+\s*(?:항|호|목|조)|의\s*\d+|각\s*(?:호|항|목)|단서|본문|전단|후단|제목|표제|(?:중|및|또는|부터|까지|다음에|앞에|뒤에)(?:\s|$))",
        )
        .unwrap()
    });
    rx.is_match(rest_trim)
}

fn parse_addendum_article_header(
    trimmed: &str,
    chunks: &[(i64, i64, String, Vec<String>)],
) -> Result<Option<(i64, i64, String)>> {
    static ADD_HEAD_RX: OnceLock<Regex> = OnceLock::new();
    let rx = ADD_HEAD_RX.get_or_init(|| {
        Regex::new(r"^제\s*(\d+)\s*조(?:의\s*(\d+))?(.*)$").unwrap()
    });
    let Some(c) = rx.captures(trimmed) else { return Ok(None) };
    // 가지번호가 i64 범위를 넘으면 0으로 접어 본조와 합치지 않고 오류로 돌린다 (#745).
    let jo: i64 = c[1]
        .parse()
        .map_err(|_| anyhow::anyhow!("부칙 조 번호가 i64 범위를 벗어남: {}", &c[1]))?;
    // 조 번호 0은 표제·원문자·인용 토큰·줄 끝 어느 형태로도 유효한 조 번호가 아니다.
    // 형태를 가리지 않고 헤더 아님(Ok(None))으로 흘리면 이전 조문 본문에 흡수되거나
    // jo=0 조문 행이 적재되므로 fail-closed 로 거부한다 (#45).
    if jo <= 0 {
        bail!("부칙 조 번호 0은 유효하지 않음: {trimmed}");
    }
    let jo_br: i64 = match c.get(2) {
        Some(m) => {
            let br: i64 = m
                .as_str()
                .parse()
                .map_err(|_| anyhow::anyhow!("부칙 가지번호가 i64 범위를 벗어남: {}", m.as_str()))?;
            if br <= 0 {
                bail!("부칙 가지번호 0은 본조와 충돌하므로 유효하지 않음: 제{jo}조의{}", m.as_str());
            }
            br
        }
        None => 0,
    };
    // code = jo*1000+jo_br 인코딩에서 가지번호 1000 이상은 다음 조와 충돌한다 (#745).
    if jo_br >= 1000 || jo > (i32::MAX as i64) / 1000 {
        bail!("부칙 조 번호가 인코딩 범위를 벗어남: 제{jo}조의{jo_br}");
    }
    let after_jo = &c[3];
    let after_jo_ltrim = after_jo.trim_start();

    let prev_ctx = chunks.last();
    let in_other_law_amend = prev_ctx.is_some_and(|(_, _, t, lines)| {
        t.contains("다른 법")
            || t.contains("타법")
            || lines.iter().any(|l| {
                l.contains("일부를 다음과 같이 개정한다") || l.contains("전부를 다음과 같이 개정한다")
            })
    });
    let prev_line_opens_quote = prev_ctx
        .and_then(|(_, _, _, lines)| lines.last())
        .is_some_and(|l| {
            let lt = l.trim_end();
            !lt.contains("일부를 다음과 같이 개정한다")
                && !lt.contains("전부를 다음과 같이 개정한다")
                && (lt.ends_with("다음과 같이 신설한다.")
                    || lt.ends_with("다음과 같이 한다.")
                    || lt.ends_with("다음과 같이 개정한다."))
        });

    if after_jo_ltrim.starts_with('(') {
        // 제목 안 중첩 괄호(`제1조(제목(부제))`)는 짝 맞는 닫힘까지가 표제다 (#745).
        let mut depth = 0usize;
        let mut close_idx = None;
        for (idx, ch) in after_jo_ltrim.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close_idx) = close_idx else { return Ok(None) };
        let title = after_jo_ltrim[1..close_idx].trim().to_string();
        let after_paren = &after_jo_ltrim[close_idx + 1..];
        if let Some(ch) = after_paren.chars().next() {
            if !ch.is_whitespace() && !('①'..='⑳').contains(&ch) && ch != '<' {
                return Ok(None);
            }
        }
        let rest_trim = after_paren.trim_start();
        if !rest_trim.is_empty() && starts_with_addendum_citation_token(rest_trim) {
            return Ok(None);
        }
        if prev_line_opens_quote {
            return Ok(None);
        }
        if let Some((prev_jo, prev_jo_br, _, _)) = prev_ctx {
            let is_seq = (jo == *prev_jo + 1 && jo_br == 0)
                || (jo == *prev_jo && jo_br > *prev_jo_br)
                || (jo > *prev_jo && jo <= *prev_jo + 2);
            if in_other_law_amend && !is_seq {
                return Ok(None);
            }
        }
        return Ok(Some((jo, jo_br, title)));
    }

    if let Some(ch) = after_jo.chars().next() {
        if !ch.is_whitespace() && !('①'..='⑳').contains(&ch) {
            return Ok(None);
        }
    }
    let rest_trim = after_jo_ltrim;
    if rest_trim.is_empty() && prev_ctx.is_some() {
        return Ok(None);
    }
    if !rest_trim.is_empty() && starts_with_addendum_citation_token(rest_trim) {
        return Ok(None);
    }
    if prev_line_opens_quote {
        return Ok(None);
    }
    if let Some((prev_jo, prev_jo_br, _, prev_lines)) = prev_ctx {
        let has_titled = chunks.iter().any(|(_, _, t, _)| !t.is_empty());
        let is_del = rest_trim.starts_with("삭제");
        let is_amend_directive = rest_trim.ends_with("개정한다.")
            || rest_trim.ends_with("신설한다.")
            || rest_trim.ends_with("삭제한다.")
            || (rest_trim.contains("다음과 같이") && rest_trim.ends_with("한다."));
        if is_amend_directive {
            return Ok(None);
        }
        if in_other_law_amend {
            let jo_token = if jo_br > 0 {
                format!("제{jo}조의{jo_br}")
            } else {
                format!("제{jo}조")
            };
            let quoted_by_directive = prev_lines.iter().any(|l| {
                let lt = l.trim_end();
                (lt.ends_with("다음과 같이 신설한다.")
                    || lt.ends_with("다음과 같이 한다.")
                    || lt.ends_with("다음과 같이 개정한다."))
                    && lt.contains(&jo_token)
            });
            if quoted_by_directive || (has_titled && !is_del && !(jo == *prev_jo + 1 && jo_br == 0)) {
                return Ok(None);
            }
        }
        let is_seq = if has_titled && !is_del {
            (jo == *prev_jo + 1 && jo_br == 0)
                || (jo == *prev_jo && jo_br == *prev_jo_br + 1)
        } else {
            (jo == *prev_jo + 1 && jo_br == 0)
                || (jo == *prev_jo && jo_br > *prev_jo_br)
                || (jo > *prev_jo && jo <= *prev_jo + 2)
        };
        if !is_seq {
            return Ok(None);
        }
    }
    Ok(Some((jo, jo_br, String::new())))
}

/// ASCII 숫자만으로 이루어진 문자열이면 앞자리 `0` 을 걷어낸 정준 십진 문자열을 돌려준다 (`u64` 상한 무관, #45).
fn canonical_ascii_digits(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let stripped = t.trim_start_matches('0');
    Some(if stripped.is_empty() {
        "0".to_string()
    } else {
        stripped.to_string()
    })
}

fn is_deleted_addendum_header_line(line: &str) -> bool {
    static DEL_HEAD_RX: OnceLock<Regex> = OnceLock::new();
    let rx = DEL_HEAD_RX.get_or_init(|| {
        Regex::new(r"^제\s*\d+\s*조(?:의\s*\d+)?\s*(?:\(\s*삭제\s*\)|삭제(?:\s|<|$))").unwrap()
    });
    rx.is_match(line.trim())
}

const ADDENDUM_META_TAGS: &[&str] = &[
    "부칙공포일자",
    "부칙공포일",
    "부칙발령일자",
    "부칙공포번호",
    "부칙발령번호",
    "부칙시행일자",
    "부칙시행일",
    "부칙발효일자",
    "부칙일련번호",
    "부칙키",
    "부칙구분",
    "부칙종류",
    "부칙제목",
    "부칙소관부처",
    "공포일자",
    "발령일자",
    "공포번호",
    "발령번호",
    "시행일자",
    "발효일자",
];

/// `<부칙>` 섹션에서 부칙 조문을 추출해 `ArticleRow` 목록을 반환한다 (#536, #602, #45).
fn extract_addenda_articles(
    raw_str: &str,
    mst: &str,
    law_id: &str,
    effective: NaiveDate,
    seen_counts: &mut HashMap<(String, i64, i64), i64>,
    dup_count: &mut usize,
) -> Result<Vec<ArticleRow>> {
    let mut out = Vec::new();
    let mut unit_blocks: Vec<&str> = Vec::new();
    for sec in xml_tag_blocks(raw_str, "부칙")? {
        let units = xml_tag_blocks(sec, "부칙단위")?;
        if units.is_empty() {
            unit_blocks.push(sec);
        } else {
            unit_blocks.extend(units);
        }
    }

    for unit in unit_blocks {
        let p_date = xml_first_tag(unit, &["부칙공포일자", "부칙공포일", "부칙발령일자"])?;
        let p_no = xml_first_tag(unit, &["부칙공포번호", "부칙발령번호"])?;
        // part 는 표기 차이에 갈리거나 `/` 때문에 합쳐지지 않게 정규화하고,
        // 날짜만 있는 단위(`부칙:20250101`)와 번호만 있는 단위(`부칙:/20250101`)가
        // 충돌하지 않게 분리하며, `u64` 를 넘는 공포번호도 앞자리 0 을 일관되게 걷어낸다 (#745, #45).
        let esc = |v: &str| v.replace('%', "%25").replace('/', "%2F");
        let date_part = parse_date(&p_date)
            .map(|d| d.format("%Y%m%d").to_string())
            .unwrap_or_else(|| esc(p_date.trim()));
        let no_part = canonical_ascii_digits(&p_no).unwrap_or_else(|| esc(p_no.trim()));
        let part = match (p_date.is_empty(), p_no.is_empty()) {
            (false, false) => format!("부칙:{date_part}/{no_part}"),
            (false, true) => format!("부칙:{date_part}"),
            (true, false) => format!("부칙:/{no_part}"),
            (true, true) => "부칙".to_string(),
        };
        // 부칙내용이 없으면 단위 원문 마크업이 본문이 되지 않게 메타 태그를 모두 걷어낸
        // 텍스트만 쓰고, 부칙내용이 있어도 그 밖의 본문을 문서 순서대로 조립한다 (#745, #45).
        let mut spans: Vec<(usize, usize, Option<&str>)> = Vec::new();
        for t in ADDENDUM_META_TAGS {
            for b in xml_tag_block_spans(unit, t)? {
                spans.push((b.start, b.end, None));
            }
        }
        for b in xml_tag_block_spans(unit, "부칙내용")? {
            spans.push((b.start, b.end, Some(b.content)));
        }
        spans.sort_by_key(|(s, e, is_body)| (*s, is_body.is_none(), *e));
        let mut pieces: Vec<String> = Vec::new();
        let mut pos = 0usize;
        for (s, e, content) in spans {
            if s < pos {
                // 앞 구간(부칙내용 등) 안에 중첩된 태그는 이미 그 구간에 포함됐다.
                continue;
            }
            if s > pos {
                let outside_text = strip_cdata_and_entities(&unit[pos..s])?;
                if !outside_text.is_empty() {
                    pieces.push(outside_text);
                }
            }
            if let Some(content) = content {
                let text = strip_cdata_and_entities(content)?;
                if !text.is_empty() {
                    pieces.push(text);
                }
            }
            pos = e;
        }
        if pos < unit.len() {
            let outside_text = strip_cdata_and_entities(&unit[pos..])?;
            if !outside_text.is_empty() {
                pieces.push(outside_text);
            }
        }
        let full_text = pieces.join("\n");
        if full_text.is_empty() {
            continue;
        }

        // 부칙 본문을 `제N조(의M)` 단위로 분할; 조 표제가 없으면 jo=0 단일 행으로 적재
        let mut chunks: Vec<(i64, i64, String, Vec<String>)> = Vec::new();
        for line in full_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((jo, jo_br, title)) = parse_addendum_article_header(trimmed, &chunks)? {
                chunks.push((jo, jo_br, title, vec![trimmed.to_string()]));
            } else if let Some(last) = chunks.last_mut() {
                last.3.push(trimmed.to_string());
            } else {
                chunks.push((0, 0, String::new(), vec![trimmed.to_string()]));
            }
        }

        for (jo, jo_br, title, lines) in chunks {
            let text = lines.join("\n");
            if text.is_empty() {
                continue;
            }
            let key = (part.clone(), jo, jo_br);
            let ord_idx = *seen_counts.entry(key.clone()).or_insert(0);
            seen_counts.insert(key, ord_idx + 1);
            if ord_idx > 0 {
                *dup_count += 1;
            }
            let code = jo * 1000 + jo_br;
            // 삭제 표제 부칙 조문만 deleted 로 남기고, 살아 있는 경과조치 조문 본문이
            // `종전 제5조(삭제)` 를 인용한 경우는 deleted 로 오판하지 않는다 (#745, #45).
            let deleted = title.trim() == "삭제"
                || (title.trim().is_empty()
                    && text.lines().next().is_some_and(is_deleted_addendum_header_line));
            let body = json!({
                "code": code,
                "title": title,
                "text": text,
                "deleted": deleted,
                "paras": [],
            });
            out.push(ArticleRow {
                mst: mst.to_string(),
                law_id: law_id.to_string(),
                part: part.clone(),
                jo,
                jo_br,
                ord: ord_idx,
                effective: None,
                valid: format_daterange(effective, None),
                title,
                body,
                text,
            });
        }
    }
    Ok(out)
}

#[derive(Clone)]
pub struct ArticleRow {
    pub mst: String,
    pub law_id: String,
    pub part: String,
    pub jo: i64,
    pub jo_br: i64,
    pub ord: i64,
    pub effective: Option<NaiveDate>,
    pub valid: String,
    pub title: String,
    pub body: Value,
    pub text: String,
}

pub struct VersionRecord {
    pub mst: String,
    pub law_id: String,
    pub kind: String,
    pub level: String,
    pub name: String,
    pub promulgated: Option<NaiveDate>,
    pub promul_no: String,
    pub effective: NaiveDate,
    pub valid: String,
    pub raw_hash: String,
    pub fetched_on: NaiveDate,
    pub raw_xml: Vec<u8>,
    pub articles: Vec<ArticleRow>,
    pub dup_articles: usize,
}

fn nonneg_unit_no(what: &str, n: &klaw_xml::py::Int) -> Result<i64> {
    let v = int_to_i64(n)?;
    if v < 0 {
        bail!("{what} 번호가 음수임: {v}");
    }
    Ok(v)
}

fn build_article_body_json(art: &Art, code: i64) -> Result<Value> {
    let mut paras_json: Vec<Value> = Vec::new();
    for p in &art.paras {
        let p_no = nonneg_unit_no("항", &p.no)?;
        let mut items: Vec<Value> = Vec::new();
        for it in &p.items {
            let it_no = nonneg_unit_no("호", &it.no)?;
            let mut subs: Vec<Value> = Vec::new();
            for sub in &it.subs {
                let sub_no = nonneg_unit_no("목", &sub.no)?;
                let mut sub_json = json!({"no": sub_no, "text": sub.text});
                if sub.deleted {
                    sub_json["deleted"] = json!(true);
                }
                subs.push(sub_json);
            }
            let mut item_json = json!({"no": it_no, "text": it.text, "subs": subs});
            if it.deleted {
                item_json["deleted"] = json!(true);
            }
            items.push(item_json);
        }
        paras_json.push(json!({"no": p_no, "text": p.text, "deleted": p.deleted, "items": items}));
    }
    Ok(json!({
        "code": code,
        "title": art.title,
        "text": art.text,
        "deleted": art.deleted,
        "paras": paras_json,
    }))
}

/// 본칙·부칙·별표·개정문 구간을 걷어낸 상위 헤더 XML 조각과 `<기본정보>` 조각을 분리해,
/// 본칙 메타데이터가 없을 때 `<부칙>`·`<조문>` 안의 동명 태그가 공포일자·일련번호로 채택되지 않게 한다 (#45).
fn extract_header_xml_scopes(scan_str: &str) -> Result<(Option<String>, String)> {
    let mut info_pieces = Vec::new();
    for tag in ["기본정보", "법령기본정보", "행정규칙기본정보", "자치법규기본정보"] {
        for b in xml_tag_blocks(scan_str, tag)? {
            info_pieces.push(b);
        }
    }
    let info_xml = if info_pieces.is_empty() {
        None
    } else {
        Some(info_pieces.join("\n"))
    };

    let mut body_spans: Vec<(usize, usize)> = Vec::new();
    for tag in ["조문", "본문", "부칙", "별표", "별지", "개정문", "제개정이유"] {
        for b in xml_tag_block_spans(scan_str, tag)? {
            body_spans.push((b.start, b.end));
        }
    }
    body_spans.sort_by_key(|(s, e)| (*s, *e));
    let mut non_body = String::with_capacity(scan_str.len());
    let mut pos = 0usize;
    for (s, e) in body_spans {
        if e <= pos {
            continue;
        }
        if s > pos {
            non_body.push_str(&scan_str[pos..s]);
        }
        pos = e;
    }
    if pos < scan_str.len() {
        non_body.push_str(&scan_str[pos..]);
    }
    Ok((info_xml, non_body))
}

fn header_first_tag(info_xml: Option<&str>, non_body_xml: &str, tags: &[&str]) -> Result<String> {
    if let Some(info) = info_xml {
        let v = xml_first_tag(info, tags)?;
        if !v.is_empty() {
            return Ok(v);
        }
    }
    xml_first_tag(non_body_xml, tags)
}

pub fn extract_version_record(xml_path: &Path, kind: &str, fetched_on: NaiveDate) -> Result<VersionRecord> {
    let raw_xml = fs::read(xml_path)?;
    let raw_hash = hex::encode(Sha256::digest(&raw_xml));
    // 인코딩 선언을 보지 않은 lossy 변환은 UTF-8 이 아닌 원문에서 한글 태그를 깨뜨려
    // 부칙 추출만 조용히 비게 한다. UTF-8 이 아니면 명시 오류로 돌린다 (#745).
    let raw_str = match std::str::from_utf8(&raw_xml) {
        Ok(s) => s.strip_prefix('\u{feff}').unwrap_or(s).to_string(),
        Err(_) => {
            let head = String::from_utf8_lossy(&raw_xml[..raw_xml.len().min(512)]).into_owned();
            bail!(
                "원문이 UTF-8 이 아님(선언: {}): {}",
                head.lines().next().unwrap_or("").trim(),
                xml_path.display()
            );
        }
    };

    // 경로를 다시 열지 않고 이미 읽은 `raw_xml` 바이트에서 곧장 파싱해
    // 이중 읽기 TOCTOU 불일치와 비UTF-8 상위 디렉터리 손실 재오픈을 원천 차단한다 (#45).
    let parsed = parse_law_bytes(&xml_path.to_string_lossy(), &raw_xml, false, None, false)
        .map_err(|e| anyhow::anyhow!(e))?;
    // 원시 문자열을 훑는 아래 태그 추출이 주석 속 가짜 값을 채택하지 않도록 주석을 먼저 걷어낸다 (#637).
    // raw_xml 과 raw_hash 는 원문 그대로 보존한다.
    let scan_str = strip_xml_comments(&raw_str)?;
    let (info_xml, non_body_xml) = extract_header_xml_scopes(&scan_str)?;
    // UTF-8 이 아닌 파일 이름을 `unknown` 으로 접으면 서로 다른 파일이 같은
    // 대체 일련번호를 쓸 수 있다 (#745).
    let stem = xml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("파일 이름이 UTF-8 이 아님: {}", xml_path.display()))?
        .to_string();
    let db_kind = canonical_db_kind(kind)?;
    let serial = {
        let s = header_first_tag(
            info_xml.as_deref(),
            &non_body_xml,
            &["법령일련번호", "행정규칙일련번호", "자치법규일련번호"],
        )?;
        if s.is_empty() { stem.clone() } else { s }
    };
    // 비어 있지 않은데 날짜로 읽히지 않는 공포·시행 일자는 침묵으로 버리지 않는다 (#745).
    let strict_tag_date = |tags: &[&str]| -> Result<Option<NaiveDate>> {
        let v = header_first_tag(info_xml.as_deref(), &non_body_xml, tags)?;
        if v.is_empty() {
            Ok(None)
        } else {
            parse_date(&v).map(Some).ok_or_else(|| {
                anyhow::anyhow!("날짜 태그 값이 날짜 형식이 아님: {v:?} ({})", xml_path.display())
            })
        }
    };
    let promulgated = strict_tag_date(&["공포일자", "발령일자"])?;
    let promul_no = header_first_tag(info_xml.as_deref(), &non_body_xml, &["공포번호", "발령번호"])?;
    let stem_eff = stem
        .rsplit_once('_')
        .and_then(|(_, sfx)| (sfx.len() == 8 && sfx.chars().all(|c| c.is_ascii_digit())).then(|| parse_date(sfx)).flatten());
    let parsed_eff = if parsed.effective.trim().is_empty() {
        None
    } else {
        Some(parse_date(&parsed.effective).ok_or_else(|| {
            anyhow::anyhow!("시행일 값이 날짜 형식이 아님: {:?} ({})", parsed.effective, xml_path.display())
        })?)
    };
    let intrinsic_eff = parsed_eff
        .or(strict_tag_date(&["시행일자", "발효일자"])?)
        .or(stem_eff)
        .or(promulgated);
    let effective = intrinsic_eff.unwrap_or(fetched_on);
    // 빈 id 를 `law:` 로 적재하면 id 없는 서로 다른 법령이 한 법령으로 합쳐진다 (#745).
    let parsed_id = parsed.id.trim();
    if parsed_id.is_empty() {
        bail!("법령 id 가 비어 있음: {}", xml_path.display());
    }
    let law_id = format!("{db_kind}:{parsed_id}");
    let mst = if matches!(kind.trim(), "eflaw_history" | "eflaw_current" | "eflaw_upcoming") {
        let sfx = match intrinsic_eff {
            Some(d) => d.format("%Y%m%d").to_string(),
            None => raw_hash[..8].to_string(),
        };
        format!("{db_kind}:{serial}_{sfx}")
    } else {
        format!("{db_kind}:{serial}")
    };
    let level = normalize_level(db_kind, &parsed.kind)?;
    let name = if parsed.name.trim().is_empty() {
        stem
    } else {
        parsed.name.clone()
    };

    let mut seen_counts: HashMap<(String, i64, i64), i64> = HashMap::new();
    let mut articles = Vec::new();
    let mut dup_count = 0usize;

    for art in &parsed.articles {
        let code = int_to_i64(&art.code)?;
        if code < 0 {
            bail!("조문 코드가 음수임: {code} ({})", xml_path.display());
        }
        let (jo, jo_br) = (code / 1000, code % 1000);
        let part = "본칙".to_string();
        let key = (part.clone(), jo, jo_br);
        let ord_idx = *seen_counts.entry(key.clone()).or_insert(0);
        seen_counts.insert(key, ord_idx + 1);
        if ord_idx > 0 {
            dup_count += 1;
        }
        let art_eff = match art.effective.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(v) => Some(parse_date(v).ok_or_else(|| {
                anyhow::anyhow!("조문시행일자 값이 날짜 형식이 아님: {v:?} ({})", xml_path.display())
            })?),
        };
        let a_start = match art_eff {
            Some(ae) if ae >= effective => ae,
            _ => effective,
        };
        let body = build_article_body_json(art, code)?;
        articles.push(ArticleRow {
            mst: mst.clone(),
            law_id: law_id.clone(),
            part,
            jo,
            jo_br,
            ord: ord_idx,
            effective: art_eff,
            valid: format_daterange(a_start, None),
            title: art.title.clone(),
            body,
            text: article_plain_text(art),
        });
    }

    // <부칙> 조문 추출 및 적재 (#536)
    articles.extend(extract_addenda_articles(
        &scan_str,
        &mst,
        &law_id,
        effective,
        &mut seen_counts,
        &mut dup_count,
    )?);
    if articles.is_empty() {
        bail!("조문이 0건인 판본은 적재하지 않음: {} ({})", mst, xml_path.display());
    }

    Ok(VersionRecord {
        mst,
        law_id,
        kind: db_kind.to_string(),
        level,
        name,
        promulgated,
        promul_no,
        effective,
        valid: format_daterange(effective, None),
        raw_hash,
        fetched_on,
        raw_xml,
        articles,
        dup_articles: dup_count,
    })
}

/// 공포번호 비교 키. 숫자는 임의 자릿수 수치로(`001` == `1`, `u64` 초과 포함), 숫자가 아닌 값은 숫자보다 뒤에 둔다 (#745, #45).
fn promul_no_key(no: &str) -> (bool, Option<(usize, String)>, String) {
    let t = no.trim();
    match canonical_ascii_digits(t) {
        Some(digits) => (false, Some((digits.len(), digits)), String::new()),
        None => (true, None, t.to_string()),
    }
}

fn promul_no_equal(a: &str, b: &str) -> bool {
    promul_no_key(a) == promul_no_key(b)
}

#[cfg(test)]
pub fn assign_valid_ranges(records: Vec<VersionRecord>) -> Result<Vec<VersionRecord>> {
    Ok(assign_valid_ranges_with_dropped(records)?.0)
}

/// 유효 구간을 배정하고, 모든 조문이 미래 시행이라 제외된 판본 `(law_id, mst)` 목록도 함께 돌려준다.
/// 제외된 판본이 이전 적재로 DB 에 이미 있으면 적재 SQL 이 함께 삭제해 유령 판본이 남지 않게 한다 (#45).
pub fn assign_valid_ranges_with_dropped(
    records: Vec<VersionRecord>,
) -> Result<(Vec<VersionRecord>, Vec<(String, String)>)> {
    let mut by_law: BTreeMap<String, Vec<VersionRecord>> = BTreeMap::new();
    for r in records {
        by_law.entry(r.law_id.clone()).or_default().push(r);
    }
    let mut resolved = Vec::new();
    let mut dropped_msts: Vec<(String, String)> = Vec::new();
    for (_law_id, mut vers) in by_law {
        vers.sort_by(|a, b| {
            a.effective
                .cmp(&b.effective)
                .then_with(|| a.promulgated.cmp(&b.promulgated))
                .then_with(|| promul_no_key(&a.promul_no).cmp(&promul_no_key(&b.promul_no)))
        });
        let mut deduped: Vec<VersionRecord> = Vec::new();
        for v in vers {
            if let Some(last) = deduped.last_mut() {
                if last.effective == v.effective {
                    // 같은 시행일에서 한쪽만 공포일자가 없으면 선후를 알 수 없으므로
                    // Option 기본 순서(None < Some)로 조용히 교체하지 않고 충돌로 거부한다 (#45).
                    if last.promulgated.is_none() != v.promulgated.is_none() {
                        bail!(
                            "판본 충돌: law_id={} 시행일={} 에 공포일자 누락 판본({})과 보유 판본({})의 선후를 판정할 수 없음",
                            v.law_id,
                            v.effective.format("%Y-%m-%d"),
                            if last.promulgated.is_none() { &last.mst } else { &v.mst },
                            if last.promulgated.is_some() { &last.mst } else { &v.mst }
                        );
                    }
                    // 같은 시행일이면 늦게 공포된 판본이 이긴다. 공포 정보까지 같으면
                    // mst 문자열 크기로 조용히 고르지 않고 판본 충돌로 보고한다 (#637).
                    let same_prom = last.promulgated == v.promulgated
                        && promul_no_equal(&last.promul_no, &v.promul_no);
                    if same_prom {
                        if last.mst != v.mst {
                            bail!(
                                "판본 충돌: law_id={} 시행일={} 에 같은 공포 정보({:?}, 공포번호 {:?})를 가진 mst {} 와 {} 가 겹침",
                                v.law_id,
                                v.effective.format("%Y-%m-%d"),
                                v.promulgated.map(|d| d.format("%Y-%m-%d").to_string()),
                                v.promul_no,
                                last.mst,
                                v.mst
                            );
                        }
                        if last.raw_hash != v.raw_hash {
                            bail!(
                                "판본 충돌: law_id={} 시행일={} mst {} 의 원문이 서로 다름",
                                v.law_id,
                                v.effective.format("%Y-%m-%d"),
                                v.mst
                            );
                        }
                        if last.kind != v.kind || last.level != v.level || last.name != v.name {
                            bail!(
                                "판본 충돌: law_id={} 시행일={} mst {} 의 메타데이터(종류·위계·이름)가 서로 다름",
                                v.law_id,
                                v.effective.format("%Y-%m-%d"),
                                v.mst
                            );
                        }
                        continue;
                    }
                    // 같은 시행일의 앞 판본을 버릴 때는 개수·경고 없이 버리지 않는다 (#745).
                    eprintln!(
                        "경고: 같은 시행일 {} 의 앞 판본 {} (공포번호 {:?})를 뒤 판본 {} (공포번호 {:?})로 교체함 (law_id={})",
                        v.effective.format("%Y-%m-%d"),
                        last.mst,
                        last.promul_no,
                        v.mst,
                        v.promul_no,
                        v.law_id
                    );
                    *last = v;
                    continue;
                }
            }
            deduped.push(v);
        }
        let mut mst_counts: HashMap<String, usize> = HashMap::new();
        for v in &deduped {
            *mst_counts.entry(v.mst.clone()).or_default() += 1;
        }
        let n = deduped.len();
        let next_effs: Vec<Option<NaiveDate>> = (0..n)
            .map(|i| if i + 1 < n { Some(deduped[i + 1].effective) } else { None })
            .collect();
        // 미래 조문의 보존 이동 대상 판본을 정하려면 각 판본이 원래 싣는 조문 키와
        // 접미사까지 붙인 최종 mst 를 먼저 확정해 둔다.
        let orig_keys: Vec<HashSet<(String, i64, i64)>> = deduped
            .iter()
            .map(|v| {
                v.articles
                    .iter()
                    .map(|a| (a.part.clone(), a.jo, a.jo_br))
                    .collect()
            })
            .collect();
        for v in &mut deduped {
            if mst_counts.get(&v.mst).copied().unwrap_or(0) > 1 {
                let eff_tag = v.effective.format("%Y%m%d").to_string();
                let suffix = format!("_{eff_tag}");
                if !v.mst.ends_with(&suffix) {
                    v.mst = format!("{}{suffix}", v.mst);
                }
            }
        }
        let effs: Vec<NaiveDate> = deduped.iter().map(|v| v.effective).collect();
        let group_start = resolved.len();
        let mut idx = 0usize;
        while idx < deduped.len() {
            let next_eff = next_effs[idx];
            deduped[idx].valid = format_daterange(deduped[idx].effective, next_eff);
            let had_articles = !deduped[idx].articles.is_empty();
            // 다음 판본 시행일 이후에 시작하는 조문을 이 판본 구간으로 되돌리지 않는다.
            // 아직 시행되지 않은 조문이 과거 구간에 유효한 것으로 적재되기 때문이다 (#745).
            // 시행일을 포함하는 뒤 판본이 같은 조문을 실으면 그쪽이 이기지만, 싣지 않으면
            // 조문이 그대로 사라지므로 그 판본으로 옮겨 보존한다.
            let mut kept = Vec::new();
            let mut moved: Vec<(usize, ArticleRow)> = Vec::new();
            for mut a in std::mem::take(&mut deduped[idx].articles) {
                a.mst = deduped[idx].mst.clone();
                let a_start = match a.effective {
                    Some(ae) if ae >= deduped[idx].effective => ae,
                    _ => deduped[idx].effective,
                };
                if let Some(ne) = next_eff {
                    if a_start >= ne {
                        // 시행일을 포함하는 마지막 판본(없으면 마지막 판본)이 대상이다.
                        let target = (idx + 1..n)
                            .rev()
                            .find(|&j| effs[j] <= a_start)
                            .unwrap_or(n - 1);
                        let already_carried = orig_keys[target]
                            .contains(&(a.part.clone(), a.jo, a.jo_br))
                            || moved.iter().any(|(t, m)| {
                                *t == target && m.part == a.part && m.jo == a.jo && m.jo_br == a.jo_br
                            })
                            || deduped[target].articles.iter().any(|m| {
                                m.part == a.part && m.jo == a.jo && m.jo_br == a.jo_br
                            });
                        if already_carried {
                            eprintln!(
                                "경고: 판본 {} 의 조문 {}/{} 시행일 {} 가 다음 판본 시행일 {} 이후라 이 판본에서 뺌 (뒤 판본이 같은 조문을 실음)",
                                deduped[idx].mst,
                                a.part,
                                a.jo,
                                a_start.format("%Y-%m-%d"),
                                ne.format("%Y-%m-%d")
                            );
                        } else {
                            eprintln!(
                                "경고: 판본 {} 의 조문 {}/{} 시행일 {} 를 뒤 판본 {} 가 싣지 않아 그 판본으로 옮겨 보존함",
                                deduped[idx].mst,
                                a.part,
                                a.jo,
                                a_start.format("%Y-%m-%d"),
                                deduped[target].mst
                            );
                            a.mst = deduped[target].mst.clone();
                            moved.push((target, a));
                        }
                        continue;
                    }
                }
                a.valid = format_daterange(a_start, next_eff);
                kept.push(a);
            }
            deduped[idx].articles = kept;
            for (target, a) in moved {
                deduped[target].articles.push(a);
            }
            // 미래 조문만 있던 판본은 비게 되는데, 조문 0건 검증으로 적재 전체를
            // 실패시키지 않고 경고와 함께 이 판본만 제외한다. 원래부터 비어 있던
            // 판본은 검증이 그대로 오류로 돌린다.
            if had_articles && deduped[idx].articles.is_empty() {
                eprintln!(
                    "경고: 판본 {} 의 조문이 모두 미래 시행이라 뒤 판본으로 넘어가 이 판본을 제외함",
                    deduped[idx].mst
                );
                dropped_msts.push((deduped[idx].law_id.clone(), deduped[idx].mst.clone()));
            } else {
                let (eff, fetched) = (deduped[idx].effective, deduped[idx].fetched_on);
                resolved.push(std::mem::replace(
                    &mut deduped[idx],
                    VersionRecord {
                        mst: String::new(),
                        law_id: String::new(),
                        kind: String::new(),
                        level: String::new(),
                        name: String::new(),
                        promulgated: None,
                        promul_no: String::new(),
                        effective: eff,
                        valid: String::new(),
                        raw_hash: String::new(),
                        fetched_on: fetched,
                        raw_xml: Vec::new(),
                        articles: Vec::new(),
                        dup_articles: 0,
                    },
                ));
            }
            idx += 1;
        }
        // 미래 조문만 있어 제외된 중간 판본이 구간 경계로 남으면 앞 판본이 그
        // 시행일에서 닫혀 다음 판본까지 공백이 생긴다. 남은 판본끼리 구간을
        // 다시 이어 제외된 판본의 시행일을 경계에서 지운다 (#745).
        let group = &mut resolved[group_start..];
        let retained_effs: Vec<NaiveDate> = group.iter().map(|v| v.effective).collect();
        for (i, v) in group.iter_mut().enumerate() {
            let next_retained = retained_effs.get(i + 1).copied();
            v.valid = format_daterange(v.effective, next_retained);
            for a in &mut v.articles {
                if let Some((a_lo, a_hi)) = parse_generated_valid_range(&a.valid) {
                    // 조문 상한은 원래 다음 판본 시행일이다. 그 판본이 제외돼
                    // 상한이 다음 남은 판본보다 이르면(또는 남은 판본이 없으면)
                    // 상한을 다음 남은 판본 시행일로 늘린다. 상한이 이미 다음
                    // 남은 판본과 같거나 그 뒤인 조문(미래 조문 등)은 건드리지 않는다.
                    let stale = match (a_hi, next_retained) {
                        (Some(hi), Some(nr)) => hi < nr,
                        (Some(_), None) => true,
                        (None, _) => false,
                    };
                    if stale {
                        a.valid = format_daterange(a_lo, next_retained);
                    }
                }
            }
        }
    }
    // 접미사를 붙인 뒤에도 mst 가 법령을 가로질러 겹치면 적재 전에 보고한다 (#745).
    let mut mst_owner: HashMap<&str, &str> = HashMap::new();
    for r in &resolved {
        match mst_owner.get(r.mst.as_str()) {
            Some(owner) if *owner != r.law_id => {
                bail!("mst 충돌: {} 가 law_id {} 와 {} 양쪽에 쓰임", r.mst, owner, r.law_id)
            }
            Some(_) => bail!("mst 중복: {} (law_id {}) 판본이 둘 이상임", r.mst, r.law_id),
            None => {
                mst_owner.insert(r.mst.as_str(), r.law_id.as_str());
            }
        }
    }
    let retained_msts: HashSet<(&str, &str)> = resolved
        .iter()
        .map(|r| (r.law_id.as_str(), r.mst.as_str()))
        .collect();
    dropped_msts.retain(|(lid, mst)| !retained_msts.contains(&(lid.as_str(), mst.as_str())));
    dropped_msts.sort();
    dropped_msts.dedup();
    Ok((resolved, dropped_msts))
}

fn is_xml_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
}

/// 종류 폴더(`종류/body`와 `종류` 바로 아래, 심볼릭 링크 하위 폴더 포함)에서 일반 XML 파일을 모두 모은다.
/// - 심볼릭 링크 하위 디렉터리도 순회하되 조상 경로 순환은 명시 오류로 거부한다.
/// - `.xml` 심볼릭 링크 별칭이 같은 정준 파일을 가리키면 한 번만 수집한다.
/// - FIFO·소켓·장치 파일이나 깨진 심볼릭 링크 `.xml` 은 읽기 정지·침묵 누락 대신 즉시 거부한다.
/// - 종류 경로가 존재하는데 디렉터리가 아니면 원본 루트의 stray XML 로 폴백하지 않고 거부한다 (#745, #45).
pub fn discover_xml_files(raw_dir: &Path, kind: &str) -> Result<Vec<PathBuf>> {
    fn push_verified_xml(
        path: PathBuf,
        md: &fs::Metadata,
        seen_files: &mut HashSet<PathBuf>,
        out: &mut Vec<PathBuf>,
    ) -> Result<()> {
        if !md.is_file() {
            bail!(
                "일반 파일이 아닌 XML 항목(FIFO·장치·소켓 등) 거부: {}",
                path.display()
            );
        }
        let canon = fs::canonicalize(&path)
            .map_err(|e| anyhow::anyhow!("XML 파일 경로를 정준화할 수 없음 {}: {e}", path.display()))?;
        if seen_files.insert(canon) {
            out.push(path);
        }
        Ok(())
    }

    fn collect(
        dir: &Path,
        ancestors: &mut HashSet<PathBuf>,
        seen_files: &mut HashSet<PathBuf>,
        out: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let canon_dir = fs::canonicalize(dir)
            .map_err(|e| anyhow::anyhow!("폴더 경로를 정준화할 수 없음 {}: {e}", dir.display()))?;
        if !ancestors.insert(canon_dir.clone()) {
            bail!("심볼릭 링크 디렉터리 순환 감지: {}", dir.display());
        }
        let res = (|| -> Result<()> {
            let rd = fs::read_dir(dir)
                .map_err(|e| anyhow::anyhow!("폴더를 읽을 수 없음 {}: {e}", dir.display()))?;
            let mut entries: Vec<PathBuf> = Vec::new();
            for entry in rd {
                let entry = entry
                    .map_err(|e| anyhow::anyhow!("폴더 항목을 읽을 수 없음 {}: {e}", dir.display()))?;
                entries.push(entry.path());
            }
            // 탐색 순서에 따라 심볼릭 링크 별칭 대표 경로가 흔들리지 않게 정렬 후 순회한다 (`INV-06`).
            entries.sort();
            for path in entries {
                let sym_md = fs::symlink_metadata(&path)
                    .map_err(|e| anyhow::anyhow!("파일 종류를 알 수 없음 {}: {e}", path.display()))?;
                let md = match fs::metadata(&path) {
                    Ok(m) => m,
                    Err(e) if sym_md.file_type().is_symlink() => {
                        bail!("깨진 심볼릭 링크 거부 {}: {e}", path.display());
                    }
                    Err(e) => {
                        bail!("항목 메타데이터를 읽을 수 없음 {}: {e}", path.display());
                    }
                };
                if md.is_dir() {
                    collect(&path, ancestors, seen_files, out)?;
                } else if is_xml_extension(&path) {
                    push_verified_xml(path, &md, seen_files, out)?;
                }
            }
            Ok(())
        })();
        ancestors.remove(&canon_dir);
        res
    }

    let kind_dir = raw_dir.join(kind);
    let mut xmls: Vec<PathBuf> = Vec::new();
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    match fs::symlink_metadata(&kind_dir) {
        Ok(sym_md) => {
            let md = match fs::metadata(&kind_dir) {
                Ok(m) => m,
                Err(e) if sym_md.file_type().is_symlink() => {
                    bail!("종류 경로가 깨진 심볼릭 링크임 {}: {e}", kind_dir.display());
                }
                Err(e) => {
                    bail!("종류 경로를 읽을 수 없음 {}: {e}", kind_dir.display());
                }
            };
            if !md.is_dir() {
                bail!("종류 경로가 디렉터리가 아님: {}", kind_dir.display());
            }
            let mut ancestors = HashSet::new();
            collect(&kind_dir, &mut ancestors, &mut seen_files, &mut xmls)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if raw_dir.is_dir() {
                // 종류 폴더 자체가 없을 때만 원본 루트 바로 아래를 본다(하위 종류 폴더를 섞지 않음).
                let rd = fs::read_dir(raw_dir)
                    .map_err(|e| anyhow::anyhow!("폴더를 읽을 수 없음 {}: {e}", raw_dir.display()))?;
                let mut entries: Vec<PathBuf> = Vec::new();
                for entry in rd {
                    entries.push(entry?.path());
                }
                entries.sort();
                for path in entries {
                    if !is_xml_extension(&path) {
                        continue;
                    }
                    let sym_md = fs::symlink_metadata(&path)
                        .map_err(|e| anyhow::anyhow!("파일 종류를 알 수 없음 {}: {e}", path.display()))?;
                    let md = match fs::metadata(&path) {
                        Ok(m) => m,
                        Err(e) if sym_md.file_type().is_symlink() => {
                            bail!("깨진 심볼릭 링크 거부 {}: {e}", path.display());
                        }
                        Err(e) => {
                            bail!("항목 메타데이터를 읽을 수 없음 {}: {e}", path.display());
                        }
                    };
                    if !md.is_dir() {
                        push_verified_xml(path, &md, &mut seen_files, &mut xmls)?;
                    }
                }
            }
        }
        Err(e) => {
            bail!("종류 경로를 확인할 수 없음 {}: {e}", kind_dir.display());
        }
    }
    xmls.sort();
    xmls.dedup();
    Ok(xmls)
}

fn next_effective_subquery(law_id: &str, mst: &str, after_date: &str) -> String {
    format!(
        "(SELECT effective FROM public.law_version WHERE law_id = {} AND mst <> {} AND effective > {}::date ORDER BY effective ASC LIMIT 1)",
        sql_quote_str(law_id),
        sql_quote_str(mst),
        sql_quote_str(after_date)
    )
}

fn valid_range_sql(valid: &str, law_id: &str, mst: &str) -> String {
    let v = valid.trim();
    if v.starts_with('[') && v.ends_with(",)") {
        let lower = v[1..v.len() - 2].trim();
        let next_eff = next_effective_subquery(law_id, mst, lower);
        format!("daterange({}::date, {next_eff}, '[)')", sql_quote_str(lower))
    } else if let Some((lo, Some(hi))) = parse_generated_valid_range(v) {
        // 닫힌 구간도 DB 에 중간 판본이 이미 있으면 그 시행일로 상한을 캡해 겹침 제약 실패를 막는다 (#45).
        let lower = lo.format("%Y-%m-%d").to_string();
        let upper = hi.format("%Y-%m-%d").to_string();
        let next_eff = next_effective_subquery(law_id, mst, &lower);
        let hi_q = format!("{}::date", sql_quote_str(&upper));
        format!(
            "daterange({}::date, COALESCE(LEAST({hi_q}, {next_eff}), {hi_q}), '[)')",
            sql_quote_str(&lower)
        )
    } else {
        format!("{}::daterange", sql_quote_str(v))
    }
}

fn article_valid_range_sql(
    valid: &str,
    version_effective: NaiveDate,
    law_id: &str,
    mst: &str,
) -> String {
    let v = valid.trim();
    let v_lower = version_effective.format("%Y-%m-%d").to_string();
    if v.starts_with('[') && v.ends_with(",)") {
        let a_lower = v[1..v.len() - 2].trim();
        let next_eff = next_effective_subquery(law_id, mst, &v_lower);
        // 조문 하한을 판본 시행일로 되돌리지 않는다. 하한이 다음 판본 시행일 이후면
        // 빈 구간이 돼 CHECK 가 명시적으로 거부한다 (#745).
        format!("daterange({}::date, {next_eff}, '[)')", sql_quote_str(a_lower))
    } else if let Some((lo, Some(hi))) = parse_generated_valid_range(v) {
        let a_lower = lo.format("%Y-%m-%d").to_string();
        let a_upper = hi.format("%Y-%m-%d").to_string();
        let next_eff = next_effective_subquery(law_id, mst, &v_lower);
        let hi_q = format!("{}::date", sql_quote_str(&a_upper));
        format!(
            "daterange({}::date, COALESCE(LEAST({hi_q}, {next_eff}), {hi_q}), '[)')",
            sql_quote_str(&a_lower)
        )
    } else {
        format!("{}::daterange", sql_quote_str(v))
    }
}

/// 1시간 넘게 `running` 인 적재 행을 중단된 적재로 닫되, 현재 `klaw_outbox_write_lock`(6950001)을
/// 쥐고 실제 적재 본문 트랜잭션을 수행 중인 동시 적재가 있을 때는 살아 있는 행을 오판해 닫지 않는다 (#695, #45).
pub fn build_load_stale_log_sql() -> String {
    "UPDATE public.load_log SET status = 'failed', finished_at = GREATEST(now(), started_at), \
     note = left(note || ' / 중단된 적재(running 잔류)로 실패 처리', 4000) \
     WHERE status = 'running' AND started_at < now() - interval '1 hour' \
     AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE locktype = 'advisory' AND classid = 0 AND objid = 6950001 AND objsubid = 1 AND granted);"
        .to_string()
}

/// 적재 시작 행. 적재 본문과 다른 트랜잭션에서 먼저 기록해, 본문이 되돌아가도 실행 사실과 경계가 남는다 (#695).
pub fn build_load_log_start_sql(fetched_on: NaiveDate, kinds: &[String], note: &str) -> String {
    format!(
        "INSERT INTO public.load_log (snap_date, kinds, status, note) VALUES ({}::date, {}, 'running', {}) RETURNING id;",
        sql_quote_str(&fetched_on.format("%Y-%m-%d").to_string()),
        sql_array_text(kinds),
        sql_quote_str(note)
    )
}

/// 실패한 적재를 닫는다. 이미 닫힌 행(`ok`·`failed`)을 뒤늦게 덮어쓰지 않도록 `status = 'running'` 가드를 둔다 (#695, #45).
pub fn build_load_log_failed_sql(log_id: i64, message: &str) -> String {
    let brief: String = message
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(1000)
        .collect();
    format!(
        "UPDATE public.load_log SET finished_at = GREATEST(now(), started_at), status = 'failed', note = left(note || ' / 실패: ' || {}, 4000) WHERE id = {log_id} AND status = 'running';",
        sql_quote_str(&brief)
    )
}

#[cfg(test)]
pub fn build_load_sql(
    records: &[VersionRecord],
    fetched_on: NaiveDate,
    kinds: &[String],
    note: &str,
    log_id: Option<i64>,
) -> String {
    build_load_sql_with_dropped(records, &[], fetched_on, kinds, note, log_id)
}

pub fn build_load_sql_with_dropped(
    records: &[VersionRecord],
    dropped_msts: &[(String, String)],
    fetched_on: NaiveDate,
    kinds: &[String],
    note: &str,
    log_id: Option<i64>,
) -> String {
    let mut lines: Vec<String> = Vec::new();
    // SQL 파일(--sql-out)로 내보낼 때는 시작 행을 같은 세션의 별도 트랜잭션으로 먼저 남기고
    // 아래에서 currval 로 잇는다. 실행 경로는 호출자가 log_id 를 넘긴다 (#695).
    if log_id.is_none() {
        lines.push(build_load_stale_log_sql());
        lines.push("BEGIN;".into());
        lines.push(build_load_log_start_sql(fetched_on, kinds, note));
        lines.push("COMMIT;".into());
    }
    let log_ref = match log_id {
        Some(id) => id.to_string(),
        None => "currval(pg_get_serial_sequence('public.load_log', 'id'))".to_string(),
    };
    lines.push("BEGIN;".into());
    // outbox 의 seq 순서와 커밋 순서를 같게 만드는 쓰기 잠금을 먼저 잡는다 (#695).
    // 잠금은 이 트랜잭션이 끝날 때 풀리므로, 동시 적재는 여기서 줄을 서고 seq 도 커밋 순서로 배정된다.
    lines.push("SELECT public.klaw_outbox_write_lock();".into());
    let total_files = records.len();
    let total_laws: HashSet<&str> = records.iter().map(|r| r.law_id.as_str()).collect();
    let total_articles: usize = records.iter().map(|r| r.articles.len()).sum();
    let total_dups: usize = records.iter().map(|r| r.dup_articles).sum();

    // 원문 정체성은 (내용 해시, 적재 종류)다. 같은 바이트가 law·ordin 양쪽에 쓰여도 둘 다 남긴다 (#695).
    let mut seen_docs: HashSet<(&str, &str)> = HashSet::new();
    for r in records {
        if !seen_docs.insert((r.raw_hash.as_str(), r.kind.as_str())) {
            continue;
        }
        lines.push(format!(
            "INSERT INTO public.raw_doc (hash, kind, fetched_on, xml) VALUES ({}, {}, {}::date, {}) ON CONFLICT (hash, kind) DO NOTHING;",
            sql_quote_str(&r.raw_hash),
            sql_quote_str(&r.kind),
            sql_quote_str(&r.fetched_on.format("%Y-%m-%d").to_string()),
            sql_quote_bytes(&r.raw_xml)
        ));
    }

    // 한 law_id 에 판본이 여럿이면 가장 최신 판본(시행일 → 공포일 → 공포번호)의 위계를 쓴다 (#637).
    let mut latest_laws: BTreeMap<&str, &VersionRecord> = BTreeMap::new();
    for r in records {
        let replace = match latest_laws.get(r.law_id.as_str()) {
            None => true,
            Some(prev) => {
                r.effective
                    .cmp(&prev.effective)
                    .then_with(|| r.promulgated.cmp(&prev.promulgated))
                    .then_with(|| promul_no_key(&r.promul_no).cmp(&promul_no_key(&prev.promul_no)))
                    == std::cmp::Ordering::Greater
            }
        };
        if replace {
            latest_laws.insert(r.law_id.as_str(), r);
        }
    }
    for r in latest_laws.values() {
        let latest_eff_sql = format!(
            "{}::date",
            sql_quote_str(&r.effective.format("%Y-%m-%d").to_string())
        );
        lines.push(format!(
            "INSERT INTO public.law (law_id, kind, level) VALUES ({}, {}, {}) ON CONFLICT (law_id) DO UPDATE SET level = EXCLUDED.level WHERE NOT EXISTS (SELECT 1 FROM public.law_version lv WHERE lv.law_id = EXCLUDED.law_id AND lv.effective > {latest_eff_sql});",
            sql_quote_str(&r.law_id),
            sql_quote_str(&r.kind),
            sql_quote_str(&r.level)
        ));
    }

    // 모든 조문이 미래 시행이라 이번 적재에서 제외된 판본이 이전 적재로 DB 에 남아 있으면
    // 유령 판본·조문과 구간 겹침을 남기지 않도록 먼저 지우고 outbox 에 delete 를 기록한다 (#45).
    for (law_id, ghost_mst) in dropped_msts {
        lines.push(format!(
            "WITH _del_ghost AS (DELETE FROM public.law_version WHERE law_id = {} AND mst = {} RETURNING mst) INSERT INTO public.es_outbox (mst, op) SELECT mst, 'delete' FROM _del_ghost;",
            sql_quote_str(law_id),
            sql_quote_str(ghost_mst)
        ));
    }

    for r in records {
        let eff_sql = format!("{}::date", sql_quote_str(&r.effective.format("%Y-%m-%d").to_string()));
        let prom_sql = match r.promulgated {
            Some(d) => format!("{}::date", sql_quote_str(&d.format("%Y-%m-%d").to_string())),
            None => "NULL".into(),
        };
        let law_q = sql_quote_str(&r.law_id);
        let mst_q = sql_quote_str(&r.mst);
        lines.push(format!(
            "WITH _del_ver AS (DELETE FROM public.law_version WHERE law_id = {law_q} AND mst <> {mst_q} AND effective = {eff_sql} RETURNING mst) INSERT INTO public.es_outbox (mst, op) SELECT mst, 'delete' FROM _del_ver;"
        ));
        // 이미 다른 법령이 쓰는 mst 면 어느 법령끼리 충돌했는지 보고하고 멈춘다 (#745).
        // mst·law_id 안에 `$$` 가 섞여도 달러 인용 본문 경계가 깨지지 않도록 충돌 없는 태그를 고른다 (#11).
        let mut do_tag = "$klaw_do$".to_string();
        let mut do_tag_idx = 0u32;
        while mst_q.contains(&do_tag) || law_q.contains(&do_tag) {
            do_tag_idx += 1;
            do_tag = format!("$klaw_do_{do_tag_idx}$");
        }
        lines.push(format!(
            "DO {do_tag} BEGIN IF EXISTS (SELECT 1 FROM public.law_version WHERE mst = {mst_q} AND law_id <> {law_q}) THEN RAISE EXCEPTION 'mst 충돌: % 가 다른 law_id 에 이미 쓰임 (이번 law_id %)', {mst_q}, {law_q}; END IF; END {do_tag};"
        ));
        // 구간을 닫는 것은 하한이 이 판본 시행일보다 이른 조문만이다. 하한이 그 이후인
        // 유예 조문은 이 판본이 같은 조문을 실을 때만 지운다. 싣지 않으면 옛 판본에
        // 남은 미래 조문을 보존해 시행일에 유효해지게 한다 (#745).
        let carried_keys = if r.articles.is_empty() {
            "false".to_string()
        } else {
            r.articles
                .iter()
                .map(|a| {
                    format!(
                        "(a.part = {} AND a.jo = {} AND a.jo_br = {})",
                        sql_quote_str(&a.part),
                        a.jo,
                        a.jo_br
                    )
                })
                .collect::<Vec<_>>()
                .join(" OR ")
        };
        lines.push(format!(
            "WITH _del_art AS (DELETE FROM public.article a USING public.law_version v WHERE a.mst = v.mst AND a.law_id = {law_q} AND a.mst <> {mst_q} AND v.effective < {eff_sql} AND lower(a.valid) >= {eff_sql} AND ({carried_keys}) RETURNING a.mst) INSERT INTO public.es_outbox (mst, op) SELECT DISTINCT mst, 'upsert' FROM _del_art;"
        ));
        lines.push(format!(
            "WITH _upd_art AS (UPDATE public.article a SET valid = daterange(lower(a.valid), {eff_sql}, '[)') FROM public.law_version v WHERE a.mst = v.mst AND a.law_id = {law_q} AND a.mst <> {mst_q} AND v.effective < {eff_sql} AND lower(a.valid) < {eff_sql} AND (upper_inf(a.valid) OR upper(a.valid) > {eff_sql}) RETURNING a.mst), _upd_ver AS (UPDATE public.law_version SET valid = daterange(lower(valid), {eff_sql}, '[)') WHERE law_id = {law_q} AND mst <> {mst_q} AND effective < {eff_sql} AND (upper_inf(valid) OR upper(valid) > {eff_sql}) RETURNING mst) INSERT INTO public.es_outbox (mst, op) SELECT DISTINCT mst, 'upsert' FROM (SELECT mst FROM _upd_art UNION SELECT mst FROM _upd_ver) _closed;"
        ));
        lines.push(format!(
            "INSERT INTO public.law_version (mst, law_id, name, promulgated, promul_no, effective, valid, raw_hash, raw_kind) VALUES ({mst_q}, {law_q}, {}, {prom_sql}, {}, {eff_sql}, {}, {}, {}) ON CONFLICT (mst) DO UPDATE SET name = EXCLUDED.name, promulgated = EXCLUDED.promulgated, promul_no = EXCLUDED.promul_no, effective = EXCLUDED.effective, valid = EXCLUDED.valid, raw_hash = EXCLUDED.raw_hash, raw_kind = EXCLUDED.raw_kind;",
            sql_quote_str(&r.name),
            sql_quote_str(&r.promul_no),
            valid_range_sql(&r.valid, &r.law_id, &r.mst),
            sql_quote_str(&r.raw_hash),
            sql_quote_str(&r.kind)
        ));
        lines.push(format!("DELETE FROM public.article WHERE mst = {mst_q};"));
        for a in &r.articles {
            let body_json = serde_json::to_string(&a.body).unwrap_or_else(|_| "{}".into());
            lines.push(format!(
                "INSERT INTO public.article (mst, law_id, part, jo, jo_br, ord, valid, title, body, text) VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}::jsonb, {});",
                sql_quote_str(&a.mst),
                sql_quote_str(&a.law_id),
                sql_quote_str(&a.part),
                a.jo,
                a.jo_br,
                a.ord,
                article_valid_range_sql(&a.valid, r.effective, &a.law_id, &a.mst),
                sql_quote_str(&a.title),
                sql_quote_str(&body_json),
                sql_quote_str(&a.text)
            ));
        }
        lines.push(format!(
            "INSERT INTO public.es_outbox (mst, op) VALUES ({}, 'upsert');",
            sql_quote_str(&r.mst)
        ));
    }

    lines.push(format!(
        "DO $klaw_log$ BEGIN UPDATE public.load_log SET finished_at = GREATEST(now(), started_at), files_loaded = {total_files}, laws_loaded = {}, articles_loaded = {total_articles}, dup_articles = {total_dups}, status = 'ok' WHERE id = {log_ref} AND status = 'running'; IF NOT FOUND THEN RAISE EXCEPTION 'load_log 완료 갱신 실패: id=% 행이 없거나 running 상태가 아님', {log_ref}; END IF; END $klaw_log$;",
        total_laws.len()
    ));
    lines.push("COMMIT;".into());
    lines.join("\n") + "\n"
}

/// `--sql-out` 원자 쓰기. 같은 폴더 임시 파일에 쓰고 동기화한 뒤 rename 하며,
/// 기존 일반 파일 권한을 보존하고 부모 디렉터리 엔트리까지 동기화한다 (#745, #45).
fn write_sql_out_atomic(path: &Path, sql: &str) -> Result<()> {
    let mut existing_perms = None;
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            bail!("--sql-out 대상이 심볼릭 링크라 따라 쓰지 않음: {}", path.display());
        }
        if md.is_dir() {
            bail!("--sql-out 대상이 디렉터리임: {}", path.display());
        }
        existing_perms = Some(md.permissions());
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // 예측 가능한 이름에 미리 놓인 심볼릭 링크를 따라 쓰지 않도록, 유일한 이름을
    // 배타 생성(create_new)하고 이미 있으면 다음 이름으로 넘어간다.
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("sql-out");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut tmp = None;
    let mut tmp_file = None;
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{base}.tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        match fs::OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(f) => {
                tmp = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let (Some(tmp), Some(mut f)) = (tmp, tmp_file) else {
        bail!("--sql-out 임시 파일을 만들 수 없음: {}", path.display());
    };
    let write_tmp = |f: &mut fs::File| -> Result<()> {
        use std::io::Write;
        if let Some(perms) = existing_perms {
            f.set_permissions(perms)?;
        }
        f.write_all(sql.as_bytes())?;
        f.sync_all()?;
        Ok(())
    };
    if let Err(e) = write_tmp(&mut f).and_then(|_| {
        drop(f);
        fs::rename(&tmp, path).map_err(anyhow::Error::from)
    }) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn run(args: &[String]) -> i32 {
    // 도움말은 단독 실행일 때만 낸다. 다른 인자와 섞이면 사용 오류다 (#745).
    if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help") {
        eprintln!("usage: klaw-db load --raw DIR [--kinds law] [--date YYYY-MM-DD] [--limit N] [--dsn DSN] [--psql-cmd CMD] [--sql-out FILE] [--note TEXT]");
        return 0;
    }
    let mut raw: Option<PathBuf> = None;
    let mut kinds: Option<String> = None;
    let mut date_str: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut dsn: Option<String> = None;
    let mut psql_cmd: Option<String> = None;
    let mut sql_out: Option<String> = None;
    let mut note: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        let (opt, inline_val) = match token.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (token, None),
        };
        // 값 자리의 다음 옵션을 흡수하지 않고, 중복 옵션의 마지막 값 승리를 허용하지 않는다 (#745).
        // `--note=--메모` 처럼 `=` 로 명시한 인라인 값은 `--` 로 시작해도 안전하게 허용한다 (#45).
        let take = |slot_is_set: bool| -> std::result::Result<(String, usize), String> {
            if slot_is_set {
                return Err(format!("중복 옵션: {opt}"));
            }
            if let Some(v) = inline_val {
                return Ok((v.to_string(), 1));
            }
            match args.get(i + 1) {
                Some(v) if !v.starts_with("--") => Ok((v.clone(), 2)),
                _ => Err(format!("{opt} 값 필요")),
            }
        };
        macro_rules! set_opt {
            ($slot:expr) => {
                match take($slot.is_some()) {
                    Ok((v, step)) => {
                        $slot = Some(v);
                        i += step;
                    }
                    Err(e) => {
                        eprintln!("load: {e}");
                        return 2;
                    }
                }
            };
        }
        match opt {
            "--raw" => match take(raw.is_some()) {
                Ok((v, step)) => {
                    if v.is_empty() {
                        eprintln!("load: --raw 값 필요");
                        return 2;
                    }
                    raw = Some(PathBuf::from(v));
                    i += step;
                }
                Err(e) => {
                    eprintln!("load: {e}");
                    return 2;
                }
            },
            "--kinds" => set_opt!(kinds),
            "--date" => set_opt!(date_str),
            "--limit" => match take(limit.is_some()) {
                Ok((v, step)) => match super::parse_positive_usize("--limit", &v) {
                    Ok(n) => {
                        limit = Some(n);
                        i += step;
                    }
                    Err(e) => {
                        eprintln!("load: {e}");
                        return 2;
                    }
                },
                Err(e) => {
                    eprintln!("load: {e}");
                    return 2;
                }
            },
            "--dsn" => set_opt!(dsn),
            "--psql-cmd" => set_opt!(psql_cmd),
            "--sql-out" => set_opt!(sql_out),
            "--note" => set_opt!(note),
            other => {
                eprintln!("load: 알 수 없는 인자: {other}");
                return 2;
            }
        }
    }
    if dsn.as_deref().is_some_and(|s| !s.trim().is_empty())
        && psql_cmd.as_deref().is_some_and(|s| !s.trim().is_empty())
    {
        eprintln!("load: --dsn 과 --psql-cmd 는 함께 지정할 수 없음");
        return 2;
    }
    if sql_out.as_deref().is_some_and(|s| !s.trim().is_empty())
        && (dsn.as_deref().is_some_and(|s| !s.trim().is_empty())
            || psql_cmd.as_deref().is_some_and(|s| !s.trim().is_empty()))
    {
        eprintln!("load: --sql-out 은 --dsn·--psql-cmd 와 함께 지정할 수 없음");
        return 2;
    }
    let Some(raw) = raw else { eprintln!("--raw 필요"); return 2; };
    let kinds = kinds.unwrap_or_else(|| "law".to_string());
    let date_str = date_str.unwrap_or_default();
    let limit = limit.unwrap_or(0);
    let dsn = dsn.unwrap_or_default();
    let psql_cmd = psql_cmd.unwrap_or_default();
    let sql_out = sql_out.unwrap_or_default();
    let mut note = note.unwrap_or_default();
    // 종류 목록 중복(`law,law`)은 같은 파일을 두 번 읽지 않게 걷어낸다 (#745).
    let mut kind_list: Vec<String> = Vec::new();
    for k in kinds.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        if !kind_list.contains(&k) {
            kind_list.push(k);
        }
    }
    if kind_list.is_empty() {
        eprintln!("--kinds 가 비어 있음");
        return 2;
    }
    let mut db_kinds: Vec<String> = Vec::new();
    for k in &kind_list {
        match canonical_db_kind(k) {
            Ok(dk) => {
                if !db_kinds.iter().any(|x| x == dk) {
                    db_kinds.push(dk.to_string());
                }
            }
            Err(e) => {
                eprintln!("load: {e}");
                return 2;
            }
        }
    }
    let explicit_date = if date_str.trim().is_empty() {
        None
    } else {
        match parse_date(&date_str) {
            Some(d) => Some(d),
            None => {
                eprintln!("load: --date 형식이 올바르지 않음: {date_str:?}");
                return 2;
            }
        }
    };
    if !raw.is_dir() {
        eprintln!("load: --raw 경로가 디렉터리가 아님: {}", raw.display());
        return 1;
    }
    // 수집일은 --date, --raw 경로 이름 순으로 정하고, 둘 다 없을 때만 한국 시간
    // 오늘이다. UTC 오늘은 자정~오전 9시에 하루 전이 된다 (#745, klaw-lean4#929).
    let fetched_on = match explicit_date {
        Some(d) => d,
        None => match derive_fetched_on_from_raw(&raw) {
            Ok(Some(d)) => d,
            Ok(None) => (Utc::now() + chrono::Duration::hours(9)).date_naive(),
            Err((code, e)) => {
                eprintln!("load: {e} (--date 로 수집일을 명시하세요)");
                return code;
            }
        },
    };
    // --limit 부분 적재 경고의 전체 개수가 뒤 종류까지 세도록 먼저 모두 발견한다.
    let mut discovered: Vec<(&String, Vec<PathBuf>)> = Vec::new();
    for k in &kind_list {
        let files = match discover_xml_files(&raw, k) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("load: {e:#}");
                return 1;
            }
        };
        if files.is_empty() {
            eprintln!("load: {k} XML 파일을 찾지 못함: {}", raw.display());
            return 1;
        }
        discovered.push((k, files));
    }
    let total_files: usize = discovered.iter().map(|(_, f)| f.len()).sum();
    let mut records = Vec::new();
    for (k, files) in &discovered {
        for f in files {
            // --limit 은 종류마다가 아니라 전체에 적용한다 (#745).
            if limit > 0 && records.len() >= limit {
                break;
            }
            match extract_version_record(f, k, fetched_on) {
                Ok(r) => records.push(r),
                Err(e) => { eprintln!("파싱 실패 {}: {e:#}", f.display()); return 1; }
            }
        }
        if limit > 0 && records.len() >= limit {
            break;
        }
    }
    if limit > 0 && total_files > records.len() {
        // 부분 적재인데 기존 판본·조문 구간을 닫는 SQL 이 그대로 실행되므로
        // 경고와 적재 이력 note 로 부분 적재임을 남긴다 (#745).
        eprintln!(
            "경고: --limit {limit} 부분 적재 (전체 {total_files}개 중 {}개만 적재). 적재한 법령의 기존 구간은 닫힌다",
            records.len()
        );
        if !note.is_empty() {
            note.push_str(" / ");
        }
        note.push_str(&format!("부분 적재(--limit {limit}, 전체 {total_files}개 중 {}개)", records.len()));
    }
    let (records, dropped_msts) = match assign_valid_ranges_with_dropped(records) {
        Ok(r) => r,
        Err(e) => { eprintln!("load: {e:#}"); return 1; }
    };
    if let Err(e) = validate_version_records(&records) {
        eprintln!("load: {e:#}");
        return 1;
    }
    let total_articles: usize = records.iter().map(|r| r.articles.len()).sum();
    let total_dups: usize = records.iter().map(|r| r.dup_articles).sum();
    if !sql_out.is_empty() {
        let sql = build_load_sql_with_dropped(&records, &dropped_msts, fetched_on, &db_kinds, &note, None);
        if let Err(e) = write_sql_out_atomic(Path::new(&sql_out), &sql) {
            eprintln!("SQL 쓰기 실패: {e:#}");
            return 1;
        }
        println!("SQL 작성 완료: {sql_out} (files={}, articles={total_articles}, dups={total_dups})", records.len());
        return 0;
    }
    let pg = PgClient::new(&dsn, &psql_cmd);
    // 시작 행은 적재 본문과 다른 트랜잭션에 먼저 남긴다. 본문이 되돌아가도 이 줄은 남아,
    // 실패한 적재를 failed 로 닫을 수 있다 (#695).
    if let Err(e) = pg.execute_script(&build_load_stale_log_sql()) {
        eprintln!("적재 이력 정리 실패: {e}");
        return 1;
    }
    let log_id = match pg.execute_returning(&build_load_log_start_sql(fetched_on, &db_kinds, &note)) {
        Ok(s) => s.trim().parse::<i64>().ok(),
        Err(e) => { eprintln!("적재 이력 시작 행 기록 실패: {e}"); return 1; }
    };
    let Some(log_id) = log_id else {
        // 자기 시작 행을 특정할 수 없으면 닫지 않는다. 같은 수집일·종류의 최근
        // running 행을 고르면 동시 적재의 행을 실패로 닫을 수 있다. 남은 행은
        // 다음 적재의 잔류 정리(1시간 경과)가 닫는다.
        eprintln!(
            "적재 이력 시작 행의 id 를 읽지 못했습니다 (수집일 {}, 종류 {}). 자기 행을 특정할 수 없어 닫지 않으며, 잔류 정리가 나중에 닫습니다",
            fetched_on.format("%Y-%m-%d"),
            db_kinds.join(",")
        );
        return 1;
    };
    let sql = build_load_sql_with_dropped(&records, &dropped_msts, fetched_on, &db_kinds, &note, Some(log_id));
    if let Err(e) = pg.execute_script(&sql) {
        let msg = format!("{e:#}");
        if let Err(mark) = pg.execute_script(&build_load_log_failed_sql(log_id, &msg)) {
            eprintln!("적재 실패 상태 기록 실패: {mark}");
        }
        eprintln!("적재 실패: {e}");
        return 1;
    }
    let laws: HashSet<&str> = records.iter().map(|r| r.law_id.as_str()).collect();
    println!("적재 완료: files={}, laws={}, articles={total_articles}, dups={total_dups}", records.len(), laws.len());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_level_and_daterange() {
        assert_eq!(normalize_level("law", "대통령령").unwrap(), "대통령령");
        assert_eq!(normalize_level("ordin", "규칙").unwrap(), "규칙");
        assert_eq!(normalize_level("admrul", "고시").unwrap(), "행정규칙");
        let d1 = parse_date("20250101").unwrap();
        let d2 = parse_date("2026-01-01").unwrap();
        assert_eq!(format_daterange(d1, Some(d2)), "[2025-01-01,2026-01-01)");
        assert_eq!(format_daterange(d1, None), "[2025-01-01,)");
    }

    #[test]
    fn build_load_sql_updates_load_log_by_currval() {
        let sql = build_load_sql(
            &[],
            NaiveDate::from_ymd_opt(2026, 12, 14).unwrap(),
            &["law".into()],
            "test",
            None,
        );
        assert!(sql.contains(
            "WHERE id = currval(pg_get_serial_sequence('public.load_log', 'id')) AND status = 'running';"
        ));
        assert!(sql.contains("IF NOT FOUND THEN RAISE EXCEPTION"));
        assert!(!sql.contains("SELECT max(id) FROM public.load_log"));
    }

    #[test]
    fn load_log_start_and_failed_rows_are_written_outside_the_load_transaction() {
        // 시작 행은 본문 트랜잭션 앞에서 COMMIT 되고, 본문 실패는 별도 UPDATE 로 failed 가 된다 (#695).
        let sql = build_load_sql(
            &[],
            NaiveDate::from_ymd_opt(2026, 12, 14).unwrap(),
            &["law".into()],
            "note",
            None,
        );
        let start = sql
            .find("INSERT INTO public.load_log (snap_date, kinds, status, note)")
            .expect("시작 행 INSERT 누락");
        let marker = sql
            .find("SELECT public.klaw_outbox_write_lock();")
            .expect("outbox 쓰기 잠금 누락");
        let commit = sql.find("COMMIT;").expect("COMMIT 누락");
        assert!(start < commit && commit < marker, "시작 행이 본문 트랜잭션과 분리되지 않음: {sql}");
        assert!(
            sql.starts_with("UPDATE public.load_log SET status = 'failed'"),
            "crash 로 남은 running 행을 정리하는 문장이 먼저 와야 함: {sql}"
        );

        let failed = build_load_log_failed_sql(7, "psql 실행 실패 (rc=Some(3)):\nERROR:  1\nERROR:  중복 키");
        assert!(failed.contains("status = 'failed'"));
        assert!(failed.contains("WHERE id = 7 AND status = 'running';"));
        assert!(!failed.contains('\n'), "실패 메시지 개행이 SQL 리터럴을 깨면 안 됨: {failed}");

        let with_id = build_load_sql(
            &[],
            NaiveDate::from_ymd_opt(2026, 12, 14).unwrap(),
            &["law".into()],
            "note",
            Some(42),
        );
        assert!(with_id.contains("WHERE id = 42 AND status = 'running';"));
        assert!(!with_id.contains("currval("), "id 를 넘기면 currval 에 기대지 않아야 함: {with_id}");
        assert!(
            !with_id.contains("INSERT INTO public.load_log"),
            "id 를 넘기면 시작 행을 다시 넣으면 안 됨: {with_id}"
        );
    }

    #[test]
    fn build_load_sql_emits_outbox_for_superseded_versions_and_does_not_backdate_deferred_articles() {
        let eff = NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
        let art_eff = NaiveDate::from_ymd_opt(2026, 9, 1).unwrap();
        let rec = VersionRecord {
            mst: "law:200".into(),
            law_id: "law:001234".into(),
            kind: "law".into(),
            level: "법률".into(),
            name: "적재검증법".into(),
            promulgated: NaiveDate::from_ymd_opt(2026, 5, 1),
            promul_no: "20002".into(),
            effective: eff,
            valid: "[2026-06-01,)".into(),
            raw_hash: "d".repeat(64),
            fetched_on: eff,
            raw_xml: b"<law/>".to_vec(),
            articles: vec![ArticleRow {
                mst: "law:200".into(),
                law_id: "law:001234".into(),
                part: "본칙".into(),
                jo: 1,
                jo_br: 0,
                ord: 0,
                effective: Some(art_eff),
                valid: "[2026-09-01,)".into(),
                title: "목적".into(),
                body: json!({"code": 1000}),
                text: "제1조(목적) 개정 조문이다.".into(),
            }],
            dup_articles: 0,
        };
        let sql = build_load_sql(&[rec], eff, &["law".into()], "unit-test", None);
        assert!(
            sql.contains("DELETE FROM public.law_version WHERE law_id = 'law:001234' AND mst <> 'law:200' AND effective = '2026-06-01'::date RETURNING mst) INSERT INTO public.es_outbox (mst, op) SELECT mst, 'delete' FROM _del_ver;"),
            "동일 시행일 구판 교체 및 delete outbox CTE 누락: {sql}"
        );
        assert!(
            sql.contains("RETURNING mst) INSERT INTO public.es_outbox (mst, op) SELECT DISTINCT mst, 'upsert' FROM (SELECT mst FROM _upd_art UNION SELECT mst FROM _upd_ver) _closed;"),
            "구판 valid 종료 시 구판 mst upsert outbox CTE 누락: {sql}"
        );
        assert!(
            sql.contains("INSERT INTO public.es_outbox (mst, op) VALUES ('law:200', 'upsert');"),
            "신판 mst upsert outbox 누락: {sql}"
        );
        // 유예 조문 하한을 판본 시행일로 되돌리지 않는다. 다음 판본이 그 전에 시작하면
        // 빈 구간이 돼 CHECK 가 거부한다 (#745).
        assert!(
            sql.contains("daterange('2026-09-01'::date, (SELECT effective FROM public.law_version WHERE law_id = 'law:001234' AND mst <> 'law:200' AND effective > '2026-06-01'::date ORDER BY effective ASC LIMIT 1), '[)')"),
            "유예 조문 하한 보존 누락: {sql}"
        );
        assert!(!sql.contains("CASE WHEN"), "구간 되돌림 CASE 가 남아 있음: {sql}");
        assert!(sql.contains("mst 충돌"), "mst 법령 간 충돌 가드 누락: {sql}");
    }

    #[test]
    fn extract_addenda_articles_parses_buchi_sections() {
        let xml = r#"<법령>
          <부칙>
            <부칙단위>
              <부칙공포일자>20240101</부칙공포일자>
              <부칙공포번호>19999</부칙공포번호>
              <부칙내용>제1조(시행일) 이 법은 공포한 날부터 시행한다.
제2조(경과조치) 종전의 규정에 따른 처분은 이 법에 따른 것으로 본다.</부칙내용>
            </부칙단위>
          </부칙>
        </법령>"#;
        let eff = NaiveDate::from_ymd_opt(2024, 1, 1).unwrap();
        let mut seen = HashMap::new();
        let mut dups = 0;
        let rows = extract_addenda_articles(xml, "law:1", "law:001", eff, &mut seen, &mut dups).unwrap();
        assert_eq!(rows.len(), 2, "<부칙> 2개 조문이 모두 추출되어야 함 (#536)");
        assert_eq!(rows[0].part, "부칙:20240101/19999");
        assert_eq!(rows[0].jo, 1);
        assert_eq!(rows[0].title, "시행일");
        assert_eq!(rows[1].jo, 2);
        assert_eq!(rows[1].title, "경과조치");
    }

    #[test]
    fn constitutional_organ_rules_preserve_distinct_levels_and_history_editions_do_not_collide_mst() {
        for org in ["대법원규칙", "국회규칙", "헌법재판소규칙", "중앙선거관리위원회규칙", "감사원규칙"] {
            assert_eq!(normalize_level("law", org).unwrap(), org);
            assert_ne!(normalize_level("law", org).unwrap(), "총리령·부령");
            assert_ne!(normalize_level("law", org).unwrap(), "헌법");
        }
        assert_eq!(normalize_level("law", "헌법").unwrap(), "헌법");
        assert_eq!(normalize_level("law", "총리령").unwrap(), "총리령·부령");
        assert_eq!(normalize_level("law", "행정안전부령").unwrap(), "총리령·부령");
        assert!(canonical_db_kind("prec").is_err());

        let tmp = std::env::temp_dir().join(format!("klaw_db_589_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let hist_dir = tmp.join("eflaw_history").join("body");
        fs::create_dir_all(&hist_dir).unwrap();
        fs::write(
            hist_dir.join("253527_20250101.xml"),
            r#"<법령><기본정보><법령일련번호>253527</법령일련번호><법령ID>001234</법령ID><법령명_한글>연혁시험법</법령명_한글><법종구분>대법원규칙</법종구분><시행일자>20250101</시행일자><공포일자>20241201</공포일자></기본정보><조문><조문단위><조문번호>1</조문번호><조문내용>제1조(목적) 구판 본문이다.</조문내용></조문단위></조문></법령>"#,
        )
        .unwrap();
        fs::write(
            hist_dir.join("253527_20260101.xml"),
            r#"<법령><기본정보><법령일련번호>253527</법령일련번호><법령ID>001234</법령ID><법령명_한글>연혁시험법</법령명_한글><법종구분>대법원규칙</법종구분><시행일자>20260101</시행일자><공포일자>20251201</공포일자></기본정보><조문><조문단위><조문번호>1</조문번호><조문내용>제1조(목적) 신판 본문이다.</조문내용></조문단위></조문></법령>"#,
        )
        .unwrap();
        let sql_out = tmp.join("out.sql");
        let rc = run(&[
            "--raw".into(),
            tmp.to_string_lossy().into_owned(),
            "--kinds".into(),
            "eflaw_history".into(),
            "--date".into(),
            "2026-12-17".into(),
            "--sql-out".into(),
            sql_out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0);
        let sql = fs::read_to_string(&sql_out).unwrap();
        assert!(sql.contains("'law', '대법원규칙'"), "헌법기관 규칙 level 유지 필요: {sql}");
        assert!(sql.contains("'law:253527_20250101'"), "2025 판본 고유 mst 보존 필요: {sql}");
        assert!(sql.contains("'law:253527_20260101'"), "2026 판본 고유 mst 보존 필요: {sql}");
        assert!(sql.contains("구판 본문이다."));
        assert!(sql.contains("신판 본문이다."));

        let bad_rc = run(&[
            "--raw".into(),
            tmp.to_string_lossy().into_owned(),
            "--kinds".into(),
            "prec".into(),
            "--sql-out".into(),
            sql_out.to_string_lossy().into_owned(),
        ]);
        assert_ne!(bad_rc, 0, "지원하지 않는 kind 는 nonzero 종료여야 함");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn extract_addenda_articles_keeps_wrapped_citations_and_amendment_directives_intact() {
        let xml = r#"<법령><부칙><부칙단위>
            <부칙공포일자>20251201</부칙공포일자><부칙공포번호>20500</부칙공포번호>
            <부칙내용><![CDATA[제1조(시행일) 이 법은 공포한 날부터 시행한다. 다만,
제5조제2항의 개정규정은 2027년 1월 1일부터 시행한다.
제2조(다른 법률의 개정) 건축법 일부를 다음과 같이 개정한다.
제10조제1항 중 "시장"을 "특별시장"으로 한다.
제15조의2를 삭제한다.
제18조(보고)를 다음과 같이 신설한다.
제18조(보고) 시장은 매년 보고하여야 한다.
제3조(경과조치) 이 법 시행 당시 종전의 규정에 따른다.]]></부칙내용>
        </부칙단위>
        <부칙단위>
            <부칙공포일자>20200101</부칙공포일자><부칙공포번호>10000</부칙공포번호>
            <부칙내용><![CDATA[제1조 이 법은 공포한 날부터 시행한다.
제2조 이 법 시행 당시의 처분은 유효하다.]]></부칙내용>
        </부칙단위></부칙></법령>"#;
        let eff = NaiveDate::from_ymd_opt(2025, 12, 1).unwrap();
        let mut seen = HashMap::new();
        let mut dups = 0;
        let rows = extract_addenda_articles(xml, "law:1", "law:001", eff, &mut seen, &mut dups).unwrap();
        assert_eq!(rows.len(), 5, "부칙단위 1의 3개 조문 + 무제목 부칙단위 2의 2개 조문만 생성되어야 함");
        assert_eq!(rows[0].jo, 1);
        assert!(rows[0].text.contains("제5조제2항의 개정규정은"));
        assert_eq!(rows[1].jo, 2);
        assert!(rows[1].text.contains("제10조제1항 중"));
        assert!(rows[1].text.contains("제15조의2를 삭제한다."));
        assert!(rows[1].text.contains("제18조(보고) 시장은 매년 보고하여야 한다."));
        assert_eq!(rows[2].jo, 3);
        assert_eq!(rows[2].title, "경과조치");
        assert_eq!(rows[3].jo, 1);
        assert_eq!(rows[3].title, "");
        assert_eq!(rows[4].jo, 2);
        assert_eq!(rows[4].title, "");

        // 제목 있는 제1조(시행일) 뒤에 제목 없는 제2조가 이어지는 혼합 부칙도 누락 없이 분리되어야 함 (#602)
        let mixed_xml = r#"<법령><부칙><부칙단위>
            <부칙공포일자>20260301</부칙공포일자><부칙공포번호>21000</부칙공포번호>
            <부칙내용><![CDATA[제1조(시행일) 이 법은 공포한 날부터 시행한다. 다만,
제2조의 개정규정은 6개월이 경과한 날부터 시행한다.
제2조 이 법 시행 당시 종전의 규정에 따른 처분은 이 법에 따른 것으로 본다.]]></부칙내용>
        </부칙단위></부칙></법령>"#;
        let mut mixed_seen = HashMap::new();
        let mut mixed_dups = 0;
        let mixed_rows =
            extract_addenda_articles(mixed_xml, "law:2", "law:002", eff, &mut mixed_seen, &mut mixed_dups).unwrap();
        assert_eq!(mixed_rows.len(), 2, "혼합 부칙의 제목 없는 제2조가 제1조에 흡수되면 안 됨");
        assert_eq!(mixed_rows[0].jo, 1);
        assert_eq!(mixed_rows[0].title, "시행일");
        assert!(mixed_rows[0].text.contains("제2조의 개정규정은"));
        assert_eq!(mixed_rows[1].jo, 2);
        assert_eq!(mixed_rows[1].title, "");
        assert!(mixed_rows[1].text.contains("종전의 규정에 따른 처분은"));
    }

    #[test]
    fn parse_date_preserves_pre_1900_effective_dates() {
        assert_eq!(parse_date("18990101"), NaiveDate::from_ymd_opt(1899, 1, 1));
        assert_eq!(parse_date("1899-01-01"), NaiveDate::from_ymd_opt(1899, 1, 1));
        assert_eq!(parse_date("18941201"), NaiveDate::from_ymd_opt(1894, 12, 1));
        assert_eq!(parse_date("00000101"), None);
    }

    #[test]
    fn extract_version_record_ignores_xml_comment_values_and_preserves_xml_dates() {
        let tmp = std::env::temp_dir().join(format!("klaw_db_637_comment_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let xml_path = tmp.join("sample.xml");
        // 주석 안에 가짜 일련번호·공포일·시행일·부칙을 실제 값보다 먼저 둔다.
        let xml = r#"<법령>
<!-- <법령일련번호>999999</법령일련번호><공포일자>20991231</공포일자><시행일자>20991231</시행일자>
<부칙><부칙단위><부칙공포일자>20991231</부칙공포일자><부칙공포번호>9</부칙공포번호><부칙내용><![CDATA[제1조(가짜) 주석 속 부칙이다.]]></부칙내용></부칙단위></부칙> -->
<기본정보><법령ID>001234</법령ID><법령일련번호>253527</법령일련번호><법령명_한글>주석시험법</법령명_한글><법종구분>법률</법종구분><시행일자>18990101</시행일자><공포일자>18981201</공포일자><공포번호>123</공포번호></기본정보>
<조문><조문단위><조문번호>1</조문번호><조문여부>조문</조문여부><조문내용>제1조(목적) 본칙 조문이다.</조문내용></조문단위></조문>
</법령>"#;
        fs::write(&xml_path, xml).unwrap();

        let fetched_on = NaiveDate::from_ymd_opt(2026, 12, 17).unwrap();
        let rec = extract_version_record(&xml_path, "law", fetched_on).unwrap();
        assert_eq!(rec.mst, "law:253527", "주석 속 가짜 일련번호가 실제 값을 덮으면 안 됨");
        assert_eq!(rec.law_id, "law:001234");
        assert_eq!(rec.promulgated, NaiveDate::from_ymd_opt(1898, 12, 1));
        assert_eq!(rec.promul_no, "123");
        assert_eq!(
            rec.effective,
            NaiveDate::from_ymd_opt(1899, 1, 1).unwrap(),
            "1899년 시행일이 수집일로 바뀌면 안 됨"
        );
        assert_eq!(rec.valid, "[1899-01-01,)");
        assert_eq!(rec.articles.len(), 1, "주석 속 부칙이 조문으로 채택되면 안 됨");
        assert!(rec.articles[0].text.contains("본칙 조문이다."));

        let out = tmp.join("out.sql");
        let rc = run(&[
            "--raw".into(), tmp.to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--date".into(), "2026-12-17".into(),
            "--sql-out".into(), out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0);
        let sql = fs::read_to_string(&out).unwrap();
        assert!(sql.contains("'law:253527'"), "SQL 에 실제 일련번호 판본이 들어가야 함: {sql}");
        assert!(!sql.contains("law:999999"), "주석 속 가짜 일련번호가 SQL 에 들어가면 안 됨");
        assert!(sql.contains("'1899-01-01'::date"), "1899년 시행일이 SQL 에 보존되어야 함: {sql}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn run_rejects_missing_raw_path_empty_input_and_malformed_numeric_args() {
        let tmp = std::env::temp_dir().join(format!("klaw_db_637_missing_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let out = tmp.join("out.sql");
        let missing_raw = tmp.join("no_such_dir");

        let rc = run(&[
            "--raw".into(), missing_raw.to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--date".into(), "2026-12-17".into(),
            "--sql-out".into(), out.to_string_lossy().into_owned(),
        ]);
        assert_ne!(rc, 0, "없는 입력 경로는 오류로 보고해야 함");
        assert!(!out.exists(), "입력이 없으면 성공 SQL(load_log status='ok')을 쓰면 안 됨");

        let empty_raw = tmp.join("empty");
        fs::create_dir_all(empty_raw.join("law")).unwrap();
        let rc = run(&[
            "--raw".into(), empty_raw.to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--date".into(), "2026-12-17".into(),
            "--sql-out".into(), out.to_string_lossy().into_owned(),
        ]);
        assert_ne!(rc, 0, "XML이 하나도 없는 입력은 오류로 보고해야 함");
        assert!(!out.exists());

        let rc = run(&[
            "--raw".into(), empty_raw.to_string_lossy().into_owned(),
            "--kinds".into(), ",".into(),
            "--sql-out".into(), out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 2, "빈 kind 목록은 사용 오류(2)여야 함");

        for bad in ["abc", "0", "-3", "1.5"] {
            let rc = run(&[
                "--raw".into(), empty_raw.to_string_lossy().into_owned(),
                "--kinds".into(), "law".into(),
                "--limit".into(), bad.into(),
                "--sql-out".into(), out.to_string_lossy().into_owned(),
            ]);
            assert_eq!(rc, 2, "--limit {bad} 손상값은 거부해야 함");
        }
        let rc = run(&[
            "--raw".into(), empty_raw.to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--date".into(), "not-a-date".into(),
            "--sql-out".into(), out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 2, "손상된 --date 인자는 거부해야 함");
        let _ = fs::remove_dir_all(&tmp);
    }

    fn mk_version(mst: &str, effective: NaiveDate, promulgated: NaiveDate, promul_no: &str, level: &str, body: &str) -> VersionRecord {
        VersionRecord {
            mst: mst.into(),
            law_id: "law:001234".into(),
            kind: "law".into(),
            level: level.into(),
            name: "시험법".into(),
            promulgated: Some(promulgated),
            promul_no: promul_no.into(),
            effective,
            valid: format_daterange(effective, None),
            raw_hash: hex::encode(Sha256::digest(mst.as_bytes())),
            fetched_on: NaiveDate::from_ymd_opt(2026, 12, 17).unwrap(),
            raw_xml: b"<law/>".to_vec(),
            articles: vec![ArticleRow {
                mst: mst.into(),
                law_id: "law:001234".into(),
                part: "본칙".into(),
                jo: 1,
                jo_br: 0,
                ord: 0,
                effective: None,
                valid: format_daterange(effective, None),
                title: "목적".into(),
                body: json!({"code": 1000, "deleted": false, "paras": []}),
                text: body.into(),
            }],
            dup_articles: 0,
        }
    }

    #[test]
    fn build_load_sql_uses_newest_version_level_for_law_table() {
        let old = mk_version(
            "law:100",
            NaiveDate::from_ymd_opt(2024, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2023, 12, 1).unwrap(),
            "100",
            "총리령·부령",
            "구판 본문",
        );
        let new = mk_version(
            "law:200",
            NaiveDate::from_ymd_opt(2025, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2024, 12, 1).unwrap(),
            "200",
            "대통령령",
            "신판 본문",
        );
        let sql = build_load_sql(
            &[old, new],
            NaiveDate::from_ymd_opt(2026, 12, 17).unwrap(),
            &["law".into()],
            "test",
            None,
        );
        assert!(
            sql.contains("INSERT INTO public.law (law_id, kind, level) VALUES ('law:001234', 'law', '대통령령')"),
            "법령 위계는 오래된 판본이 아니라 최신 판본의 것을 써야 함: {sql}"
        );
        assert!(!sql.contains("'law', '총리령·부령'"));
    }

    #[test]
    fn assign_valid_ranges_rejects_unresolved_same_day_version_conflict() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let prom = NaiveDate::from_ymd_opt(2024, 12, 1).unwrap();
        let a = mk_version("law:100", eff, prom, "100", "법률", "갑 판본");
        let b = mk_version("law:200", eff, prom, "100", "법률", "을 판본");
        let err = match assign_valid_ranges(vec![a, b]) {
            Ok(_) => panic!("같은 시행일·공포 정보의 판본 충돌은 조용히 고르면 안 됨"),
            Err(e) => e,
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("law:100") && msg.contains("law:200"), "충돌한 mst를 보고해야 함: {msg}");
    }

    #[test]
    fn assign_valid_ranges_keeps_later_promulgation_for_same_effective_date() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let older_prom = mk_version("law:900", eff, NaiveDate::from_ymd_opt(2024, 11, 1).unwrap(), "90", "법률", "먼저 공포");
        let newer_prom = mk_version("law:100", eff, NaiveDate::from_ymd_opt(2024, 12, 1).unwrap(), "100", "법률", "나중 공포");
        let resolved = assign_valid_ranges(vec![older_prom, newer_prom]).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].mst, "law:100", "같은 시행일이면 늦게 공포된 판본이 남아야 함");
    }

    #[test]
    fn run_reports_same_day_version_conflict_as_error() {
        let tmp = std::env::temp_dir().join(format!("klaw_db_637_conflict_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let body_dir = tmp.join("law").join("body");
        let xml = |serial: &str, body: &str| {
            format!(
                r#"<법령><기본정보><법령ID>001234</법령ID><법령일련번호>{serial}</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자><공포일자>20241201</공포일자><공포번호>100</공포번호></기본정보><조문><조문단위><조문번호>1</조문번호><조문여부>조문</조문여부><조문내용>제1조(목적) {body}</조문내용></조문단위></조문></법령>"#
            )
        };
        fs::create_dir_all(&body_dir).unwrap();
        fs::write(body_dir.join("100.xml"), xml("100", "갑 판본")).unwrap();
        fs::write(body_dir.join("200.xml"), xml("200", "을 판본")).unwrap();
        let out = tmp.join("out.sql");
        let rc = run(&[
            "--raw".into(), tmp.to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--date".into(), "2026-12-17".into(),
            "--sql-out".into(), out.to_string_lossy().into_owned(),
        ]);
        assert_ne!(rc, 0, "같은 시행일 판본 충돌은 오류로 보고해야 함");
        assert!(!out.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn issue_745_date_and_tag_boundaries() {
        // 날짜 절삭·혼합 표기 거부, 무효 첫 후보 뒤 유효 후보 탐색
        assert_eq!(parse_date("202501011"), None);
        assert_eq!(parse_date("x2025-01-01y"), None);
        assert_eq!(parse_date("2025a01b01"), None);
        assert_eq!(parse_date("2025-01-01junk"), None);
        assert_eq!(parse_date("2025-01.01"), None);
        assert!(parse_date("2025.01.01").is_some());
        assert_eq!(
            extract_date_from_name("snap-20251301-20250101").unwrap(),
            NaiveDate::from_ymd_opt(2025, 1, 1)
        );
        assert_eq!(extract_date_from_name("snap202501011").unwrap(), None);
        // 같은 날짜 반복은 하나로, 서로 다른 날짜 둘은 모호 오류 (klaw-lean4#929)
        assert_eq!(
            extract_date_from_name("snap-20250101-2025-01-01").unwrap(),
            NaiveDate::from_ymd_opt(2025, 1, 1)
        );
        assert!(extract_date_from_name("snap-20250101-20260202").is_err());

        // 속성 있는 태그, 빈 첫 태그, CDATA 속 가짜 태그, 숫자 엔티티, 섞인 마크업
        let xml = "<법령><공포번호></공포번호><공포번호 속성=\"a>b\">&#55;</공포번호><내용><![CDATA[<공포번호>999</공포번호>]]></내용></법령>";
        assert_eq!(xml_first_tag(xml, &["공포번호"]).unwrap(), "7");
        assert_eq!(xml_text_content("<![CDATA[앞]]>중<b>간</b>&#x37;").unwrap(), "앞중간7");

        // 속성값 속 >, 중첩, CDATA 속 닫힘 문자열, 미닫힘 오류
        let blocks = xml_tag_blocks("<부칙 a=\"1>2\"><부칙>안</부칙><![CDATA[</부칙>]]></부칙>", "부칙").unwrap();
        assert_eq!(blocks.len(), 1);
        assert!(blocks[0].contains("안"));
        assert!(xml_tag_blocks("<부칙>닫히지 않음", "부칙").is_err());

        // 위계 침묵 기본값 없음
        assert!(normalize_level("law", "").is_err());
        assert!(normalize_level("ordin", "").is_err());
        assert!(normalize_level("ordin", "자치법규").is_err());
        assert_eq!(normalize_level("ordin", "조례").unwrap(), "조례");
    }

    #[test]
    fn issue_929_raw_dot_and_ambiguous_date_tokens() {
        // 양성: 날짜 있는 스냅샷 디렉터리에서 --raw . 로 실행해도 그 날짜가 수집일이다.
        // 음성: 날짜 토큰이 둘인 이름은 첫째를 침묵으로 집지 않고 --date 없이는 거부한다.
        let tmp = std::env::temp_dir().join(format!("klaw_db_929_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let xml = "<법령><기본정보><법령ID>001234</법령ID><법령일련번호>100</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자><공포일자>20241201</공포일자><공포번호>100</공포번호></기본정보><조문><조문단위><조문번호>1</조문번호><조문여부>조문</조문여부><조문내용>제1조(목적) 본문</조문내용></조문단위></조문></법령>";
        let snap = tmp.join("snap-2025-03-04");
        fs::create_dir_all(snap.join("law").join("body")).unwrap();
        fs::write(snap.join("law").join("body").join("100.xml"), xml).unwrap();
        assert_eq!(
            derive_fetched_on_from_raw(&snap.join(".")).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );
        let out = tmp.join("out.sql");
        let rc = run(&[
            "--raw".into(), snap.join(".").to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--sql-out".into(), out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0);
        let sql = fs::read_to_string(&out).unwrap();
        assert!(
            sql.contains("'2025-03-04'::date"),
            "수집일이 스냅샷 날짜여야 함: {sql}"
        );

        // 날짜 없는 실제 디렉터리는 도출 없음(오늘 폴백은 호출부 몫)
        let plain = tmp.join("plain");
        fs::create_dir_all(&plain).unwrap();
        assert_eq!(derive_fetched_on_from_raw(&plain).unwrap(), None);

        // 날짜 없는 심볼릭 링크 이름이어도 실제 대상 디렉터리 날짜를 찾는다
        #[cfg(unix)]
        {
            let link = tmp.join("current");
            std::os::unix::fs::symlink(&snap, &link).unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&link).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 4)
            );
        }

        // 날짜 있는 심볼릭 링크 이름이 실제 대상 날짜와 다르면 침묵으로
        // 이름 쪽을 고르지 않고 거부한다 (#62). 같은 날짜면 그대로 도출한다.
        #[cfg(unix)]
        {
            let same = tmp.join("snap-20250304");
            std::os::unix::fs::symlink(&snap, &same).unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&same).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 4)
            );
            let conflict = tmp.join("snap-2026-01-02");
            std::os::unix::fs::symlink(&snap, &conflict).unwrap();
            let err = derive_fetched_on_from_raw(&conflict).unwrap_err();
            assert_eq!(err.0, 2, "이름·대상 날짜 충돌은 종료 코드 2여야 함: {err:?}");
            let conflict_out = tmp.join("conflict.sql");
            let rc = run(&[
                "--raw".into(), conflict.to_string_lossy().into_owned(),
                "--kinds".into(), "law".into(),
                "--sql-out".into(), conflict_out.to_string_lossy().into_owned(),
            ]);
            assert_eq!(rc, 2, "날짜 충돌은 --date 없이는 거부해야 함");
            assert!(!conflict_out.exists());
            let rc = run(&[
                "--raw".into(), conflict.to_string_lossy().into_owned(),
                "--kinds".into(), "law".into(),
                "--date".into(), "2025-03-04".into(),
                "--sql-out".into(), conflict_out.to_string_lossy().into_owned(),
            ]);
            assert_eq!(rc, 0, "--date 명시 시 날짜 충돌 이름도 적재 가능해야 함");
            assert!(fs::read_to_string(&conflict_out)
                .unwrap()
                .contains("'2025-03-04'::date"));
        }

        // 모호한 이름: --date 없이는 종료 코드 2로 거부하고 산출물을 만들지 않으며,
        // --date 를 명시하면 그 날짜로 적재된다.
        let amb = tmp.join("snap-2025-03-04-2026-01-02");
        fs::create_dir_all(amb.join("law").join("body")).unwrap();
        fs::write(amb.join("law").join("body").join("100.xml"), xml).unwrap();
        let amb_out = tmp.join("amb.sql");
        let rc = run(&[
            "--raw".into(), amb.to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--sql-out".into(), amb_out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 2, "모호한 날짜 토큰은 거부해야 함");
        assert!(!amb_out.exists());
        let rc = run(&[
            "--raw".into(), amb.to_string_lossy().into_owned(),
            "--kinds".into(), "law".into(),
            "--date".into(), "2026-01-02".into(),
            "--sql-out".into(), amb_out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0, "--date 명시 시 모호한 이름도 적재 가능해야 함");
        assert!(fs::read_to_string(&amb_out).unwrap().contains("'2026-01-02'::date"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inv10_issue_62_multihop_symlink_leaf_subdir_and_canon_err_code() {
        let outer_root =
            std::env::temp_dir().join(format!("klaw_db_62_nb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&outer_root);
        // 날짜가 섞인 상위 임시 폴더 아래에 날짜 없는 plain 폴더를 두어도 거짓 도출이 없어야 한다.
        let tmp = outer_root.join("workspace-2026-12-29");
        fs::create_dir_all(&tmp).unwrap();

        let xml = "<법령><기본정보><법령ID>001234</법령ID><법령일련번호>100</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자><공포일자>20241201</공포일자><공포번호>100</공포번호></기본정보><조문><조문단위><조문번호>1</조문번호><조문여부>조문</조문여부><조문내용>제1조(목적) 본문</조문내용></조문단위></조문></법령>";
        let snap = tmp.join("snap-2025-03-04");
        fs::create_dir_all(snap.join("law").join("body")).unwrap();
        fs::create_dir_all(snap.join("sub")).unwrap();
        fs::write(snap.join("law").join("body").join("100.xml"), xml).unwrap();

        let plain = tmp.join("plain_dir");
        fs::create_dir_all(plain.join("law").join("body")).unwrap();
        fs::write(plain.join("law").join("body").join("100.xml"), xml).unwrap();
        assert_eq!(
            derive_fetched_on_from_raw(&plain).unwrap(),
            None,
            "상위 작업 폴더에 날짜가 있어도 날짜 없는 plain_dir 은 None 이어야 함"
        );

        // nb-3: 존재하지 않는 날짜 경로(P10a)는 canonicalize 오류 코드 1, 단일 성분 다중 날짜(P10b)는 코드 2.
        let missing = tmp.join("missing-2025-03-04");
        let missing_err = derive_fetched_on_from_raw(&missing).unwrap_err();
        assert_eq!(missing_err.0, 1, "존재하지 않는 경로 정규화 실패는 코드 1: {missing_err:?}");

        let missing_amb = tmp.join("missing-2025-03-04-2026-01-02");
        let missing_amb_err = derive_fetched_on_from_raw(&missing_amb).unwrap_err();
        assert_eq!(missing_amb_err.0, 2, "모호한 다중 날짜 성분은 코드 2: {missing_amb_err:?}");

        // P04 & P05: 어휘 `..` 로 빠져나온 형제 스냅샷은 거짓 충돌 없이 최종 스냅샷 날짜를 도출한다.
        let snap_other = tmp.join("snap-2026-01-02");
        fs::create_dir_all(&snap_other).unwrap();
        assert_eq!(
            derive_fetched_on_from_raw(&snap_other.join("..").join("snap-2025-03-04")).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );
        assert_eq!(
            derive_fetched_on_from_raw(&snap.join("sub").join("..")).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );

        // nb-2 (P07): 리프 하위 디렉터리(`--raw <snap>/law/body` 및 `--raw <snap>/law`) 직접 적재 시 스냅샷 날짜 보존.
        let leaf_body = snap.join("law").join("body");
        assert_eq!(
            derive_fetched_on_from_raw(&leaf_body).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );
        assert_eq!(
            derive_fetched_on_from_raw(&snap.join("law")).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );
        let leaf_sql = tmp.join("leaf_body.sql");
        let rc = run(&[
            "--raw".into(),
            leaf_body.to_string_lossy().into_owned(),
            "--kinds".into(),
            "law".into(),
            "--sql-out".into(),
            leaf_sql.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0);
        assert!(
            fs::read_to_string(&leaf_sql)
                .unwrap()
                .contains("'2025-03-04'::date"),
            "리프 디렉터리 적재도 스냅샷 수집일 2025-03-04 를 보존해야 함"
        );

        #[cfg(unix)]
        {
            // nb-3 (P01 & P09): 날짜 있는 심볼릭 링크 -> 날짜 없는 실제 폴더(Some(d)), 깨진 날짜 링크(Err(1)).
            let link_p01 = tmp.join("link-2025-03-04");
            std::os::unix::fs::symlink(&plain, &link_p01).unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&link_p01).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 4)
            );

            let broken_p09 = tmp.join("broken-2025-03-04");
            std::os::unix::fs::symlink(tmp.join("no_such_target"), &broken_p09).unwrap();
            let broken_err = derive_fetched_on_from_raw(&broken_p09).unwrap_err();
            assert_eq!(broken_err.0, 1, "깨진 심볼릭 링크는 종료 코드 1: {broken_err:?}");

            // nb-1 (P02 & P03): 다중 홉 심볼릭 링크 체인 충돌(Err(2)) 및 중간 날짜 도출(Some(d)).
            let mid = tmp.join("mid-2025-03-04");
            std::os::unix::fs::symlink(&plain, &mid).unwrap();

            let outer_conflict = tmp.join("outer-2026-01-02");
            std::os::unix::fs::symlink(&mid, &outer_conflict).unwrap();
            let p02_err = derive_fetched_on_from_raw(&outer_conflict).unwrap_err();
            assert_eq!(p02_err.0, 2, "P02 다중 홉 날짜 충돌은 종료 코드 2: {p02_err:?}");
            let p02_sql = tmp.join("p02.sql");
            assert_eq!(
                run(&[
                    "--raw".into(),
                    outer_conflict.to_string_lossy().into_owned(),
                    "--kinds".into(),
                    "law".into(),
                    "--sql-out".into(),
                    p02_sql.to_string_lossy().into_owned(),
                ]),
                2
            );
            assert!(!p02_sql.exists());

            let outer_same = tmp.join("outer-20250304");
            std::os::unix::fs::symlink(&mid, &outer_same).unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&outer_same).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 4)
            );

            let latest_p03 = tmp.join("latest");
            std::os::unix::fs::symlink(&mid, &latest_p03).unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&latest_p03).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 4),
                "P03 날짜 없는 외부 링크 -> 날짜 있는 중간 링크 -> plain 은 중간 날짜를 도출해야 함"
            );

            // nb-2 (P06c & P08): 충돌 심볼릭 링크 뒤 `sub/..` 및 `law/body` 우회 차단.
            let conflict = tmp.join("conflict-2026-01-02");
            std::os::unix::fs::symlink(&snap, &conflict).unwrap();

            let p06c = conflict.join("sub").join("..");
            let p06c_err = derive_fetched_on_from_raw(&p06c).unwrap_err();
            assert_eq!(p06c_err.0, 2, "P06c 후행 `..` 우회는 종료 코드 2: {p06c_err:?}");

            let p08 = conflict.join("law").join("body");
            let p08_err = derive_fetched_on_from_raw(&p08).unwrap_err();
            assert_eq!(p08_err.0, 2, "P08 리프 하위 경로 우회는 종료 코드 2: {p08_err:?}");
            let p08_sql = tmp.join("p08.sql");
            assert_eq!(
                run(&[
                    "--raw".into(),
                    p08.to_string_lossy().into_owned(),
                    "--kinds".into(),
                    "law".into(),
                    "--sql-out".into(),
                    p08_sql.to_string_lossy().into_owned(),
                ]),
                2
            );
            assert!(!p08_sql.exists());

            // 양성 대조: `--date` 명시 시 P08 리프 충돌 경로도 지정 날짜로 정상 적재.
            assert_eq!(
                run(&[
                    "--raw".into(),
                    p08.to_string_lossy().into_owned(),
                    "--kinds".into(),
                    "law".into(),
                    "--date".into(),
                    "2025-03-04".into(),
                    "--sql-out".into(),
                    p08_sql.to_string_lossy().into_owned(),
                ]),
                0
            );
            assert!(fs::read_to_string(&p08_sql)
                .unwrap()
                .contains("'2025-03-04'::date"));
        }

        let _ = fs::remove_dir_all(&outer_root);
    }

    #[test]
    fn inv10_issue_62_pr64_valid_nb1_to_nb4_followup() {
        if std::env::var_os("KLAW_DB_PR64_CWD_SUBPROC").is_some() {
            let expected = NaiveDate::from_ymd_opt(2025, 3, 4);
            assert_eq!(derive_fetched_on_from_raw(Path::new(".")).unwrap(), expected);
            assert_eq!(
                derive_fetched_on_from_raw(Path::new("law/body")).unwrap(),
                expected
            );
            return;
        }

        let outer_root =
            std::env::temp_dir().join(format!("klaw_db_64_nb4_{}", std::process::id()));
        let _ = fs::remove_dir_all(&outer_root);
        let tmp = outer_root.join("workspace-2026-12-29");
        fs::create_dir_all(&tmp).unwrap();

        let xml = "<법령><기본정보><법령ID>001234</법령ID><법령일련번호>100</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자><공포일자>20241201</공포일자><공포번호>100</공포번호></기본정보><조문><조문단위><조문번호>1</조문번호><조문여부>조문</조문여부><조문내용>제1조(목적) 본문</조문내용></조문단위></조문></법령>";
        let snap = tmp.join("snap-2025-03-04");
        fs::create_dir_all(snap.join("law").join("body").join("sub")).unwrap();
        fs::create_dir_all(snap.join("law").join("body").join("body")).unwrap();
        fs::create_dir_all(snap.join("law").join("other")).unwrap();
        fs::create_dir_all(snap.join("lawx").join("body")).unwrap();
        fs::create_dir_all(snap.join("body")).unwrap();
        fs::create_dir_all(snap.join("sub-2026-01-02")).unwrap();
        fs::write(snap.join("law").join("body").join("sub").join("100.xml"), xml).unwrap();
        fs::write(snap.join("law").join("other").join("100.xml"), xml).unwrap();

        let plain = tmp.join("plain_dir");
        fs::create_dir_all(plain.join("law").join("body").join("sub")).unwrap();
        fs::create_dir_all(plain.join("law").join("other")).unwrap();
        fs::create_dir_all(plain.join("sub-2026-01-02")).unwrap();

        // NB-1: 부모(종류)·리프 프레임 날짜가 스냅샷 루트 프레임 날짜와 다르면 조기 반환하지 않고 코드 2로 거부.
        fs::create_dir_all(snap.join("law-2026-01-02").join("body")).unwrap();
        fs::write(snap.join("law-2026-01-02").join("body").join("100.xml"), xml).unwrap();
        let nb1_c5 =
            derive_fetched_on_from_raw(&snap.join("law-2026-01-02").join("body")).unwrap_err();
        assert_eq!(nb1_c5.0, 2, "NB-1 C5 부모·스냅샷 날짜 충돌은 코드 2: {nb1_c5:?}");
        let nb1_sql = tmp.join("nb1_c5.sql");
        assert_eq!(
            run(&[
                "--raw".into(),
                snap.join("law-2026-01-02")
                    .join("body")
                    .to_string_lossy()
                    .into_owned(),
                "--kinds".into(),
                "law".into(),
                "--sql-out".into(),
                nb1_sql.to_string_lossy().into_owned(),
            ]),
            2
        );
        assert!(!nb1_sql.exists());

        // NB-1 양성 대조: 같은 날짜이거나 스냅샷 루트에 날짜가 없으면 단일 날짜를 정상 도출.
        fs::create_dir_all(snap.join("law-2025-03-04").join("body")).unwrap();
        assert_eq!(
            derive_fetched_on_from_raw(&snap.join("law-2025-03-04").join("body")).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );
        fs::create_dir_all(plain.join("law-2026-01-02").join("body")).unwrap();
        assert_eq!(
            derive_fetched_on_from_raw(&plain.join("law-2026-01-02").join("body")).unwrap(),
            NaiveDate::from_ymd_opt(2026, 1, 2)
        );

        // NB-2: body 외 하위 폴더(`law/body/../other`, `law/body/sub`, `law/body/body`, `lawx/body`, `snap/body`) 도출 + E2E 적재.
        for sub_leaf in [
            snap.join("law").join("body").join("..").join("other"),
            snap.join("law").join("body").join("sub"),
            snap.join("law").join("body").join("body"),
            snap.join("lawx").join("body"),
            snap.join("body"),
        ] {
            assert_eq!(
                derive_fetched_on_from_raw(&sub_leaf).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 4),
                "NB-2 하위 리프 경로 스냅샷 수집일 보존 실패: {}",
                sub_leaf.display()
            );
        }
        let nb2_other_sql = tmp.join("nb2_other.sql");
        assert_eq!(
            run(&[
                "--raw".into(),
                snap.join("law")
                    .join("body")
                    .join("..")
                    .join("other")
                    .to_string_lossy()
                    .into_owned(),
                "--kinds".into(),
                "law".into(),
                "--sql-out".into(),
                nb2_other_sql.to_string_lossy().into_owned(),
            ]),
            0
        );
        assert!(fs::read_to_string(&nb2_other_sql)
            .unwrap()
            .contains("'2025-03-04'::date"));

        let nb2_sub_sql = tmp.join("nb2_sub.sql");
        assert_eq!(
            run(&[
                "--raw".into(),
                snap.join("law")
                    .join("body")
                    .join("sub")
                    .to_string_lossy()
                    .into_owned(),
                "--kinds".into(),
                "law".into(),
                "--sql-out".into(),
                nb2_sub_sql.to_string_lossy().into_owned(),
            ]),
            0
        );
        assert!(fs::read_to_string(&nb2_sub_sql)
            .unwrap()
            .contains("'2025-03-04'::date"));

        // NB-2 음성 대조: 날짜 없는 plain_dir 하위 리프는 상위 workspace 날짜를 끌어오지 않고 None 유지.
        assert_eq!(
            derive_fetched_on_from_raw(&plain.join("law").join("body").join("sub")).unwrap(),
            None
        );
        assert_eq!(
            derive_fetched_on_from_raw(&plain.join("law").join("other")).unwrap(),
            None
        );

        // NB-3: 파생에 쓰이지 않는 이중 날짜 상위 조상 디렉터리는 거짓 코드 2를 내지 않음 (대상 자체가 이중 날짜면 코드 2 유지).
        let double_anc = tmp.join("arch-2025-03-04-2026-01-02");
        let snap_under_double = double_anc.join("snap-2025-03-04");
        fs::create_dir_all(snap_under_double.join("law").join("body")).unwrap();
        fs::write(
            snap_under_double.join("law").join("body").join("100.xml"),
            xml,
        )
        .unwrap();
        assert_eq!(
            derive_fetched_on_from_raw(&snap_under_double).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );
        assert_eq!(
            derive_fetched_on_from_raw(&snap_under_double.join("law").join("body")).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );
        assert_eq!(
            derive_fetched_on_from_raw(&double_anc).unwrap_err().0,
            2,
            "NB-3 음성 대조: 대상 디렉터리 자체가 이중 날짜면 코드 2"
        );
        let child_status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("loader::tests::inv10_issue_62_pr64_valid_nb1_to_nb4_followup")
            .arg("--nocapture")
            .current_dir(&snap_under_double)
            .env("KLAW_DB_PR64_CWD_SUBPROC", "1")
            .status()
            .unwrap();
        assert!(
            child_status.success(),
            "NB-3 D12/D13 이중 날짜 조상 아래 CWD 상대경로(`.`·`law/body`) 프로브 실패"
        );

        // NB-4 (M2b 사멸): 어휘 `..` 로 취소된 날짜 있는 하위 성분은 결과에 잔류하지 않아야 함.
        assert_eq!(
            derive_fetched_on_from_raw(&plain.join("sub-2026-01-02").join("..")).unwrap(),
            None
        );
        assert_eq!(
            derive_fetched_on_from_raw(&snap.join("sub-2026-01-02").join("..")).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 4)
        );

        #[cfg(unix)]
        {
            // NB-1 (C6 & C5b): 날짜 있는 종류 심볼릭 링크 별칭과 스냅샷 루트 날짜 충돌 시 코드 2.
            let kind_link_conflict = snap.join("law-link-2026-01-02");
            std::os::unix::fs::symlink(snap.join("law"), &kind_link_conflict).unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&kind_link_conflict.join("body"))
                    .unwrap_err()
                    .0,
                2
            );
            assert_eq!(
                derive_fetched_on_from_raw(&kind_link_conflict)
                    .unwrap_err()
                    .0,
                2
            );

            // NB-2 + 심볼릭 링크 종류 별칭 결합 (`law-alias -> law` 아래 `other` 리프): `k_stack` 깊이 축소 변이 사멸.
            let kind_alias_same = snap.join("law-alias");
            std::os::unix::fs::symlink(snap.join("law"), &kind_alias_same).unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&kind_alias_same.join("other")).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 4)
            );

            // NB-4 (M7 사멸 — C13, C15, C17 양성 구제 및 D6 충돌 거부).
            let shared_law = tmp.join("shared").join("law").join("body");
            fs::create_dir_all(&shared_law).unwrap();

            let snap_c13 = tmp.join("snap-2025-03-03");
            fs::create_dir_all(&snap_c13).unwrap();
            std::os::unix::fs::symlink(
                Path::new("..").join("shared").join("law"),
                snap_c13.join("law"),
            )
            .unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&snap_c13.join("law").join("body")).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 3)
            );
            assert_eq!(
                derive_fetched_on_from_raw(&snap_c13.join("law")).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 3)
            );

            let snap_c15 = tmp.join("snap-2025-03-02");
            fs::create_dir_all(
                snap_c15
                    .join("nested")
                    .join("deep")
                    .join("lawreal")
                    .join("body"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                Path::new("nested").join("deep").join("lawreal"),
                snap_c15.join("law"),
            )
            .unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&snap_c15.join("law").join("body")).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 2)
            );

            let snap_c17 = tmp.join("snap-2025-03-01");
            fs::create_dir_all(&snap_c17).unwrap();
            std::os::unix::fs::symlink(tmp.join("shared").join("law"), snap_c17.join("law"))
                .unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&snap_c17.join("law").join("body")).unwrap(),
                NaiveDate::from_ymd_opt(2025, 3, 1)
            );

            let snap_2024 = tmp.join("snap-2024-01-01");
            fs::create_dir_all(snap_2024.join("law").join("body")).unwrap();
            let snap_d6 = tmp.join("snap-2025-03-06");
            fs::create_dir_all(&snap_d6).unwrap();
            std::os::unix::fs::symlink(
                Path::new("..").join("snap-2024-01-01").join("law"),
                snap_d6.join("law"),
            )
            .unwrap();
            assert_eq!(
                derive_fetched_on_from_raw(&snap_d6.join("law").join("body"))
                    .unwrap_err()
                    .0,
                2
            );
        }

        let _ = fs::remove_dir_all(&outer_root);
    }

    #[test]
    fn issue_745_addendum_part_title_deleted_and_overflow() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let mk = |date: &str, no: &str, body: &str| {
            format!("<법령><부칙><부칙단위><부칙공포일자>{date}</부칙공포일자><부칙공포번호>{no}</부칙공포번호><부칙내용>{body}</부칙내용></부칙단위></부칙></법령>")
        };
        let mut seen = HashMap::new();
        let mut dups = 0;
        // 날짜·번호 표기가 달라도 같은 part, 중첩 괄호 표제, 삭제 표제
        let rows = extract_addenda_articles(
            &mk("2025-01-01", "001", "제1조(제목(부제)) 내용이다.\n제2조(삭제)"),
            "law:1", "law:001", eff, &mut seen, &mut dups,
        ).unwrap();
        assert_eq!(rows[0].part, "부칙:20250101/1");
        assert_eq!(rows[0].title, "제목(부제)", "rows={:?}", rows.iter().map(|r| (r.jo, r.title.clone(), r.text.clone())).collect::<Vec<_>>());
        assert_eq!(rows[1].body["deleted"], json!(true));
        // 가지번호 1000 은 제2조 code 와 충돌하므로 오류
        let mut seen2 = HashMap::new();
        let mut dups2 = 0;
        assert!(extract_addenda_articles(
            &mk("20250101", "1", "제1조의1000 본문이다."),
            "law:1", "law:001", eff, &mut seen2, &mut dups2,
        ).is_err());
        // 부칙내용이 없으면 마크업이 본문이 되지 않는다
        let mut seen3 = HashMap::new();
        let mut dups3 = 0;
        let rows3 = extract_addenda_articles(
            "<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자>제1조(시행일) 시행한다.</부칙단위></부칙></법령>",
            "law:1", "law:001", eff, &mut seen3, &mut dups3,
        ).unwrap();
        assert_eq!(rows3.len(), 1);
        assert!(!rows3[0].text.contains('<'), "마크업이 본문에 남음: {}", rows3[0].text);
    }

    #[test]
    fn issue_745_identity_promul_and_future_article() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let prom = NaiveDate::from_ymd_opt(2024, 12, 1).unwrap();
        // 공포번호 001 과 1 은 같은 공포 정보라 충돌 검사를 우회하지 못한다
        let a = mk_version("law:100", eff, prom, "001", "법률", "갑");
        let b = mk_version("law:200", eff, prom, "1", "법률", "을");
        assert!(assign_valid_ranges(vec![a, b]).is_err());
        // 서로 다른 법령이 같은 mst 를 쓰면 보고한다
        let mut c = mk_version("law:100", eff, prom, "1", "법률", "갑");
        let mut d = mk_version("law:100", NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(), prom, "2", "법률", "을");
        d.law_id = "law:999999".into();
        c.law_id = "law:001234".into();
        let err = match assign_valid_ranges(vec![c, d]) {
            Ok(_) => panic!("mst 법령 간 충돌은 오류여야 함"),
            Err(e) => format!("{e:#}"),
        };
        assert!(err.contains("mst 충돌"), "{err}");
        // 다음 판본 이후 시작하는 조문은 이 판본으로 되돌리지 않는다
        let mut old = mk_version("law:100", eff, prom, "1", "법률", "구판");
        old.articles[0].effective = Some(NaiveDate::from_ymd_opt(2027, 1, 1).unwrap());
        let new = mk_version("law:200", NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(), prom, "2", "법률", "신판");
        let resolved = assign_valid_ranges(vec![old, new]).unwrap();
        assert!(
            resolved.iter().all(|r| r.mst != "law:100"),
            "미래 조문만 있던 판본은 비어 제외돼야 함"
        );
        validate_version_records(&resolved).unwrap();
        // 조문 0건·DB int 범위 초과·빈 id 검증
        let mut empty = mk_version("law:300", eff, prom, "1", "법률", "빈");
        empty.articles.clear();
        assert!(validate_version_records(&[empty]).is_err());
        let mut big = mk_version("law:301", eff, prom, "1", "법률", "큰");
        big.articles[0].jo = i32::MAX as i64 + 1;
        assert!(validate_version_records(&[big]).is_err());
        let mut noid = mk_version("law:302", eff, prom, "1", "법률", "무id");
        noid.law_id = "law:".into();
        assert!(validate_version_records(&[noid]).is_err());
    }

    #[test]
    fn pr_790_future_article_preserved_addenda_order_and_tmp_link() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let prom = NaiveDate::from_ymd_opt(2024, 12, 1).unwrap();
        // 뒤 판본이 싣지 않는 미래 조문은 사라지지 않고 시행일을 포함하는 판본으로 옮겨진다
        let mut old = mk_version("law:100", eff, prom, "1", "법률", "구판");
        let future = ArticleRow {
            mst: old.mst.clone(),
            law_id: old.law_id.clone(),
            part: "본칙".into(),
            jo: 3,
            jo_br: 0,
            ord: 0,
            effective: Some(NaiveDate::from_ymd_opt(2027, 1, 1).unwrap()),
            valid: format_daterange(eff, None),
            title: "미래".into(),
            body: json!({"code": 3000, "deleted": false, "paras": []}),
            text: "미래 조문".into(),
        };
        old.articles.push(future);
        let mut new = mk_version(
            "law:200",
            NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            prom,
            "2",
            "법률",
            "신판",
        );
        new.articles[0].jo = 2;
        let resolved = assign_valid_ranges(vec![old, new]).unwrap();
        let new_res = resolved.iter().find(|r| r.mst == "law:200").unwrap();
        let moved = new_res.articles.iter().find(|a| a.jo == 3).expect("미래 조문 보존");
        assert_eq!(moved.mst, "law:200");
        assert_eq!(moved.valid, "[2027-01-01,)");
        assert!(resolved.iter().find(|r| r.mst == "law:100").unwrap().articles.iter().all(|a| a.jo != 3));
        validate_version_records(&resolved).unwrap();
        // 적재 SQL 도 이 판본이 싣지 않는 옛 미래 조문을 지우지 않는다
        let sql = build_load_sql(&resolved, eff, &["law".into()], "t", Some(1));
        assert!(sql.contains("(a.part = '본칙' AND a.jo = 3 AND a.jo_br = 0)"), "{sql}");

        // 미래 조문만 있어 제외되는 중간 판본이 구간 경계로 남아 앞 판본과
        // 다음 판본 사이에 공백을 만들지 않는다
        let first = mk_version("law:100", eff, prom, "1", "법률", "첫판");
        let mut middle = mk_version(
            "law:200",
            NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            prom,
            "2",
            "법률",
            "중간판",
        );
        middle.articles[0].effective = Some(NaiveDate::from_ymd_opt(2028, 1, 1).unwrap());
        let last = mk_version(
            "law:300",
            NaiveDate::from_ymd_opt(2027, 1, 1).unwrap(),
            prom,
            "3",
            "법률",
            "막판",
        );
        let resolved = assign_valid_ranges(vec![first, middle, last]).unwrap();
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].mst, "law:100");
        assert_eq!(resolved[0].valid, "[2025-01-01,2027-01-01)");
        assert_eq!(resolved[0].articles[0].valid, "[2025-01-01,2027-01-01)");
        assert_eq!(resolved[1].valid, "[2027-01-01,)");
        validate_version_records(&resolved).unwrap();

        // 부칙내용 앞·중간·뒤 본문이 문서 순서대로 조립된다
        let mut seen = HashMap::new();
        let mut dups = 0;
        let rows = extract_addenda_articles(
            "<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자>제1조(시행일) 시행한다.<부칙내용>제2조(경과조치) 종전 규정에 따른다.</부칙내용>제3조(적용례) 적용한다.</부칙단위></부칙></법령>",
            "law:1", "law:001", eff, &mut seen, &mut dups,
        ).unwrap();
        assert_eq!(rows.iter().map(|r| r.jo).collect::<Vec<_>>(), vec![1, 2, 3], "{:?}", rows.iter().map(|r| r.text.clone()).collect::<Vec<_>>());

        // 예측 가능한 임시 이름에 미리 놓인 심볼릭 링크를 따라 쓰지 않는다
        #[cfg(unix)]
        {
            let tmp = std::env::temp_dir().join(format!("klaw_db_790_{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            fs::create_dir_all(&tmp).unwrap();
            let victim = tmp.join("victim.txt");
            fs::write(&victim, "원본").unwrap();
            let planted = tmp.join(format!(".out.sql.tmp-{}", std::process::id()));
            std::os::unix::fs::symlink(&victim, &planted).unwrap();
            write_sql_out_atomic(&tmp.join("out.sql"), "SELECT 1;\n").unwrap();
            assert_eq!(fs::read_to_string(&victim).unwrap(), "원본");
            assert_eq!(fs::read_to_string(tmp.join("out.sql")).unwrap(), "SELECT 1;\n");
            let _ = fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn issue_745_discover_and_run_options() {
        let tmp = std::env::temp_dir().join(format!("klaw_db_745_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        // body 일부 + 종류 폴더 나머지 + 하위 폴더 + 대문자 확장자, 루트 stray 제외
        fs::create_dir_all(tmp.join("law/body/sub")).unwrap();
        fs::write(tmp.join("law/body/a.xml"), "<법령/>").unwrap();
        fs::write(tmp.join("law/body/sub/b.XML"), "<법령/>").unwrap();
        fs::write(tmp.join("law/c.xml"), "<법령/>").unwrap();
        fs::write(tmp.join("stray.xml"), "<법령/>").unwrap();
        let files = discover_xml_files(&tmp, "law").unwrap();
        assert_eq!(files.len(), 3, "{files:?}");
        assert!(files.iter().all(|f| !f.ends_with("stray.xml")));
        // 종류 폴더가 비면 루트 stray 를 집지 않는다
        fs::create_dir_all(tmp.join("ordin")).unwrap();
        assert!(discover_xml_files(&tmp, "ordin").unwrap().is_empty());

        // 옵션 중복·값 자리 옵션 흡수·도움말 혼합 거부
        let raw = tmp.to_string_lossy().into_owned();
        assert_eq!(run(&["--raw".into(), raw.clone(), "--raw".into(), raw.clone()]), 2);
        assert_eq!(run(&["--raw".into(), "--kinds".into(), "law".into()]), 2);
        assert_eq!(run(&["--help".into(), "--raw".into(), raw.clone()]), 2);
        assert_eq!(run(&["--raw".into(), raw, "--date".into(), "2025-01-01junk".into()]), 2);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn issue_11_comment_entity_level_branch_zero_and_dollar_quote_boundaries() {
        // 1) 미닫힘 주석·CDATA 거부(음성), 속성 따옴표 안 `<!--` 보존 및 정상 주석 제거(양성)
        assert!(strip_xml_comments("<법령><!-- 미닫힘<공포번호>1</공포번호></법령>").is_err());
        assert!(strip_xml_comments("<법령><![CDATA[미닫힘</법령>").is_err());
        let kept = strip_xml_comments("<법령 비고=\"a<!--b\"><!--진짜주석--><공포번호>42</공포번호></법령>").unwrap();
        assert!(kept.contains("비고=\"a<!--b\"") && !kept.contains("진짜주석"));
        assert_eq!(xml_first_tag(&kept, &["공포번호"]).unwrap(), "42");

        // 2) NUL(`&#0;`·`&#x0;`) 및 부호(`&#+55;`) 거부(음성), 긴 앞자리 0 숫자 엔티티 해석(양성)
        assert_eq!(decode_xml_entities("앞&#0;뒤"), "앞&#0;뒤");
        assert_eq!(decode_xml_entities("앞&#x0000;뒤"), "앞&#x0000;뒤");
        assert_eq!(decode_xml_entities("&#+55;"), "&#+55;");
        assert_eq!(decode_xml_entities("&#0000000000000055;&#x00000000000037;"), "77");

        // 3) 위계 정규화: '헌법재판소법률'은 '법률'로, '헌법'·'대한민국헌법'은 '헌법'으로 분류
        assert_eq!(normalize_level("law", "헌법재판소법률").unwrap(), "법률");
        assert_eq!(normalize_level("law", "헌법").unwrap(), "헌법");
        assert_eq!(normalize_level("law", "대한민국헌법").unwrap(), "헌법");

        // 4) 부칙 `제1조의0` 본조 충돌 거부(음성), `제1조의2` 정상 수용(양성)
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let mut seen = HashMap::new();
        let mut dups = 0;
        assert!(extract_addenda_articles(
            "<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자><부칙공포번호>1</부칙공포번호><부칙내용>제1조의0(시행일) 시행한다.</부칙내용></부칙단위></부칙></법령>",
            "law:1", "law:001", eff, &mut seen, &mut dups
        ).is_err());
        let ok_rows = extract_addenda_articles(
            "<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자><부칙공포번호>1</부칙공포번호><부칙내용>제1조의2(적용례) 적용한다.</부칙내용></부칙단위></부칙></법령>",
            "law:1", "law:001", eff, &mut seen, &mut dups
        ).unwrap();
        assert_eq!((ok_rows[0].jo, ok_rows[0].jo_br), (1, 2));

        // 5) 식별자(`mst`·`law_id`) 내 `$$`·공백·제어문자 검증 거부 및 SQL 달러 인용 탈출 방지
        let prom = NaiveDate::from_ymd_opt(2024, 12, 1).unwrap();
        let mut bad_records = [mk_version("law:100$$inject", eff, prom, "1", "법률", "시험법")];
        assert!(validate_version_records(&bad_records).is_err());
        bad_records[0].mst = "law:100$klaw_do$x".into();
        let sql = build_load_sql(&bad_records, eff, &["law".into()], "note", Some(1));
        assert!(sql.contains("DO $klaw_do_1$ BEGIN") && sql.contains("END $klaw_do_1$;"), "{sql}");
    }

    #[test]
    fn issue_13_preserves_deleted_flag_on_items_and_subs() {
        let art = Art {
            code: klaw_xml::py::Int::Small(1000),
            title: "시험조".into(),
            text: "제1조(시험조)".into(),
            deleted: false,
            paras: vec![klaw_xml::Para {
                no: klaw_xml::py::Int::Small(1),
                text: "①".into(),
                deleted: false,
                items: vec![
                    klaw_xml::Item {
                        no: klaw_xml::py::Int::Small(1000),
                        text: "1. 삭제 <2020. 1. 1.>".into(),
                        deleted: true,
                        subs: vec![
                            klaw_xml::Sub {
                                no: klaw_xml::py::Int::Small(1),
                                text: "가. 삭제".into(),
                                deleted: true,
                            },
                            klaw_xml::Sub {
                                no: klaw_xml::py::Int::Small(2),
                                text: "나. 살아있음".into(),
                                deleted: false,
                            },
                        ],
                    },
                    klaw_xml::Item {
                        no: klaw_xml::py::Int::Small(2000),
                        text: "2. 살아있음".into(),
                        deleted: false,
                        subs: vec![klaw_xml::Sub {
                            no: klaw_xml::py::Int::Small(1),
                            text: "가. 삭제 <2021. 1. 1.>".into(),
                            deleted: true,
                        }],
                    },
                ],
            }],
            effective: None,
            note_date: None,
            note_detc: vec![],
            fine_text: None,
            no_sem: false,
            own_name: None,
        };
        let body = build_article_body_json(&art, 1000).unwrap();
        let items = body["paras"][0]["items"].as_array().unwrap();
        assert_eq!(items[0].get("deleted"), Some(&json!(true)));
        assert_eq!(items[0]["subs"][0].get("deleted"), Some(&json!(true)));
        assert!(items[0]["subs"][1].get("deleted").is_none());
        assert!(items[1].get("deleted").is_none());
        assert_eq!(items[1]["subs"][0].get("deleted"), Some(&json!(true)));
    }

    #[test]
    fn issue_45_cat1_text_paragraph_breaks_closing_ws_namespace_and_unclosed_tag() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let mut seen = HashMap::new();
        let mut dups = 0;
        // 양성: <p>/<div> 문단 경계 줄바꿈 분리, 닫힘 태그 공백(</ns:부칙 >), 네임스페이스 접두어(<ns:*>), &nbsp;
        let ns_xml = r#"<ns:법령 xmlns:ns="urn:klaw:test">
          <ns:부칙>
            <ns:부칙단위>
              <ns:부칙공포일자>20250101</ns:부칙공포일자 >
              <ns:부칙공포번호>7</ns:부칙공포번호
              >
              <ns:부칙내용><p>제1조(시행일)&nbsp;이 법은 <b>공포</b>한 날부터 시행한다.</p><div>제2조(적용례) 이 법 시행 후 적용한다.</div></ns:부칙내용 >
            </ns:부칙단위 >
          </ns:부칙 >
        </ns:법령>"#;
        let rows = extract_addenda_articles(ns_xml, "law:1", "law:001", eff, &mut seen, &mut dups).unwrap();
        assert_eq!(rows.len(), 2, "문단 태그 경계에서 제1조·제2조가 분리되어야 함: {:?}", rows.iter().map(|r| &r.text).collect::<Vec<_>>());
        assert_eq!(rows[0].part, "부칙:20250101/7");
        assert_eq!((rows[0].jo, rows[0].title.as_str()), (1, "시행일"));
        assert!(rows[0].text.contains("공포한") && rows[0].text.contains('\u{00a0}'));
        assert_eq!((rows[1].jo, rows[1].title.as_str()), (2, "적용례"));

        // 음성: 미닫힘 `<`·CDATA·불일치 네임스페이스 닫힘·잘못된 닫힘 태그 토큰 거부
        assert!(xml_text_content("앞 텍스트<미닫힘 뒤 텍스트").is_err());
        assert!(xml_text_content("<![CDATA[미닫힘").is_err());
        assert!(xml_tag_blocks("<ns:부칙>안</other:부칙>", "부칙").is_err());
        assert!(xml_tag_blocks("<부칙>안</부칙 쓰레기>", "부칙").is_err());
    }

    #[test]
    fn issue_45_cat2_header_meta_isolation_and_normalize_level_boundaries() {
        // 양성: 헤더에 공포일자·공포번호가 없어도 부칙 안 동명 태그를 판본 메타데이터로 훔치지 않음
        let tmp = std::env::temp_dir().join(format!("klaw_db_45_cat2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let xml_path = tmp.join("header_iso.xml");
        let xml = r#"<법령>
          <기본정보><법령ID>007777</법령ID><법령일련번호>777</법령일련번호><법령명_한글>메타격리시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250301</시행일자></기본정보>
          <조문><조문단위><조문번호>1</조문번호><조문여부>조문</조문여부><조문내용>제1조(목적) 목적이다.</조문내용></조문단위></조문>
          <부칙><부칙단위><공포일자>19990101</공포일자><공포번호>99999</공포번호><시행일자>19990101</시행일자><부칙내용>제1조(시행일) 시행한다.</부칙내용></부칙단위></부칙>
        </법령>"#;
        fs::write(&xml_path, xml).unwrap();
        let rec = extract_version_record(&xml_path, "law", NaiveDate::from_ymd_opt(2026, 12, 25).unwrap()).unwrap();
        assert_eq!(rec.promulgated, None, "부칙 안 <공포일자> 가 본칙 메타로 채택되면 안 됨");
        assert_eq!(rec.promul_no, "", "부칙 안 <공포번호> 가 본칙 메타로 채택되면 안 됨");
        assert_eq!(rec.effective, NaiveDate::from_ymd_opt(2025, 3, 1).unwrap());
        let _ = fs::remove_dir_all(&tmp);

        // 양성: admrul·ordin·law 정식 종류
        assert_eq!(normalize_level("admrul", "훈령").unwrap(), "행정규칙");
        assert_eq!(normalize_level("admrul", "학교규정").unwrap(), "행정규칙");
        assert_eq!(normalize_level("ordin", "규칙폐지조례").unwrap(), "조례");
        assert_eq!(normalize_level("ordin", "조례시행규칙").unwrap(), "규칙");

        // 음성: admrul 빈 값·법률·조례·미지, ordin 모호 표기, law 미지·타 종류 거부
        for bad_adm in ["", "   ", "법률", "대통령령", "조례", "대법원규칙", "알수없는종류"] {
            assert!(normalize_level("admrul", bad_adm).is_err(), "admrul 이 {bad_adm:?} 를 통과시킴");
        }
        assert!(normalize_level("ordin", "조례와 규칙").is_err());
        for bad_law in ["알수없는종류", "고시", "훈령", "조례"] {
            assert!(normalize_level("law", bad_law).is_err(), "law 가 {bad_law:?} 를 통과시킴");
        }
    }

    #[test]
    fn issue_45_cat2_admrul_school_public_kind_keywords_match_kdocs_level() {
        // 양성: klaw-xml `kdocs::level_of` 가 행정규칙(4)으로 분류하는 학칙·학교*·공단·공공기관 종류
        for ok in [
            "학칙",
            "학교",
            "학교규정",
            "학교규칙",
            "학교지침",
            "공단",
            "공공기관",
            "공단규정",
            "공공기관 운영규정",
        ] {
            assert_eq!(
                normalize_level("admrul", ok).unwrap(),
                "행정규칙",
                "admrul 이 {ok:?} 를 거부함"
            );
        }
        // 음성: 빈 값·법령/자치법규 종류·미지 종류는 admrul 로 접지 않는다
        for bad in [
            "",
            "   ",
            "법률",
            "대통령령",
            "조례",
            "대법원규칙",
            "감사원규칙",
            "알수없는종류",
        ] {
            assert!(
                normalize_level("admrul", bad).is_err(),
                "admrul 이 {bad:?} 를 통과시킴"
            );
        }
    }

    #[test]
    fn issue_45_cat3_addendum_part_disjointness_bigint_promul_meta_leak_and_deleted_guard() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let mut seen = HashMap::new();
        let mut dups = 0;
        // 양성 1: 날짜만 있는 단위와 번호만 있는 단위의 part 비충돌 + 부칙 기타 메타 태그 비누수 + 경과조치 (삭제) 오판 방지
        let xml = r#"<법령><부칙>
          <부칙단위>
            <부칙공포일자>20250101</부칙공포일자>
            <부칙시행일자>20250701</부칙시행일자>
            <부칙일련번호>101</부칙일련번호>
            <시행일자>20250701</시행일자>
            <부칙내용>제1조(시행일) 시행한다.
제2조(경과조치) 종전의 제5조(삭제)에 따른 처분은 유효하다.
제3조 삭제 &lt;2025. 1. 1.&gt;</부칙내용>
          </부칙단위>
          <부칙단위>
            <부칙공포번호>20250101</부칙공포번호>
            <부칙내용>제1조(시행일) 번호 단위 시행일이다.</부칙내용>
          </부칙단위>
        </부칙></법령>"#;
        let rows = extract_addenda_articles(xml, "law:1", "law:001", eff, &mut seen, &mut dups).unwrap();
        assert_eq!(dups, 0, "날짜 단위와 번호 단위의 part 가 충돌하면 안 됨");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].part, "부칙:20250101");
        assert!(!rows[0].text.contains("20250701") && !rows[0].text.contains("101"), "부칙 메타 누수: {}", rows[0].text);
        assert_eq!(rows[1].body["deleted"], json!(false), "경과조치 본문 속 (삭제) 인용이 deleted 로 오판됨");
        assert_eq!(rows[2].body["deleted"], json!(true), "실제 삭제 조문은 deleted 여야 함");
        assert_eq!(rows[3].part, "부칙:/20250101");
        assert_ne!(rows[0].part, rows[3].part);

        // 양성 2: u64 초과 공포번호(9가 26개)의 앞자리 0 정규화 일치
        let big_a = "<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자><부칙공포번호>00099999999999999999999999999</부칙공포번호><부칙내용>제1조(시행일) 가.</부칙내용></부칙단위></부칙></법령>";
        let big_b = "<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자><부칙공포번호>99999999999999999999999999</부칙공포번호><부칙내용>제1조(시행일) 가.</부칙내용></부칙단위></부칙></법령>";
        let ra = extract_addenda_articles(big_a, "law:1", "law:001", eff, &mut HashMap::new(), &mut 0).unwrap();
        let rb = extract_addenda_articles(big_b, "law:1", "law:001", eff, &mut HashMap::new(), &mut 0).unwrap();
        assert_eq!(ra[0].part, rb[0].part);

        // 음성: 부칙 제0조 표제 침묵 흡수 차단
        let zero_xml = "<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자><부칙내용>제1조(시행일) 시행한다.\n제0조(무효) 흡수되면 안 된다.</부칙내용></부칙단위></부칙></법령>";
        assert!(extract_addenda_articles(zero_xml, "law:1", "law:001", eff, &mut HashMap::new(), &mut 0).is_err());
    }

    #[test]
    fn issue_45_cat3_zero_article_addendum_header_forms_fail_closed() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let mk = |body: &str| {
            format!("<법령><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자><부칙내용>{body}</부칙내용></부칙단위></부칙></법령>")
        };
        let parse = |body: &str| {
            extract_addenda_articles(
                &mk(body),
                "law:1",
                "law:001",
                eff,
                &mut HashMap::new(),
                &mut 0,
            )
        };
        // 음성: 줄 끝 `제0조`·`제0조의2`, 첫 줄, 표제·원문자·항 인용·공백 변형까지 모든 형태를 거부
        for (label, body) in [
            ("prev-article-eol", "제1조(시행일) 시행한다.\n제0조"),
            ("first-line-eol", "제0조"),
            ("branch-eol", "제1조(시행일) 시행한다.\n제0조의2"),
            ("titled", "제1조(시행일) 시행한다.\n제0조(무효) 흡수되면 안 된다."),
            ("circled", "제1조(시행일) 시행한다.\n제0조 ①흡수"),
            ("paragraph-citation", "제1조(시행일) 시행한다.\n제0조 제2항 흡수?"),
            ("spaced-suffix", "제1조(시행일) 시행한다.\n제0조 에 따른다"),
            ("leading-zero", "제00조"),
            ("spaced", "제 0 조"),
        ] {
            assert!(parse(body).is_err(), "음성 대조 {label} 가 통과함: {body}");
        }

        // 양성: 정상 부칙 조문은 표제·무표제·가지번호 모두 그대로 분리된다
        let rows = parse("제1조(시행일) 시행한다.\n제2조(적용례) 적용한다.").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].jo, rows[0].title.as_str()), (1, "시행일"));
        assert_eq!((rows[1].jo, rows[1].title.as_str()), (2, "적용례"));
        let rows = parse("제1조 시행한다.\n제2조 적용한다.").unwrap();
        assert_eq!(rows.len(), 2);
        let rows = parse("제1조의2(준용) 준용한다.").unwrap();
        assert_eq!((rows[0].jo, rows[0].jo_br), (1, 2));
        // 양성: 본문 중간의 `제0조` 언급은 조 표제가 아니므로 막지 않는다
        let rows = parse("제1조(목적) 이 조는 제0조 표기의 예를 다룬다.").unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].text.contains("제0조"));
        // 양성: 선행 숫자가 1자리 0이 아닌 조 번호는 정상 헤더
        let rows = parse("제10조(경과조치) 적용한다.").unwrap();
        assert_eq!((rows[0].jo, rows[0].title.as_str()), (10, "경과조치"));
    }

    #[test]
    fn issue_45_cat4_single_read_non_utf8_dir_same_version_conflict_and_ghost_cleanup() {
        let eff = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let prom = NaiveDate::from_ymd_opt(2024, 12, 1).unwrap();

        // 음성 1: 같은 시행일·공포정보·mst·raw_hash 여도 이름·위계가 다르면 침묵 폐기 금지
        let a = mk_version("law:100", eff, prom, "1", "법률", "본문");
        let mut b = mk_version("law:100", eff, prom, "1", "대통령령", "본문");
        b.raw_hash = a.raw_hash.clone();
        assert!(assign_valid_ranges(vec![a, b]).is_err());

        // 음성 2: 같은 시행일에서 한쪽만 공포일자가 없으면 선후 모호 충돌로 거부
        let with_prom = mk_version("law:100", eff, prom, "1", "법률", "본문");
        let mut without_prom = mk_version("law:200", eff, prom, "2", "법률", "본문2");
        without_prom.promulgated = None;
        assert!(assign_valid_ranges(vec![with_prom, without_prom]).is_err());

        // 양성/음성 3: u64 초과 공포번호(9가 26개) 앞자리 0 동등성(충돌 검출) 및 수치 순서(10^25 > 9*10^24)
        let big1 = mk_version("law:100", eff, prom, "00099999999999999999999999999", "법률", "갑");
        let big2 = mk_version("law:200", eff, prom, "99999999999999999999999999", "법률", "을");
        assert!(assign_valid_ranges(vec![big1, big2]).is_err());
        let smaller = mk_version("law:100", eff, prom, "9000000000000000000000000", "법률", "작은번호");
        let larger = mk_version("law:200", eff, prom, "10000000000000000000000000", "법률", "큰번호");
        let kept = assign_valid_ranges(vec![larger, smaller]).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].mst, "law:200");

        // 양성 4: 미래 조문만 있어 제외된 중간 판본(유령 판본)이 적재 SQL 에서 명시 삭제 + outbox delete 기록됨
        let first = mk_version("law:100", eff, prom, "1", "법률", "첫판");
        let mut ghost = mk_version("law:200", NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(), prom, "2", "법률", "유령판");
        ghost.articles[0].effective = Some(NaiveDate::from_ymd_opt(2028, 1, 1).unwrap());
        let last = mk_version("law:300", NaiveDate::from_ymd_opt(2027, 1, 1).unwrap(), prom, "3", "법률", "막판");
        let (resolved, dropped) = assign_valid_ranges_with_dropped(vec![first, ghost, last]).unwrap();
        assert_eq!(dropped, vec![("law:001234".to_string(), "law:200".to_string())]);
        let sql = build_load_sql_with_dropped(&resolved, &dropped, eff, &["law".into()], "ghost-test", Some(1));
        assert!(
            sql.contains("DELETE FROM public.law_version WHERE law_id = 'law:001234' AND mst = 'law:200' RETURNING mst) INSERT INTO public.es_outbox (mst, op) SELECT mst, 'delete' FROM _del_ghost;"),
            "유령 판본 삭제 SQL 누락: {sql}"
        );

        // 음성 5: 항·호·목 음수 번호 거부
        let bad_art = Art {
            code: klaw_xml::py::Int::Small(1000),
            title: "음수항".into(),
            text: "제1조".into(),
            deleted: false,
            paras: vec![klaw_xml::Para {
                no: klaw_xml::py::Int::Small(-1),
                text: "음수".into(),
                deleted: false,
                items: vec![],
            }],
            effective: None,
            note_date: None,
            note_detc: vec![],
            fine_text: None,
            no_sem: false,
            own_name: None,
        };
        assert!(build_article_body_json(&bad_art, 1000).is_err());

        // 양성 6: 비UTF-8 상위 디렉터리 경로에서도 단일 버퍼 파싱으로 손실 재오픈 없이 적재 성공
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;
            let base = std::env::temp_dir().join(format!("klaw_db_45_nonutf8_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).unwrap();
            let non_utf8_dir = base.join(OsString::from_vec(b"dir_\xff_raw".to_vec()));
            if fs::create_dir_all(&non_utf8_dir).is_ok() {
                let xml_file = non_utf8_dir.join("12345.xml");
                fs::write(
                    &xml_file,
                    r#"<법령><기본정보><법령ID>001234</법령ID><법령일련번호>12345</법령일련번호><법령명_한글>비유티에프경로법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자></기본정보><조문><조문단위><조문번호>1</조문번호><조문내용>제1조(목적) 목적이다.</조문내용></조문단위></조문></법령>"#,
                )
                .unwrap();
                let rec = extract_version_record(&xml_file, "law", eff).unwrap();
                assert_eq!(rec.mst, "law:12345");
            }
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[cfg(unix)]
    #[test]
    fn issue_45_cat5_discover_symlinks_fifo_and_kind_dir_non_dir_guard() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        unsafe extern "C" {
            fn mkfifo(pathname: *const i8, mode: u32) -> i32;
        }

        let tmp = std::env::temp_dir().join(format!("klaw_db_45_cat5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("law/body")).unwrap();
        fs::create_dir_all(tmp.join("ext_pool")).unwrap();
        fs::write(tmp.join("law/body/a.xml"), "<법령/>").unwrap();
        fs::write(tmp.join("law/.hidden.xml"), "<법령/>").unwrap();
        fs::write(tmp.join("ext_pool/linked.xml"), "<법령/>").unwrap();

        // 양성: 심볼릭 링크 하위 폴더 순회 + .xml 심볼릭 링크 별칭 중복 제거 + 숨은 .xml 포함
        std::os::unix::fs::symlink(tmp.join("ext_pool"), tmp.join("law/linked_sub")).unwrap();
        std::os::unix::fs::symlink(tmp.join("law/body/a.xml"), tmp.join("law/alias_a.xml")).unwrap();
        let found = discover_xml_files(&tmp, "law").unwrap();
        assert_eq!(found.len(), 3, "a.xml(별칭 중복제거 1회) + .hidden.xml + linked_sub/linked.xml = 3개여야 함: {found:?}");

        // 음성 1: 심볼릭 링크 디렉터리 순환 거부
        let cycle_root = tmp.join("cycle_raw");
        fs::create_dir_all(cycle_root.join("law/sub")).unwrap();
        std::os::unix::fs::symlink(cycle_root.join("law"), cycle_root.join("law/sub/back")).unwrap();
        assert!(discover_xml_files(&cycle_root, "law").is_err());

        // 음성 2: FIFO(.xml) 무기한 대기 없이 즉시 거부
        let fifo_root = tmp.join("fifo_raw");
        fs::create_dir_all(fifo_root.join("law")).unwrap();
        let fifo_path = fifo_root.join("law/hang.xml");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(discover_xml_files(&fifo_root, "law").is_err());

        // 음성 3: 종류 경로(`raw/ordin`)가 디렉터리가 아닌 일반 파일일 때 루트 stray XML 로 폴백 금지
        let file_kind_root = tmp.join("file_kind_raw");
        fs::create_dir_all(&file_kind_root).unwrap();
        fs::write(file_kind_root.join("ordin"), "not-a-dir").unwrap();
        fs::write(file_kind_root.join("stray.xml"), "<법령/>").unwrap();
        assert!(discover_xml_files(&file_kind_root, "ordin").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn issue_45_cat6_sql_guards_validate_records_and_cli_boundaries() {
        let eff1 = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
        let eff2 = NaiveDate::from_ymd_opt(2027, 1, 1).unwrap();
        let prom = NaiveDate::from_ymd_opt(2024, 12, 1).unwrap();

        // 양성: 닫힌 구간 LEAST 캡, law.level 후퇴 방지 가드, load_log running 가드 및 pg_locks 잔류 정리 가드
        let r1 = mk_version("law:100", eff1, prom, "1", "대통령령", "구판");
        let r2 = mk_version("law:300", eff2, prom, "2", "법률", "신판");
        let resolved = assign_valid_ranges(vec![r1, r2]).unwrap();
        let sql = build_load_sql(&resolved, eff2, &["law".into()], "cat6", None);
        assert!(
            sql.contains("WHERE NOT EXISTS (SELECT 1 FROM public.law_version lv WHERE lv.law_id = EXCLUDED.law_id AND lv.effective > '2027-01-01'::date)"),
            "law.level 위계 후퇴 방지 조건 누락: {sql}"
        );
        assert!(
            sql.contains("COALESCE(LEAST('2027-01-01'::date, (SELECT effective FROM public.law_version"),
            "닫힌 구간 DB 중간 판본 LEAST 캡 누락: {sql}"
        );
        assert!(
            sql.contains("objid = 6950001") && sql.contains("GREATEST(now(), started_at)"),
            "잔류 정리 동시 적재 잠금·시각 단조 가드 누락: {sql}"
        );

        // 음성: validate_version_records 사전 계약 검증(해시 형식·빈 이름·조문 소속 불일치·조문 PK 중복)
        let mut bad_hash = mk_version("law:100", eff1, prom, "1", "법률", "본문");
        bad_hash.raw_hash = "NOT_HEX_64".into();
        assert!(validate_version_records(&[bad_hash]).is_err());

        let mut bad_name = mk_version("law:100", eff1, prom, "1", "법률", "본문");
        bad_name.name = "   ".into();
        assert!(validate_version_records(&[bad_name]).is_err());

        let mut bad_owner = mk_version("law:100", eff1, prom, "1", "법률", "본문");
        bad_owner.articles[0].mst = "law:999".into();
        assert!(validate_version_records(&[bad_owner]).is_err());

        let mut dup_pk = mk_version("law:100", eff1, prom, "1", "법률", "본문");
        let cloned = dup_pk.articles[0].clone();
        dup_pk.articles.push(cloned);
        assert!(validate_version_records(&[dup_pk]).is_err());

        // 양성/음성: CLI `--note=--메모` 인라인 값 수용, 기존 파일 권한 보존, `--dsn`+`--psql-cmd` / `--sql-out`+`--dsn` 배타 거부
        let tmp = std::env::temp_dir().join(format!("klaw_db_45_cli_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("law")).unwrap();
        fs::write(
            tmp.join("law/1.xml"),
            r#"<법령><기본정보><법령ID>001234</법령ID><법령일련번호>1</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자></기본정보><조문><조문단위><조문번호>1</조문번호><조문내용>제1조(목적) 목적이다.</조문내용></조문단위></조문></법령>"#,
        )
        .unwrap();
        let out = tmp.join("out.sql");
        fs::write(&out, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&out, fs::Permissions::from_mode(0o640)).unwrap();
        }
        let raw_s = tmp.to_string_lossy().into_owned();
        let out_s = out.to_string_lossy().into_owned();
        assert_eq!(
            run(&[
                "--raw".into(),
                raw_s.clone(),
                "--dsn".into(),
                "dbname=a".into(),
                "--psql-cmd".into(),
                "psql".into(),
            ]),
            2
        );
        assert_eq!(
            run(&[
                "--raw".into(),
                raw_s.clone(),
                "--sql-out".into(),
                out_s.clone(),
                "--dsn".into(),
                "dbname=a".into(),
            ]),
            2
        );
        assert_eq!(
            run(&[
                "--raw".into(),
                raw_s,
                "--date".into(),
                "2026-12-25".into(),
                "--note=--하이픈메모".into(),
                "--sql-out".into(),
                out_s,
            ]),
            0
        );
        let written = fs::read_to_string(&out).unwrap();
        assert!(written.contains("'--하이픈메모'"), "{written}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640, "--sql-out 기존 파일 권한이 유지되어야 함");
        }
        let _ = fs::remove_dir_all(&tmp);
    }

}
