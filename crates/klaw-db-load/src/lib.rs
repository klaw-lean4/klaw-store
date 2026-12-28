//! `#388` Part 5 (Plane 2) / `#366` 트랙 4: `klaw-xml` 직결 PostgreSQL 17+ 스트리밍 `COPY BINARY` & 멱등 SQL 적재기.

pub mod copy_bin;

use copy_bin::{PgCopyBinaryWriter, PgDate};
use klaw_xml::{parse_law_bytes, Art, Law};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const INFO_TAGS: &[&str] = &["기본정보", "자치법규기본정보", "행정규칙기본정보"];
const ID_TAGS_HEADER: &[&str] = &[
    "법령ID",
    "자치법규ID",
    "행정규칙ID",
    "법령일련번호",
    "자치법규일련번호",
    "행정규칙일련번호",
];
const EFF_TAGS_HEADER: &[&str] = &["시행일자", "시행일자_", "발령일자"];
const PROMUL_DATE_TAGS: &[&str] = &["공포일자", "발령일자"];
const PROMUL_NO_TAGS: &[&str] = &["공포번호", "발령번호"];
const SERIAL_TAGS: &[&str] = &["법령일련번호", "행정규칙일련번호", "자치법규일련번호"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleRow {
    pub mst: String,
    pub law_id: String,
    pub part: String,
    pub jo: i32,
    pub jo_br: i32,
    pub ord: i32,
    pub effective: Option<PgDate>,
    pub valid_start: PgDate,
    pub valid_end: Option<PgDate>,
    pub title: String,
    pub body_json: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRecord {
    pub mst: String,
    pub law_id: String,
    pub kind: String,
    pub level: String,
    pub name: String,
    pub promulgated: Option<PgDate>,
    pub promul_no: String,
    pub effective: PgDate,
    pub valid_start: PgDate,
    pub valid_end: Option<PgDate>,
    pub raw_hash: String,
    pub fetched_on: PgDate,
    pub raw_xml: Vec<u8>,
    pub articles: Vec<ArticleRow>,
    pub dup_articles: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyBundleSummary {
    pub files_loaded: usize,
    pub laws_loaded: usize,
    pub articles_loaded: usize,
    pub dup_articles: usize,
    #[serde(default)]
    pub edges_loaded: usize,
    #[serde(default)]
    pub norms_loaded: usize,
    #[serde(default)]
    pub findings_loaded: usize,
    #[serde(default)]
    pub abrv_loaded: usize,
    #[serde(default)]
    pub del_history_loaded: usize,
    #[serde(default)]
    pub snap_targets_loaded: usize,
    #[serde(default)]
    pub snap_catalog_loaded: usize,
    pub copy_files: Vec<String>,
    pub sql_script: String,
}

/// 93종 풀 스냅샷 디렉터리명을 Plane 2 정규 `kind` (`law` | `admrul` | `ordin`) 및 MST 충돌 우선순위(낮을수록 우선)로 매핑한다.
pub fn canonical_db_kind_and_priority(raw_source: &str) -> (&'static str, u8) {
    match raw_source.trim() {
        "law" => ("law", 0),
        "eflaw_current" => ("law", 1),
        "eflaw_upcoming" => ("law", 2),
        "eflaw_history" => ("law", 3),
        "admrul" => ("admrul", 0),
        "school" => ("admrul", 1),
        "public" => ("admrul", 2),
        "pi" => ("admrul", 3),
        "ordin" => ("ordin", 0),
        other if other.contains("ordin") => ("ordin", 9),
        other if other.contains("adm") => ("admrul", 9),
        _ => ("law", 9),
    }
}

/// `--kinds all-laws` (또는 `full`) 별칭을 93종 스냅샷의 전체 법령·연혁·예정·행정규칙·학칙/공단·자치법규 디렉터리 목록으로 확장한다.
pub fn expand_requested_kinds(kinds: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for k in kinds {
        let t = k.trim();
        if matches!(t, "all-laws" | "all_laws" | "full") {
            for s in [
                "law",
                "eflaw_current",
                "eflaw_upcoming",
                "eflaw_history",
                "admrul",
                "school",
                "public",
                "pi",
                "ordin",
            ] {
                if !out.iter().any(|x| x == s) {
                    out.push(s.to_string());
                }
            }
        } else if !t.is_empty() && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

/// 법종구분 문자열을 7단계 위계 이름으로 정규화한다 (`db/loader.py` 동치).
pub fn normalize_level(kind: &str, raw_kind: &str) -> String {
    let rk = raw_kind.trim();
    if kind == "admrul" {
        return "행정규칙".into();
    }
    if kind == "ordin" {
        return if rk.contains("규칙") {
            "규칙".into()
        } else {
            "조례".into()
        };
    }
    if rk.contains("헌법") {
        "헌법".into()
    } else if rk.contains("법률") {
        "법률".into()
    } else if rk.contains("대통령령") || rk.contains("긴급명령") || rk.contains("긴급재정") {
        "대통령령".into()
    } else if rk.contains("총리령") || rk.contains("부령") || rk.contains("규칙") {
        "총리령·부령".into()
    } else if rk.is_empty() {
        "법률".into()
    } else {
        rk.to_string()
    }
}

pub fn format_daterange(start: PgDate, end: Option<PgDate>) -> String {
    match end {
        None => format!("[{},)", start.iso()),
        Some(ub) => format!("[{},{})", start.iso(), ub.iso()),
    }
}

fn article_plain_text(art: &Art) -> String {
    let mut parts = Vec::new();
    let t = art.text.trim();
    if !t.is_empty() {
        parts.push(t.to_string());
    }
    for p in &art.paras {
        let pt = p.text.trim();
        if !pt.is_empty() {
            parts.push(pt.to_string());
        }
        for it in &p.items {
            let it_t = it.text.trim();
            if !it_t.is_empty() {
                parts.push(it_t.to_string());
            }
            for sub in &it.subs {
                let st = sub.text.trim();
                if !st.is_empty() {
                    parts.push(st.to_string());
                }
            }
        }
    }
    parts.join("\n")
}

fn int_to_i64(v: &klaw_xml::py::Int) -> i64 {
    match v {
        klaw_xml::py::Int::Small(x) => *x,
        klaw_xml::py::Int::Big(s) => s.parse::<i64>().unwrap_or(0),
    }
}

fn article_body_json(art: &Art) -> Result<String, String> {
    let mut law_stub = String::new();
    // klaw-xml AST 와 동일한 JSON 구조를 보장하기 위해 serde_json::Value 로 직렬화한다.
    let paras: Vec<Value> = art
        .paras
        .iter()
        .map(|p| {
            let items: Vec<Value> = p
                .items
                .iter()
                .map(|it| {
                    let subs: Vec<Value> = it
                        .subs
                        .iter()
                        .map(|s| {
                            let mut sub_json = json!({
                                "no": int_to_i64(&s.no),
                                "text": s.text,
                            });
                            if s.deleted {
                                sub_json["deleted"] = json!(true);
                            }
                            sub_json
                        })
                        .collect();
                    let mut item_json = json!({
                        "no": int_to_i64(&it.no),
                        "text": it.text,
                        "subs": subs,
                    });
                    if it.deleted {
                        item_json["deleted"] = json!(true);
                    }
                    item_json
                })
                .collect();
            json!({
                "no": int_to_i64(&p.no),
                "text": p.text,
                "deleted": p.deleted,
                "items": items,
            })
        })
        .collect();
    let code_i64 = int_to_i64(&art.code);
    let body = json!({
        "code": code_i64,
        "title": art.title,
        "text": art.text,
        "deleted": art.deleted,
        "paras": paras,
    });
    law_stub.push_str(&serde_json::to_string(&body).map_err(|e| e.to_string())?);
    Ok(law_stub)
}

fn slice_info_xml_fragment(xml_str: &str) -> Option<&str> {
    for &tag in INFO_TAGS {
        let open_pat = format!("<{tag}");
        let Some(open_pos) = xml_str.find(&open_pat) else {
            continue;
        };
        let Some(&after_name) = xml_str.as_bytes().get(open_pos + open_pat.len()) else {
            continue;
        };
        if !matches!(after_name, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let prefix = &xml_str[..open_pos];
        if prefix.contains("<!--") || prefix.contains("<![CDATA[") || prefix.contains("<!DOCTYPE") {
            return None;
        }
        let close_pat = format!("</{tag}>");
        let Some(rel_close) = xml_str[open_pos..].find(&close_pat) else {
            continue;
        };
        let end_pos = open_pos + rel_close + close_pat.len();
        return Some(&xml_str[open_pos..end_pos]);
    }
    None
}

fn extract_info_from_node(info: roxmltree::Node<'_, '_>) -> (String, Option<PgDate>, String) {
    let first_tag = |tags: &[&str]| -> String {
        for &t in tags {
            if let Some(el) = info
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == t)
            {
                if let Some(txt) = el.text() {
                    let trimmed = txt.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }
        String::new()
    };
    let serial = first_tag(SERIAL_TAGS);
    let prom_date = PgDate::parse_flexible(&first_tag(PROMUL_DATE_TAGS));
    let prom_no = first_tag(PROMUL_NO_TAGS);
    (serial, prom_date, prom_no)
}

fn extract_xml_info_fields(raw_xml: &[u8]) -> (String, Option<PgDate>, String) {
    let Ok(xml_str) = std::str::from_utf8(raw_xml) else {
        return (String::new(), None, String::new());
    };
    if let Some(frag) = slice_info_xml_fragment(xml_str) {
        if let Ok(doc) = roxmltree::Document::parse(frag) {
            return extract_info_from_node(doc.root_element());
        }
    }
    let Ok(doc) = roxmltree::Document::parse(xml_str) else {
        return (String::new(), None, String::new());
    };
    let root = doc.root_element();
    let info = INFO_TAGS
        .iter()
        .find_map(|tag| root.children().find(|n| n.is_element() && n.tag_name().name() == *tag))
        .unwrap_or(root);
    extract_info_from_node(info)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// PostgreSQL B-tree 인덱스 키 상한(2,704 B) 초과를 원천 차단하고 SQL 백필(`004_snapshot_ext.sql`)과
/// 100% 동일한 결과를 보장하기 위해, 256 B 이하 키는 원문 그대로 사용하고 초과 키는
/// 앞 32 글자(`left(serial, 32)`, 최대 128 B) + `#sha256:<64-hex>`(최대 200 B)로 축약한다.
pub fn bounded_btree_key(raw: &str) -> String {
    const MAX_BTREE_KEY_BYTES: usize = 256;
    if raw.len() <= MAX_BTREE_KEY_BYTES {
        return raw.to_string();
    }
    let end = raw
        .char_indices()
        .nth(32)
        .map(|(idx, _)| idx)
        .unwrap_or(raw.len());
    format!("{}#sha256:{}", &raw[..end], sha256_hex(raw.as_bytes()))
}

/// 원문 XML 바이트를 `klaw-xml` 로 파싱해 Plane 2 `VersionRecord` 로 변환한다.
pub fn extract_version_record_bytes(
    xml_path: &Path,
    raw_xml: Vec<u8>,
    kind: &str,
    fetched_on: PgDate,
) -> Result<VersionRecord, String> {
    let (canon_kind, _) = canonical_db_kind_and_priority(kind);
    let path_str = xml_path.to_string_lossy();
    // 기본 이름공간(`xmlns="…"`)이 붙은 원문은 `klaw-xml` 이 "no law metadata or articles" 로 거부한다.
    // 수집 원문에 그런 파일이 섞여 있으므로, 그때는 파일 이름(stem)만 법령ID 로 둔 빈 골격으로 읽고
    // 일련번호·공포일·법령명은 아래 `extract_xml_info_fields` 가 원문에서 직접 뽑는다 (#388).
    let parsed: Law = match parse_law_bytes(&path_str, &raw_xml, false, None, false) {
        Ok(l) => l,
        Err(e) if e.contains("empty root XML") => {
            let stem = xml_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown");
            let stub = format!(
                "<법령><기본정보><법령ID>{stem}</법령ID></기본정보></법령>"
            );
            let mut l = parse_law_bytes(&path_str, stub.as_bytes(), false, None, false)?;
            // 해시는 원문 기준으로 다시 계산한다.
            l.sha256.clear();
            l
        }
        Err(e) => return Err(e),
    };
    if parsed.id.trim().is_empty() {
        return Err(format!("법령ID가 비어 있음: {}", xml_path.display()));
    }
    let raw_hash = if parsed.sha256.len() == 64 {
        parsed.sha256
    } else {
        sha256_hex(&raw_xml)
    };
    let stem = xml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");
    let (serial_xml, promulgated, promul_no) = extract_xml_info_fields(&raw_xml);
    let serial = if serial_xml.is_empty() {
        stem.to_string()
    } else {
        serial_xml
    };
    let law_id = format!("{canon_kind}:{}", parsed.id.trim());
    let mst = format!("{canon_kind}:{serial}");
    let effective = PgDate::parse_flexible(&parsed.effective)
        .or(promulgated)
        .unwrap_or(fetched_on);
    let level = normalize_level(canon_kind, &parsed.kind);
    let name = if parsed.name.trim().is_empty() {
        stem.to_string()
    } else {
        parsed.name.trim().to_string()
    };

    let mut seen_counts: HashMap<(String, i32, i32), i32> = HashMap::new();
    let mut articles = Vec::with_capacity(parsed.articles.len());
    let mut dup_articles = 0usize;

    for art in &parsed.articles {
        let code_i64 = int_to_i64(&art.code);
        let jo = code_i64.div_euclid(1000) as i32;
        let jo_br = code_i64.rem_euclid(1000) as i32;
        let part = "본칙".to_string();
        let key = (part.clone(), jo, jo_br);
        let ord = *seen_counts.get(&key).unwrap_or(&0);
        seen_counts.insert(key, ord + 1);
        if ord > 0 {
            dup_articles += 1;
        }
        let art_eff = art.effective.as_deref().and_then(PgDate::parse_flexible);
        let body_json = article_body_json(art)?;
        let text = article_plain_text(art);
        articles.push(ArticleRow {
            mst: mst.clone(),
            law_id: law_id.clone(),
            part,
            jo,
            jo_br,
            ord,
            effective: art_eff,
            valid_start: art_eff.unwrap_or(effective),
            valid_end: None,
            title: art.title.clone(),
            body_json,
            text,
        });
    }

    Ok(VersionRecord {
        mst,
        law_id,
        kind: canon_kind.to_string(),
        level,
        name,
        promulgated,
        promul_no,
        effective,
        valid_start: effective,
        valid_end: None,
        raw_hash,
        fetched_on,
        raw_xml,
        articles,
        dup_articles,
    })
}

pub fn extract_version_record(xml_path: &Path, kind: &str, fetched_on: PgDate) -> Result<VersionRecord, String> {
    let raw_xml = fs::read(xml_path).map_err(|e| format!("{}: {e}", xml_path.display()))?;
    extract_version_record_bytes(xml_path, raw_xml, kind, fetched_on)
}

/// 동일 `law_id` 의 판본들을 시행일 순으로 정렬해 `EXCLUDE USING gist (law_id WITH =, valid WITH &&)` 위반이 없도록
/// `[eff_i, eff_{i+1})` 반열린 구간을 결정적으로 부여한다.
pub fn assign_valid_ranges(records: Vec<VersionRecord>) -> Vec<VersionRecord> {
    // 1차: 동일 mst PK 중복 제거 (먼저 들어온 상위 우선순위 소스 유지)
    let mut seen_msts: HashSet<String> = HashSet::with_capacity(records.len());
    let mut by_law: BTreeMap<String, Vec<VersionRecord>> = BTreeMap::new();
    for r in records {
        if seen_msts.insert(r.mst.clone()) {
            by_law.entry(r.law_id.clone()).or_default().push(r);
        }
    }

    let min_date = PgDate::new(1900, 1, 1).unwrap();
    let mut out = Vec::new();
    for (_law_id, mut vers) in by_law {
        vers.sort_by(|a, b| {
            a.effective
                .cmp(&b.effective)
                .then_with(|| a.promulgated.unwrap_or(min_date).cmp(&b.promulgated.unwrap_or(min_date)))
                .then_with(|| a.mst.cmp(&b.mst))
        });
        let mut deduped: Vec<VersionRecord> = Vec::with_capacity(vers.len());
        for v in vers {
            if let Some(last) = deduped.last_mut() {
                if last.effective == v.effective {
                    *last = v;
                    continue;
                }
            }
            deduped.push(v);
        }
        let n = deduped.len();
        let next_effs: Vec<Option<PgDate>> = (0..n)
            .map(|i| if i + 1 < n { Some(deduped[i + 1].effective) } else { None })
            .collect();

        for (mut v, next_eff) in deduped.into_iter().zip(next_effs) {
            v.valid_start = v.effective;
            v.valid_end = next_eff;
            for a in &mut v.articles {
                let mut a_start = match a.effective {
                    Some(ae) if ae >= v.effective => ae,
                    _ => v.effective,
                };
                if let Some(ne) = next_eff {
                    if a_start >= ne {
                        a_start = v.effective;
                    }
                }
                a.valid_start = a_start;
                a.valid_end = next_eff;
            }
            out.push(v);
        }
    }
    out
}

fn discover_xml_files_with_ino(raw_dir: &Path, kind: &str) -> Vec<(PathBuf, u64)> {
    let is_snap_root = raw_dir.join("status.json").is_file() || raw_dir.join("law").is_dir();
    let mut candidates = vec![raw_dir.join(kind).join("body"), raw_dir.join(kind)];
    if !is_snap_root {
        candidates.push(raw_dir.to_path_buf());
    }
    for d in candidates {
        if d.is_dir() {
            if let Ok(rd) = fs::read_dir(&d) {
                let mut xmls: Vec<(PathBuf, u64)> = rd
                    .flatten()
                    .filter_map(|e| {
                        let fname = e.file_name();
                        let s = fname.to_str()?;
                        if s.starts_with('.')
                            || s.ends_with(".part")
                            || s.ends_with(".tmp")
                            || !s.ends_with(".xml")
                        {
                            return None;
                        }
                        if e.file_type().ok()?.is_file() {
                            #[cfg(unix)]
                            let ino = {
                                use std::os::unix::fs::DirEntryExt;
                                e.ino()
                            };
                            #[cfg(not(unix))]
                            let ino = 0u64;
                            Some((e.path(), ino))
                        } else {
                            None
                        }
                    })
                    .collect();
                xmls.sort_by(|a, b| a.0.cmp(&b.0));
                if !xmls.is_empty() {
                    return xmls;
                }
            }
        }
    }
    Vec::new()
}

pub fn discover_xml_files(raw_dir: &Path, kind: &str) -> Vec<PathBuf> {
    discover_xml_files_with_ino(raw_dir, kind)
        .into_iter()
        .map(|(p, _)| p)
        .collect()
}

pub fn load_directory(
    raw_dir: &Path,
    kinds: &[String],
    fetched_on: PgDate,
    limit: usize,
) -> Result<Vec<VersionRecord>, String> {
    let mut expanded = expand_requested_kinds(kinds);
    expanded.sort_by_key(|k| canonical_db_kind_and_priority(k).1);
    let mut records = Vec::new();
    for kind in &expanded {
        let mut files = discover_xml_files(raw_dir, kind);
        if limit > 0 && files.len() > limit {
            files.truncate(limit);
        }
        for p in files {
            records.push(extract_version_record(&p, kind, fetched_on)?);
        }
    }
    Ok(assign_valid_ranges(records))
}

#[derive(Clone)]
struct HeaderMeta {
    input_seq: usize,
    source_prio: u8,
    kind: String,
    path: PathBuf,
    law_id: String,
    mst: String,
    effective: PgDate,
    promulgated: Option<PgDate>,
}

struct PlannedVersion {
    kind: String,
    path: PathBuf,
    valid_start: PgDate,
    valid_end: Option<PgDate>,
}

fn apply_planned_valid_range(rec: &mut VersionRecord, valid_start: PgDate, valid_end: Option<PgDate>) {
    rec.valid_start = valid_start;
    rec.valid_end = valid_end;
    for a in &mut rec.articles {
        let mut a_start = match a.effective {
            Some(ae) if ae >= valid_start => ae,
            _ => valid_start,
        };
        if let Some(ne) = valid_end {
            if a_start >= ne {
                a_start = valid_start;
            }
        }
        a.valid_start = a_start;
        a.valid_end = valid_end;
    }
}

fn try_fast_header_meta(
    input_seq: usize,
    kind: &str,
    xml_path: &Path,
    fetched_on: PgDate,
    buf: &mut [u8],
) -> Option<HeaderMeta> {
    let mut f = File::open(xml_path).ok()?;
    let mut read_len = 0usize;
    while read_len < buf.len() {
        match f.read(&mut buf[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(_) => return None,
        }
    }
    let head = &buf[..read_len];
    if head.starts_with(&[0xEF, 0xBB, 0xBF]) || head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]) {
        return None;
    }
    if head.starts_with(b"<?xml") {
        let decl_end = head.iter().position(|&b| b == b'>')?;
        let decl = std::str::from_utf8(&head[..decl_end]).ok()?;
        if let Some(i) = decl.find("encoding") {
            let low = decl[i..].to_ascii_lowercase();
            if !low.contains("utf-8") && !low.contains("utf8") {
                return None;
            }
        }
    }
    let valid_up_to = match std::str::from_utf8(head) {
        Ok(s) => s,
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&head[..e.valid_up_to()]).ok()?,
        Err(_) => return None,
    };
    if valid_up_to.contains("xmlns") {
        return None;
    }
    let frag = slice_info_xml_fragment(valid_up_to)?;
    if !frag
        .bytes()
        .all(|b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
    {
        return None;
    }
    let doc = roxmltree::Document::parse(frag).ok()?;
    let info = doc.root_element();

    let first_tag_strict = |tags: &[&str], deep: bool| -> Option<String> {
        for &t in tags {
            if let Some(el) = info
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == t)
            {
                if !el.children().all(|c| c.is_text()) {
                    return None;
                }
                if let Some(txt) = el.text() {
                    let trimmed = txt.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
        if deep {
            for &t in tags {
                if let Some(el) = info
                    .descendants()
                    .skip(1)
                    .find(|n| n.is_element() && n.tag_name().name() == t)
                {
                    if !el.children().all(|c| c.is_text()) {
                        return None;
                    }
                    if let Some(txt) = el.text() {
                        let trimmed = txt.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
        Some(String::new())
    };

    let mut id = first_tag_strict(ID_TAGS_HEADER, true)?;
    let stem = xml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");
    if id.is_empty() {
        id = stem.to_string();
    }
    let id_trimmed = id.trim();
    if id_trimmed.is_empty() {
        return None;
    }
    let eff_raw = first_tag_strict(EFF_TAGS_HEADER, true)?;
    let serial_xml = first_tag_strict(SERIAL_TAGS, false)?;
    let prom_raw = first_tag_strict(PROMUL_DATE_TAGS, false)?;
    let promulgated = PgDate::parse_flexible(&prom_raw);
    let effective = PgDate::parse_flexible(&eff_raw)
        .or(promulgated)
        .unwrap_or(fetched_on);
    let serial = if serial_xml.is_empty() {
        stem
    } else {
        serial_xml.as_str()
    };

    let (canon_kind, source_prio) = canonical_db_kind_and_priority(kind);
    Some(HeaderMeta {
        input_seq,
        source_prio,
        kind: canon_kind.to_string(),
        path: xml_path.to_path_buf(),
        law_id: format!("{canon_kind}:{id_trimmed}"),
        mst: format!("{canon_kind}:{serial}"),
        effective,
        promulgated,
    })
}

fn scan_one_header_meta(
    input_seq: usize,
    kind: &str,
    xml_path: &Path,
    fetched_on: PgDate,
    buf: &mut [u8],
) -> Result<HeaderMeta, String> {
    if let Some(m) = try_fast_header_meta(input_seq, kind, xml_path, fetched_on, buf) {
        return Ok(m);
    }
    let (_, source_prio) = canonical_db_kind_and_priority(kind);
    let rec = extract_version_record(xml_path, kind, fetched_on)?;
    Ok(HeaderMeta {
        input_seq,
        source_prio,
        kind: rec.kind,
        path: xml_path.to_path_buf(),
        law_id: rec.law_id,
        mst: rec.mst,
        effective: rec.effective,
        promulgated: rec.promulgated,
    })
}

/// 192K~361K 전 코퍼스를 상수 메모리(`RSS < 400 MB`)와 병렬 워커로 스트리밍하여
/// 인메모리 `write_copy_binary_bundle` 과 바이트 단위로 동일한 `.pgbin` + `load_bundle.sql` 번들을 생성한다.
pub fn stream_copy_binary_bundle(
    raw_dir: &Path,
    kinds: &[String],
    fetched_on: PgDate,
    limit: usize,
    jobs: usize,
    out_dir: &Path,
    note: &str,
) -> Result<CopyBundleSummary, String> {
    stream_copy_binary_bundle_full(raw_dir, kinds, fetched_on, limit, jobs, out_dir, note, None, false)
}

#[allow(clippy::too_many_arguments)]
pub fn stream_copy_binary_bundle_with_store(
    raw_dir: &Path,
    kinds: &[String],
    fetched_on: PgDate,
    limit: usize,
    jobs: usize,
    out_dir: &Path,
    note: &str,
    store_dir: Option<&Path>,
) -> Result<CopyBundleSummary, String> {
    stream_copy_binary_bundle_full(raw_dir, kinds, fetched_on, limit, jobs, out_dir, note, store_dir, false)
}

/// `001_core`(5종) + 선택적 `002_deps`·`003_ir_verify`(3종, `--store`) + 선택적 `004_snapshot_ext`(4종, `--snap-meta`)
/// 최대 12종 `.pgbin` 과 통합 트랜잭션 `load_bundle.sql` 을 스트리밍 생성한다.
#[allow(clippy::too_many_arguments)]
pub fn stream_copy_binary_bundle_full(
    raw_dir: &Path,
    kinds: &[String],
    fetched_on: PgDate,
    limit: usize,
    jobs: usize,
    out_dir: &Path,
    note: &str,
    store_dir: Option<&Path>,
    include_snap_meta: bool,
) -> Result<CopyBundleSummary, String> {
    let expanded_kinds = expand_requested_kinds(kinds);
    let workers = jobs.max(1);
    let mut inputs: Vec<(usize, String, PathBuf, u64)> = Vec::new();
    for kind in &expanded_kinds {
        let mut files = discover_xml_files_with_ino(raw_dir, kind);
        if limit > 0 && files.len() > limit {
            files.truncate(limit);
        }
        for (p, ino) in files {
            let seq = inputs.len();
            inputs.push((seq, kind.clone(), p, ino));
        }
    }
    let mut io_order: Vec<usize> = (0..inputs.len()).collect();
    io_order.sort_unstable_by_key(|&idx| (inputs[idx].3, idx));

    // Pass 1: 병렬 경량 헤더 스캔 (inode 물리 배치 순차 읽기 + input_seq 결정성 보존)
    let cursor = AtomicUsize::new(0);
    let mut slots: Vec<Option<Result<HeaderMeta, String>>> = (0..inputs.len()).map(|_| None).collect();
    let slot_chunks: usize = 64;
    let chunk_results: Vec<Vec<(usize, Result<HeaderMeta, String>)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        let inputs_ref = &inputs;
        let order_ref = &io_order;
        let cursor_ref = &cursor;
        for _ in 0..workers {
            handles.push(s.spawn(move || {
                let mut head_buf = vec![0u8; 32 * 1024];
                let mut local = Vec::new();
                loop {
                    let start = cursor_ref.fetch_add(slot_chunks, Ordering::Relaxed);
                    if start >= order_ref.len() {
                        break;
                    }
                    let end = (start + slot_chunks).min(order_ref.len());
                    for &idx in &order_ref[start..end] {
                        let (seq, ref kind, ref path, _) = inputs_ref[idx];
                        let res = scan_one_header_meta(seq, kind, path, fetched_on, &mut head_buf);
                        local.push((idx, res));
                    }
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    drop(io_order);
    for vec_part in chunk_results {
        for (idx, res) in vec_part {
            slots[idx] = Some(res);
        }
    }

    // 1차 MST PK 중복 제거: law / eflaw_upcoming / eflaw_history 간 동일 MST 일련번호(638건) 충돌 시
    // source_prio 가 낮은(현행 law 우선) 항목만 남긴다.
    let mut by_mst: HashMap<String, HeaderMeta> = HashMap::with_capacity(slots.len());
    for item in slots {
        let meta = item.ok_or_else(|| "내부 슬롯 누락".to_string())??;
        match by_mst.get_mut(&meta.mst) {
            Some(cur) => {
                let replace = (meta.source_prio, meta.input_seq) < (cur.source_prio, cur.input_seq);
                if replace {
                    *cur = meta;
                }
            }
            None => {
                by_mst.insert(meta.mst.clone(), meta);
            }
        }
    }
    let mut by_law: BTreeMap<String, Vec<HeaderMeta>> = BTreeMap::new();
    for (_, meta) in by_mst {
        by_law.entry(meta.law_id.clone()).or_default().push(meta);
    }
    drop(inputs);

    let min_date = PgDate::new(1900, 1, 1).unwrap();
    let mut planned: Vec<PlannedVersion> = Vec::new();
    for (_law_id, mut vers) in by_law {
        vers.sort_by(|a, b| {
            a.effective
                .cmp(&b.effective)
                .then_with(|| b.source_prio.cmp(&a.source_prio))
                .then_with(|| {
                    a.promulgated
                        .unwrap_or(min_date)
                        .cmp(&b.promulgated.unwrap_or(min_date))
                })
                .then_with(|| a.mst.cmp(&b.mst))
                .then_with(|| a.input_seq.cmp(&b.input_seq))
        });
        let mut deduped: Vec<HeaderMeta> = Vec::with_capacity(vers.len());
        for v in vers {
            if let Some(last) = deduped.last_mut() {
                if last.effective == v.effective {
                    *last = v;
                    continue;
                }
            }
            deduped.push(v);
        }
        let n = deduped.len();
        let next_effs: Vec<Option<PgDate>> = (0..n)
            .map(|i| if i + 1 < n { Some(deduped[i + 1].effective) } else { None })
            .collect();
        for (v, next_eff) in deduped.into_iter().zip(next_effs) {
            planned.push(PlannedVersion {
                kind: v.kind,
                path: v.path,
                valid_start: v.effective,
                valid_end: next_eff,
            });
        }
    }

    // Pass 2: 256건 윈도우 병렬 파싱 + 단일 라이터 5-스트림 동시 기록
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mk_writer = |name: &str| -> Result<PgCopyBinaryWriter<BufWriter<File>>, String> {
        let f = File::create(out_dir.join(name)).map_err(|e| e.to_string())?;
        PgCopyBinaryWriter::new(BufWriter::with_capacity(256 * 1024, f)).map_err(|e| e.to_string())
    };
    let mut w_raw = mk_writer("raw_doc.pgbin")?;
    let mut w_law = mk_writer("law.pgbin")?;
    let mut w_ver = mk_writer("law_version.pgbin")?;
    let mut w_art = mk_writer("article.pgbin")?;
    let mut w_out = mk_writer("es_outbox.pgbin")?;

    let mut seen_hash: BTreeSet<String> = BTreeSet::new();
    let mut seen_laws: BTreeSet<String> = BTreeSet::new();
    let mut latest_ver_by_key: HashMap<String, (String, String, PgDate, Option<PgDate>)> =
        HashMap::new();
    let mut articles_loaded = 0usize;
    let mut dup_articles = 0usize;
    let files_loaded = planned.len();

    const STREAM_WINDOW: usize = 256;
    for win in planned.chunks(STREAM_WINDOW) {
        let next_idx = AtomicUsize::new(0);
        let parsed_parts: Vec<Vec<(usize, Result<VersionRecord, String>)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers.min(win.len()).max(1));
            let next_ref = &next_idx;
            for _ in 0..workers.min(win.len()) {
                handles.push(s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let i = next_ref.fetch_add(1, Ordering::Relaxed);
                        if i >= win.len() {
                            break;
                        }
                        let pv = &win[i];
                        let res = extract_version_record(&pv.path, &pv.kind, fetched_on).map(|mut r| {
                            apply_planned_valid_range(&mut r, pv.valid_start, pv.valid_end);
                            r
                        });
                        local.push((i, res));
                    }
                    local
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut ordered: Vec<Option<Result<VersionRecord, String>>> =
            (0..win.len()).map(|_| None).collect();
        for part in parsed_parts {
            for (i, r) in part {
                ordered[i] = Some(r);
            }
        }

        for item in ordered {
            let r = item.ok_or_else(|| "윈도우 슬롯 누락".to_string())??;
            if seen_hash.insert(r.raw_hash.clone()) {
                w_raw.begin_row(4).map_err(|e| e.to_string())?;
                w_raw.write_text(&r.raw_hash).map_err(|e| e.to_string())?;
                w_raw.write_text(&r.kind).map_err(|e| e.to_string())?;
                w_raw.write_date(r.fetched_on).map_err(|e| e.to_string())?;
                w_raw.write_bytes(&r.raw_xml).map_err(|e| e.to_string())?;
            }
            if seen_laws.insert(r.law_id.clone()) {
                w_law.begin_row(3).map_err(|e| e.to_string())?;
                w_law.write_text(&r.law_id).map_err(|e| e.to_string())?;
                w_law.write_text(&r.kind).map_err(|e| e.to_string())?;
                w_law.write_text(&r.level).map_err(|e| e.to_string())?;
            }
            w_ver.begin_row(8).map_err(|e| e.to_string())?;
            w_ver.write_text(&r.mst).map_err(|e| e.to_string())?;
            w_ver.write_text(&r.law_id).map_err(|e| e.to_string())?;
            w_ver.write_text(&r.name).map_err(|e| e.to_string())?;
            w_ver.write_opt_date(r.promulgated).map_err(|e| e.to_string())?;
            w_ver.write_text(&r.promul_no).map_err(|e| e.to_string())?;
            w_ver.write_date(r.effective).map_err(|e| e.to_string())?;
            w_ver
                .write_daterange(r.valid_start, r.valid_end)
                .map_err(|e| e.to_string())?;
            w_ver.write_text(&r.raw_hash).map_err(|e| e.to_string())?;

            dup_articles += r.dup_articles;
            for a in &r.articles {
                articles_loaded += 1;
                w_art.begin_row(10).map_err(|e| e.to_string())?;
                w_art.write_text(&a.mst).map_err(|e| e.to_string())?;
                w_art.write_text(&a.law_id).map_err(|e| e.to_string())?;
                w_art.write_text(&a.part).map_err(|e| e.to_string())?;
                w_art.write_i32(a.jo).map_err(|e| e.to_string())?;
                w_art.write_i32(a.jo_br).map_err(|e| e.to_string())?;
                w_art.write_i32(a.ord).map_err(|e| e.to_string())?;
                w_art
                    .write_daterange(a.valid_start, a.valid_end)
                    .map_err(|e| e.to_string())?;
                w_art.write_text(&a.title).map_err(|e| e.to_string())?;
                w_art.write_jsonb_str(&a.body_json).map_err(|e| e.to_string())?;
                w_art.write_text(&a.text).map_err(|e| e.to_string())?;
            }

            w_out.begin_row(2).map_err(|e| e.to_string())?;
            w_out.write_text(&r.mst).map_err(|e| e.to_string())?;
            w_out.write_text("upsert").map_err(|e| e.to_string())?;

            let ver_info = (
                r.law_id.clone(),
                r.mst.clone(),
                r.valid_start,
                r.valid_end,
            );
            latest_ver_by_key.insert(r.law_id.clone(), ver_info.clone());
            if let Some((_, bare)) = r.law_id.split_once(':') {
                latest_ver_by_key
                    .entry(bare.to_string())
                    .or_insert(ver_info);
            }
        }
    }

    w_raw.finish().map_err(|e| e.to_string())?;
    w_law.finish().map_err(|e| e.to_string())?;
    w_ver.finish().map_err(|e| e.to_string())?;
    w_art.finish().map_err(|e| e.to_string())?;
    w_out.finish().map_err(|e| e.to_string())?;

    let extra_stats = match store_dir {
        Some(sd) => Some(write_store_plane2_pgbins(
            sd,
            out_dir,
            fetched_on,
            &seen_laws,
            &latest_ver_by_key,
        )?),
        None => None,
    };
    let snap_meta_stats = if include_snap_meta {
        Some(write_snapshot_ext_pgbins(raw_dir, out_dir, fetched_on, 0)?)
    } else {
        None
    };

    let laws_loaded = seen_laws.len();
    write_load_bundle_sql(
        out_dir,
        fetched_on,
        &expanded_kinds,
        note,
        files_loaded,
        laws_loaded,
        articles_loaded,
        dup_articles,
        extra_stats,
        snap_meta_stats,
    )
}

/// PostgreSQL 17 `COPY ... FROM '...' WITH (FORMAT binary)` 스트리밍 번들을 생성한다 (`#388` Part 5 G3: 192K <3분, RSS <2GB).
pub fn write_copy_binary_bundle(
    out_dir: &Path,
    records: &[VersionRecord],
    fetched_on: PgDate,
    kinds: &[String],
    note: &str,
) -> Result<CopyBundleSummary, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;

    let raw_doc_p = out_dir.join("raw_doc.pgbin");
    let law_p = out_dir.join("law.pgbin");
    let ver_p = out_dir.join("law_version.pgbin");
    let art_p = out_dir.join("article.pgbin");
    let outbox_p = out_dir.join("es_outbox.pgbin");

    // 1. raw_doc.pgbin (hash, kind, fetched_on, xml)
    {
        let mut w = PgCopyBinaryWriter::new(BufWriter::new(File::create(&raw_doc_p).map_err(|e| e.to_string())?))
            .map_err(|e| e.to_string())?;
        let mut seen_hash = BTreeSet::new();
        for r in records {
            if !seen_hash.insert(r.raw_hash.as_str()) {
                continue;
            }
            w.begin_row(4).map_err(|e| e.to_string())?;
            w.write_text(&r.raw_hash).map_err(|e| e.to_string())?;
            w.write_text(&r.kind).map_err(|e| e.to_string())?;
            w.write_date(r.fetched_on).map_err(|e| e.to_string())?;
            w.write_bytes(&r.raw_xml).map_err(|e| e.to_string())?;
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    // 2. law.pgbin (law_id, kind, level)
    let mut seen_laws = BTreeSet::new();
    {
        let mut w = PgCopyBinaryWriter::new(BufWriter::new(File::create(&law_p).map_err(|e| e.to_string())?))
            .map_err(|e| e.to_string())?;
        for r in records {
            if !seen_laws.insert(r.law_id.as_str()) {
                continue;
            }
            w.begin_row(3).map_err(|e| e.to_string())?;
            w.write_text(&r.law_id).map_err(|e| e.to_string())?;
            w.write_text(&r.kind).map_err(|e| e.to_string())?;
            w.write_text(&r.level).map_err(|e| e.to_string())?;
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    // 3. law_version.pgbin (mst, law_id, name, promulgated, promul_no, effective, valid, raw_hash)
    {
        let mut w = PgCopyBinaryWriter::new(BufWriter::new(File::create(&ver_p).map_err(|e| e.to_string())?))
            .map_err(|e| e.to_string())?;
        for r in records {
            w.begin_row(8).map_err(|e| e.to_string())?;
            w.write_text(&r.mst).map_err(|e| e.to_string())?;
            w.write_text(&r.law_id).map_err(|e| e.to_string())?;
            w.write_text(&r.name).map_err(|e| e.to_string())?;
            w.write_opt_date(r.promulgated).map_err(|e| e.to_string())?;
            w.write_text(&r.promul_no).map_err(|e| e.to_string())?;
            w.write_date(r.effective).map_err(|e| e.to_string())?;
            w.write_daterange(r.valid_start, r.valid_end).map_err(|e| e.to_string())?;
            w.write_text(&r.raw_hash).map_err(|e| e.to_string())?;
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    // 4. article.pgbin (mst, law_id, part, jo, jo_br, ord, valid, title, body, text)
    let mut articles_loaded = 0usize;
    let mut dup_articles = 0usize;
    {
        let mut w = PgCopyBinaryWriter::new(BufWriter::new(File::create(&art_p).map_err(|e| e.to_string())?))
            .map_err(|e| e.to_string())?;
        for r in records {
            dup_articles += r.dup_articles;
            for a in &r.articles {
                articles_loaded += 1;
                w.begin_row(10).map_err(|e| e.to_string())?;
                w.write_text(&a.mst).map_err(|e| e.to_string())?;
                w.write_text(&a.law_id).map_err(|e| e.to_string())?;
                w.write_text(&a.part).map_err(|e| e.to_string())?;
                w.write_i32(a.jo).map_err(|e| e.to_string())?;
                w.write_i32(a.jo_br).map_err(|e| e.to_string())?;
                w.write_i32(a.ord).map_err(|e| e.to_string())?;
                w.write_daterange(a.valid_start, a.valid_end).map_err(|e| e.to_string())?;
                w.write_text(&a.title).map_err(|e| e.to_string())?;
                w.write_jsonb_str(&a.body_json).map_err(|e| e.to_string())?;
                w.write_text(&a.text).map_err(|e| e.to_string())?;
            }
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    // 5. es_outbox.pgbin (mst, op)
    {
        let mut w = PgCopyBinaryWriter::new(BufWriter::new(File::create(&outbox_p).map_err(|e| e.to_string())?))
            .map_err(|e| e.to_string())?;
        for r in records {
            w.begin_row(2).map_err(|e| e.to_string())?;
            w.write_text(&r.mst).map_err(|e| e.to_string())?;
            w.write_text("upsert").map_err(|e| e.to_string())?;
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    let laws_loaded = seen_laws.len();
    let files_loaded = records.len();
    write_load_bundle_sql(
        out_dir,
        fetched_on,
        kinds,
        note,
        files_loaded,
        laws_loaded,
        articles_loaded,
        dup_articles,
        None,
        None,
    )
}

#[derive(Clone, Copy, Default)]
struct SnapMetaCounts {
    abrv_loaded: usize,
    del_history_loaded: usize,
    snap_targets_loaded: usize,
    snap_catalog_loaded: usize,
}

fn write_snapshot_ext_pgbins(
    raw_dir: &Path,
    out_dir: &Path,
    fetched_on: PgDate,
    limit: usize,
) -> Result<SnapMetaCounts, String> {
    let mk_writer = |name: &str| -> Result<PgCopyBinaryWriter<BufWriter<File>>, String> {
        let f = File::create(out_dir.join(name)).map_err(|e| e.to_string())?;
        PgCopyBinaryWriter::new(BufWriter::with_capacity(256 * 1024, f)).map_err(|e| e.to_string())
    };
    let v_str = |v: &Value, k: &str| -> String {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string()
    };

    // 1. law_abrv.pgbin (law_id, mst, name, abrv, effective, snap_date)
    let mut abrv_loaded = 0usize;
    {
        let mut w = mk_writer("law_abrv.pgbin")?;
        let abrv_p = raw_dir.join("lsAbrv").join("catalog.jsonl");
        if abrv_p.is_file() {
            let mut seen = HashSet::new();
            let fh = File::open(&abrv_p).map_err(|e| e.to_string())?;
            for ln in BufReader::new(fh).lines() {
                let Ok(ln) = ln else { continue };
                let Ok(v) = serde_json::from_str::<Value>(ln.trim()) else { continue };
                let bare = v_str(&v, "law_id");
                let abrv = v_str(&v, "kind");
                if bare.is_empty() || abrv.is_empty() {
                    continue;
                }
                let law_id = format!("law:{bare}");
                if !seen.insert(law_id.clone()) {
                    continue;
                }
                let serial = v_str(&v, "serial");
                let mst = if serial.is_empty() { String::new() } else { format!("law:{serial}") };
                let name = v_str(&v, "name");
                let eff = PgDate::parse_flexible(&v_str(&v, "eff"));
                w.begin_row(6).map_err(|e| e.to_string())?;
                w.write_text(&law_id).map_err(|e| e.to_string())?;
                w.write_text(&mst).map_err(|e| e.to_string())?;
                w.write_text(&name).map_err(|e| e.to_string())?;
                w.write_text(&abrv).map_err(|e| e.to_string())?;
                w.write_opt_date(eff).map_err(|e| e.to_string())?;
                w.write_date(fetched_on).map_err(|e| e.to_string())?;
                abrv_loaded += 1;
                if limit > 0 && abrv_loaded >= limit {
                    break;
                }
            }
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    // 2. del_history.pgbin (serial_key, item_id, category, deleted_on, snap_date)
    let mut del_history_loaded = 0usize;
    {
        let mut w = mk_writer("del_history.pgbin")?;
        let del_p = raw_dir.join("delHst").join("catalog.jsonl");
        if del_p.is_file() {
            let mut seen = HashSet::new();
            let fh = File::open(&del_p).map_err(|e| e.to_string())?;
            for ln in BufReader::new(fh).lines() {
                let Ok(ln) = ln else { continue };
                let Ok(v) = serde_json::from_str::<Value>(ln.trim()) else { continue };
                let raw_ser = v_str(&v, "serial");
                if raw_ser.is_empty() {
                    continue;
                }
                let serial_key = bounded_btree_key(&raw_ser);
                if !seen.insert(serial_key.clone()) {
                    continue;
                }
                let item_id = v_str(&v, "law_id");
                let cat = {
                    let k = v_str(&v, "kind");
                    if k.is_empty() { v_str(&v, "name") } else { k }
                };
                let del_on = PgDate::parse_flexible(&v_str(&v, "eff"));
                w.begin_row(5).map_err(|e| e.to_string())?;
                w.write_text(&serial_key).map_err(|e| e.to_string())?;
                w.write_text(&item_id).map_err(|e| e.to_string())?;
                w.write_text(&cat).map_err(|e| e.to_string())?;
                w.write_opt_date(del_on).map_err(|e| e.to_string())?;
                w.write_date(fetched_on).map_err(|e| e.to_string())?;
                del_history_loaded += 1;
                if limit > 0 && del_history_loaded >= limit {
                    break;
                }
            }
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    // 3. snap_target_status.pgbin (snap_date, target_dir, phase, total_cnt, cached_cnt, failed_cnt)
    let mut snap_targets_loaded = 0usize;
    {
        let mut w = mk_writer("snap_target_status.pgbin")?;
        let st_p = raw_dir.join("status.json");
        if st_p.is_file() {
            if let Ok(raw) = fs::read_to_string(&st_p) {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
                    let mut keys: Vec<&String> = map.keys().collect();
                    keys.sort();
                    for k in keys {
                        let obj = &map[k];
                        let phase = v_str(obj, "phase");
                        let total = obj.get("total").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
                        let cached = obj.get("cached").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
                        let failed = obj.get("failed").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
                        w.begin_row(6).map_err(|e| e.to_string())?;
                        w.write_date(fetched_on).map_err(|e| e.to_string())?;
                        w.write_text(k).map_err(|e| e.to_string())?;
                        w.write_text(&phase).map_err(|e| e.to_string())?;
                        w.write_i32(total).map_err(|e| e.to_string())?;
                        w.write_i32(cached).map_err(|e| e.to_string())?;
                        w.write_i32(failed).map_err(|e| e.to_string())?;
                        snap_targets_loaded += 1;
                    }
                }
            }
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    // 4. snap_catalog.pgbin (snap_date, target_dir, serial_key, serial, item_id, name, sub_kind, eff_raw)
    let mut snap_catalog_loaded = 0usize;
    {
        let mut w = mk_writer("snap_catalog.pgbin")?;
        if let Ok(rd) = fs::read_dir(raw_dir) {
            let mut subdirs: Vec<(String, PathBuf)> = rd
                .flatten()
                .filter_map(|e| {
                    let nm = e.file_name().into_string().ok()?;
                    if nm.starts_with('.') || !e.file_type().ok()?.is_dir() {
                        return None;
                    }
                    let cp = e.path().join("catalog.jsonl");
                    if cp.is_file() {
                        Some((nm, cp))
                    } else {
                        None
                    }
                })
                .collect();
            subdirs.sort_by(|a, b| a.0.cmp(&b.0));
            for (tdir, cp) in subdirs {
                let Ok(fh) = File::open(&cp) else { continue };
                let mut seen_ser = HashSet::new();
                let mut per_dir = 0usize;
                for ln in BufReader::with_capacity(256 * 1024, fh).lines() {
                    let Ok(ln) = ln else { break };
                    let Ok(v) = serde_json::from_str::<Value>(ln.trim()) else { continue };
                    let ser = v_str(&v, "serial");
                    if ser.is_empty() {
                        continue;
                    }
                    let ser_key = bounded_btree_key(&ser);
                    if !seen_ser.insert(ser_key.clone()) {
                        continue;
                    }
                    let item_id = v_str(&v, "law_id");
                    let name = v_str(&v, "name");
                    let sub_kind = v_str(&v, "kind");
                    let eff_raw = v_str(&v, "eff");
                    w.begin_row(8).map_err(|e| e.to_string())?;
                    w.write_date(fetched_on).map_err(|e| e.to_string())?;
                    w.write_text(&tdir).map_err(|e| e.to_string())?;
                    w.write_text(&ser_key).map_err(|e| e.to_string())?;
                    w.write_text(&ser).map_err(|e| e.to_string())?;
                    w.write_text(&item_id).map_err(|e| e.to_string())?;
                    w.write_text(&name).map_err(|e| e.to_string())?;
                    w.write_text(&sub_kind).map_err(|e| e.to_string())?;
                    w.write_text(&eff_raw).map_err(|e| e.to_string())?;
                    snap_catalog_loaded += 1;
                    per_dir += 1;
                    if limit > 0 && per_dir >= limit {
                        break;
                    }
                }
            }
        }
        w.finish().map_err(|e| e.to_string())?;
    }

    Ok(SnapMetaCounts {
        abrv_loaded,
        del_history_loaded,
        snap_targets_loaded,
        snap_catalog_loaded,
    })
}

#[derive(Clone, Copy)]
struct ExtraPlane2Counts {
    edges_loaded: usize,
    norms_loaded: usize,
    findings_loaded: usize,
}

/// `verify_finding.finding_kind` 에 적재할 결함 kind 를 정규화한다.
///
/// 허용 목록은 `klaw-serve` `normalize_finding_kind` 와 같다(레거시 8종 + 구조 결함·
/// M2 교차 검증 kind 28종, 총 36종 — `db/migrations/005_verify_finding_kind_domain.sql` CHECK).
/// 정확한 이름은 그대로 보존하고, 목록 밖 값만 부분문자열 폴백(`Deleg`/`deleg`→`deleg`,
/// `cap`/`Cap`→`cap`, `bracket`/`Bracket`→`bracket`)과 `fault` 폴백으로 접는다.
/// `delegationUnreceived` 처럼 보존 목록 값이 부분문자열 가드에 걸리지 않도록 정확 일치를 먼저 본다.
pub fn db_finding_kind(raw: &str) -> &str {
    match raw {
        "conflict" | "qty_conflict" | "def_conflict" | "typing" | "deleg" | "cap" | "bracket"
        | "fault" => raw,
        // 구조 결함·기계 신호 — klaw-serve 보존 목록과 같다.
        "danglingArticle" | "danglingPara" | "danglingItem" | "danglingMok" | "danglingAnnex"
        | "deletedArticle" | "deletedPara" | "deletedItem" | "deletedMok"
        | "duplicateArticle" | "addendumDangling" | "addendumDateClash" | "paraJump"
        | "itemJump" | "delegationUnreceived" | "citeOrder" | "invalidDate" | "repeatedWord"
        | "junyongCycle" | "unconstitutionalAmendedAfter" | "unconstitutionalInForce"
        | "provisionExpired" | "effectiveDate"
        // klaw-verify 교차 검증 방출 kind: 대법원 위임입법 무효 판시(--prec)·
        // 유권해석↔현행 행정규칙 충돌(--expc, 해석일자 미상 포함).
        | "ultraViresInForce" | "ultraViresAmendedAfter"
        | "expcConflictInForce" | "expcConflictAmendedAfter" | "expcConflictDateUnknown" => raw,
        other if other.contains("Deleg") || other.contains("deleg") => "deleg",
        other if other.contains("Cap") || other.contains("cap") => "cap",
        other if other.contains("Bracket") || other.contains("bracket") => "bracket",
        _ => "fault",
    }
}

fn map_store_kind_to_db_kind(k: &str) -> Option<&'static str> {
    let kt = k.trim();
    if kt == "law"
        || kt.contains("법률")
        || kt.contains("대통령령")
        || kt.contains("총리령")
        || kt.contains("부령")
        || kt.contains("헌법")
        || kt.contains("긴급")
    {
        Some("law")
    } else if kt == "admrul"
        || kt.contains("훈령")
        || kt.contains("예규")
        || kt.contains("고시")
        || kt.contains("행정규칙")
        || kt.contains("지침")
    {
        Some("admrul")
    } else if kt == "ordin" || kt.contains("조례") || kt.contains("규칙") {
        Some("ordin")
    } else {
        None
    }
}

fn resolve_store_law_to_db<'a>(
    raw_id: &str,
    seen_laws: &BTreeSet<String>,
    latest_ver_by_key: &'a HashMap<String, (String, String, PgDate, Option<PgDate>)>,
) -> Option<&'a (String, String, PgDate, Option<PgDate>)> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() || trimmed.starts_with("ext:") {
        return None;
    }
    if seen_laws.contains(trimmed) {
        if let Some(v) = latest_ver_by_key.get(trimmed) {
            return Some(v);
        }
    }
    if let Some((k_part, bare)) = trimmed.split_once(':') {
        if let Some(db_k) = map_store_kind_to_db_kind(k_part) {
            let cand = format!("{db_k}:{bare}");
            if seen_laws.contains(&cand) {
                if let Some(v) = latest_ver_by_key.get(&cand) {
                    return Some(v);
                }
            }
        }
        for db_k in ["law", "admrul", "ordin"] {
            let cand = format!("{db_k}:{bare}");
            if seen_laws.contains(&cand) {
                if let Some(v) = latest_ver_by_key.get(&cand) {
                    return Some(v);
                }
            }
        }
        return latest_ver_by_key.get(bare);
    }
    for db_k in ["law", "admrul", "ordin"] {
        let cand = format!("{db_k}:{trimmed}");
        if seen_laws.contains(&cand) {
            if let Some(v) = latest_ver_by_key.get(&cand) {
                return Some(v);
            }
        }
    }
    latest_ver_by_key.get(trimmed)
}

fn decode_hex16_or_hash(hex_s: &str, fallback_seed: &str) -> [u8; 16] {
    if hex_s.len() == 32 && hex_s.is_ascii() {
        let mut out = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&hex_s[i * 2..i * 2 + 2], 16) {
                Ok(v) => out[i] = v,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return out;
        }
    }
    let d = Sha256::digest(fallback_seed.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn write_store_plane2_pgbins(
    store_dir: &Path,
    out_dir: &Path,
    fetched_on: PgDate,
    seen_laws: &BTreeSet<String>,
    latest_ver_by_key: &HashMap<String, (String, String, PgDate, Option<PgDate>)>,
) -> Result<ExtraPlane2Counts, String> {
    use klaw_store::graph::EdgeKind;
    use klaw_store::ingest::{StoredConflict, StoredNorm};
    use klaw_store::manifest::open_store_fast;

    let (manifest, graph) = open_store_fast(store_dir)?;
    let snap_dt = PgDate::parse_flexible(&manifest.snap_date).unwrap_or(fetched_on);
    let mk_writer = |name: &str| -> Result<PgCopyBinaryWriter<BufWriter<File>>, String> {
        let f = File::create(out_dir.join(name)).map_err(|e| e.to_string())?;
        PgCopyBinaryWriter::new(BufWriter::with_capacity(256 * 1024, f)).map_err(|e| e.to_string())
    };

    // 6. law_dep_edge.pgbin (002_deps.sql: 12 cols excluding bigserial id)
    let mut edges_loaded = 0usize;
    {
        let mut w_edge = mk_writer("law_dep_edge.pgbin")?;
        for (u_idx, src_node) in graph.laws.iter().enumerate() {
            let Some((src_db_law, src_mst, v_start, v_end)) =
                resolve_store_law_to_db(&src_node.law_id, seen_laws, latest_ver_by_key)
            else {
                continue;
            };
            for (v_idx, meta) in graph.cites(u_idx as u32) {
                let (dst_opt, ext_name): (Option<&str>, String) =
                    if (v_idx as usize) < graph.laws.len() {
                        let raw_dst = &graph.laws[v_idx as usize];
                        if let Some((dst_db, _, _, _)) =
                            resolve_store_law_to_db(&raw_dst.law_id, seen_laws, latest_ver_by_key)
                        {
                            (Some(dst_db.as_str()), String::new())
                        } else {
                            (None, raw_dst.name.clone())
                        }
                    } else {
                        let ext_i = (v_idx as usize) - graph.laws.len();
                        (None, graph.ext_sentinels[ext_i].clone())
                    };
                let ek = match meta.kind {
                    EdgeKind::Cite => "cite",
                    EdgeKind::Junyong => "junyong",
                    EdgeKind::Delegate => "delegate",
                    EdgeKind::Amend => "amend",
                };
                w_edge.begin_row(12).map_err(|e| e.to_string())?;
                w_edge.write_text(src_mst).map_err(|e| e.to_string())?;
                w_edge.write_text(src_db_law).map_err(|e| e.to_string())?;
                w_edge.write_text("본칙").map_err(|e| e.to_string())?;
                w_edge.write_i32(meta.src_art_jo as i32).map_err(|e| e.to_string())?;
                w_edge.write_i32(0).map_err(|e| e.to_string())?;
                w_edge.write_i32(0).map_err(|e| e.to_string())?;
                w_edge.write_opt_text(dst_opt).map_err(|e| e.to_string())?;
                w_edge.write_text(&ext_name).map_err(|e| e.to_string())?;
                w_edge.write_i32(meta.dst_art_jo as i32).map_err(|e| e.to_string())?;
                w_edge.write_i32(0).map_err(|e| e.to_string())?;
                w_edge.write_text(ek).map_err(|e| e.to_string())?;
                w_edge.write_daterange(*v_start, *v_end).map_err(|e| e.to_string())?;
                edges_loaded += 1;
            }
        }
        w_edge.finish().map_err(|e| e.to_string())?;
    }

    // 7. norm_ir.pgbin (003_ir_verify.sql: 19 cols)
    let mut norms_loaded = 0usize;
    {
        let mut w_norm = mk_writer("norm_ir.pgbin")?;
        let mut seen_pk: HashSet<(String, [u8; 16], String)> = HashSet::new();
        if let Some(nf) = &manifest.norms_file {
            let np = store_dir.join(nf);
            if np.is_file() {
                let fh = File::open(&np).map_err(|e| e.to_string())?;
                for (seq, ln) in BufReader::with_capacity(512 * 1024, fh).lines().enumerate() {
                    let ln = ln.map_err(|e| e.to_string())?;
                    let t = ln.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let n: StoredNorm = serde_json::from_str(t).map_err(|e| e.to_string())?;
                    let Some((db_law, mst, v_start, v_end)) =
                        resolve_store_law_to_db(&n.law_id, seen_laws, latest_ver_by_key)
                    else {
                        continue;
                    };
                    let rec_kind = match n.rec_kind.as_str() {
                        "norm" | "qty" | "def" | "dl" | "typing" => n.rec_kind.as_str(),
                        _ => "norm",
                    };
                    let mut k16 = decode_hex16_or_hash(&n.norm_key, &format!("{mst}:{seq}"));
                    if !seen_pk.insert((mst.clone(), k16, rec_kind.to_string())) {
                        let d = Sha256::digest(format!("{mst}:{rec_kind}:{seq}:{}", n.norm_key).as_bytes());
                        k16.copy_from_slice(&d[..16]);
                        seen_pk.insert((mst.clone(), k16, rec_kind.to_string()));
                    }
                    let unit_kind = if n.item > 0 {
                        "item"
                    } else if n.para > 0 {
                        "para"
                    } else {
                        "article"
                    };
                    let payload = serde_json::to_string(&json!({
                        "law_name": n.law_name,
                        "text": n.text,
                    }))
                    .map_err(|e| e.to_string())?;

                    w_norm.begin_row(19).map_err(|e| e.to_string())?;
                    w_norm.write_bytes(&k16).map_err(|e| e.to_string())?;
                    w_norm.write_text(mst).map_err(|e| e.to_string())?;
                    w_norm.write_text(db_law).map_err(|e| e.to_string())?;
                    w_norm.write_text("본칙").map_err(|e| e.to_string())?;
                    w_norm.write_i32(n.jo as i32).map_err(|e| e.to_string())?;
                    w_norm.write_i32(n.jo_br as i32).map_err(|e| e.to_string())?;
                    w_norm.write_i32(0).map_err(|e| e.to_string())?;
                    w_norm.write_i32(n.para as i32).map_err(|e| e.to_string())?;
                    w_norm.write_i32(n.item as i32).map_err(|e| e.to_string())?;
                    w_norm.write_i32(0).map_err(|e| e.to_string())?;
                    w_norm.write_text(unit_kind).map_err(|e| e.to_string())?;
                    w_norm.write_i32(0).map_err(|e| e.to_string())?;
                    w_norm.write_i32((seq % 32768) as i32).map_err(|e| e.to_string())?;
                    w_norm.write_text(rec_kind).map_err(|e| e.to_string())?;
                    w_norm.write_text(&n.modality).map_err(|e| e.to_string())?;
                    w_norm.write_text(&n.subj).map_err(|e| e.to_string())?;
                    w_norm.write_text(&n.act).map_err(|e| e.to_string())?;
                    w_norm.write_jsonb_str(&payload).map_err(|e| e.to_string())?;
                    w_norm.write_daterange(*v_start, *v_end).map_err(|e| e.to_string())?;
                    norms_loaded += 1;
                }
            }
        }
        w_norm.finish().map_err(|e| e.to_string())?;
    }

    // 8. verify_finding.pgbin (003_ir_verify.sql: 9 cols excluding bigserial id)
    let mut findings_loaded = 0usize;
    {
        let mut w_fnd = mk_writer("verify_finding.pgbin")?;
        if let Some(cf) = &manifest.conflicts_file {
            let cp = store_dir.join(cf);
            if cp.is_file() {
                let fh = File::open(&cp).map_err(|e| e.to_string())?;
                for ln in BufReader::with_capacity(256 * 1024, fh).lines() {
                    let ln = ln.map_err(|e| e.to_string())?;
                    let t = ln.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let c: StoredConflict = serde_json::from_str(t).map_err(|e| e.to_string())?;
                    let Some((db_law_a, mst_a, _, _)) =
                        resolve_store_law_to_db(&c.law_a, seen_laws, latest_ver_by_key)
                    else {
                        continue;
                    };
                    let peer_opt = resolve_store_law_to_db(&c.law_b, seen_laws, latest_ver_by_key)
                        .map(|(lid, _, _, _)| lid.as_str());
                    let fkind = db_finding_kind(&c.conflict_kind);
                    let grade = match c.grade.as_str() {
                        "A" | "B" | "C" | "M" => c.grade.as_str(),
                        _ => "M",
                    };
                    let detail = serde_json::to_string(&json!({
                        "raw_kind": c.conflict_kind,
                        "art_a": c.art_a,
                        "art_b": c.art_b,
                        "raw_peer": c.law_b,
                    }))
                    .map_err(|e| e.to_string())?;

                    w_fnd.begin_row(9).map_err(|e| e.to_string())?;
                    w_fnd.write_date(snap_dt).map_err(|e| e.to_string())?;
                    w_fnd.write_opt_text(Some(mst_a.as_str())).map_err(|e| e.to_string())?;
                    w_fnd.write_text(db_law_a).map_err(|e| e.to_string())?;
                    w_fnd.write_opt_text(peer_opt).map_err(|e| e.to_string())?;
                    w_fnd.write_text(fkind).map_err(|e| e.to_string())?;
                    w_fnd.write_text(grade).map_err(|e| e.to_string())?;
                    w_fnd.write_text(&c.lean_theorem).map_err(|e| e.to_string())?;
                    w_fnd.write_text(&c.summary).map_err(|e| e.to_string())?;
                    w_fnd.write_jsonb_str(&detail).map_err(|e| e.to_string())?;
                    findings_loaded += 1;
                }
            }
        }
        w_fnd.finish().map_err(|e| e.to_string())?;
    }

    Ok(ExtraPlane2Counts {
        edges_loaded,
        norms_loaded,
        findings_loaded,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_load_bundle_sql(
    out_dir: &Path,
    fetched_on: PgDate,
    kinds: &[String],
    note: &str,
    files_loaded: usize,
    laws_loaded: usize,
    articles_loaded: usize,
    dup_articles: usize,
    extra: Option<ExtraPlane2Counts>,
    snap_meta: Option<SnapMetaCounts>,
) -> Result<CopyBundleSummary, String> {
    let kinds_arr = sql_text_array(kinds);
    let abs_out = fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
    let norm_out = abs_out.to_string_lossy().replace('\\', "/");
    let clean_out = norm_out.strip_prefix("//?/").unwrap_or(&norm_out);
    let cd_escaped = clean_out.replace('\'', "''");
    let sql_path = out_dir.join("load_bundle.sql");
    let snap_q = sql_quote_str(&fetched_on.iso());
    const BULK_INDEX_THRESHOLD: usize = 100_000;
    let bulk_articles = articles_loaded >= BULK_INDEX_THRESHOLD;
    let (init_article_drop, init_article_create) = if bulk_articles {
        (
            "DO $$ DECLARE r record; BEGIN\n\
               FOR r IN SELECT conname FROM pg_constraint WHERE conrelid = 'article'::regclass AND contype IN ('f', 'x') LOOP\n\
                 EXECUTE format('ALTER TABLE article DROP CONSTRAINT %I', r.conname);\n\
               END LOOP;\n\
             END $$;\n\
             DROP INDEX IF EXISTS idx_article_law_valid;\n\
             DROP INDEX IF EXISTS idx_article_mst;\n",
            "ALTER TABLE article ADD CONSTRAINT fk_article_version FOREIGN KEY (mst, law_id) REFERENCES law_version (mst, law_id) ON DELETE CASCADE;\n\
             ALTER TABLE article ADD CONSTRAINT excl_article_valid EXCLUDE USING gist (law_id WITH =, part WITH =, jo WITH =, jo_br WITH =, ord WITH =, valid WITH &&);\n\
             CREATE INDEX IF NOT EXISTS idx_article_law_valid ON article USING gist (law_id, valid);\n",
        )
    } else {
        ("", "")
    };
    let (init_extra_sql, incr_extra_sql) = if let Some(ex) = extra {
        let bulk_edges = ex.edges_loaded >= BULK_INDEX_THRESHOLD;
        let bulk_norms = ex.norms_loaded >= BULK_INDEX_THRESHOLD;
        let (edge_drop, edge_create) = if bulk_edges {
            (
                "DROP INDEX IF EXISTS idx_dep_edge_src_kind;\n\
                 DROP INDEX IF EXISTS idx_dep_edge_dst_kind;\n\
                 DROP INDEX IF EXISTS idx_dep_edge_mst;\n\
                 DROP INDEX IF EXISTS idx_dep_edge_dst_valid;\n",
                "CREATE INDEX IF NOT EXISTS idx_dep_edge_src_kind ON law_dep_edge (src_law_id, edge_kind);\n\
                 CREATE INDEX IF NOT EXISTS idx_dep_edge_dst_kind ON law_dep_edge (dst_law_id, edge_kind);\n\
                 CREATE INDEX IF NOT EXISTS idx_dep_edge_mst ON law_dep_edge (mst);\n\
                 CREATE INDEX IF NOT EXISTS idx_dep_edge_dst_valid ON law_dep_edge USING gist (dst_law_id, valid);\n",
            )
        } else {
            ("", "")
        };
        let (norm_drop, norm_create) = if bulk_norms {
            (
                "DROP INDEX IF EXISTS idx_norm_ir_law_jo;\n\
                 DROP INDEX IF EXISTS idx_norm_ir_kind_modality;\n\
                 DROP INDEX IF EXISTS idx_norm_ir_law_valid;\n",
                "CREATE INDEX IF NOT EXISTS idx_norm_ir_law_jo ON norm_ir (law_id, jo, jo_br);\n\
                 CREATE INDEX IF NOT EXISTS idx_norm_ir_kind_modality ON norm_ir (rec_kind, modality);\n\
                 CREATE INDEX IF NOT EXISTS idx_norm_ir_law_valid ON norm_ir USING gist (law_id, valid);\n",
            )
        } else {
            ("", "")
        };
        let init_ex = format!(
            "{edge_drop}\
             \\copy law_dep_edge (mst, src_law_id, src_part, src_jo, src_jo_br, src_ord, dst_law_id, dst_ext_name, dst_jo, dst_jo_br, edge_kind, valid) FROM 'law_dep_edge.pgbin' WITH (FORMAT binary)\n\
             {edge_create}\
             {norm_drop}\
             \\copy norm_ir (norm_key, mst, law_id, part, jo, jo_br, ord, para, item, mok, unit_kind, sent, clause, rec_kind, modality, subj, act, payload, valid) FROM 'norm_ir.pgbin' WITH (FORMAT binary)\n\
             {norm_create}\
             \\copy verify_finding (snap_date, mst, law_id, peer_law_id, finding_kind, grade, lean_theorem, summary, detail) FROM 'verify_finding.pgbin' WITH (FORMAT binary)\n"
        );
        let incr_ex = format!(
            "DELETE FROM law_dep_edge WHERE mst IN (SELECT mst FROM _stg_law_version);\n\
             \\copy law_dep_edge (mst, src_law_id, src_part, src_jo, src_jo_br, src_ord, dst_law_id, dst_ext_name, dst_jo, dst_jo_br, edge_kind, valid) FROM 'law_dep_edge.pgbin' WITH (FORMAT binary)\n\
             DELETE FROM norm_ir WHERE mst IN (SELECT mst FROM _stg_law_version);\n\
             \\copy norm_ir (norm_key, mst, law_id, part, jo, jo_br, ord, para, item, mok, unit_kind, sent, clause, rec_kind, modality, subj, act, payload, valid) FROM 'norm_ir.pgbin' WITH (FORMAT binary)\n\
             DELETE FROM verify_finding WHERE snap_date = {snap_q}::date AND law_id IN (SELECT law_id FROM _stg_law);\n\
             \\copy verify_finding (snap_date, mst, law_id, peer_law_id, finding_kind, grade, lean_theorem, summary, detail) FROM 'verify_finding.pgbin' WITH (FORMAT binary)\n"
        );
        (init_ex, incr_ex)
    } else {
        (String::new(), String::new())
    };
    let post_extra_analyze = if extra.is_some() {
        "ANALYZE law_dep_edge, norm_ir (norm_key, mst, law_id, part, jo, jo_br, ord, rec_kind, modality, valid), verify_finding (id, snap_date, mst, law_id, peer_law_id, finding_kind, grade);\n"
    } else {
        ""
    };
    let mut script = format!(
        "-- klaw-db-load COPY BINARY 트랜잭션 적재 스크립트\n\
         \\cd '{cd_escaped}'\n\
         SET temp_buffers = '256MB';\n\
         BEGIN;\n\
         SET LOCAL synchronous_commit = off;\n\
         SET LOCAL default_toast_compression = 'lz4';\n\
         SET LOCAL work_mem = '256MB';\n\
         SET LOCAL maintenance_work_mem = '1GB';\n\
         INSERT INTO load_log (snap_date, kinds, status, note) VALUES ({snap_q}::date, {}, 'running', {});\n\
         CREATE TEMP TABLE _stg_bulk_rebuild (tbl text PRIMARY KEY) ON COMMIT DROP;\n\
         SELECT (\n\
           NOT EXISTS (SELECT 1 FROM raw_doc LIMIT 1)\n\
           AND NOT EXISTS (SELECT 1 FROM law LIMIT 1)\n\
           AND NOT EXISTS (SELECT 1 FROM law_version LIMIT 1)\n\
           AND NOT EXISTS (SELECT 1 FROM article LIMIT 1)\n\
         ) AS klaw_empty_init \\gset\n\
         \\if :klaw_empty_init\n\
         \\copy raw_doc (hash, kind, fetched_on, xml) FROM 'raw_doc.pgbin' WITH (FORMAT binary)\n\
         \\copy law (law_id, kind, level) FROM 'law.pgbin' WITH (FORMAT binary)\n\
         \\copy law_version (mst, law_id, name, promulgated, promul_no, effective, valid, raw_hash) FROM 'law_version.pgbin' WITH (FORMAT binary)\n\
         {init_article_drop}\
         \\copy article (mst, law_id, part, jo, jo_br, ord, valid, title, body, text) FROM 'article.pgbin' WITH (FORMAT binary)\n\
         {init_article_create}\
         {init_extra_sql}\
         \\else\n\
         CREATE TEMP TABLE _stg_raw_doc (LIKE raw_doc INCLUDING COMPRESSION) ON COMMIT DROP;\n\
         CREATE TEMP TABLE _stg_law (LIKE law) ON COMMIT DROP;\n\
         CREATE TEMP TABLE _stg_law_version (mst text, law_id text, name text, promulgated date, promul_no text, effective date, valid daterange, raw_hash text) ON COMMIT DROP;\n\
         CREATE TEMP TABLE _stg_article (mst text, law_id text, part text, jo int, jo_br int, ord int, valid daterange, title text, body jsonb, text text) ON COMMIT DROP;\n\
         \\copy _stg_raw_doc (hash, kind, fetched_on, xml) FROM 'raw_doc.pgbin' WITH (FORMAT binary)\n\
         \\copy _stg_law (law_id, kind, level) FROM 'law.pgbin' WITH (FORMAT binary)\n\
         \\copy _stg_law_version (mst, law_id, name, promulgated, promul_no, effective, valid, raw_hash) FROM 'law_version.pgbin' WITH (FORMAT binary)\n\
         \\copy _stg_article (mst, law_id, part, jo, jo_br, ord, valid, title, body, text) FROM 'article.pgbin' WITH (FORMAT binary)\n\
         CREATE UNIQUE INDEX _idx_stg_lv_mst ON _stg_law_version (mst);\n\
         CREATE INDEX _idx_stg_lv_law_eff ON _stg_law_version (law_id, effective);\n\
         ANALYZE _stg_law, _stg_law_version;\n\
         INSERT INTO raw_doc SELECT * FROM _stg_raw_doc ON CONFLICT (hash) DO NOTHING;\n\
         INSERT INTO law SELECT * FROM _stg_law ON CONFLICT (law_id) DO UPDATE SET level = EXCLUDED.level;\n\
         DELETE FROM law_version lv\n\
           USING _stg_law_version s\n\
           WHERE lv.law_id = s.law_id AND lv.effective = s.effective AND lv.mst <> s.mst;\n\
         DELETE FROM article WHERE mst IN (SELECT mst FROM _stg_law_version);\n\
         UPDATE article a SET valid = daterange(lower(a.valid), ns.next_eff, '[)')\n\
           FROM (\n\
             SELECT a2.mst, a2.part, a2.jo, a2.jo_br, a2.ord, min(s.effective) AS next_eff\n\
             FROM article a2\n\
             JOIN _stg_law_version s ON s.law_id = a2.law_id AND s.effective > lower(a2.valid)\n\
             WHERE NOT EXISTS (SELECT 1 FROM _stg_law_version x WHERE x.mst = a2.mst)\n\
             GROUP BY a2.mst, a2.part, a2.jo, a2.jo_br, a2.ord\n\
           ) ns\n\
           WHERE a.mst = ns.mst AND a.part = ns.part AND a.jo = ns.jo AND a.jo_br = ns.jo_br AND a.ord = ns.ord\n\
             AND a.valid @> ns.next_eff;\n\
         UPDATE law_version lv SET valid = daterange(lower(lv.valid), ns.next_eff, '[)')\n\
           FROM (\n\
             SELECT lv2.mst, min(s.effective) AS next_eff\n\
             FROM law_version lv2\n\
             JOIN _stg_law_version s ON s.law_id = lv2.law_id AND s.effective > lv2.effective\n\
             WHERE NOT EXISTS (SELECT 1 FROM _stg_law_version x WHERE x.mst = lv2.mst)\n\
             GROUP BY lv2.mst\n\
           ) ns\n\
           WHERE lv.mst = ns.mst AND lv.valid @> ns.next_eff;\n\
         CREATE TEMP TABLE _stg_next_ub ON COMMIT DROP AS\n\
           SELECT s.mst, s.effective AS eff,\n\
             (SELECT min(lv2.effective)\n\
              FROM law_version lv2\n\
              WHERE lv2.law_id = s.law_id\n\
                AND lv2.effective > s.effective\n\
                AND NOT EXISTS (SELECT 1 FROM _stg_law_version x WHERE x.mst = lv2.mst)) AS ext_next_eff\n\
           FROM _stg_law_version s;\n\
         CREATE UNIQUE INDEX _idx_stg_next_ub_mst ON _stg_next_ub (mst);\n\
         ANALYZE _stg_next_ub;\n\
         INSERT INTO law_version (mst, law_id, name, promulgated, promul_no, effective, valid, raw_hash)\n\
           SELECT s.mst, s.law_id, s.name, s.promulgated, s.promul_no, s.effective,\n\
             daterange(\n\
               lower(s.valid),\n\
               LEAST(\n\
                 CASE WHEN upper_inf(s.valid) THEN NULL ELSE upper(s.valid) END,\n\
                 nb.ext_next_eff\n\
               ),\n\
               '[)'\n\
             ),\n\
             s.raw_hash\n\
           FROM _stg_law_version s\n\
           JOIN _stg_next_ub nb ON nb.mst = s.mst\n\
           ON CONFLICT (mst) DO UPDATE SET\n\
             name = EXCLUDED.name, promulgated = EXCLUDED.promulgated, promul_no = EXCLUDED.promul_no,\n\
             effective = EXCLUDED.effective, valid = EXCLUDED.valid, raw_hash = EXCLUDED.raw_hash;\n\
         INSERT INTO article (mst, law_id, part, jo, jo_br, ord, valid, title, body, text)\n\
           SELECT s.mst, s.law_id, s.part, s.jo, s.jo_br, s.ord,\n\
             CASE\n\
               WHEN nb.ext_next_eff IS NULL THEN s.valid\n\
               ELSE daterange(\n\
                 CASE\n\
                   WHEN lower(s.valid) >= LEAST(CASE WHEN upper_inf(s.valid) THEN NULL ELSE upper(s.valid) END, nb.ext_next_eff)\n\
                   THEN nb.eff\n\
                   ELSE lower(s.valid)\n\
                 END,\n\
                 LEAST(CASE WHEN upper_inf(s.valid) THEN NULL ELSE upper(s.valid) END, nb.ext_next_eff),\n\
                 '[)'\n\
               )\n\
             END,\n\
             s.title, s.body, s.text\n\
           FROM _stg_article s\n\
           JOIN _stg_next_ub nb ON nb.mst = s.mst;\n\
         {incr_extra_sql}\
         \\endif\n\
         ANALYZE law, law_version;\n\
         ANALYZE article (mst, law_id, part, jo, jo_br, ord, valid);\n\
         {post_extra_analyze}",
        kinds_arr,
        sql_quote_str(note),
    );
    if let Some(sm) = snap_meta {
        let (cat_drop, cat_create) = if sm.snap_catalog_loaded >= BULK_INDEX_THRESHOLD {
            (
                "DO $$ BEGIN\n\
                   IF NOT EXISTS (SELECT 1 FROM snap_catalog LIMIT 1) THEN\n\
                     INSERT INTO _stg_bulk_rebuild VALUES ('snap_catalog');\n\
                     DROP INDEX IF EXISTS idx_snap_catalog_target_item;\n\
                   END IF;\n\
                 END $$;\n",
                "DO $$ BEGIN\n\
                   IF EXISTS (SELECT 1 FROM _stg_bulk_rebuild WHERE tbl = 'snap_catalog') THEN\n\
                     CREATE INDEX IF NOT EXISTS idx_snap_catalog_target_item ON snap_catalog (target_dir, (left(item_id, 256)));\n\
                   END IF;\n\
                 END $$;\n",
            )
        } else {
            ("", "")
        };
        script.push_str(&format!(
            "CREATE TEMP TABLE _stg_law_abrv (LIKE law_abrv) ON COMMIT DROP;\n\
             \\copy _stg_law_abrv (law_id, mst, name, abrv, effective, snap_date) FROM 'law_abrv.pgbin' WITH (FORMAT binary)\n\
             INSERT INTO law_abrv SELECT * FROM _stg_law_abrv ON CONFLICT (law_id) DO UPDATE SET mst = EXCLUDED.mst, name = EXCLUDED.name, abrv = EXCLUDED.abrv, effective = EXCLUDED.effective, snap_date = EXCLUDED.snap_date;\n\
             CREATE TEMP TABLE _stg_del_history (LIKE del_history) ON COMMIT DROP;\n\
             \\copy _stg_del_history (serial_key, item_id, category, deleted_on, snap_date) FROM 'del_history.pgbin' WITH (FORMAT binary)\n\
             INSERT INTO del_history SELECT * FROM _stg_del_history ON CONFLICT (serial_key) DO UPDATE SET item_id = EXCLUDED.item_id, category = EXCLUDED.category, deleted_on = EXCLUDED.deleted_on, snap_date = EXCLUDED.snap_date;\n\
             DELETE FROM snap_target_status WHERE snap_date = {snap_q}::date;\n\
             \\copy snap_target_status (snap_date, target_dir, phase, total_cnt, cached_cnt, failed_cnt) FROM 'snap_target_status.pgbin' WITH (FORMAT binary)\n\
             DELETE FROM snap_catalog WHERE snap_date = {snap_q}::date;\n\
             {cat_drop}\
             \\copy snap_catalog (snap_date, target_dir, serial_key, serial, item_id, name, sub_kind, eff_raw) FROM 'snap_catalog.pgbin' WITH (FORMAT binary)\n\
             {cat_create}\
             ANALYZE law_abrv, del_history, snap_target_status, snap_catalog;\n"
        ));
    }
    script.push_str(&format!(
        "\\copy es_outbox (mst, op) FROM 'es_outbox.pgbin' WITH (FORMAT binary)\n\
         UPDATE load_log SET finished_at = now(), files_loaded = {files_loaded}, laws_loaded = {laws_loaded},\n\
           articles_loaded = {articles_loaded}, dup_articles = {dup_articles}, status = 'ok'\n\
           WHERE id = (SELECT max(id) FROM load_log);\n\
         COMMIT;\n"
    ));
    fs::write(&sql_path, script.as_bytes()).map_err(|e| e.to_string())?;

    let mut copy_files = vec![
        "raw_doc.pgbin".into(),
        "law.pgbin".into(),
        "law_version.pgbin".into(),
        "article.pgbin".into(),
        "es_outbox.pgbin".into(),
    ];
    let (edges_loaded, norms_loaded, findings_loaded) = match extra {
        Some(ex) => {
            copy_files.extend([
                "law_dep_edge.pgbin".into(),
                "norm_ir.pgbin".into(),
                "verify_finding.pgbin".into(),
            ]);
            (ex.edges_loaded, ex.norms_loaded, ex.findings_loaded)
        }
        None => (0, 0, 0),
    };
    let (abrv_loaded, del_history_loaded, snap_targets_loaded, snap_catalog_loaded) =
        match snap_meta {
            Some(sm) => {
                copy_files.extend([
                    "law_abrv.pgbin".into(),
                    "del_history.pgbin".into(),
                    "snap_target_status.pgbin".into(),
                    "snap_catalog.pgbin".into(),
                ]);
                (
                    sm.abrv_loaded,
                    sm.del_history_loaded,
                    sm.snap_targets_loaded,
                    sm.snap_catalog_loaded,
                )
            }
            None => (0, 0, 0, 0),
        };

    Ok(CopyBundleSummary {
        files_loaded,
        laws_loaded,
        articles_loaded,
        dup_articles,
        edges_loaded,
        norms_loaded,
        findings_loaded,
        abrv_loaded,
        del_history_loaded,
        snap_targets_loaded,
        snap_catalog_loaded,
        copy_files,
        sql_script: "load_bundle.sql".into(),
    })
}

pub fn sql_quote_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn sql_quote_bytea(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 2 + 5);
    out.push_str("'\\x");
    for byte in b {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out.push('\'');
    out
}

pub fn sql_text_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| sql_quote_str(s)).collect();
    format!("ARRAY[{}]::text[]", inner.join(","))
}

/// 단일 스트림으로 `psql` 에 바로 파이프 가능한 멱등 트랜잭션 SQL 을 생성한다.
pub fn write_idempotent_sql(
    mut w: impl Write,
    records: &[VersionRecord],
    fetched_on: PgDate,
    kinds: &[String],
    note: &str,
) -> Result<(), String> {
    let e = |er: std::io::Error| er.to_string();
    let total_files = records.len();
    let total_laws: BTreeSet<&str> = records.iter().map(|r| r.law_id.as_str()).collect();
    let total_articles: usize = records.iter().map(|r| r.articles.len()).sum();
    let total_dups: usize = records.iter().map(|r| r.dup_articles).sum();

    writeln!(w, "BEGIN;").map_err(e)?;
    writeln!(
        w,
        "INSERT INTO load_log (snap_date, kinds, status, note) VALUES ({}::date, {}, 'running', {});",
        sql_quote_str(&fetched_on.iso()),
        sql_text_array(kinds),
        sql_quote_str(note),
    )
    .map_err(e)?;

    let mut seen_hashes = BTreeSet::new();
    for r in records {
        if !seen_hashes.insert(r.raw_hash.as_str()) {
            continue;
        }
        writeln!(
            w,
            "INSERT INTO raw_doc (hash, kind, fetched_on, xml) VALUES ({}, {}, {}::date, {}::bytea) ON CONFLICT (hash) DO NOTHING;",
            sql_quote_str(&r.raw_hash),
            sql_quote_str(&r.kind),
            sql_quote_str(&r.fetched_on.iso()),
            sql_quote_bytea(&r.raw_xml),
        )
        .map_err(e)?;
    }

    let mut seen_laws = BTreeSet::new();
    for r in records {
        if !seen_laws.insert(r.law_id.as_str()) {
            continue;
        }
        writeln!(
            w,
            "INSERT INTO law (law_id, kind, level) VALUES ({}, {}, {}) ON CONFLICT (law_id) DO UPDATE SET level = EXCLUDED.level;",
            sql_quote_str(&r.law_id),
            sql_quote_str(&r.kind),
            sql_quote_str(&r.level),
        )
        .map_err(e)?;
    }

    for r in records {
        let eff_sql = format!("{}::date", sql_quote_str(&r.effective.iso()));
        let prom_sql = match r.promulgated {
            Some(d) => format!("{}::date", sql_quote_str(&d.iso())),
            None => "NULL".into(),
        };
        let valid_sql = valid_range_expr(r.valid_start, r.valid_end, r.effective, &r.law_id, &r.mst);
        writeln!(
            w,
            "DELETE FROM law_version WHERE law_id = {} AND effective = {eff_sql} AND mst <> {};",
            sql_quote_str(&r.law_id),
            sql_quote_str(&r.mst),
        )
        .map_err(e)?;
        writeln!(w, "DELETE FROM article WHERE mst = {};", sql_quote_str(&r.mst)).map_err(e)?;
        writeln!(
            w,
            "UPDATE article SET valid = daterange(lower(valid), {eff_sql}, '[)') WHERE law_id = {} AND mst <> {} AND valid @> {eff_sql} AND lower(valid) < {eff_sql};",
            sql_quote_str(&r.law_id),
            sql_quote_str(&r.mst),
        )
        .map_err(e)?;
        writeln!(
            w,
            "UPDATE law_version SET valid = daterange(lower(valid), {eff_sql}, '[)') WHERE law_id = {} AND mst <> {} AND valid @> {eff_sql} AND effective < {eff_sql};",
            sql_quote_str(&r.law_id),
            sql_quote_str(&r.mst),
        )
        .map_err(e)?;
        writeln!(
            w,
            "INSERT INTO law_version (mst, law_id, name, promulgated, promul_no, effective, valid, raw_hash) VALUES ({}, {}, {}, {prom_sql}, {}, {eff_sql}, {valid_sql}, {}) ON CONFLICT (mst) DO UPDATE SET name = EXCLUDED.name, promulgated = EXCLUDED.promulgated, promul_no = EXCLUDED.promul_no, effective = EXCLUDED.effective, valid = EXCLUDED.valid, raw_hash = EXCLUDED.raw_hash;",
            sql_quote_str(&r.mst),
            sql_quote_str(&r.law_id),
            sql_quote_str(&r.name),
            sql_quote_str(&r.promul_no),
            sql_quote_str(&r.raw_hash),
        )
        .map_err(e)?;
        for a in &r.articles {
            let av_sql = valid_range_expr(a.valid_start, a.valid_end, r.effective, &a.law_id, &a.mst);
            writeln!(
                w,
                "INSERT INTO article (mst, law_id, part, jo, jo_br, ord, valid, title, body, text) VALUES ({}, {}, {}, {}, {}, {}, {av_sql}, {}, {}::jsonb, {});",
                sql_quote_str(&a.mst),
                sql_quote_str(&a.law_id),
                sql_quote_str(&a.part),
                a.jo,
                a.jo_br,
                a.ord,
                sql_quote_str(&a.title),
                sql_quote_str(&a.body_json),
                sql_quote_str(&a.text),
            )
            .map_err(e)?;
        }
        writeln!(
            w,
            "INSERT INTO es_outbox (mst, op) VALUES ({}, 'upsert');",
            sql_quote_str(&r.mst)
        )
        .map_err(e)?;
    }

    writeln!(
        w,
        "UPDATE load_log SET finished_at = now(), files_loaded = {}, laws_loaded = {}, articles_loaded = {}, dup_articles = {}, status = 'ok' WHERE id = (SELECT max(id) FROM load_log);",
        total_files,
        total_laws.len(),
        total_articles,
        total_dups,
    )
    .map_err(e)?;
    writeln!(w, "COMMIT;").map_err(e)?;
    Ok(())
}

fn valid_range_expr(start: PgDate, end: Option<PgDate>, ver_eff: PgDate, law_id: &str, mst: &str) -> String {
    let start_sql = format!("{}::date", sql_quote_str(&start.iso()));
    let ver_sql = format!("{}::date", sql_quote_str(&ver_eff.iso()));
    let batch_ub = match end {
        Some(ub) => format!("{}::date", sql_quote_str(&ub.iso())),
        None => "NULL::date".into(),
    };
    let next_db = format!(
        "(SELECT min(effective) FROM law_version WHERE law_id = {} AND mst <> {} AND effective > {ver_sql})",
        sql_quote_str(law_id),
        sql_quote_str(mst),
    );
    let ub_expr = format!("LEAST({batch_ub}, {next_db})");
    if start == ver_eff {
        format!("daterange({start_sql}, {ub_expr}, '[)')")
    } else {
        format!(
            "(SELECT daterange(CASE WHEN ub IS NOT NULL AND {start_sql} >= ub THEN {ver_sql} ELSE {start_sql} END, ub, '[)') FROM (SELECT {ub_expr} AS ub) _u)"
        )
    }
}

/// `es_sync` 증분 동기화기가 시점 불일치 없이 일관된 스냅샷을 읽도록 하는 `REPEATABLE READ` 배치 조회 SQL (`#388` Part 5).
pub fn build_es_repeatable_read_sync_sql(consumer: &str, batch_limit: usize) -> String {
    let lim = batch_limit.max(1);
    let c_q = sql_quote_str(consumer);
    format!(
        "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n\
         WITH cur AS (\n\
           SELECT coalesce((SELECT last_seq FROM sync_state WHERE consumer = {c_q}), 0) AS last_seq\n\
         ),\n\
         batch AS (\n\
           SELECT o.seq, o.mst, o.op\n\
           FROM   es_outbox o, cur\n\
           WHERE  o.seq > cur.last_seq\n\
           ORDER BY o.seq ASC\n\
           LIMIT  {lim}\n\
         )\n\
         SELECT json_build_object(\n\
           'seq', b.seq,\n\
           'mst', b.mst,\n\
           'op', b.op,\n\
           'law_id', lv.law_id,\n\
           'name', lv.name,\n\
           'part', a.part,\n\
           'jo', a.jo,\n\
           'jo_br', a.jo_br,\n\
           'ord', a.ord,\n\
           'valid_lower', lower(a.valid),\n\
           'valid_upper', upper(a.valid),\n\
           'title', a.title,\n\
           'text', a.text\n\
         )\n\
         FROM batch b\n\
         LEFT JOIN law_version lv ON lv.mst = b.mst\n\
         LEFT JOIN article a ON a.mst = b.mst\n\
         ORDER BY b.seq ASC, a.part ASC, a.jo ASC, a.jo_br ASC, a.ord ASC;\n\
         COMMIT;\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copy_bin::PGCOPY_SIGNATURE;

    #[test]
    fn pg_date_epoch_and_copy_binary_protocol_layout() {
        assert_eq!(PgDate::new(2000, 1, 1).unwrap().days_since_pg_epoch(), 0);
        assert_eq!(PgDate::new(1999, 12, 31).unwrap().days_since_pg_epoch(), -1);
        assert_eq!(PgDate::new(2000, 1, 2).unwrap().days_since_pg_epoch(), 1);
        assert_eq!(
            PgDate::parse_flexible("2026-12-14").unwrap(),
            PgDate::new(2026, 12, 14).unwrap()
        );

        let mut buf = Vec::new();
        let mut w = PgCopyBinaryWriter::new(&mut buf).unwrap();
        w.begin_row(3).unwrap();
        w.write_text("law:001").unwrap();
        w.write_daterange(PgDate::new(2000, 1, 1).unwrap(), None).unwrap();
        w.write_jsonb_str("{\"jo\":1}").unwrap();
        w.finish().unwrap();

        assert_eq!(&buf[0..11], PGCOPY_SIGNATURE);
        assert_eq!(&buf[11..19], &[0u8; 8]); // flags + ext_len
        assert_eq!(&buf[19..21], &3i16.to_be_bytes()); // 3 columns
        assert_eq!(&buf[buf.len() - 2..], &(-1i16).to_be_bytes()); // trailer 0xffff
    }

    #[test]
    fn sample_xml_parses_dup_ord_valid_ranges_and_copy_bundle() {
        let xml_old = r#"<법령><기본정보><법령ID>009999</법령ID><법령일련번호>100001</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><공포일자>20241201</공포일자><시행일자>20250101</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문제목>목적</조문제목><조문내용>제1조(목적) 구판 목적이다.</조문내용></조문단위><조문단위 조문키="0001000"><조문번호>1</조문번호><조문제목>중복조문</조문제목><조문내용>제1조(중복조문) 별도 장의 중복 조문이다.</조문내용></조문단위></조문></법령>"#.as_bytes();
        let xml_new = r#"<법령><기본정보><법령ID>009999</법령ID><법령일련번호>200002</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><공포일자>20251201</공포일자><시행일자>20260101</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문제목>목적</조문제목><조문내용>제1조(목적) 신판 목적이다.</조문내용></조문단위></조문></법령>"#.as_bytes();

        let fetched = PgDate::new(2026, 12, 14).unwrap();
        let r1 = extract_version_record_bytes(Path::new("100001.xml"), xml_old.to_vec(), "law", fetched).unwrap();
        let r2 = extract_version_record_bytes(Path::new("200002.xml"), xml_new.to_vec(), "law", fetched).unwrap();
        assert_eq!(r1.dup_articles, 1);
        assert_eq!(r1.articles[0].ord, 0);
        assert_eq!(r1.articles[1].ord, 1);

        let resolved = assign_valid_ranges(vec![r2, r1]);
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].mst, "law:100001");
        assert_eq!(
            format_daterange(resolved[0].valid_start, resolved[0].valid_end),
            "[2025-01-01,2026-01-01)"
        );
        assert_eq!(
            format_daterange(resolved[1].valid_start, resolved[1].valid_end),
            "[2026-01-01,)"
        );

        let dir = std::env::temp_dir().join(format!("klaw_db_load_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let summary = write_copy_binary_bundle(&dir, &resolved, fetched, &["law".into()], "unit-test").unwrap();
        assert_eq!(summary.files_loaded, 2);
        assert_eq!(summary.laws_loaded, 1);
        assert_eq!(summary.articles_loaded, 3);
        assert_eq!(summary.dup_articles, 1);
        for f in &summary.copy_files {
            let b = fs::read(dir.join(f)).unwrap();
            assert_eq!(&b[0..11], PGCOPY_SIGNATURE);
        }

        let bundle_sql = fs::read_to_string(dir.join(&summary.sql_script)).unwrap();
        assert!(bundle_sql.contains("\\cd '"), "load_bundle.sql must bind working directory via \\cd");
        assert!(bundle_sql.contains("a.valid @> ns.next_eff"), "backfill overlap truncation must use @>");
        assert!(!bundle_sql.contains("AND upper_inf("), "must not assume chronological-only upper_inf");

        let mut idem_buf = Vec::new();
        write_idempotent_sql(&mut idem_buf, &resolved, fetched, &["law".into()], "unit-test").unwrap();
        let idem_sql = String::from_utf8(idem_buf).unwrap();
        assert!(idem_sql.contains("valid @> '2025-01-01'::date"));
        assert!(idem_sql.contains("LEAST('2026-01-01'::date"));

        // 기본 XML 네임스페이스가 포함된 원문도 일련번호·공포일을 정상 추출해야 한다
        let xml_ns = r#"<법령 xmlns="https://law.go.kr/ns"><기본정보><법령ID>008888</법령ID><법령일련번호>300003</법령일련번호><법령명_한글>네임스페이스법</법령명_한글><법종구분>법률</법종구분><공포일자>20260201</공포일자><시행일자>20260301</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문내용>제1조 본문이다.</조문내용></조문단위></조문></법령>"#.as_bytes();
        let r_ns = extract_version_record_bytes(Path::new("fallback.xml"), xml_ns.to_vec(), "law", fetched).unwrap();
        assert_eq!(r_ns.mst, "law:300003");
        assert_eq!(r_ns.promulgated, Some(PgDate::new(2026, 2, 1).unwrap()));

        let sync_sql = build_es_repeatable_read_sync_sql("es_articles", 500);
        assert!(sync_sql.contains("ISOLATION LEVEL REPEATABLE READ READ ONLY"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stream_copy_binary_bundle_is_byte_identical_to_in_memory_bundle() {
        let base = std::env::temp_dir().join(format!("klaw_db_stream_eq_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let snap = base.join("snap");
        fs::create_dir_all(snap.join("law/body")).unwrap();
        fs::create_dir_all(snap.join("ordin/body")).unwrap();

        // 동일 법령 구판·신판, 동일 시행일 중복 판본, 중복 조문(ord), 네임스페이스 XML 포함
        fs::write(
            snap.join("law/body/100001.xml"),
            r#"<법령><기본정보><법령ID>009999</법령ID><법령일련번호>100001</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><공포일자>20241201</공포일자><시행일자>20250101</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문제목>목적</조문제목><조문내용>제1조(목적) 구판 목적이다.</조문내용></조문단위><조문단위 조문키="0001000"><조문번호>1</조문번호><조문제목>중복</조문제목><조문내용>제1조(중복) 중복 조문이다.</조문내용></조문단위></조문></법령>"#,
        )
        .unwrap();
        fs::write(
            snap.join("law/body/200002.xml"),
            r#"<법령><기본정보><법령ID>009999</법령ID><법령일련번호>200002</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><공포일자>20251201</공포일자><시행일자>20260101</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문제목>목적</조문제목><조문내용>제1조(목적) 신판 목적이다.</조문내용></조문단위></조문></법령>"#,
        )
        .unwrap();
        fs::write(
            snap.join("law/body/200003.xml"),
            r#"<법령 xmlns="https://law.go.kr/ns"><기본정보><법령ID>009999</법령ID><법령일련번호>200003</법령일련번호><법령명_한글>시험법(당일개정)</법령명_한글><법종구분>법률</법종구분><공포일자>20251215</공포일자><시행일자>20260101</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문내용>제1조(목적) 당일 개정 최신본이다.</조문내용></조문단위></조문></법령>"#,
        )
        .unwrap();
        fs::write(
            snap.join("ordin/body/900001.xml"),
            r#"<자치법규><자치법규기본정보><자치법규ID>770001</자치법규ID><자치법규일련번호>900001</자치법규일련번호><자치법규명>서울시 안전조례</자치법규명><자치법규종류>조례</자치법규종류><공포일자>20260110</공포일자><시행일자>20260201</시행일자></자치법규기본정보><조문><조문단위><조문번호>1</조문번호><조문내용>제1조 시장은 안전계획을 수립한다.</조문내용></조문단위></조문></자치법규>"#,
        )
        .unwrap();

        let fetched = PgDate::new(2026, 12, 14).unwrap();
        let kinds = vec!["law".to_string(), "ordin".to_string()];
        let out_mem = base.join("out_mem");
        let out_stream = base.join("out_stream");

        let recs = load_directory(&snap, &kinds, fetched, 0).unwrap();
        let sum_mem = write_copy_binary_bundle(&out_mem, &recs, fetched, &kinds, "parity").unwrap();
        let sum_str =
            stream_copy_binary_bundle(&snap, &kinds, fetched, 0, 3, &out_stream, "parity").unwrap();

        assert_eq!(sum_mem.files_loaded, sum_str.files_loaded);
        assert_eq!(sum_mem.laws_loaded, sum_str.laws_loaded);
        assert_eq!(sum_mem.articles_loaded, sum_str.articles_loaded);
        assert_eq!(sum_mem.dup_articles, sum_str.dup_articles);
        for fname in &sum_mem.copy_files {
            assert_eq!(
                fs::read(out_mem.join(fname)).unwrap(),
                fs::read(out_stream.join(fname)).unwrap(),
                "byte mismatch on {fname}"
            );
        }

        // Plane 1 store 연동 시 002_deps(law_dep_edge) 및 003_ir_verify(norm_ir, verify_finding) 포함 8종 .pgbin 생성 확인
        let bout = base.join("bout");
        let sdir = base.join("store");
        fs::create_dir_all(bout.join("shards")).unwrap();
        fs::write(
            bout.join("laws_manifest.jsonl"),
            concat!(
                r#"{"kind":"법률","bare_id":"009999","law_id":"법률:009999","mst":"법률:200003","effective":"20260101","promulgated":"20251215","sha256":"s1","ordin_shard":null,"superseded":false}"#, "\n",
                r#"{"kind":"조례","bare_id":"770001","law_id":"조례:770001","mst":"조례:900001","effective":"20260201","promulgated":"20260110","sha256":"s2","ordin_shard":"p00","superseded":false}"#, "\n"
            ),
        ).unwrap();
        fs::write(
            bout.join("refs.jsonl"),
            r#"{"src":"770001","src_name":"서울시 안전조례","src_art":1000,"dst":"009999","dst_name":"시험법","dst_art":1000}"#.to_string() + "\n",
        ).unwrap();
        fs::write(
            bout.join("shards/norm-00.jsonl"),
            r#"{"law":"770001","law_name":"서울시 안전조례","art":1000,"para":1,"item":0,"sent":0,"idx":0,"mod":"OBL","subj":"시장","act":"수립","text":"시장은 안전계획을 수립한다."}"#.to_string() + "\n",
        ).unwrap();
        fs::write(
            bout.join("conflicts.jsonl"),
            r#"{"grade":"B","lean":"KLawC.Checks.C0001.clash","kind":"의무충돌","a":{"law":"770001","art":"제1조"},"b":{"law":"009999","art":"제1조"}}"#.to_string() + "\n",
        ).unwrap();
        klaw_store::ingest::ingest_build_dir(&bout, &sdir, Some("2026-12-14")).unwrap();

        let out_full8 = base.join("out_full8");
        let sum8 = stream_copy_binary_bundle_with_store(
            &snap,
            &kinds,
            fetched,
            0,
            2,
            &out_full8,
            "plane2-8tables",
            Some(&sdir),
        )
        .unwrap();
        assert_eq!(sum8.copy_files.len(), 8);
        assert_eq!(sum8.edges_loaded, 1);
        assert_eq!(sum8.norms_loaded, 1);
        assert_eq!(sum8.findings_loaded, 1);
        for fname in &sum8.copy_files {
            let b = fs::read(out_full8.join(fname)).unwrap();
            assert_eq!(&b[0..11], PGCOPY_SIGNATURE);
            assert_eq!(&b[b.len() - 2..], &(-1i16).to_be_bytes());
        }
        let sql8 = fs::read_to_string(out_full8.join("load_bundle.sql")).unwrap();
        assert!(sql8.contains("law_dep_edge.pgbin") && sql8.contains("norm_ir.pgbin") && sql8.contains("verify_finding.pgbin"));

        // 93종 스냅샷: law vs eflaw_history 동일 MST(200002) 충돌 시 현행 law 우선 선택 + school/public/pi 정규 admrul 통합 + 12종 .pgbin 검증
        fs::create_dir_all(snap.join("eflaw_history/body")).unwrap();
        fs::create_dir_all(snap.join("eflaw_upcoming/body")).unwrap();
        fs::create_dir_all(snap.join("school/body")).unwrap();
        fs::create_dir_all(snap.join("lsAbrv")).unwrap();
        fs::create_dir_all(snap.join("delHst")).unwrap();
        // 동일 MST 200002 이지만 구 시행일(20251220)을 가진 연혁 판본 -> 현행 law(20260101)가 이겨야 함
        fs::write(
            snap.join("eflaw_history/body/200002.xml"),
            r#"<법령><기본정보><법령ID>009999</법령ID><법령일련번호>200002</법령일련번호><법령명_한글>시험법(구연혁중복MST)</법령명_한글><법종구분>법률</법종구분><공포일자>20251201</공포일자><시행일자>20251220</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문내용>제1조 구본</조문내용></조문단위></조문></법령>"#,
        ).unwrap();
        fs::write(
            snap.join("eflaw_upcoming/body/300009.xml"),
            r#"<법령><기본정보><법령ID>009999</법령ID><법령일련번호>300009</법령일련번호><법령명_한글>시험법(시행예정)</법령명_한글><법종구분>법률</법종구분><공포일자>20261201</공포일자><시행일자>20270601</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문내용>제1조 예정본</조문내용></조문단위></조문></법령>"#,
        ).unwrap();
        fs::write(
            snap.join("school/body/22001.xml"),
            r#"<AdmRulService><행정규칙기본정보><행정규칙일련번호>22001</행정규칙일련번호><행정규칙ID>21001</행정규칙ID><행정규칙명>학칙시행지침</행정규칙명><행정규칙종류>학교지침</행정규칙종류><발령일자>20260301</발령일자></행정규칙기본정보><조문내용>제1조(목적) 학칙을 정한다.</조문내용></AdmRulService>"#,
        ).unwrap();
        fs::write(
            snap.join("lsAbrv/catalog.jsonl"),
            r#"{"serial":"200003","law_id":"009999","name":"시험법","kind":"시험약칭법","eff":"20260101"}"#.to_string() + "\n",
        ).unwrap();
        fs::write(
            snap.join("delHst/catalog.jsonl"),
            r#"{"serial":"99_행정규칙_20250101","law_id":"99","name":"행정규칙","kind":"행정규칙","eff":"20250101"}"#.to_string() + "\n",
        ).unwrap();
        fs::write(
            snap.join("status.json"),
            r#"{"law":{"phase":"done","total":3,"cached":3,"failed":0},"school":{"phase":"done","total":1,"cached":1,"failed":0}}"#,
        ).unwrap();

        let out_full12 = base.join("out_full12");
        let sum12 = stream_copy_binary_bundle_full(
            &snap,
            &["all-laws".to_string()],
            fetched,
            0,
            2,
            &out_full12,
            "plane2-12tables",
            Some(&sdir),
            true,
        )
        .unwrap();
        assert_eq!(sum12.copy_files.len(), 12);
        assert_eq!(sum12.laws_loaded, 4); // law:009999, law:200003(xmlns stem fallback), admrul:21001, ordin:770001
        assert_eq!(sum12.files_loaded, 6); // 100001, 200002(deduped), 200003, 300009, 22001, 900001
        assert_eq!(sum12.abrv_loaded, 1);
        assert_eq!(sum12.del_history_loaded, 1);
        assert_eq!(sum12.snap_targets_loaded, 2);
        assert_eq!(sum12.snap_catalog_loaded, 2);
        for fname in &sum12.copy_files {
            let b = fs::read(out_full12.join(fname)).unwrap();
            assert_eq!(&b[0..11], PGCOPY_SIGNATURE);
            assert_eq!(&b[b.len() - 2..], &(-1i16).to_be_bytes());
        }

        // 4,519B 초과 장문 serial(lstrm) 도 B-tree 키 상한(<=256B)으로 축약되며 접두어 1,000B 동일 시에도 충돌하지 않음 검증
        assert_eq!(bounded_btree_key("short_123"), "short_123");
        let shared = "1234567,".repeat(200); // 1,600 B
        let long_a = format!("{shared}A_tail_{}", "9".repeat(3000));
        let long_b = format!("{shared}B_tail_{}", "8".repeat(3000));
        let ka = bounded_btree_key(&long_a);
        let kb = bounded_btree_key(&long_b);
        assert!(ka.len() <= 256 && kb.len() <= 256 && ka != kb);

        // 한글 멀티바이트(>256B)에서도 SQL left(serial, 32) || '#sha256:' || encode(sha256(convert_to(..., 'UTF8')), 'hex') 와 100% 일치
        let ko_long = "가나다라마바사아자차".repeat(30); // 300자, 900B
        let ko_key = bounded_btree_key(&ko_long);
        assert_eq!(ko_key.chars().take(32).collect::<String>(), "가나다라마바사아자차가나다라마바사아자차가나다라마바사아자차가나");
        assert_eq!(
            ko_key,
            format!("{}#sha256:{}", "가나다라마바사아자차가나다라마바사아자차가나다라마바사아자차가나", sha256_hex(ko_long.as_bytes()))
        );
        assert!(ko_key.len() <= 200);

        fs::create_dir_all(snap.join("lstrm")).unwrap();
        fs::write(
            snap.join("lstrm/catalog.jsonl"),
            format!(
                "{{\"serial\":{:?},\"law_id\":{:?},\"name\":\"장문용어A\",\"kind\":\"법령용어\"}}\n{{\"serial\":{:?},\"law_id\":{:?},\"name\":\"장문용어B\",\"kind\":\"법령용어\"}}\n",
                long_a, long_a, long_b, long_b
            ),
        )
        .unwrap();
        let out_long = base.join("out_long");
        let sum_long = stream_copy_binary_bundle_full(
            &snap,
            &["law".to_string()],
            fetched,
            0,
            2,
            &out_long,
            "long-serial",
            None,
            true,
        )
        .unwrap();
        assert_eq!(sum_long.snap_catalog_loaded, 4);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn load_bundle_sql_precomputes_next_ub_and_bulk_rebuilds_indexes() {
        let dir = std::env::temp_dir().join(format!("klaw_db_sql_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fetched = PgDate::new(2026, 12, 14).unwrap();

        let small = write_load_bundle_sql(
            &dir,
            fetched,
            &["law".into()],
            "small-batch",
            10,
            10,
            500,
            0,
            Some(ExtraPlane2Counts {
                edges_loaded: 500,
                norms_loaded: 500,
                findings_loaded: 10,
            }),
            Some(SnapMetaCounts {
                abrv_loaded: 5,
                del_history_loaded: 5,
                snap_targets_loaded: 2,
                snap_catalog_loaded: 500,
            }),
        )
        .unwrap();
        let small_sql = fs::read_to_string(dir.join(&small.sql_script)).unwrap();
        assert!(small_sql.contains("CREATE UNIQUE INDEX _idx_stg_lv_mst ON _stg_law_version (mst);"));
        assert!(small_sql.contains("CREATE TEMP TABLE _stg_next_ub ON COMMIT DROP AS"));
        assert!(small_sql.contains("WHERE NOT EXISTS (SELECT 1 FROM _stg_law_version x WHERE x.mst ="));
        assert!(!small_sql.contains("NOT IN (SELECT mst FROM _stg_law_version)"));
        assert!(!small_sql.contains("DROP INDEX IF EXISTS idx_article_law_valid;"));
        assert!(!small_sql.contains("DROP INDEX IF EXISTS idx_snap_catalog_target_item;"));

        let bulk = write_load_bundle_sql(
            &dir,
            fetched,
            &["law".into()],
            "bulk-batch",
            5000,
            5000,
            150_000,
            0,
            Some(ExtraPlane2Counts {
                edges_loaded: 120_000,
                norms_loaded: 200_000,
                findings_loaded: 100,
            }),
            Some(SnapMetaCounts {
                abrv_loaded: 100,
                del_history_loaded: 100,
                snap_targets_loaded: 93,
                snap_catalog_loaded: 250_000,
            }),
        )
        .unwrap();
        let bulk_sql = fs::read_to_string(dir.join(&bulk.sql_script)).unwrap();
        assert!(bulk_sql.contains("SET LOCAL work_mem = '256MB';"));
        assert!(bulk_sql.contains("SET LOCAL maintenance_work_mem = '1GB';"));
        assert!(bulk_sql.contains("\\if :klaw_empty_init"));
        assert!(bulk_sql.contains("\\copy article (mst, law_id, part, jo, jo_br, ord, valid, title, body, text) FROM 'article.pgbin' WITH (FORMAT binary)"));
        assert!(bulk_sql.contains("ALTER TABLE article ADD CONSTRAINT fk_article_version"));
        assert!(bulk_sql.contains("ALTER TABLE article ADD CONSTRAINT excl_article_valid EXCLUDE USING gist"));
        assert!(bulk_sql.contains("CREATE TEMP TABLE _stg_raw_doc (LIKE raw_doc INCLUDING COMPRESSION) ON COMMIT DROP;"));
        assert!(!bulk_sql.contains("CROSS JOIN LATERAL"));
        assert!(!bulk_sql.contains("CREATE INDEX IF NOT EXISTS idx_article_mst"));
        assert!(bulk_sql.contains("DROP INDEX IF EXISTS idx_article_law_valid;"));
        assert!(bulk_sql.contains("CREATE INDEX IF NOT EXISTS idx_article_law_valid ON article USING gist (law_id, valid);"));
        assert!(bulk_sql.contains("ANALYZE article (mst, law_id, part, jo, jo_br, ord, valid);"));
        assert!(!bulk_sql.contains("ANALYZE _stg_raw_doc"));
        assert!(bulk_sql.contains("DROP INDEX IF EXISTS idx_dep_edge_dst_valid;"));
        assert!(bulk_sql.contains("DROP INDEX IF EXISTS idx_norm_ir_law_valid;"));
        assert!(bulk_sql.contains("DROP INDEX IF EXISTS idx_snap_catalog_target_item;"));
        assert!(bulk_sql.contains("CREATE INDEX IF NOT EXISTS idx_snap_catalog_target_item ON snap_catalog (target_dir, (left(item_id, 256)));"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue_13_article_body_json_preserves_item_and_sub_deleted() {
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
        let body: Value = serde_json::from_str(&article_body_json(&art).unwrap()).unwrap();
        let items = body["paras"][0]["items"].as_array().unwrap();
        assert_eq!(items[0].get("deleted"), Some(&json!(true)));
        assert_eq!(items[0]["subs"][0].get("deleted"), Some(&json!(true)));
        assert!(items[0]["subs"][1].get("deleted").is_none());
        assert!(items[1].get("deleted").is_none());
        assert_eq!(items[1]["subs"][0].get("deleted"), Some(&json!(true)));
    }

    #[test]
    fn issue_52_db_finding_kind_matches_serve_allowlist_and_migration_check() {
        // 레거시 8종(충돌 3 · 등급 매핑 4 · fault)
        let legacy = [
            "conflict",
            "qty_conflict",
            "def_conflict",
            "typing",
            "deleg",
            "cap",
            "bracket",
            "fault",
        ];
        // 구조 결함·기계 신호 23종 + M2 교차 검증 5종 — klaw-serve normalize_finding_kind 보존 목록과 같다.
        let preserved = [
            "danglingArticle",
            "danglingPara",
            "danglingItem",
            "danglingMok",
            "danglingAnnex",
            "deletedArticle",
            "deletedPara",
            "deletedItem",
            "deletedMok",
            "duplicateArticle",
            "addendumDangling",
            "addendumDateClash",
            "paraJump",
            "itemJump",
            "delegationUnreceived",
            "citeOrder",
            "invalidDate",
            "repeatedWord",
            "junyongCycle",
            "unconstitutionalAmendedAfter",
            "unconstitutionalInForce",
            "provisionExpired",
            "effectiveDate",
            "ultraViresInForce",
            "ultraViresAmendedAfter",
            "expcConflictInForce",
            "expcConflictAmendedAfter",
            "expcConflictDateUnknown",
        ];
        assert_eq!(preserved.len(), 28);

        // 양성: 정확 일치 값은 이름 그대로 보존된다(부분문자열 가드보다 정확 일치가 먼저다).
        for k in legacy.iter().chain(preserved.iter()) {
            assert_eq!(db_finding_kind(k), *k, "db_finding_kind({k})");
        }
        // 회귀 고정: delegationUnreceived 는 "deleg" 를 포함하지만 deleg 로 접히면 안 된다.
        assert_eq!(
            db_finding_kind("delegationUnreceived"),
            "delegationUnreceived"
        );
        // 음성 대조: 목록 밖 값은 기존 부분문자열 폴백·fault 폴백 그대로다.
        assert_eq!(db_finding_kind("delegationMissing"), "deleg");
        assert_eq!(db_finding_kind("NewDelegRule"), "deleg");
        assert_eq!(db_finding_kind("capacityCap"), "cap");
        assert_eq!(db_finding_kind("CapLimit"), "cap");
        assert_eq!(db_finding_kind("bracketOrder"), "bracket");
        assert_eq!(db_finding_kind("BracketKind"), "bracket");
        assert_eq!(db_finding_kind("ultraviresInForce"), "fault"); // 대소문자 드리프트
        assert_eq!(db_finding_kind("expcConflictInforce"), "fault");
        assert_eq!(db_finding_kind("unknownKind"), "fault");
        assert_eq!(db_finding_kind(""), "fault");
        // 범위 밖 관찰: klaw-serve 허용 목록에 없는 validityExpired 는 서빙과 같게 fault 로 접힌다.
        assert_eq!(db_finding_kind("validityExpired"), "fault");

        // 마이그레이션 005 CHECK 목록과 매핑 도메인의 양방향 정합(INV-10).
        let sql = include_str!("../../../db/migrations/005_verify_finding_kind_domain.sql");
        let marker = "CHECK (finding_kind IN (";
        let start = sql.find(marker).expect("005 마이그레이션 CHECK 절 누락") + marker.len();
        let rest = &sql[start..];
        let end = rest.find("))").expect("005 마이그레이션 CHECK 절 끝 누락");
        let check_set: std::collections::BTreeSet<String> = rest[..end]
            .split('\'')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, s)| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let expected: std::collections::BTreeSet<String> = legacy
            .iter()
            .chain(preserved.iter())
            .map(|s| s.to_string())
            .collect();
        assert_eq!(expected.len(), 36);
        assert_eq!(
            check_set, expected,
            "005 CHECK 목록과 normalize 허용 목록(36종)이 어긋남"
        );
        assert!(!check_set.contains("validityExpired"));
        assert!(!check_set.contains("unknownKind"));
        // 매핑 출력은 항상 CHECK 도메인 안에 있다: 대표 양·음성 입력의 출력을 전수 확인.
        let samples = [
            legacy.as_slice(),
            preserved.as_slice(),
            &[
                "delegationMissing",
                "NewDelegRule",
                "capacityCap",
                "CapLimit",
                "bracketOrder",
                "BracketKind",
                "ultraviresInForce",
                "unknownKind",
                "validityExpired",
                "",
            ][..],
        ]
        .concat();
        for s in samples {
            let out = db_finding_kind(s);
            assert!(
                check_set.contains(out),
                "CHECK 밖 출력: db_finding_kind({s:?}) = {out:?}"
            );
        }
    }

    /// PGCOPY BINARY `verify_finding.pgbin` 에서 9개 필드를 문자열 행으로 풀어낸다(시험 전용).
    fn decode_pgcopy_rows_for_test(bytes: &[u8]) -> Vec<Vec<Option<String>>> {
        assert_eq!(&bytes[0..11], PGCOPY_SIGNATURE);
        let mut pos = 19;
        let mut rows = Vec::new();
        loop {
            let nf = i16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
            pos += 2;
            if nf == -1 {
                break;
            }
            let mut row = Vec::new();
            for _ in 0..nf {
                let len = i32::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                pos += 4;
                if len < 0 {
                    row.push(None);
                } else {
                    let l = len as usize;
                    row.push(Some(
                        String::from_utf8_lossy(&bytes[pos..pos + l]).into_owned(),
                    ));
                    pos += l;
                }
            }
            rows.push(row);
        }
        assert_eq!(pos, bytes.len(), "PGCOPY 꼬리 바이트 수 불일치");
        rows
    }

    #[test]
    fn issue_52_findings_pgbin_preserves_m2_and_structural_kinds() {
        let base = std::env::temp_dir().join(format!("klaw_db_kind_domain_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let snap = base.join("snap");
        fs::create_dir_all(snap.join("law/body")).unwrap();
        fs::create_dir_all(snap.join("ordin/body")).unwrap();
        fs::write(
            snap.join("law/body/200003.xml"),
            r#"<법령><기본정보><법령ID>009999</법령ID><법령일련번호>200003</법령일련번호><법령명_한글>시험법</법령명_한글><법종구분>법률</법종구분><공포일자>20251215</공포일자><시행일자>20260101</시행일자></기본정보><조문><조문단위 조문키="0001000"><조문번호>1</조문번호><조문내용>제1조(목적) 시험법 본문이다.</조문내용></조문단위></조문></법령>"#,
        )
        .unwrap();
        fs::write(
            snap.join("ordin/body/900001.xml"),
            r#"<자치법규><자치법규기본정보><자치법규ID>770001</자치법규ID><자치법규일련번호>900001</자치법규일련번호><자치법규명>서울시 안전조례</자치법규명><자치법규종류>조례</자치법규종류><공포일자>20260110</공포일자><시행일자>20260201</시행일자></자치법규기본정보><조문><조문단위><조문번호>1</조문번호><조문내용>제1조 시장은 안전계획을 수립한다.</조문내용></조문단위></조문></자치법규>"#,
        )
        .unwrap();

        let fetched = PgDate::new(2026, 12, 14).unwrap();
        let kinds = vec!["law".to_string(), "ordin".to_string()];
        let bout = base.join("bout");
        let sdir = base.join("store");
        fs::create_dir_all(bout.join("shards")).unwrap();
        fs::write(
            bout.join("laws_manifest.jsonl"),
            concat!(
                r#"{"kind":"법률","bare_id":"009999","law_id":"법률:009999","mst":"법률:200003","effective":"20260101","promulgated":"20251215","sha256":"s1","ordin_shard":null,"superseded":false}"#, "\n",
                r#"{"kind":"조례","bare_id":"770001","law_id":"조례:770001","mst":"조례:900001","effective":"20260201","promulgated":"20260110","sha256":"s2","ordin_shard":"p00","superseded":false}"#, "\n"
            ),
        )
        .unwrap();
        fs::write(bout.join("refs.jsonl"), "").unwrap();
        fs::write(
            bout.join("shards/norm-00.jsonl"),
            r#"{"law":"770001","law_name":"서울시 안전조례","art":1000,"para":1,"item":0,"sent":0,"idx":0,"mod":"OBL","subj":"시장","act":"수립","text":"시장은 안전계획을 수립한다."}"#.to_string() + "\n",
        )
        .unwrap();
        // 기존 레거시 충돌 1행(치환 kind "의무충돌" → fault 폴백 유지 확인용)
        fs::write(
            bout.join("conflicts.jsonl"),
            r#"{"grade":"B","lean":"KLawC.Checks.C0001.clash","kind":"의무충돌","a":{"law":"770001","art":"제1조"},"b":{"law":"009999","art":"제1조"}}"#.to_string() + "\n",
        )
        .unwrap();
        // 수정 전에는 fault(또는 delegationUnreceived→deleg)로 접히던 방출 kind + 미지 드리프트 음성 1행.
        let preserved_kinds = [
            "unconstitutionalInForce",
            "unconstitutionalAmendedAfter",
            "ultraViresInForce",
            "ultraViresAmendedAfter",
            "expcConflictInForce",
            "expcConflictAmendedAfter",
            "expcConflictDateUnknown",
            "danglingPara",
            "paraJump",
            "delegationUnreceived",
        ];
        let mut faults = String::new();
        for k in preserved_kinds {
            let row = json!({
                "grade": "M",
                "law": "009999",
                "dst": "770001",
                "art": 1000,
                "kind": k,
                "msg": format!("issue52 {k}"),
            });
            faults.push_str(&row.to_string());
            faults.push('\n');
        }
        let drift = json!({
            "grade": "M",
            "law": "009999",
            "dst": "770001",
            "art": 1000,
            "kind": "ultraviresInForce",
            "msg": "issue52 drift",
        });
        faults.push_str(&drift.to_string());
        faults.push('\n');
        fs::write(bout.join("faults.jsonl"), faults).unwrap();
        klaw_store::ingest::ingest_build_dir(&bout, &sdir, Some("2026-12-14")).unwrap();

        let out = base.join("out");
        let sum = stream_copy_binary_bundle_with_store(
            &snap,
            &kinds,
            fetched,
            0,
            2,
            &out,
            "kind-domain",
            Some(&sdir),
        )
        .unwrap();
        // 1 충돌 + 보존 kind 10 + 드리프트 음성 1 = 12행
        assert_eq!(sum.findings_loaded, 12);
        let bytes = fs::read(out.join("verify_finding.pgbin")).unwrap();
        let rows = decode_pgcopy_rows_for_test(&bytes);
        let got: Vec<String> = rows
            .iter()
            .map(|r| r[4].clone().expect("finding_kind NULL"))
            .collect();
        for k in preserved_kinds {
            assert!(got.iter().any(|g| g == k), "{k} 보존 실패: {got:?}");
        }
        assert!(!got.iter().any(|g| g == "ultraviresInForce"));
        // 충돌 1행은 ckind "conflict" 그대로, 음성 1행(대소문자 드리프트)만 fault 로 접힌다.
        assert_eq!(
            got.iter().filter(|g| g.as_str() == "conflict").count(),
            1,
            "{got:?}"
        );
        assert_eq!(
            got.iter().filter(|g| g.as_str() == "fault").count(),
            1,
            "{got:?}"
        );
        assert_eq!(
            got.iter().filter(|g| g.as_str() == "deleg").count(),
            0,
            "{got:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
