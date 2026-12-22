//! `klaw-build` 산출물 디렉터리 → Plane 1 `klaw-store` 불변 세대(`v{N}`) 적재기 (`#388` Part 2·3·4 연결).

use crate::graph::{ArtNode, EdgeInput, EdgeKind, KlawGraph, LawNode};
use crate::key::{CanonKey, Provenance12, UnitIrKey};
use crate::law_slices::{
    write_shifted_surface_lines, LawSliceEntry, LawSliceIndex, LawSliceKeyEntry,
};
use crate::manifest::{
    commit_generation_full, load_current_manifest_raw, next_generation_version, open_store_fast,
    validate_rel_filename, ExtraStoreFiles, LawManifestRow, PrewrittenArtifact, StoreManifest,
};
use crate::norms_idx::NormIndexBuilder;
use crate::pack::{
    decode_provenance_auto, merge_unit_packfiles, write_unit_packfile_incremental, UnitPackReader,
};
use crate::seal;
use crate::search_idx::{HashingWriter, NormSearchIndexBuilder};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredNorm {
    pub norm_key: String,
    pub law_id: String,
    pub law_name: String,
    pub jo: u32,
    pub jo_br: u16,
    pub para: u16,
    pub item: u16,
    pub rec_kind: String,
    pub modality: String,
    pub subj: String,
    pub act: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredConflict {
    pub conflict_kind: String,
    pub grade: String,
    pub law_a: String,
    pub art_a: String,
    pub law_b: String,
    pub art_b: String,
    pub summary: String,
    pub lean_theorem: String,
}

/// 판례 메타데이터 1건 (`cases.v{N}.jsonl`, #922).
///
/// 원본 스냅샷 판례 XML(`PrecService`)에서 읽은 값만 담는다. 원본에 없는 칸은 빈 문자열이며
/// 지어내지 않는다. `decided_on`은 선고일자(`YYYYMMDD` 원문 그대로), `holding`은 판시사항이다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCaseMeta {
    pub law_id: String,
    #[serde(default)]
    pub case_no: String,
    #[serde(default)]
    pub case_name: String,
    #[serde(default)]
    pub court: String,
    #[serde(default)]
    pub decided_on: String,
    #[serde(default)]
    pub judgment_type: String,
    #[serde(default)]
    pub case_type: String,
    #[serde(default)]
    pub holding: String,
    #[serde(default)]
    pub cited_statutes: String,
    #[serde(default)]
    pub cited_cases: String,
}

/// XML 태그 본문을 꺼낸다(CDATA 해제·`<br/>` 줄바꿈·기본 엔티티 해제).
fn xml_tag_text(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(start) = xml.find(&open) else {
        return String::new();
    };
    let rest = &xml[start + open.len()..];
    let Some(end) = rest.find(&close) else {
        return String::new();
    };
    let mut body = rest[..end].trim().to_string();
    if let Some(inner) = body
        .strip_prefix("<![CDATA[")
        .and_then(|b| b.strip_suffix("]]>"))
    {
        body = inner.trim().to_string();
    }
    body = body
        .replace("<br/>", "\n")
        .replace("<br />", "\n")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    body.trim().to_string()
}

fn parse_ingest_jobs(raw: Option<&str>) -> Result<usize, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(8);
    };
    let n = s
        .parse::<usize>()
        .map_err(|_| format!("잘못된 KLAW_INGEST_JOBS 값 (1..=32 정수 필요): {s}"))?;
    if !(1..=32).contains(&n) {
        return Err(format!("KLAW_INGEST_JOBS 범위 초과 (1..=32 허용): {n}"));
    }
    Ok(n)
}

/// 스냅샷 판례 디렉터리(`body/*.xml` 또는 `*.xml`)에서 판례 메타데이터를 수집한다(#922).
///
/// 판례 XML이 아닌 파일은 건너뛴다. 같은 `law_id`가 겹치면 먼저 읽은 것을 유지하고,
/// 결과는 `law_id` 오름차순으로 결정적이다.
pub fn collect_case_meta(meta_dir: &Path) -> Result<Vec<StoredCaseMeta>, String> {
    let raw = std::env::var("KLAW_INGEST_JOBS").ok();
    let jobs = parse_ingest_jobs(raw.as_deref())?;
    collect_case_meta_with_jobs(meta_dir, jobs)
}

fn collect_case_meta_with_jobs(
    meta_dir: &Path,
    jobs: usize,
) -> Result<Vec<StoredCaseMeta>, String> {
    let body_dir = meta_dir.join("body");
    let scan_dir = if body_dir.is_dir() {
        body_dir
    } else {
        meta_dir.to_path_buf()
    };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&scan_dir)
        .map_err(|e| format!("판례 메타 디렉터리 읽기 실패 {}: {e}", scan_dir.display()))?
    {
        let entry = entry.map_err(|e| {
            format!(
                "판례 메타 디렉터리 항목 읽기 실패 {}: {e}",
                scan_dir.display()
            )
        })?;
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("xml") {
            files.push(p);
        }
    }
    files.sort();

    fn read_one(f: &Path) -> Result<Option<StoredCaseMeta>, String> {
        let xml = fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        if !xml.contains("PrecService") && !xml.contains("판례정보일련번호") {
            return Ok(None);
        }
        let serial = {
            let tag_serial = xml_tag_text(&xml, "판례정보일련번호");
            if !tag_serial.is_empty() {
                tag_serial
            } else {
                f.file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .trim()
                    .to_string()
            }
        };
        if serial.is_empty() {
            return Ok(None);
        }
        Ok(Some(StoredCaseMeta {
            law_id: format!("PREC{serial}"),
            case_no: xml_tag_text(&xml, "사건번호"),
            case_name: xml_tag_text(&xml, "사건명"),
            court: xml_tag_text(&xml, "법원명"),
            decided_on: xml_tag_text(&xml, "선고일자"),
            judgment_type: xml_tag_text(&xml, "판결유형"),
            case_type: xml_tag_text(&xml, "사건종류명"),
            holding: xml_tag_text(&xml, "판시사항"),
            cited_statutes: xml_tag_text(&xml, "참조조문"),
            cited_cases: xml_tag_text(&xml, "참조판례"),
        }))
    }

    // 실코퍼스는 XML이 16만 개 이상이라 순차 읽기가 동기화를 지배한다.
    // 청크 병렬로 읽되 병합 순서는 파일 정렬 순서를 유지해 결정적이다.
    let jobs = jobs.clamp(1, 32);
    let chunk = files.len().div_ceil(jobs).max(1);
    let chunks: Vec<&[PathBuf]> = files.chunks(chunk).collect();
    let results: Vec<Result<Vec<StoredCaseMeta>, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .iter()
            .map(|c| {
                scope.spawn(move || {
                    let mut out = Vec::new();
                    for f in *c {
                        if let Some(m) = read_one(f)? {
                            out.push(m);
                        }
                    }
                    Ok(out)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("판례 메타 수집 스레드 패닉".to_string()))
            })
            .collect()
    });
    let mut by_id: BTreeMap<String, StoredCaseMeta> = BTreeMap::new();
    for r in results {
        for m in r? {
            by_id.entry(m.law_id.clone()).or_insert(m);
        }
    }
    Ok(by_id.into_values().collect())
}

/// 판례 메타데이터 입력 지문: 목록 파일(`manifest.jsonl`/`catalog.jsonl`)과 실제 수집 대상
/// `*.xml` 내용을 모두 해시한다. 목록 파일이 그대로여도 XML 본문이 바뀌면 지문이 달라져야
/// 하므로(과소 무효화 금지), 목록 존재를 이유로 XML 해시를 생략하지 않는다.
fn case_meta_fingerprint(meta_dir: &Path) -> Result<String, String> {
    let mut h = Sha256::new();
    h.update(b"case_meta\0");
    for rel in ["manifest.jsonl", "catalog.jsonl"] {
        let p = meta_dir.join(rel);
        if p.is_file() {
            hash_file_into(&mut h, &format!("case_meta:{rel}"), &p)?;
        }
    }
    if meta_dir.is_dir() {
        let body_dir = meta_dir.join("body");
        let scan_dir = if body_dir.is_dir() {
            body_dir
        } else {
            meta_dir.to_path_buf()
        };
        let mut xmls: Vec<(String, PathBuf)> = Vec::new();
        for ent in fs::read_dir(&scan_dir).map_err(|e| format!("{}: {e}", scan_dir.display()))? {
            let ent = ent.map_err(|e| format!("{}: {e}", scan_dir.display()))?;
            let p = ent.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("xml") {
                let nm = ent.file_name().to_string_lossy().into_owned();
                xmls.push((nm, p));
            }
        }
        xmls.sort_by(|a, b| a.0.cmp(&b.0));
        // 실코퍼스 XML이 16만 개 이상이라 병렬 해싱하되 결합 순서는 정렬 순서를 유지한다.
        let digests: Vec<(String, u64, [u8; 32])> = xmls
            .par_iter()
            .map(|(nm, xp)| -> Result<(String, u64, [u8; 32]), String> {
                let mut f = open_input(xp).map_err(|e| format!("{}: {e}", xp.display()))?;
                let (len, arr) = crate::sha256_reader_streaming(&mut f)
                    .map_err(|e| format!("{}: {e}", xp.display()))?;
                Ok((nm.clone(), len, arr))
            })
            .collect::<Result<Vec<_>, String>>()?;
        for (nm, len, digest) in &digests {
            h.update(format!("case_meta:xml:{nm}").as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(digest);
        }
    }
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

pub fn case_meta_bytes(cases: &[StoredCaseMeta]) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    for c in cases {
        serde_json::to_writer(&mut buf, c).map_err(|e| e.to_string())?;
        buf.push(b'\n');
    }
    Ok(buf)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredUnitSurface {
    pub idx: u32,
    pub law_id: String,
    pub mode_bit: u8,
    pub digest_hex: String,
    pub text: String,
}

/// `lsAbrv` 공식 법령 약칭 레코드 (`abbreviations.v{N}.json`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StoredAbbreviation {
    pub law_id: String,
    pub bare_id: String,
    pub name: String,
    pub abrv: String,
}

pub fn load_store_abbreviations(
    store_dir: &Path,
    manifest: &StoreManifest,
) -> Result<Vec<StoredAbbreviation>, String> {
    let Some(af) = &manifest.abbreviations_file else {
        return Ok(Vec::new());
    };
    let p = store_dir.join(af);
    if !p.is_file() {
        return Ok(Vec::new());
    }
    let bytes = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", p.display()))
}

fn collect_abbreviations_from_sources(
    candidates: &[PathBuf],
    bare_to_law_id: &HashMap<String, String>,
    law_map: &BTreeMap<String, LawNode>,
) -> Result<BTreeSet<StoredAbbreviation>, String> {
    let mut set = BTreeSet::new();
    for p in candidates {
        if !p.is_file() {
            continue;
        }
        read_jsonl_for_each(p, |v| {
            let raw_lid = val_str(v.get("law_id").or_else(|| v.get("bare_id")));
            let abrv = val_str(v.get("abrv").or_else(|| v.get("kind")));
            if raw_lid.is_empty() || abrv.is_empty() {
                return Ok(());
            }
            let bare_id = raw_lid
                .split(':')
                .next_back()
                .unwrap_or(&raw_lid)
                .to_string();
            let law_id = if law_map.contains_key(&raw_lid) {
                raw_lid.clone()
            } else if let Some(mapped) = bare_to_law_id.get(&bare_id) {
                mapped.clone()
            } else if raw_lid.contains(':') {
                raw_lid.clone()
            } else {
                format!("법률:{bare_id}")
            };
            let mut name = val_str(v.get("name"));
            if name.is_empty() {
                if let Some(ln) = law_map.get(&law_id) {
                    name = ln.name.clone();
                }
            }
            set.insert(StoredAbbreviation {
                law_id,
                bare_id,
                name,
                abrv,
            });
            Ok(())
        })?;
    }
    Ok(set)
}

fn val_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn val_i64(v: Option<&Value>) -> i64 {
    v.and_then(|x| x.as_i64()).unwrap_or(0)
}

fn decode_art_code(code: i64) -> (u32, u16) {
    if code <= 0 {
        return (0, 0);
    }
    let jo = (code.div_euclid(1000)) as u32;
    let br = (code.rem_euclid(1000)).min(u16::MAX as i64) as u16;
    (jo, br)
}

/// 적재하면 검증할 수 없게 되는 발견인지 본다 (선행 전용 층 오탐 잔여분).
///
/// 생산자(klaw-check·klaw-norm) 근본 수정은 develop 몫이고, 여기서는
/// 기계적으로 식별되는 오탐만 적재에서 제외한다. 등급을 내리거나
/// 불확실한 건을 지우지 않는다.
///
/// - `qty_conflict`: 같은 문서 자기쌍이면서 양쪽 다 실제 조항 위치가
///   없는 건. 판례 주문 금액처럼 조 코드가 자리표시자(예: 100000000)인
///   쌍은 저장 형태에 조항·수치 쌍·인용문이 남지 않아 검증할 수 없다.
/// - `addendumDangling`: 정부조직법 타법개정 부칙(시행일 20251001)이
///   재정경제부 관련 부분으로 한정해 시행일을 나눈 건. 부칙이 가리키는
///   개정규정은 타법개정 대상 법령의 조문이라 자기 본문에서 찾으면
///   오탐이 된다. 시행일과 인용문 한정 문구가 모두 맞을 때만 제외한다.
/// - `danglingPara`: 인용한 항 번호가 대상 조의 항 개수 이하인 건
///   (예: 항 1개인 조의 제1항 인용). 항 번호가 매겨지지 않은 단일 항
///   조문을 제1항으로 인용한 경우라 결함이 아니다. 요약 문구에서
///   인용 항과 항 개수를 모두 읽을 수 있을 때만 제외한다.
fn is_unverifiable_finding(ckind: &str, v: &Value) -> bool {
    match ckind {
        "qty_conflict" => {
            let law_of = |side: &str| {
                v.get(side)
                    .and_then(|a| a.get("law"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
            };
            let (la, lb) = (law_of("a"), law_of("b"));
            if la.is_empty() || la != lb {
                return false;
            }
            // 실제 조항 위치가 있는지: 문자열 표기이거나 조 번호가
            // 현실 범위(1..10000)인 조 코드일 때만 위치로 친다.
            let has_place = |side: &str| match v.get(side).and_then(|a| a.get("art")) {
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Number(n)) => {
                    let code = n.as_i64().unwrap_or(0);
                    code > 0 && code < 10_000_000
                }
                _ => false,
            };
            !has_place("a") && !has_place("b")
        }
        "fault" => match val_str(v.get("kind")).as_str() {
            "addendumDangling" => {
                val_str(v.get("msg")).contains("(20251001)")
                    && val_str(v.get("quote"))
                        .contains("재정경제부장관 및 재정경제부에 관한 부분으로 한정")
            }
            "danglingPara" => {
                let msg = val_str(v.get("msg"));
                let Some((para, mx)) = parse_dangling_para_msg(&msg) else {
                    return false;
                };
                if para == 0 || para > mx {
                    return false;
                }
                // 원본 인용 항(dst_para)이 있으면 요약과 어긋날 때 제외하지 않는다.
                let dst_para = val_i64(v.get("dst_para"));
                dst_para == 0 || dst_para == i64::from(para)
            }
            _ => false,
        },
        _ => false,
    }
}

/// `제{조}조에는 제{항}항이 없다 (항 {개수}개)` 요약에서 (인용 항, 항 개수)를 뽑는다.
fn parse_dangling_para_msg(msg: &str) -> Option<(u32, u32)> {
    let (_, tail) = msg.split_once("에는 제")?;
    let (para_raw, tail) = tail.split_once("항이 없다 (항 ")?;
    let (mx_raw, _) = tail.split_once("개)")?;
    Some((para_raw.trim().parse().ok()?, mx_raw.trim().parse().ok()?))
}

fn fnv1a32_nonzero(s: &str) -> u32 {
    if s.is_empty() {
        return 0;
    }
    let mut h: u32 = 0x811c_9dc5;
    for &b in s.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 {
        1
    } else {
        h
    }
}

fn mod_code(m: &str) -> u8 {
    match m {
        "" => 0,
        "OBL" => 1,
        "PROH" => 2,
        "PERM" => 3,
        "NOPOWER" => 4,
        "DELEG" => 5,
        "DELEG_OBL" => 6,
        "DELEG_PERM" => 7,
        "DEF" => 8,
        "PURPOSE" => 9,
        "ENUM" => 10,
        "EXEMPT" => 11,
        "NOAPPLY" => 12,
        "APPLY" => 13,
        "FOLLOW" => 14,
        "DEEM" => 15,
        "PRESUME" => 16,
        "PENALTY" => 17,
        "SANCTION" => 18,
        "ESTABLISH" => 19,
        "EFFECTIVE" => 20,
        "EFFECT" => 21,
        "NEG" => 22,
        "DECL" => 23,
        "ITEM" => 24,
        _ => 31,
    }
}

fn fail_reason_code(r: &str) -> u8 {
    match r {
        "" => 0,
        "unknownPredicate" => 1,
        "tooLong" => 2,
        "grammar" => 3,
        "semantics" => 4,
        "itemGrammar" => 5,
        _ => 6,
    }
}

/// 표면 텍스트에서 빠른 17-비트 조사·어미 특징 마스크를 결정적으로 추출한다.
fn quick_term_mask(text: &str) -> u32 {
    const SUFS: &[&str] = &[
        "은", "는", "이", "가", "을", "를", "에", "에서", "으로", "로", "의", "와", "과", "나",
        "이나", "및", "또는",
    ];
    let mut mask = 0u32;
    for tok in text.split_whitespace() {
        let t = tok.trim_end_matches(['.', ',', ';']);
        for (bit, suf) in SUFS.iter().enumerate() {
            if t.ends_with(suf) {
                mask |= 1u32 << bit;
            }
        }
    }
    if mask == 0 && !text.is_empty() {
        mask = 1;
    }
    mask
}

fn read_jsonl_for_each(
    path: &Path,
    mut f: impl FnMut(Value) -> Result<(), String>,
) -> Result<(), String> {
    if !path.is_file() {
        return Ok(());
    }
    let fh = open_input(path).map_err(|e| format!("{}: {e}", path.display()))?;
    for ln in BufReader::new(fh).lines() {
        let ln = ln.map_err(|e| format!("{}: {e}", path.display()))?;
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(t).map_err(|e| format!("{}: {e}", path.display()))?;
        f(v)?;
    }
    Ok(())
}

fn hash_reader_into<R: std::io::Read + ?Sized>(
    outer: &mut Sha256,
    label: &str,
    path: &Path,
    meta_len: u64,
    reader: &mut R,
) -> Result<(), String> {
    let (read_len, digest) =
        crate::sha256_reader_streaming(reader).map_err(|e| format!("{}: {e}", path.display()))?;
    if read_len != meta_len {
        return Err(format!(
            "{}: 파일 크기가 해싱 중 변경됨 (metadata {meta_len} != read {read_len})",
            path.display()
        ));
    }
    outer.update(label.as_bytes());
    outer.update(b"\0");
    outer.update(meta_len.to_le_bytes());
    outer.update(digest);
    Ok(())
}

fn hash_file_into(outer: &mut Sha256, label: &str, path: &Path) -> Result<(), String> {
    let mut f = open_input(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let meta_len = f.metadata().map_err(|e| e.to_string())?.len();
    hash_reader_into(outer, label, path, meta_len, &mut f)
}

/// 별표 문서의 자기 대상 인용 결함인지 (#935). 별표 제목의 조문 번호는 모법령을 가리킨다.
fn is_annex_doc_self_fault(v: &Value) -> bool {
    val_str(v.get("law")) == val_str(v.get("dst"))
        && val_str(v.get("law_name")).ends_with("별표·서식")
}

const INGEST_SRC_HASH: &str = env!("KLAW_STORE_INGEST_SRC_HASH");

#[cfg(test)]
thread_local! {
    static SEM_FILE_OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static SEM_JSON_PARSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static FORCE_UNTRUSTED_STAT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(not(test))]
#[inline]
fn record_sem_json_parses(_n: usize) {}

#[cfg(test)]
#[inline]
fn record_sem_json_parses(n: usize) {
    if n > 0 {
        SEM_JSON_PARSES.with(|c| c.set(c.get() + n as u64));
    }
}

#[cfg(test)]
pub(crate) fn with_untrusted_stat_for_test<T>(f: impl FnOnce() -> T) -> T {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            FORCE_UNTRUSTED_STAT.with(|c| c.set(self.0));
        }
    }
    let prev = FORCE_UNTRUSTED_STAT.with(|c| {
        let old = c.get();
        c.set(true);
        old
    });
    let _g = Guard(prev);
    f()
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn decode_lower_hex64(s: &str) -> Option<[u8; 32]> {
    if !is_lower_hex64(s) {
        return None;
    }
    let bytes = s.as_bytes();
    let hex_val = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => unreachable!(),
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (hex_val(bytes[i * 2]) << 4) | hex_val(bytes[i * 2 + 1]);
    }
    Some(out)
}

/// 파일 stat 신원(dev, ino, mtime_ns, ctime_ns). 매니페스트가 낡은 채 동일 바이트
/// 길이로 본문이 바뀌고 mtime까지 복원돼도, 사용자 공간에서 되돌릴 수 없는 ctime
/// 변화로 탐지한다. 입력 파일 읽기는 O_NOATIME으로 열어 atime 갱신이 ctime을
/// 흔들지 않게 한다.
pub(crate) type FileStatId = (u64, u64, i64, i64);

#[cfg(not(test))]
#[inline]
pub(crate) fn stat_has_unforgeable_ctime() -> bool {
    cfg!(unix)
}

#[cfg(test)]
#[inline]
pub(crate) fn stat_has_unforgeable_ctime() -> bool {
    !FORCE_UNTRUSTED_STAT.with(|f| f.get()) && cfg!(unix)
}

pub(crate) fn portable_file_stat_id(meta: &fs::Metadata) -> FileStatId {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        })
        .unwrap_or(0);
    (
        0,
        0,
        mtime_ns,
        i64::try_from(meta.len()).unwrap_or(i64::MAX),
    )
}

#[cfg(unix)]
fn unix_file_stat_id(meta: &fs::Metadata) -> FileStatId {
    use std::os::unix::fs::MetadataExt;
    (
        meta.dev(),
        meta.ino(),
        meta.mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.mtime_nsec()),
        meta.ctime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec()),
    )
}

pub(crate) fn file_stat_id(meta: &fs::Metadata) -> FileStatId {
    #[cfg(unix)]
    if stat_has_unforgeable_ctime() {
        return unix_file_stat_id(meta);
    }
    portable_file_stat_id(meta)
}

/// atime을 갱신하지 않고 입력 파일을 연다(Linux O_NOATIME). 소유자가 아니어서
/// 거부되면 일반 열기로 폴백한다.
fn open_input(path: &Path) -> std::io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOATIME: i32 = 0o1_000_000;
        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOATIME)
            .open(path)
        {
            Ok(f) => return Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(e),
        }
    }
    File::open(path)
}

fn hash_stat_id(h: &mut Sha256, stat: &FileStatId) {
    h.update(stat.0.to_le_bytes());
    h.update(stat.1.to_le_bytes());
    h.update(stat.2.to_le_bytes());
    h.update(stat.3.to_le_bytes());
}

struct VerifiedDirManifest {
    merkle_root: String,
    count: u64,
    total_rows: u64,
    total_bytes: u64,
    entry_shas: HashMap<String, [u8; 32]>,
}

fn try_verified_manifest_meta(
    manifest_path: &Path,
    disk_entries: &[(String, PathBuf, u64, FileStatId)],
    is_shard: bool,
) -> Result<VerifiedDirManifest, String> {
    let raw =
        fs::read_to_string(manifest_path).map_err(|e| format!("매니페스트 읽기 실패: {e}"))?;
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 2 {
        return Err(format!("매니페스트 행 수 부족 ({}행)", lines.len()));
    }
    let (entry_lines, footer_line) = (&lines[..lines.len() - 1], lines[lines.len() - 1]);
    if entry_lines.len() != disk_entries.len() {
        return Err(format!(
            "디스크 파일 수({})와 매니페스트 항목 수({}) 불일치",
            disk_entries.len(),
            entry_lines.len()
        ));
    }

    let mut merkle = Sha256::new();
    merkle.update(if is_shard {
        b"klaw-shards-manifest-v1\n".as_slice()
    } else {
        b"klaw-sem-manifest-v1\n".as_slice()
    });

    let mut sum_rows = 0u64;
    let mut sum_bytes = 0u64;
    let mut entry_shas = HashMap::with_capacity(entry_lines.len());
    for (idx, &line) in entry_lines.iter().enumerate() {
        let v: Value =
            serde_json::from_str(line).map_err(|e| format!("{}행 JSON 파싱 실패: {e}", idx + 1))?;
        let (key_id, expected_fname, sha_str) = if is_shard {
            let sf = v
                .get("shard_file")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{}행 shard_file 누락", idx + 1))?;
            let sh = v
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{}행 sha256 누락", idx + 1))?;
            (sf, sf.to_string(), sh)
        } else {
            let lid = v
                .get("law_id")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{}행 law_id 누락", idx + 1))?;
            let sh = v
                .get("sem_sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{}행 sem_sha256 누락", idx + 1))?;
            (lid, format!("{lid}.jsonl"), sh)
        };
        let Some(sha_bytes) = decode_lower_hex64(sha_str) else {
            return Err(format!("{}행 해시 형식 오류 ({expected_fname})", idx + 1));
        };
        let (disk_fname, _disk_path, disk_len, _disk_stat) = &disk_entries[idx];
        if disk_fname != &expected_fname {
            return Err(format!(
                "{}행 파일 집합 불일치 (디스크={disk_fname}, 매니페스트={expected_fname})",
                idx + 1,
            ));
        }
        let rows = v
            .get("rows")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("{}행 rows 누락", idx + 1))?;
        let byte_len = v
            .get("byte_len")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("{}행 byte_len 누락", idx + 1))?;
        if *disk_len != byte_len {
            return Err(format!(
                "{}행 파일 바이트 크기 불일치 ({expected_fname}: 디스크={disk_len}, 매니페스트={byte_len})",
                idx + 1
            ));
        }
        sum_rows = sum_rows
            .checked_add(rows)
            .ok_or_else(|| "rows 합산 오버플로".to_string())?;
        sum_bytes = sum_bytes
            .checked_add(byte_len)
            .ok_or_else(|| "byte_len 합산 오버플로".to_string())?;
        merkle.update(key_id.as_bytes());
        merkle.update(b"\t");
        merkle.update(sha_str.as_bytes());
        merkle.update(b"\t");
        merkle.update(rows.to_string().as_bytes());
        merkle.update(b"\t");
        merkle.update(byte_len.to_string().as_bytes());
        merkle.update(b"\n");
        entry_shas.insert(expected_fname, sha_bytes);
    }

    let footer: Value =
        serde_json::from_str(footer_line).map_err(|e| format!("푸터 JSON 파싱 실패: {e}"))?;
    let root = footer
        .get("_merkle_root")
        .and_then(Value::as_str)
        .ok_or_else(|| "푸터 _merkle_root 누락".to_string())?;
    let count = footer
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| "푸터 count 누락".to_string())?;
    let total_rows = footer
        .get("total_rows")
        .and_then(Value::as_u64)
        .ok_or_else(|| "푸터 total_rows 누락".to_string())?;
    let total_bytes = footer
        .get("total_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| "푸터 total_bytes 누락".to_string())?;
    if !is_lower_hex64(root)
        || count == 0
        || count != entry_lines.len() as u64
        || total_rows != sum_rows
        || total_bytes != sum_bytes
    {
        return Err(format!(
            "푸터 집계 불일치 (count={count}/{}, rows={total_rows}/{sum_rows}, bytes={total_bytes}/{sum_bytes})",
            entry_lines.len()
        ));
    }
    let digest = merkle.finalize();
    let mut computed_root = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut computed_root, "{b:02x}");
    }
    if computed_root != root {
        return Err("머클 루트 해시 불일치".to_string());
    }
    Ok(VerifiedDirManifest {
        merkle_root: computed_root,
        count,
        total_rows,
        total_bytes,
        entry_shas,
    })
}

/// `_manifest.jsonl` 의 모든 항목·파일명 정렬 집합·항목별 `stat` 파일 크기(`byte_len`)·푸터 합계·
/// 머클 루트 재계산을 통과하면 개별 `.jsonl` 파일 열람 없이 머클 지문을 반영하고,
/// 매니페스트 부재·불일치·손상 시에는 `rayon` 병렬 내용 SHA-256 해싱으로 안전 폴백한다 (#18).
///
/// 신뢰 경계 계약(`klaw-verify#35`): 생산자(`klaw-sem`)는 모든 `.jsonl` 기록 완료 후
/// 스트리밍 해시로 `_manifest.jsonl` 을 임시 파일에 쓰고 원자적 `rename` 으로 방출한다.
/// 파일 추가·삭제·크기 변경·중단된 매니페스트는 디스크 목록 및 `byte_len` 대조에서 즉시 탐지된다.
struct VerifiedDirShas {
    entry_shas: HashMap<String, [u8; 32]>,
    from_actual_bytes: bool,
}

fn hash_dir_with_manifest_or_fallback(
    outer: &mut Sha256,
    label_prefix: &str,
    dir: &Path,
    is_shard: bool,
) -> Result<Option<VerifiedDirShas>, String> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let mut disk_entries: Vec<(String, PathBuf, u64, FileStatId)> = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for ent_res in rd {
        let ent = ent_res.map_err(|e| format!("{}: {e}", dir.display()))?;
        let p = ent.path();
        let os_name = ent.file_name();
        // 적재 대상이 아닌 디렉터리나 `.jsonl` 외 파일(비UTF-8 임시 파일 포함)은 먼저 건너뛴다.
        if !os_name.as_encoded_bytes().ends_with(b".jsonl") {
            continue;
        }
        let Ok(meta) = fs::metadata(&p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let fname = os_name
            .to_str()
            .ok_or_else(|| format!("비UTF-8 .jsonl 파일명 거부: {}", p.display()))?
            .to_string();
        let keep = if is_shard {
            fname.starts_with("norm-")
                || fname.starts_with("qty-")
                || fname.starts_with("def-")
                || fname.starts_with("dl-")
        } else {
            !fname.starts_with('_')
        };
        if keep {
            disk_entries.push((fname, p, meta.len(), file_stat_id(&meta)));
        }
    }
    disk_entries.sort_by(|a, b| a.0.cmp(&b.0));
    if disk_entries.is_empty() {
        return Ok(Some(VerifiedDirShas {
            entry_shas: HashMap::new(),
            from_actual_bytes: true,
        }));
    }

    let manifest_path = dir.join("_manifest.jsonl");
    let stat_trusted_platform = stat_has_unforgeable_ctime();
    if stat_trusted_platform && manifest_path.is_file() {
        match try_verified_manifest_meta(&manifest_path, &disk_entries, is_shard) {
            Ok(vm) => {
                outer.update(label_prefix.as_bytes());
                outer.update(b":verified_manifest\0");
                outer.update(vm.count.to_le_bytes());
                outer.update(vm.total_rows.to_le_bytes());
                outer.update(vm.total_bytes.to_le_bytes());
                outer.update(vm.merkle_root.as_bytes());
                outer.update(b"\0");
                for (fname, _path, _len, stat) in &disk_entries {
                    outer.update(fname.as_bytes());
                    outer.update(b"\0");
                    hash_stat_id(outer, stat);
                }
                return Ok(Some(VerifiedDirShas {
                    entry_shas: vm.entry_shas,
                    from_actual_bytes: false,
                }));
            }
            Err(reason) => {
                eprintln!(
                    "[주의] klaw-store: 매니페스트 검증 실패로 병렬 전수 SHA-256 해싱으로 폴백합니다 (_manifest.jsonl): {reason}"
                );
            }
        }
    }

    #[cfg(test)]
    if !is_shard {
        SEM_FILE_OPENS.with(|c| c.set(c.get() + disk_entries.len() as u64));
    }
    let hashed: Vec<(String, u64, [u8; 32])> = disk_entries
        .par_iter()
        .map(
            |(fname, fp, _, _)| -> Result<(String, u64, [u8; 32]), String> {
                let mut f = open_input(fp).map_err(|e| format!("{}: {e}", fp.display()))?;
                let (len, arr) = crate::sha256_reader_streaming(&mut f)
                    .map_err(|e| format!("{}: {e}", fp.display()))?;
                Ok((fname.clone(), len, arr))
            },
        )
        .collect::<Result<Vec<_>, String>>()?;

    if !stat_trusted_platform && manifest_path.is_file() {
        match try_verified_manifest_meta(&manifest_path, &disk_entries, is_shard) {
            Ok(vm) => {
                for (fname, _, digest) in &hashed {
                    if vm.entry_shas.get(fname) != Some(digest) {
                        eprintln!(
                            "[주의] klaw-store: 비-Unix 매니페스트 선언 해시와 실바이트 불일치 탐지 (_manifest.jsonl: {fname}) — 실바이트 해시 기준으로 무효화합니다"
                        );
                        break;
                    }
                }
            }
            Err(reason) => {
                eprintln!(
                    "[주의] klaw-store: 비-Unix 매니페스트 메타 불일치 탐지 (_manifest.jsonl): {reason}"
                );
            }
        }
    }

    let mut entry_shas = HashMap::with_capacity(hashed.len());
    for (fname, len, digest) in hashed {
        let label = format!("{label_prefix}:{fname}");
        outer.update(label.as_bytes());
        outer.update(b"\0");
        outer.update(len.to_le_bytes());
        outer.update(digest);
        entry_shas.insert(fname, digest);
    }
    Ok(Some(VerifiedDirShas {
        entry_shas,
        from_actual_bytes: true,
    }))
}

/// 빌드 출력 루트 목록. 루트에 `state.json`/`laws_manifest.jsonl`이 있으면 그 자체가 루트이고,
/// 없으면 자치법규처럼 `pNN` 샤드 하위 디렉터리 각각이 루트다 (#925).
fn build_roots(build_out: &Path) -> Vec<PathBuf> {
    if build_out.join("state.json").is_file() || build_out.join("laws_manifest.jsonl").is_file() {
        return vec![build_out.to_path_buf()];
    }
    let mut shards: Vec<PathBuf> = fs::read_dir(build_out)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            n.len() > 1
                                && n.starts_with('p')
                                && n[1..].chars().all(|c| c.is_ascii_digit())
                        })
                        && (p.join("state.json").is_file()
                            || p.join("laws_manifest.jsonl").is_file())
                })
                .collect()
        })
        .unwrap_or_default();
    shards.sort();
    if shards.is_empty() {
        vec![build_out.to_path_buf()]
    } else {
        shards
    }
}

/// 빌드 루트의 자기 법령 ID 집합. 요약(`summary.json`의 `law_articles` 키)이 1차 근거이고,
/// 없으면 `sem/*.jsonl` 파일명을 쓴다. 문맥으로 함께 들어간 타 코퍼스 법령은 여기에 없다.
/// 둘 다 없으면 빈 집합(알 수 없음)을 돌려준다.
fn own_law_ids(root: &Path) -> HashSet<String> {
    let summary_p = root.join("summary.json");
    if let Ok(raw) = fs::read_to_string(&summary_p) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(arts) = v.get("law_articles").and_then(|a| a.as_object()) {
                if !arts.is_empty() {
                    return arts.keys().cloned().collect();
                }
            }
        }
    }
    let sem_dir = root.join("sem");
    if sem_dir.is_dir() {
        let ids: HashSet<String> = fs::read_dir(&sem_dir)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        name.strip_suffix(".jsonl")
                            .filter(|stem| !stem.starts_with('_'))
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !ids.is_empty() {
            return ids;
        }
    }
    HashSet::new()
}

/// 병합 시 종류 우선순위. 행정규칙·자치법규처럼 구체적인 종류가 법령·기타 코퍼스 종류보다
/// 우선하고, 빈 종류는 가장 낮다. 문맥 법령에 칠해진 종류가 자기 코퍼스 종류를 덮지 않게 한다.
fn kind_rank(kind: &str) -> u8 {
    match kind.trim() {
        "" => 0,
        "admrul" | "ordin" => 3,
        "law" => 2,
        _ => 1,
    }
}

type VerifiedRootSemShas = Vec<Option<VerifiedDirShas>>;
type UnitPairKey = (u8, [u8; 16]);

/// 단일 루트와 다중 샤드 루트를 통합한 결정적 적재 지문 계산기 (#18).
///
/// `ingest_build_dir_with_options` 가 실제로 소비하는 모든 후보 입력(`laws_manifest`, `junyong` 및
/// `resolve/junyong.jsonl`·스토어 폴백, `refs`/`ok.jsonl`/`resolve/refs.jsonl`·스토어 폴백,
/// 루트·스토어 양쪽 약칭 카탈로그, 루트 직속 JSON/JSONL, `shards/_manifest.jsonl`, `sem/_manifest.jsonl`,
/// 판례 메타데이터)을 동일한 우선순위로 반영한다. 검증된 `sem/_manifest.jsonl` 의 법령별 `sem_sha256` 맵을
/// 함께 반환하여 Step 5 세대 델타 적재가 매니페스트를 중복 파싱하지 않게 한다.
fn compute_ingest_fingerprint_with_verified(
    roots: &[PathBuf],
    store_dir: Option<&Path>,
    snap_date: &str,
    kind_override: Option<&str>,
    case_meta_dir: Option<&Path>,
) -> Result<(String, VerifiedRootSemShas), String> {
    let mut h = Sha256::new();
    h.update(b"KLW_UNIFIED_INGEST_FP_V1\0");
    h.update(INGEST_SRC_HASH.as_bytes());
    h.update(b"\0");
    h.update(snap_date.as_bytes());
    h.update(b"\0");
    h.update(kind_override.unwrap_or("").as_bytes());
    h.update(b"\0");
    h.update((roots.len() as u64).to_le_bytes());

    // 1. laws_manifest 후보 (루트 우선, 전 루트 부재 시 store_dir 폴백)
    let mut any_laws_manifest = false;
    for (ridx, root) in roots.iter().enumerate() {
        let p = root.join("laws_manifest.jsonl");
        if p.is_file() {
            hash_file_into(&mut h, &format!("laws_manifest:root:{ridx}"), &p)?;
            any_laws_manifest = true;
        }
    }
    if !any_laws_manifest {
        if let Some(sd) = store_dir {
            let fb = sd.join("laws_manifest.jsonl");
            if fb.is_file() {
                hash_file_into(&mut h, "laws_manifest:store_fallback", &fb)?;
            }
        }
    }

    // 2. junyong 후보 (루트별 junyong.jsonl -> resolve/junyong.jsonl, 전 루트 부재 시 store_dir/_junyong.jsonl)
    let mut any_junyong = false;
    for (ridx, root) in roots.iter().enumerate() {
        for (tag, rel) in [
            ("direct", "junyong.jsonl"),
            ("resolve", "resolve/junyong.jsonl"),
        ] {
            let p = root.join(rel);
            if p.is_file() {
                hash_file_into(&mut h, &format!("junyong:root:{ridx}:{tag}"), &p)?;
                any_junyong = true;
                break;
            }
        }
    }
    if !any_junyong {
        if let Some(sd) = store_dir {
            let fb = sd.join("_junyong.jsonl");
            if fb.is_file() {
                hash_file_into(&mut h, "junyong:store_fallback", &fb)?;
            }
        }
    }

    // 3. refs 후보 (루트별 refs.jsonl -> ok.jsonl -> resolve/refs.jsonl, 전 루트 부재 시 store_dir/_refs_checked.jsonl)
    let mut any_refs = false;
    for (ridx, root) in roots.iter().enumerate() {
        for (tag, rel) in [
            ("refs", "refs.jsonl"),
            ("ok", "ok.jsonl"),
            ("resolve", "resolve/refs.jsonl"),
        ] {
            let p = root.join(rel);
            if p.is_file() {
                hash_file_into(&mut h, &format!("refs:root:{ridx}:{tag}"), &p)?;
                any_refs = true;
                break;
            }
        }
    }
    if !any_refs {
        if let Some(sd) = store_dir {
            let fb = sd.join("_refs_checked.jsonl");
            if fb.is_file() {
                hash_file_into(&mut h, "refs:store_fallback", &fb)?;
            }
        }
    }

    // 4. 약칭 카탈로그 (collect_abbreviations_from_sources 와 동일하게 존재하는 모든 루트 + store_dir/_ls_abrv.jsonl 합집합 반영)
    for (ridx, root) in roots.iter().enumerate() {
        let p = root.join("ls_abrv.jsonl");
        if p.is_file() {
            hash_file_into(&mut h, &format!("ls_abrv:root:{ridx}"), &p)?;
        }
    }
    if let Some(sd) = store_dir {
        let p = sd.join("_ls_abrv.jsonl");
        if p.is_file() {
            hash_file_into(&mut h, "ls_abrv:store", &p)?;
        }
    }

    // 5. 루트별 직속 입력 및 shards/sem 머클 매니페스트(또는 병렬 전수 SHA-256 폴백)
    let mut verified_sem_maps = Vec::with_capacity(roots.len());
    for (ridx, root) in roots.iter().enumerate() {
        let rname = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let rlabel = format!("{ridx}:{rname}");
        for rel in [
            "state.json",
            "summary.json",
            "typing.jsonl",
            "conflicts.jsonl",
            "quantity_conflicts.jsonl",
            "definition_conflicts.jsonl",
            "faults.jsonl",
        ] {
            let p = root.join(rel);
            if p.is_file() {
                hash_file_into(&mut h, &format!("{rlabel}:{rel}"), &p)?;
            }
        }
        let _ = hash_dir_with_manifest_or_fallback(
            &mut h,
            &format!("{rlabel}:shards"),
            &root.join("shards"),
            true,
        )?;
        let sem_map = hash_dir_with_manifest_or_fallback(
            &mut h,
            &format!("{rlabel}:sem"),
            &root.join("sem"),
            false,
        )?;
        verified_sem_maps.push(sem_map);
    }

    // 6. 판례 메타 입력(#922)
    if let Some(meta_dir) = case_meta_dir {
        let cm_fp = case_meta_fingerprint(meta_dir)?;
        h.update(b"case_meta\0");
        h.update(cm_fp.as_bytes());
        h.update(b"\0");
    }

    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok((out, verified_sem_maps))
}

/// 단일·다중 루트 공통 빌드 출력 지문 계산기 (`sem/_manifest.jsonl` · `shards/_manifest.jsonl` 머클 기반).
#[cfg(test)]
fn compute_ingest_fingerprint(
    build_out: &Path,
    store_dir: &Path,
    snap_date: &str,
    case_meta_dir: Option<&Path>,
) -> Result<String, String> {
    let roots = build_roots(build_out);
    Ok(compute_ingest_fingerprint_with_verified(
        &roots,
        Some(store_dir),
        snap_date,
        None,
        case_meta_dir,
    )?
    .0)
}

/// 다중 샤드 루트 또는 종류 지정 적재의 지문 계산기 (`sem/_manifest.jsonl` · `shards/_manifest.jsonl` 머클 및 내용 SHA-256 기반).
#[cfg(test)]
fn compute_ingest_fingerprint_roots(
    roots: &[PathBuf],
    snap_date: &str,
    kind_override: Option<&str>,
) -> Result<String, String> {
    Ok(compute_ingest_fingerprint_with_verified(roots, None, snap_date, kind_override, None)?.0)
}

/// `klaw-build` 산출물 디렉터리에서 법령·간선·Unit IR·프로비넌스·규범·충돌을 수집해 새 세대를 커밋한다.
pub fn ingest_build_dir(
    build_out: &Path,
    store_dir: &Path,
    snap_date_override: Option<&str>,
) -> Result<StoreManifest, String> {
    ingest_build_dir_with_options(build_out, store_dir, snap_date_override, None, None)
}

/// 판례 메타데이터(스냅샷 판례 디렉터리)까지 함께 적재하는 진입점(#922).
pub fn ingest_build_dir_with_case_meta(
    build_out: &Path,
    store_dir: &Path,
    snap_date_override: Option<&str>,
    case_meta_dir: Option<&Path>,
) -> Result<StoreManifest, String> {
    ingest_build_dir_with_options(
        build_out,
        store_dir,
        snap_date_override,
        None,
        case_meta_dir,
    )
}

/// 종류(`kind_override`, 예: `admrul`·`ordin`)를 지정해 적재한다. 종류가 비어 있는 법령 중
/// 빌드 요약의 자기 법령 목록에 있는 법령에만 채우고, 문맥으로 들어간 타 코퍼스 법령은
/// 비워 둔다 (#925). 자기 법령 목록을 알 수 없으면 비어 있는 종류를 모두 채운다.
pub fn ingest_build_dir_with_kind(
    build_out: &Path,
    store_dir: &Path,
    snap_date_override: Option<&str>,
    kind_override: Option<&str>,
) -> Result<StoreManifest, String> {
    ingest_build_dir_with_options(
        build_out,
        store_dir,
        snap_date_override,
        kind_override,
        None,
    )
}

/// 종류 지정(#925)과 판례 메타데이터(#922)를 함께 받는 적재 진입점.
pub fn ingest_build_dir_with_options(
    build_out: &Path,
    store_dir: &Path,
    snap_date_override: Option<&str>,
    kind_override: Option<&str>,
    case_meta_dir: Option<&Path>,
) -> Result<StoreManifest, String> {
    if !build_out.is_dir() {
        return Err(format!(
            "빌드 출력 디렉터리가 없습니다: {}",
            build_out.display()
        ));
    }
    let kind_override = kind_override.map(str::trim).filter(|k| !k.is_empty());
    let roots = build_roots(build_out);
    let own_ids: HashSet<String> = roots.iter().flat_map(|r| own_law_ids(r)).collect();
    let fill_kind = |id: &str| -> Option<&str> {
        kind_override.filter(|_| own_ids.is_empty() || own_ids.contains(id))
    };

    let snap_date = snap_date_override
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(|| "2026-12-14".into());

    let (ingest_fp, verified_root_sem_shas) = compute_ingest_fingerprint_with_verified(
        &roots,
        Some(store_dir),
        &snap_date,
        kind_override,
        case_meta_dir,
    )?;
    if let Ok((prev, prev_file, prev_bytes)) = load_current_manifest_raw(store_dir) {
        if prev.laws_count > 0
            && prev.ingest_fingerprint.as_deref() == Some(ingest_fp.as_str())
            && prev.snap_date == snap_date
            && manifest_artifacts_exist(store_dir, &prev)
            // 존재성만으로 무변경 반환하면 손상된 산출물이 그대로 남는다(INV-07).
            // 빠른 seal 검증(stat 신원+표본 해시)을 통과할 때만 반환하고, 실패하면
            // 아래 전수 적재로 자기치유한다.
            && seal::check_seal(store_dir, prev.version, &prev_file, &prev, &prev_bytes).is_ok()
        {
            return Ok(prev);
        }
    }

    // 1. 법령 메타 수집: laws_manifest.jsonl 우선, 없으면 state.json + 참조/샤드에서 복원.
    // 샤드 빌드는 루트마다 수집해 합친다 (같은 법령 행은 한 번만).
    let mut manifest_rows: Vec<LawManifestRow> = Vec::new();
    let mut seen_manifest: HashSet<(String, String, bool)> = HashSet::new();
    let mut manifest_cands: Vec<PathBuf> = roots
        .iter()
        .map(|r| r.join("laws_manifest.jsonl"))
        .filter(|p| p.is_file())
        .collect();
    if manifest_cands.is_empty() && store_dir.join("laws_manifest.jsonl").is_file() {
        manifest_cands.push(store_dir.join("laws_manifest.jsonl"));
    }
    for cand in &manifest_cands {
        read_jsonl_for_each(cand, |v| {
            let mut row: LawManifestRow = serde_json::from_value(v).map_err(|e| e.to_string())?;
            if row.kind.trim().is_empty() {
                if let Some(k) = fill_kind(&row.bare_id).or_else(|| fill_kind(&row.law_id)) {
                    row.kind = k.to_string();
                }
            }
            if seen_manifest.insert((row.law_id.clone(), row.mst.clone(), row.superseded)) {
                manifest_rows.push(row);
            }
            Ok(())
        })?;
    }

    let mut bare_to_law_id: HashMap<String, String> = HashMap::new();
    let mut law_names: HashMap<String, String> = HashMap::new();
    let mut law_map: BTreeMap<String, LawNode> = BTreeMap::new();

    for r in &manifest_rows {
        if r.superseded {
            continue;
        }
        bare_to_law_id
            .entry(r.bare_id.clone())
            .or_insert_with(|| r.law_id.clone());
        law_map.insert(
            r.law_id.clone(),
            LawNode {
                law_id: r.law_id.clone(),
                name: r.law_id.clone(),
                kind: r.kind.clone(),
                mst: r.mst.clone(),
                effective: r.effective.clone(),
            },
        );
    }

    if law_map.is_empty() {
        for root in &roots {
            let state_p = root.join("state.json");
            if !state_p.is_file() {
                continue;
            }
            let raw = fs::read_to_string(&state_p).map_err(|e| e.to_string())?;
            let st: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            if let Some(shas) = st.get("sha256").and_then(|v| v.as_object()) {
                for (bare, sha_v) in shas {
                    if law_map.contains_key(bare) {
                        continue;
                    }
                    let sha = val_str(Some(sha_v));
                    let kind = fill_kind(bare).unwrap_or("").to_string();
                    bare_to_law_id.insert(bare.clone(), bare.clone());
                    law_map.insert(
                        bare.clone(),
                        LawNode {
                            law_id: bare.clone(),
                            name: bare.clone(),
                            kind: kind.clone(),
                            mst: bare.clone(),
                            effective: String::new(),
                        },
                    );
                    manifest_rows.push(LawManifestRow {
                        kind,
                        bare_id: bare.clone(),
                        law_id: bare.clone(),
                        mst: bare.clone(),
                        effective: String::new(),
                        promulgated: String::new(),
                        sha256: sha,
                        ordin_shard: None,
                        superseded: false,
                    });
                }
            }
        }
    }

    // 법령 메타를 하나도 찾지 못하면 빈 스토어를 조용히 만들지 않고 오류로 드러낸다 (#925).
    // 참조 파일이 있으면 그쪽에서 법령 노드가 보충될 수 있어 뒤에서 다시 검사한다.
    let has_ref_inputs = roots.iter().any(|r| {
        ["refs.jsonl", "ok.jsonl", "resolve/refs.jsonl"]
            .iter()
            .any(|rel| r.join(rel).is_file())
    }) || store_dir.join("_refs_checked.jsonl").is_file();
    if law_map.is_empty() && !has_ref_inputs {
        return Err(format!(
            "적재할 법령이 0건입니다: {} (루트 {}개에서 laws_manifest.jsonl/state.json을 찾지 못했거나 비어 있음)",
            build_out.display(),
            roots.len()
        ));
    }

    let resolve_id = |raw_id: &str, map: &HashMap<String, String>| -> String {
        map.get(raw_id)
            .cloned()
            .unwrap_or_else(|| raw_id.to_string())
    };

    // 2. 인용·준용 간선 및 조문 노드 수집 (SUPERIOR_TO 전 쌍 실체화 금지 준수)
    let mut junyong_keys: HashSet<(String, String, u32, u32)> = HashSet::new();
    let mut junyong_cands: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| {
            [r.join("junyong.jsonl"), r.join("resolve/junyong.jsonl")]
                .into_iter()
                .find(|p| p.is_file())
        })
        .collect();
    if junyong_cands.is_empty() && store_dir.join("_junyong.jsonl").is_file() {
        junyong_cands.push(store_dir.join("_junyong.jsonl"));
    }
    for jp in &junyong_cands {
        if jp.is_file() {
            read_jsonl_for_each(&jp, |v| {
                let src = resolve_id(&val_str(v.get("src")), &bare_to_law_id);
                let dst = resolve_id(&val_str(v.get("dst")), &bare_to_law_id);
                let (sjo, _) = decode_art_code(val_i64(v.get("src_art")));
                let (djo, _) = decode_art_code(val_i64(v.get("dst_art")));
                if !src.is_empty() && !dst.is_empty() {
                    junyong_keys.insert((src, dst, sjo, djo));
                }
                Ok(())
            })?;
        }
    }

    let mut edges: Vec<EdgeInput> = Vec::new();
    let mut art_tuples: BTreeSet<(String, u32, u16)> = BTreeSet::new();

    let mut refs_cands: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| {
            [
                r.join("refs.jsonl"),
                r.join("ok.jsonl"),
                r.join("resolve/refs.jsonl"),
            ]
            .into_iter()
            .find(|p| p.is_file())
        })
        .collect();
    if refs_cands.is_empty() && store_dir.join("_refs_checked.jsonl").is_file() {
        refs_cands.push(store_dir.join("_refs_checked.jsonl"));
    }
    for rp in &refs_cands {
        if rp.is_file() {
            read_jsonl_for_each(&rp, |v| {
                let raw_src = val_str(v.get("src"));
                if raw_src.is_empty() {
                    return Ok(());
                }
                let src_id = resolve_id(&raw_src, &bare_to_law_id);
                let src_nm = val_str(v.get("src_name"));
                if !src_nm.is_empty() {
                    law_names.insert(src_id.clone(), src_nm);
                }
                let (sjo, sbr) = decode_art_code(val_i64(v.get("src_art")));
                if sjo > 0 {
                    art_tuples.insert((src_id.clone(), sjo, sbr));
                }
                let (djo, dbr) = decode_art_code(val_i64(v.get("dst_art")));
                let dst_nm = val_str(v.get("dst_name"));

                match v.get("dst") {
                    Some(Value::String(d)) if !d.is_empty() => {
                        let dst_id = resolve_id(d, &bare_to_law_id);
                        if !dst_nm.is_empty() {
                            law_names.entry(dst_id.clone()).or_insert(dst_nm);
                        }
                        if djo > 0 {
                            art_tuples.insert((dst_id.clone(), djo, dbr));
                        }
                        if src_id != dst_id {
                            let kind = if junyong_keys.contains(&(
                                src_id.clone(),
                                dst_id.clone(),
                                sjo,
                                djo,
                            )) || v.get("subs").is_some()
                            {
                                EdgeKind::Junyong
                            } else {
                                EdgeKind::Cite
                            };
                            edges.push(EdgeInput {
                                src_law: src_id,
                                dst_law: dst_id,
                                kind,
                                src_art_jo: sjo,
                                dst_art_jo: djo,
                                is_external: false,
                            });
                        }
                    }
                    _ => {
                        if !dst_nm.is_empty() {
                            edges.push(EdgeInput {
                                src_law: src_id,
                                dst_law: dst_nm,
                                kind: EdgeKind::Cite,
                                src_art_jo: sjo,
                                dst_art_jo: djo,
                                is_external: true,
                            });
                        }
                    }
                }
                Ok(())
            })?;
        }
    }
    // 샤드마다 같은 인용이 반복될 수 있어 간선을 중복 제거한다.
    {
        let mut seen_edges: HashSet<(String, String, u8, u32, u32, bool)> = HashSet::new();
        edges.retain(|e| {
            seen_edges.insert((
                e.src_law.clone(),
                e.dst_law.clone(),
                e.kind as u8,
                e.src_art_jo,
                e.dst_art_jo,
                e.is_external,
            ))
        });
    }

    // 3. 규범 샤드(shards/{norm,qty,def,dl}-*.jsonl) 및 typing.jsonl 스트리밍 직렬화 + KLWS 역색인 구축
    fs::create_dir_all(store_dir).map_err(|e| e.to_string())?;
    let prev_raw_opt = load_current_manifest_raw(store_dir).ok();
    let prev_manifest = prev_raw_opt.as_ref().map(|(m, _, _)| m.clone());
    let next_v = next_generation_version(store_dir);
    let version = match &prev_manifest {
        Some(pm) => next_v.max(pm.version.saturating_add(1)),
        None => next_v,
    };
    let gen_prefix = format!("v{version}");

    let norms_fname = format!("norms.{gen_prefix}.jsonl");
    let norms_raw_f = File::create(store_dir.join(&norms_fname)).map_err(|e| e.to_string())?;
    let mut norms_hw = HashingWriter::new(BufWriter::with_capacity(1 << 20, norms_raw_f));
    let mut sidx_builder = NormSearchIndexBuilder::new();
    let mut nidx_builder = NormIndexBuilder::new();
    let mut norms_count = 0usize;
    let mut line_buf: Vec<u8> = Vec::with_capacity(1024);

    fn emit_norm_record(
        sn: &StoredNorm,
        line_buf: &mut Vec<u8>,
        norms_hw: &mut HashingWriter<BufWriter<File>>,
        sidx_builder: &mut NormSearchIndexBuilder,
        nidx_builder: &mut NormIndexBuilder,
        norms_count: &mut usize,
    ) -> Result<(), String> {
        line_buf.clear();
        serde_json::to_writer(&mut *line_buf, sn).map_err(|e| e.to_string())?;
        line_buf.push(b'\n');
        let off = norms_hw.bytes_written();
        let len = u32::try_from(line_buf.len()).map_err(|_| "규범 JSON 줄 > 4GiB".to_string())?;
        norms_hw.write_all(line_buf).map_err(|e| e.to_string())?;
        sidx_builder.add_norm(off, len, sn)?;
        nidx_builder.add_line(&sn.law_id, off, len)?;
        *norms_count += 1;
        Ok(())
    }

    {
        let mut sfiles: Vec<PathBuf> = Vec::new();
        for root in &roots {
            let shards_dir = root.join("shards");
            if shards_dir.is_dir() {
                sfiles.extend(
                    fs::read_dir(&shards_dir)
                        .map_err(|e| e.to_string())?
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("jsonl")),
                );
            }
        }
        sfiles.sort();
        for sf in sfiles {
            let fname = sf.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let rec_kind = if fname.starts_with("norm-") {
                "norm"
            } else if fname.starts_with("qty-") {
                "qty"
            } else if fname.starts_with("def-") {
                "def"
            } else if fname.starts_with("dl-") {
                "dl"
            } else {
                continue;
            };
            read_jsonl_for_each(&sf, |v| {
                let raw_lid = val_str(v.get("law"));
                let law_id = resolve_id(&raw_lid, &bare_to_law_id);
                let law_name = val_str(v.get("law_name"));
                if !law_id.is_empty() && !law_name.is_empty() {
                    law_names.insert(law_id.clone(), law_name.clone());
                }
                let (jo, jo_br) = decode_art_code(val_i64(v.get("art")));
                if jo > 0 && !law_id.is_empty() {
                    art_tuples.insert((law_id.clone(), jo, jo_br));
                }
                let para = val_i64(v.get("para")).max(0) as u16;
                let (item_no, _) = decode_art_code(val_i64(v.get("item")));
                let item = (item_no as u16).max(val_i64(v.get("item")).clamp(0, 999) as u16);
                let sent = val_i64(v.get("sent")).max(0) as u16;
                let ckey = CanonKey {
                    kind: law_map
                        .get(&law_id)
                        .map(|l| l.kind.clone())
                        .unwrap_or_default(),
                    law_id: law_id.clone(),
                    mst: law_map
                        .get(&law_id)
                        .map(|l| l.mst.clone())
                        .unwrap_or_default(),
                    part: 0,
                    jo,
                    jo_br,
                    ord: 0,
                    para,
                    item,
                    mok: 0,
                    unit: if item > 0 {
                        2
                    } else if para > 0 {
                        1
                    } else {
                        0
                    },
                    sent,
                    clause: val_i64(v.get("idx")).max(0) as u16,
                };
                let sn = StoredNorm {
                    norm_key: ckey.norm_key().hex(),
                    law_id,
                    law_name,
                    jo,
                    jo_br,
                    para,
                    item,
                    rec_kind: rec_kind.into(),
                    modality: val_str(v.get("mod")),
                    subj: val_str(v.get("subj").or_else(|| v.get("term"))),
                    act: val_str(v.get("act").or_else(|| v.get("kind"))),
                    text: val_str(v.get("text").or_else(|| v.get("body"))),
                };
                emit_norm_record(
                    &sn,
                    &mut line_buf,
                    &mut norms_hw,
                    &mut sidx_builder,
                    &mut nidx_builder,
                    &mut norms_count,
                )
            })?;
        }
    }

    for typing_p in roots
        .iter()
        .map(|r| r.join("typing.jsonl"))
        .filter(|p| p.is_file())
    {
        read_jsonl_for_each(&typing_p, |v| {
            let raw_lid = val_str(v.get("law"));
            let law_id = resolve_id(&raw_lid, &bare_to_law_id);
            let law_name = val_str(v.get("law_name"));
            if !law_id.is_empty() && !law_name.is_empty() {
                law_names.insert(law_id.clone(), law_name.clone());
            }
            let (jo, jo_br) = decode_art_code(val_i64(v.get("art")));
            let para = val_i64(v.get("para")).max(0) as u16;
            let ckey = CanonKey {
                kind: "typing".into(),
                law_id: law_id.clone(),
                mst: String::new(),
                part: 0,
                jo,
                jo_br,
                ord: 0,
                para,
                item: 0,
                mok: 0,
                unit: 0,
                sent: 0,
                clause: norms_count as u16,
            };
            let sn = StoredNorm {
                norm_key: ckey.norm_key().hex(),
                law_id,
                law_name,
                jo,
                jo_br,
                para,
                item: 0,
                rec_kind: "typing".into(),
                modality: val_str(v.get("mod")),
                subj: val_str(v.get("subj")),
                act: val_str(v.get("act")),
                text: val_str(v.get("text")),
            };
            emit_norm_record(
                &sn,
                &mut line_buf,
                &mut norms_hw,
                &mut sidx_builder,
                &mut nidx_builder,
                &mut norms_count,
            )
        })?;
    }
    let (mut norms_bw, norms_sha256) = norms_hw.finish();
    norms_bw.flush().map_err(|e| e.to_string())?;
    norms_bw
        .into_inner()
        .map_err(|e| e.error().to_string())?
        .sync_all()
        .map_err(|e| e.to_string())?;
    let norms_len = fs::metadata(store_dir.join(&norms_fname))
        .map_err(|e| e.to_string())?
        .len();
    let nidx_prewritten =
        nidx_builder.write_to_store(store_dir, &gen_prefix, norms_len, &norms_sha256)?;
    let sidx_prewritten = sidx_builder.write_to_store(store_dir, &gen_prefix)?;

    // 4. 충돌·결함 스트리밍 기록 (conflicts / quantity_conflicts / definition_conflicts / faults)
    let conflicts_fname = format!("conflicts.{gen_prefix}.jsonl");
    let conflicts_raw_f =
        File::create(store_dir.join(&conflicts_fname)).map_err(|e| e.to_string())?;
    let mut conflicts_hw =
        HashingWriter::new(BufWriter::with_capacity(256 * 1024, conflicts_raw_f));
    let mut conflicts_count = 0usize;
    for (ckind, fname) in [
        ("conflict", "conflicts.jsonl"),
        ("qty_conflict", "quantity_conflicts.jsonl"),
        ("def_conflict", "definition_conflicts.jsonl"),
        ("fault", "faults.jsonl"),
    ] {
        for root in &roots {
            let fp = root.join(fname);
            if !fp.is_file() {
                continue;
            }
            read_jsonl_for_each(&fp, |v| {
                // #935: 별표 문서의 자기 대상 인용은 모법령 조문을 가리키는 것이라
                // 결함이 아니다. 생산자(klaw-check) 수정 전 빌드 산출물에서도 거른다.
                if ckind == "fault" && is_annex_doc_self_fault(&v) {
                    return Ok(());
                }
                // 검증 불가 오탐 잔여분은 적재하지 않는다 (is_unverifiable_finding).
                if is_unverifiable_finding(ckind, &v) {
                    return Ok(());
                }
                let grade = val_str(v.get("grade"));
                let lean_theorem = val_str(v.get("lean"));
                let sc = if ckind == "fault" {
                    let lid = resolve_id(&val_str(v.get("law")), &bare_to_law_id);
                    let dst = resolve_id(&val_str(v.get("dst")), &bare_to_law_id);
                    let (jo, _) = decode_art_code(val_i64(v.get("art")));
                    StoredConflict {
                        conflict_kind: val_str(v.get("kind")),
                        grade: if grade.is_empty() { "M".into() } else { grade },
                        law_a: lid,
                        art_a: if jo > 0 {
                            format!("제{jo}조")
                        } else {
                            String::new()
                        },
                        law_b: dst,
                        art_b: String::new(),
                        summary: val_str(v.get("msg")),
                        lean_theorem,
                    }
                } else {
                    let law_a = v
                        .get("a")
                        .and_then(|a| a.get("law"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let art_a = v
                        .get("a")
                        .and_then(|a| a.get("art"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let law_b = v
                        .get("b")
                        .and_then(|b| b.get("law"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let art_b = v
                        .get("b")
                        .and_then(|b| b.get("art"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let summary = val_str(v.get("kind").or_else(|| v.get("subj")));
                    StoredConflict {
                        conflict_kind: ckind.into(),
                        grade: if grade.is_empty() { "C".into() } else { grade },
                        law_a,
                        art_a,
                        law_b,
                        art_b,
                        summary,
                        lean_theorem,
                    }
                };
                line_buf.clear();
                serde_json::to_writer(&mut line_buf, &sc).map_err(|e| e.to_string())?;
                line_buf.push(b'\n');
                conflicts_hw
                    .write_all(&line_buf)
                    .map_err(|e| e.to_string())?;
                conflicts_count += 1;
                Ok(())
            })?;
        }
    }
    let (mut conf_bw, conflicts_sha256) = conflicts_hw.finish();
    conf_bw.flush().map_err(|e| e.to_string())?;
    conf_bw
        .into_inner()
        .map_err(|e| e.error().to_string())?
        .sync_all()
        .map_err(|e| e.to_string())?;

    // 5. sem/*.jsonl 세대 델타 스트리밍 승계(`law_slices.v{N}.idx`) + ΔL `rayon` 병렬 파싱 (#18)
    struct PrevDeltaBaseline {
        slices: LawSliceIndex,
        prov: Vec<Provenance12>,
        surf_bytes: Vec<u8>,
        pack_rd: UnitPackReader,
    }

    let mut prev_baseline: Option<PrevDeltaBaseline> = None;
    let mut prev_pack_only: Option<UnitPackReader> = None;

    if let Some((pm, pm_file, pm_bytes)) = &prev_raw_opt {
        let sha_hex = |data: &[u8]| -> String {
            let d = Sha256::digest(data);
            let mut s = String::with_capacity(64);
            for b in d {
                use std::fmt::Write as _;
                let _ = write!(&mut s, "{b:02x}");
            }
            s
        };
        let file_sha_ok = |rel_opt: &Option<String>, exp_opt: &Option<String>| -> bool {
            let (Some(rel), Some(exp)) = (rel_opt.as_deref(), exp_opt.as_deref()) else {
                return false;
            };
            if validate_rel_filename(rel).is_err() {
                return false;
            }
            let Ok(mut f) = File::open(store_dir.join(rel)) else {
                return false;
            };
            let Ok((_, digest)) = crate::sha256_reader_streaming(&mut f) else {
                return false;
            };
            crate::sha256_digest_to_hex(&digest) == exp
        };
        let sealed_ok = seal::check_seal(store_dir, pm.version, pm_file, pm, pm_bytes).is_ok();

        if let (
            Some(ls_f),
            Some(ls_sha),
            Some(pr_f),
            Some(pr_sha),
            Some(sf_f),
            Some(sf_sha),
            Some(pk_f),
            Some(ix_f),
        ) = (
            pm.law_slices_file.as_deref(),
            pm.law_slices_sha256.as_deref(),
            pm.provenance_file.as_deref(),
            pm.provenance_sha256.as_deref(),
            pm.unit_surfaces_file.as_deref(),
            pm.unit_surfaces_sha256.as_deref(),
            pm.units_pack_file.as_deref(),
            pm.units_idx_file.as_deref(),
        ) {
            let rels_valid = [ls_f, pr_f, sf_f, pk_f, ix_f]
                .into_iter()
                .all(|f| validate_rel_filename(f).is_ok());
            // 이전 세대를 만든 적재 코드 의미 해시가 현 코드와 다르면(구 세대 포함) 파생 슬라이스
            // (provenance·unit_surfaces·유닛 키)를 승계하지 않고 전수 파싱한다. 코드 변경 후에도
            // 구 파생물을 재사용하면 콜드 적재와 달라지는 과소 무효화가 된다 (#18, INV-06).
            let src_hash_match = pm.ingest_src_hash.as_deref() == Some(INGEST_SRC_HASH);
            if rels_valid && !src_hash_match {
                eprintln!(
                    "[주의] klaw-store: 이전 세대 적재 코드 해시 불일치로 슬라이스 승계 없이 전체 병렬 파싱합니다"
                );
            }
            if rels_valid && src_hash_match {
                let try_load = (|| -> Result<PrevDeltaBaseline, String> {
                    let ls_bytes =
                        fs::read(store_dir.join(ls_f)).map_err(|e| format!("{ls_f}: {e}"))?;
                    if !sealed_ok && sha_hex(&ls_bytes) != ls_sha {
                        return Err("이전 세대 law_slices SHA-256 불일치".into());
                    }
                    let slices = LawSliceIndex::from_bytes(&ls_bytes)?;
                    if slices.total_units() != pm.total_units_count {
                        return Err("이전 세대 law_slices total_units 불일치".into());
                    }
                    let pr_bytes =
                        fs::read(store_dir.join(pr_f)).map_err(|e| format!("{pr_f}: {e}"))?;
                    if !sealed_ok && sha_hex(&pr_bytes) != pr_sha {
                        return Err("이전 세대 provenance SHA-256 불일치".into());
                    }
                    let prov = decode_provenance_auto(&pr_bytes)?;
                    if prov.len() != slices.total_units() {
                        return Err("이전 세대 provenance 개수 불일치".into());
                    }
                    let surf_bytes =
                        fs::read(store_dir.join(sf_f)).map_err(|e| format!("{sf_f}: {e}"))?;
                    if !sealed_ok && sha_hex(&surf_bytes) != sf_sha {
                        return Err("이전 세대 unit_surfaces SHA-256 불일치".into());
                    }
                    let expected_surf_end = slices
                        .entries
                        .last()
                        .map(|e| e.surf_offset.saturating_add(e.surf_len))
                        .unwrap_or(0);
                    if surf_bytes.len() as u64 != expected_surf_end {
                        return Err("이전 세대 unit_surfaces 길이 불일치".into());
                    }
                    if !sealed_ok
                        && (!file_sha_ok(&pm.units_pack_file, &pm.units_pack_sha256)
                            || !file_sha_ok(&pm.units_idx_file, &pm.units_idx_sha256))
                    {
                        return Err("이전 세대 units.pack/idx SHA-256 불일치".into());
                    }
                    let pack_rd =
                        UnitPackReader::open(&store_dir.join(pk_f), &store_dir.join(ix_f))?;
                    if pack_rd.len() != pm.unique_units_count {
                        return Err("이전 세대 units.idx 엔트리 수 불일치".into());
                    }
                    Ok(PrevDeltaBaseline {
                        slices,
                        prov,
                        surf_bytes,
                        pack_rd,
                    })
                })();
                match try_load {
                    Ok(b) => prev_baseline = Some(b),
                    Err(reason) => {
                        eprintln!(
                            "[주의] klaw-store: 이전 세대 슬라이스 베이스라인 검증 실패로 전체 병렬 파싱으로 복구합니다: {reason}"
                        );
                    }
                }
            }
        }

        if prev_baseline.is_none() {
            if let (Some(pf), Some(ixf)) = (&pm.units_pack_file, &pm.units_idx_file) {
                if validate_rel_filename(pf).is_ok()
                    && validate_rel_filename(ixf).is_ok()
                    && (sealed_ok
                        || (file_sha_ok(&pm.units_pack_file, &pm.units_pack_sha256)
                            && file_sha_ok(&pm.units_idx_file, &pm.units_idx_sha256)))
                {
                    prev_pack_only =
                        UnitPackReader::open(&store_dir.join(pf), &store_dir.join(ixf)).ok();
                }
            }
        }
    }

    struct SemCandidate {
        rel_key: String,
        path: PathBuf,
        verified_sha: Option<[u8; 32]>,
        sha_from_actual_bytes: bool,
        stat: FileStatId,
    }

    let mut sem_cands: Vec<SemCandidate> = Vec::new();
    for (ridx, root) in roots.iter().enumerate() {
        let sem_dir = root.join("sem");
        if !sem_dir.is_dir() {
            continue;
        }
        let vmap = verified_root_sem_shas
            .get(ridx)
            .and_then(|opt| opt.as_ref());
        let rd = fs::read_dir(&sem_dir).map_err(|e| e.to_string())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|e| e.to_string())?;
            let p = ent.path();
            let os_name = ent.file_name();
            if !os_name.as_encoded_bytes().ends_with(b".jsonl") || !p.is_file() {
                continue;
            }
            let fname = os_name
                .to_str()
                .ok_or_else(|| format!("비UTF-8 .jsonl 파일명 거부: {}", p.display()))?;
            if fname.starts_with('_') {
                continue;
            }
            let rel_path = p.strip_prefix(build_out).unwrap_or(&p);
            let rel_key = rel_path.to_string_lossy().replace('\\', "/");
            let (verified_sha, sha_from_actual_bytes) = match vmap {
                Some(vd) => (vd.entry_shas.get(fname).copied(), vd.from_actual_bytes),
                None => (None, false),
            };
            let stat = fs::metadata(&p)
                .map(|m| file_stat_id(&m))
                .unwrap_or((0, 0, 0, 0));
            sem_cands.push(SemCandidate {
                rel_key,
                path: p,
                verified_sha,
                sha_from_actual_bytes,
                stat,
            });
        }
    }
    sem_cands.sort_by(|a, b| a.rel_key.cmp(&b.rel_key));

    struct PendingSurfaceRow {
        law_id: String,
        mode_bit: u8,
        digest_hex: String,
        text: String,
    }

    struct ParsedSemSlice {
        sem_sha256: [u8; 32],
        prov: Vec<Provenance12>,
        surfaces: Vec<PendingSurfaceRow>,
        law_bindings: Vec<(String, String)>,
        art_tuples: Vec<(u16, u32, u16)>,
        first_payloads: Vec<(UnitPairKey, Vec<u8>)>,
    }

    let parse_one_sem_file = |cand: &SemCandidate| -> Result<ParsedSemSlice, String> {
        let raw_bytes = {
            use std::io::Read as _;
            let mut buf = Vec::new();
            open_input(&cand.path)
                .and_then(|mut f| f.read_to_end(&mut buf))
                .map_err(|e| format!("{}: {e}", cand.path.display()))?;
            buf
        };
        // 파싱하는 파일은 본문을 이미 읽었으므로 선언 해시를 믿지 않고 실제 해시를 기록한다.
        let sem_sha256 = {
            let d = Sha256::digest(&raw_bytes);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&d);
            arr
        };
        let content =
            std::str::from_utf8(&raw_bytes).map_err(|e| format!("{}: {e}", cand.path.display()))?;

        let mut sem_ver = String::from("v1");
        let mut prov = Vec::new();
        let mut surfaces = Vec::new();
        let mut binding_map: BTreeMap<String, String> = BTreeMap::new();
        let mut raw_arts: BTreeSet<(String, u32, u16)> = BTreeSet::new();
        let mut seen_keys: HashSet<UnitPairKey> = HashSet::new();
        let mut first_payloads: Vec<(UnitPairKey, Vec<u8>)> = Vec::new();

        for ln in content.lines() {
            let t = ln.trim();
            if t.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(t) else {
                continue;
            };
            if v.get("_meta").and_then(|b| b.as_bool()) == Some(true) {
                if let Some(ver) = v.get("version").and_then(|x| x.as_str()) {
                    sem_ver = ver.to_string();
                }
                continue;
            }
            let unit_s = val_str(v.get("unit"));
            let is_item = matches!(unit_s.as_str(), "item" | "mok");
            let mode_bit = if is_item {
                UnitIrKey::MODE_ITEM
            } else {
                UnitIrKey::MODE_TEXT
            };
            let text = val_str(v.get("text"));
            let ukey = UnitIrKey::compute(mode_bit, &text, &sem_ver);
            let raw_law = val_str(v.get("law"));
            let law_id = binding_map
                .entry(raw_law.clone())
                .or_insert_with(|| resolve_id(&raw_law, &bare_to_law_id))
                .clone();
            let (jo, jo_br) = decode_art_code(val_i64(v.get("art")));
            if jo > 0 && !law_id.is_empty() {
                raw_arts.insert((raw_law, jo, jo_br));
            }
            let ok = v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
            let used_norm = v
                .get("norm")
                .and_then(|a| a.as_array())
                .is_some_and(|a| !a.is_empty());
            let used_kb = v
                .get("kb_term")
                .and_then(|a| a.as_array())
                .is_some_and(|a| !a.is_empty());
            let fail_code = if ok {
                0
            } else {
                fail_reason_code(&val_str(v.get("reason")))
            };
            let rule_s = val_str(v.get("rule"));
            let pred_id = if rule_s.is_empty() {
                0
            } else {
                (fnv1a32_nonzero(&rule_s) & 0x0fff) as u16
            };
            let mut m_str = val_str(v.get("mod"));
            if m_str.is_empty() {
                if let Some(first_ir) = v
                    .get("ir")
                    .and_then(|a| a.as_array())
                    .and_then(|a| a.first())
                {
                    m_str = val_str(first_ir.get("mod"));
                }
            }
            let tail_tok = {
                let tl = val_str(v.get("tail"));
                if !tl.is_empty() {
                    tl
                } else {
                    val_str(v.get("at"))
                }
            };
            let tail_id = if ok { 0 } else { fnv1a32_nonzero(&tail_tok) };
            prov.push(Provenance12::pack(
                quick_term_mask(&text),
                ok,
                is_item,
                used_norm,
                used_kb,
                fail_code,
                pred_id,
                mod_code(&m_str),
                tail_id,
            ));
            surfaces.push(PendingSurfaceRow {
                law_id,
                mode_bit,
                digest_hex: ukey.hex(),
                text,
            });
            let pair_key = (ukey.mode_bit, ukey.digest);
            if seen_keys.insert(pair_key) {
                first_payloads.push((pair_key, t.as_bytes().to_vec()));
            }
        }

        let law_bindings: Vec<(String, String)> = binding_map.into_iter().collect();
        let raw_to_bidx: HashMap<&str, u16> = law_bindings
            .iter()
            .enumerate()
            .map(|(i, (r, _))| (r.as_str(), i as u16))
            .collect();
        let mut slice_arts: Vec<(u16, u32, u16)> = Vec::with_capacity(raw_arts.len());
        for (rl, jo, jo_br) in raw_arts {
            if let Some(&bidx) = raw_to_bidx.get(rl.as_str()) {
                slice_arts.push((bidx, jo, jo_br));
            }
        }
        slice_arts.sort_unstable();

        Ok(ParsedSemSlice {
            sem_sha256,
            prov,
            surfaces,
            law_bindings,
            art_tuples: slice_arts,
            first_payloads,
        })
    };

    enum SlicePlan {
        Inherited(LawSliceEntry),
        NeedParse,
    }

    let mut plans: Vec<SlicePlan> = Vec::with_capacity(sem_cands.len());
    let mut delta_indices: Vec<usize> = Vec::new();
    for (idx, cand) in sem_cands.iter_mut().enumerate() {
        // stat 신원이 이전 세대 기록과 다르면 매니페스트 선언 해시를 신뢰하지 않는다.
        // 동일 바이트 길이 수정 + 낡은 매니페스트에서도 실제 본문을 파싱하고
        // sem_sha256을 본문에서 다시 계산한다.
        if !cand.sha_from_actual_bytes {
            if !stat_has_unforgeable_ctime() {
                cand.verified_sha = None;
            } else if let Some(base) = &prev_baseline {
                if let Some(prev_ent) = base.slices.get(&cand.rel_key) {
                    let prev_stat = (
                        prev_ent.stat_dev,
                        prev_ent.stat_ino,
                        prev_ent.stat_mtime_ns,
                        prev_ent.stat_ctime_ns,
                    );
                    if prev_stat == (0, 0, 0, 0) || prev_stat != cand.stat {
                        cand.verified_sha = None;
                    }
                }
            }
        }
        let inherited = match (&prev_baseline, cand.verified_sha) {
            (Some(base), Some(cur_sha)) => base.slices.get(&cand.rel_key).and_then(|prev_ent| {
                let end_u =
                    (prev_ent.unit_start as usize).checked_add(prev_ent.unit_count as usize)?;
                let end_s = prev_ent.surf_offset.checked_add(prev_ent.surf_len)?;
                let bindings_match = prev_ent
                    .law_bindings
                    .iter()
                    .all(|(raw_l, prev_res)| resolve_id(raw_l, &bare_to_law_id) == *prev_res);
                if prev_ent.sem_sha256 == cur_sha
                    && bindings_match
                    && end_u <= base.prov.len()
                    && end_s <= base.surf_bytes.len() as u64
                {
                    Some(prev_ent.clone())
                } else {
                    None
                }
            }),
            _ => None,
        };
        if let Some(ent) = inherited {
            plans.push(SlicePlan::Inherited(ent));
        } else {
            plans.push(SlicePlan::NeedParse);
            delta_indices.push(idx);
        }
    }

    #[cfg(test)]
    if !delta_indices.is_empty() {
        SEM_FILE_OPENS.with(|c| c.set(c.get() + delta_indices.len() as u64));
    }
    record_sem_json_parses(delta_indices.len());
    let parsed_deltas: Vec<(usize, ParsedSemSlice)> = delta_indices
        .par_iter()
        .map(|&idx| parse_one_sem_file(&sem_cands[idx]).map(|ps| (idx, ps)))
        .collect::<Result<Vec<_>, String>>()?;

    enum ResolvedSlice {
        Inherited(LawSliceEntry),
        Parsed(ParsedSemSlice),
    }

    let mut resolved_slices: Vec<Option<ResolvedSlice>> =
        (0..sem_cands.len()).map(|_| None).collect();
    for (idx, plan) in plans.into_iter().enumerate() {
        if let SlicePlan::Inherited(ent) = plan {
            resolved_slices[idx] = Some(ResolvedSlice::Inherited(ent));
        }
    }
    for (idx, ps) in parsed_deltas {
        resolved_slices[idx] = Some(ResolvedSlice::Parsed(ps));
    }

    // 선행 중복 문장 승자 법령이 삭제·수정되어 후행 미변경 법령이 새 승자가 된 희소 경계(Case C)는
    // 해당 미변경 슬라이스만 추가 파싱해 콜드 적재와 `units.v{N}.pack` 바이트 `0-Diff`(`INV-06`)를 보장한다.
    {
        let mut probe_seen: HashSet<(u8, [u8; 16])> = HashSet::new();
        let mut takeover_indices: Vec<usize> = Vec::new();
        for (idx, slot) in resolved_slices.iter().enumerate() {
            match slot.as_ref().unwrap() {
                ResolvedSlice::Parsed(ps) => {
                    for (pk, _) in &ps.first_payloads {
                        probe_seen.insert(*pk);
                    }
                }
                ResolvedSlice::Inherited(ent) => {
                    let mut needs_takeover = false;
                    for uk in &ent.unique_keys {
                        let pk = (uk.mode_bit, uk.digest);
                        if probe_seen.insert(pk) {
                            let has_in_prev = prev_baseline
                                .as_ref()
                                .is_some_and(|b| b.pack_rd.contains_raw(uk.mode_bit, &uk.digest));
                            if !uk.was_winner_in_gen || !has_in_prev {
                                needs_takeover = true;
                            }
                        }
                    }
                    if needs_takeover {
                        takeover_indices.push(idx);
                    }
                }
            }
        }
        if !takeover_indices.is_empty() {
            #[cfg(test)]
            SEM_FILE_OPENS.with(|c| c.set(c.get() + takeover_indices.len() as u64));
            record_sem_json_parses(takeover_indices.len());
            let parsed_takeovers: Vec<(usize, ParsedSemSlice)> = takeover_indices
                .par_iter()
                .map(|&idx| parse_one_sem_file(&sem_cands[idx]).map(|ps| (idx, ps)))
                .collect::<Result<Vec<_>, String>>()?;
            for (idx, ps) in parsed_takeovers {
                resolved_slices[idx] = Some(ResolvedSlice::Parsed(ps));
            }
        }
    }

    let mut reused_unit_keys: BTreeSet<(u8, [u8; 16])> = BTreeSet::new();
    let mut new_unit_payloads: BTreeMap<(u8, [u8; 16]), Vec<u8>> = BTreeMap::new();
    let mut global_seen_keys: HashSet<(u8, [u8; 16])> = HashSet::new();
    let mut total_units_submitted = 0usize;
    let mut prov_list: Vec<Provenance12> = Vec::new();
    let mut new_slice_entries: Vec<LawSliceEntry> = Vec::with_capacity(sem_cands.len());

    let surfaces_fname = format!("unit_surfaces.{gen_prefix}.jsonl");
    let surfaces_raw_f =
        File::create(store_dir.join(&surfaces_fname)).map_err(|e| e.to_string())?;
    let mut surfaces_hw = HashingWriter::new(BufWriter::with_capacity(1 << 20, surfaces_raw_f));

    for (idx, slot) in resolved_slices.into_iter().enumerate() {
        let rel_key = sem_cands[idx].rel_key.clone();
        let unit_start =
            u32::try_from(prov_list.len()).map_err(|_| String::from("총 유닛 개수 > u32::MAX"))?;
        let surf_offset = surfaces_hw.bytes_written();

        match slot.unwrap() {
            ResolvedSlice::Inherited(prev_ent) => {
                let base = prev_baseline.as_ref().expect("prev_baseline must exist");
                let u0 = prev_ent.unit_start as usize;
                let u1 = u0 + prev_ent.unit_count as usize;
                prov_list.extend_from_slice(&base.prov[u0..u1]);

                let s0 = prev_ent.surf_offset as usize;
                let s1 = s0 + prev_ent.surf_len as usize;
                let prev_slice_bytes = &base.surf_bytes[s0..s1];
                if unit_start == prev_ent.unit_start {
                    surfaces_hw
                        .write_all(prev_slice_bytes)
                        .map_err(|e| e.to_string())?;
                } else {
                    write_shifted_surface_lines(
                        &mut surfaces_hw,
                        prev_slice_bytes,
                        unit_start,
                        prev_ent.unit_count,
                    )?;
                }
                let surf_len = surfaces_hw.bytes_written() - surf_offset;

                for &(bidx, jo, jo_br) in &prev_ent.art_tuples {
                    let res_lid = &prev_ent.law_bindings[usize::from(bidx)].1;
                    if jo > 0 && !res_lid.is_empty() {
                        art_tuples.insert((res_lid.clone(), jo, jo_br));
                    }
                }

                let mut unique_keys = Vec::with_capacity(prev_ent.unique_keys.len());
                for uk in prev_ent.unique_keys {
                    let pk = (uk.mode_bit, uk.digest);
                    let is_winner_now = global_seen_keys.insert(pk);
                    if is_winner_now {
                        reused_unit_keys.insert(pk);
                    }
                    unique_keys.push(LawSliceKeyEntry {
                        mode_bit: uk.mode_bit,
                        digest: uk.digest,
                        was_winner_in_gen: is_winner_now,
                    });
                }

                total_units_submitted += prev_ent.unit_count as usize;
                new_slice_entries.push(LawSliceEntry {
                    rel_key,
                    sem_sha256: prev_ent.sem_sha256,
                    unit_start,
                    unit_count: prev_ent.unit_count,
                    surf_offset,
                    surf_len,
                    law_bindings: prev_ent.law_bindings,
                    art_tuples: prev_ent.art_tuples,
                    unique_keys,
                    stat_dev: sem_cands[idx].stat.0,
                    stat_ino: sem_cands[idx].stat.1,
                    stat_mtime_ns: sem_cands[idx].stat.2,
                    stat_ctime_ns: sem_cands[idx].stat.3,
                });
            }
            ResolvedSlice::Parsed(ps) => {
                let unit_count = u32::try_from(ps.prov.len())
                    .map_err(|_| String::from("단일 법령 유닛 개수 > u32::MAX"))?;
                prov_list.extend(ps.prov);

                for (k, row) in ps.surfaces.into_iter().enumerate() {
                    let sf_row = StoredUnitSurface {
                        idx: unit_start + (k as u32),
                        law_id: row.law_id,
                        mode_bit: row.mode_bit,
                        digest_hex: row.digest_hex,
                        text: row.text,
                    };
                    line_buf.clear();
                    serde_json::to_writer(&mut line_buf, &sf_row).map_err(|e| e.to_string())?;
                    line_buf.push(b'\n');
                    surfaces_hw
                        .write_all(&line_buf)
                        .map_err(|e| e.to_string())?;
                }
                let surf_len = surfaces_hw.bytes_written() - surf_offset;

                for &(bidx, jo, jo_br) in &ps.art_tuples {
                    let res_lid = &ps.law_bindings[usize::from(bidx)].1;
                    if jo > 0 && !res_lid.is_empty() {
                        art_tuples.insert((res_lid.clone(), jo, jo_br));
                    }
                }

                let mut unique_keys = Vec::with_capacity(ps.first_payloads.len());
                for (pk, payload) in ps.first_payloads {
                    let is_winner_now = global_seen_keys.insert(pk);
                    if is_winner_now {
                        // prev_pack_only(구 세대 마이그레이션)에서도 페이로드 바이트가 동일할 때만 재압축 생략이 안전하므로,
                        // 새로 파싱된 ΔL 승자는 항상 현 페이로드로 기록해 Cold Ingest 0-Diff 를 절대 보장한다.
                        new_unit_payloads.insert(pk, payload);
                    }
                    unique_keys.push(LawSliceKeyEntry {
                        mode_bit: pk.0,
                        digest: pk.1,
                        was_winner_in_gen: is_winner_now,
                    });
                }

                total_units_submitted += unit_count as usize;
                new_slice_entries.push(LawSliceEntry {
                    rel_key,
                    sem_sha256: ps.sem_sha256,
                    unit_start,
                    unit_count,
                    surf_offset,
                    surf_len,
                    law_bindings: ps.law_bindings,
                    art_tuples: ps.art_tuples,
                    unique_keys,
                    stat_dev: sem_cands[idx].stat.0,
                    stat_ino: sem_cands[idx].stat.1,
                    stat_mtime_ns: sem_cands[idx].stat.2,
                    stat_ctime_ns: sem_cands[idx].stat.3,
                });
            }
        }
    }

    let (mut surf_bw, surfaces_sha256) = surfaces_hw.finish();
    surf_bw.flush().map_err(|e| e.to_string())?;
    surf_bw
        .into_inner()
        .map_err(|e| e.error().to_string())?
        .sync_all()
        .map_err(|e| e.to_string())?;

    let law_slices_prewritten =
        LawSliceIndex::write_to_store(store_dir, &gen_prefix, &new_slice_entries)?;

    // 수집된 법령명 보강 및 미등록 법령 노드 보충
    for (lid, nm) in &law_names {
        law_map
            .entry(lid.clone())
            .and_modify(|l| {
                if l.name == l.law_id {
                    l.name = nm.clone();
                }
            })
            .or_insert_with(|| LawNode {
                law_id: lid.clone(),
                name: nm.clone(),
                kind: fill_kind(lid).unwrap_or("").to_string(),
                mst: lid.clone(),
                effective: String::new(),
            });
    }
    if law_map.is_empty() {
        return Err(format!(
            "적재할 법령이 0건입니다: {} (법령 메타·참조에서 법령 노드를 찾지 못함)",
            build_out.display()
        ));
    }
    if manifest_rows.is_empty() {
        for l in law_map.values() {
            manifest_rows.push(LawManifestRow {
                kind: l.kind.clone(),
                bare_id: l.law_id.clone(),
                law_id: l.law_id.clone(),
                mst: l.mst.clone(),
                effective: l.effective.clone(),
                promulgated: String::new(),
                sha256: String::new(),
                ordin_shard: None,
                superseded: false,
            });
        }
    }

    let mut abrv_cands: Vec<PathBuf> = roots.iter().map(|r| r.join("ls_abrv.jsonl")).collect();
    abrv_cands.push(store_dir.join("_ls_abrv.jsonl"));
    let abrv_set = collect_abbreviations_from_sources(&abrv_cands, &bare_to_law_id, &law_map)?;
    let cases_vec: Vec<StoredCaseMeta> = match case_meta_dir {
        Some(dir) => collect_case_meta(dir)?,
        None => Vec::new(),
    };
    let cases_bytes_opt = if cases_vec.is_empty() {
        None
    } else {
        Some(case_meta_bytes(&cases_vec)?)
    };
    let abrv_bytes_opt = if abrv_set.is_empty() {
        None
    } else {
        let vec_a: Vec<StoredAbbreviation> = abrv_set.into_iter().collect();
        Some(serde_json::to_vec(&vec_a).map_err(|e| e.to_string())?)
    };

    let laws_vec: Vec<LawNode> = law_map.into_values().collect();
    let temp_idx: HashMap<&str, u32> = laws_vec
        .iter()
        .enumerate()
        .map(|(i, l)| (l.law_id.as_str(), i as u32))
        .collect();
    let mut arts_vec = Vec::with_capacity(art_tuples.len());
    for (lid, jo, jo_br) in art_tuples {
        if let Some(&lidx) = temp_idx.get(lid.as_str()) {
            arts_vec.push(ArtNode {
                law_idx: lidx,
                jo,
                jo_br,
                ord: 0,
            });
        }
    }

    let graph = KlawGraph::build(&snap_date, laws_vec, arts_vec, edges);
    let prev_pack_mut = match prev_baseline.as_mut() {
        Some(b) => Some(&mut b.pack_rd),
        None => prev_pack_only.as_mut(),
    };
    let pack_stats = write_unit_packfile_incremental(
        store_dir,
        &gen_prefix,
        total_units_submitted,
        &new_unit_payloads,
        prev_pack_mut,
        &reused_unit_keys,
    )?;

    commit_generation_full(
        store_dir,
        version,
        &graph,
        &manifest_rows,
        Some(&prov_list),
        ExtraStoreFiles {
            pack: Some(pack_stats),
            norms_prewritten: Some(PrewrittenArtifact {
                file_name: norms_fname,
                sha256: norms_sha256,
                count: norms_count,
            }),
            norms_search_idx_prewritten: Some(sidx_prewritten),
            norms_idx_prewritten: Some(PrewrittenArtifact {
                file_name: nidx_prewritten.0,
                sha256: nidx_prewritten.1,
                count: norms_count,
            }),
            conflicts_prewritten: Some(PrewrittenArtifact {
                file_name: conflicts_fname,
                sha256: conflicts_sha256,
                count: conflicts_count,
            }),
            unit_surfaces_prewritten: Some((surfaces_fname, surfaces_sha256)),
            abbreviations_bytes: abrv_bytes_opt.as_deref(),
            cases_bytes: cases_bytes_opt.as_deref().map(|b| (cases_vec.len(), b)),
            law_slices_prewritten: Some(law_slices_prewritten),
            ingest_src_hash: Some(INGEST_SRC_HASH.to_string()),
            ingest_fingerprint: Some(ingest_fp),
            ..Default::default()
        },
    )
}

/// 병합 입력 지문: 자동 코드 의미 해시(`INGEST_SRC_HASH`) + `snap_date` + 순서 있는 하위 스토어
/// manifest 바이트 해시 + 출력 스토어 `_ls_abrv.jsonl` 해시/부재 표시.
fn compute_merge_fingerprint(
    sub_manifest_bytes: &[Vec<u8>],
    out_store: &Path,
    snap_date: &str,
) -> Result<String, String> {
    let mut h = Sha256::new();
    h.update(b"KLW_MERGE_FP_V2\0");
    h.update(INGEST_SRC_HASH.as_bytes());
    h.update(b"\0");
    h.update(snap_date.as_bytes());
    h.update(b"\0");
    h.update((sub_manifest_bytes.len() as u64).to_le_bytes());
    for (i, bytes) in sub_manifest_bytes.iter().enumerate() {
        let mut inner = Sha256::new();
        inner.update(bytes);
        h.update(b"sub:");
        h.update((i as u64).to_le_bytes());
        h.update(b"\0");
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(inner.finalize());
    }
    let abrv = out_store.join("_ls_abrv.jsonl");
    if abrv.is_file() {
        hash_file_into(&mut h, "ls_abrv", &abrv)?;
    } else if abrv.symlink_metadata().is_ok() {
        // 디렉터리·깨진 심볼릭 링크 등을 부재와 같게 취급하면 잘못 놓인 입력이
        // 오류 없이 건너뛰기로 통과하므로 드러낸다.
        return Err(format!(
            "_ls_abrv.jsonl이 파일이 아닙니다: {}",
            abrv.display()
        ));
    } else {
        h.update(b"ls_abrv\0absent\0");
    }
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

/// 이전 병합 manifest가 참조하는 산출물이 전부 존재하는지 본다.
/// 하나라도 없으면 지문이 같아도 건너뛰지 않고 다시 병합해 세대를 복구한다.
fn manifest_artifacts_exist(store_dir: &Path, m: &StoreManifest) -> bool {
    let required = [&m.graph_file, &m.laws_manifest_file];
    let optional = [
        &m.provenance_file,
        &m.units_pack_file,
        &m.units_idx_file,
        &m.norms_file,
        &m.norms_search_idx_file,
        &m.norms_idx_file,
        &m.conflicts_file,
        &m.unit_surfaces_file,
        &m.abbreviations_file,
        &m.cases_file,
        &m.law_slices_file,
    ];
    required
        .iter()
        .map(|f| Some(f.as_str()))
        .chain(optional.iter().map(|f| f.as_deref()))
        .flatten()
        .all(|f| validate_rel_filename(f).is_ok() && store_dir.join(f).is_file())
}

/// 여러 하위 스토어(`law`, `ordin/p00..pNN` 등)를 무재압축·스트리밍 방식으로 단일 전역 스토어 세대(`v{N}`)로 병합한다.
/// 하위 샤드에서 외부 미해석(`ext:...`)으로 남았던 인용 대상이 타 샤드 실법령에 유일하게 존재하면 내부 간선으로 자동 승격한다.
pub fn merge_sub_stores(
    sub_stores: &[PathBuf],
    out_store: &Path,
    snap_date_override: Option<&str>,
) -> Result<StoreManifest, String> {
    let valid_subs: Vec<PathBuf> = sub_stores
        .iter()
        .filter(|d| d.join("CURRENT").is_file())
        .cloned()
        .collect();
    if valid_subs.is_empty() {
        return Err("병합할 유효한 하위 스토어(CURRENT 파일 포함)가 없습니다".into());
    }

    // 건너뛰기 검사: 하위 manifest 원문 바이트로 병합 지문을 먼저 계산한다.
    // 그래프를 열기 전이라 동일 입력 재동기화는 manifest 몇 개만 읽고 끝난다.
    let mut sub_manifest_bytes: Vec<Vec<u8>> = Vec::with_capacity(valid_subs.len());
    let mut snap_date = snap_date_override
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or_default();
    for sd in &valid_subs {
        let (sm, _name, bytes) = load_current_manifest_raw(sd)?;
        if snap_date.is_empty() && !sm.snap_date.is_empty() {
            snap_date = sm.snap_date.clone();
        }
        sub_manifest_bytes.push(bytes);
    }
    if snap_date.is_empty() {
        snap_date = "2026-12-14".into();
    }
    let merge_fp = compute_merge_fingerprint(&sub_manifest_bytes, out_store, &snap_date)?;
    drop(sub_manifest_bytes);
    if let Ok((prev, prev_file, prev_bytes)) = load_current_manifest_raw(out_store) {
        if prev.ingest_fingerprint.as_ref() == Some(&merge_fp)
            && prev.snap_date == snap_date
            && manifest_artifacts_exist(out_store, &prev)
            && seal::check_seal(out_store, prev.version, &prev_file, &prev, &prev_bytes).is_ok()
        {
            return Ok(prev);
        }
    }
    fs::create_dir_all(out_store).map_err(|e| e.to_string())?;

    let mut manifest_map: BTreeMap<(String, String, bool), LawManifestRow> = BTreeMap::new();
    let mut law_map: BTreeMap<String, LawNode> = BTreeMap::new();
    let mut art_tuples: BTreeSet<(String, u32, u16, u16)> = BTreeSet::new();
    let mut raw_edges: Vec<EdgeInput> = Vec::new();
    let mut sub_loaded: Vec<(PathBuf, StoreManifest)> = Vec::with_capacity(valid_subs.len());

    for sd in valid_subs {
        let (sm, sg) = open_store_fast(&sd)?;
        if sm.laws_count == 0 {
            return Err(format!(
                "병합할 하위 스토어의 법령이 0건입니다: {} (빈 스토어를 조용히 병합하지 않음)",
                sd.display()
            ));
        }
        read_jsonl_for_each(&sd.join(&sm.laws_manifest_file), |v| {
            let row: LawManifestRow = serde_json::from_value(v).map_err(|e| e.to_string())?;
            let key = (row.law_id.clone(), row.mst.clone(), row.superseded);
            match manifest_map.get(&key) {
                // 종류 우선순위가 더 높은 행을 남긴다 (문맥 종류가 자기 종류를 덮지 않게).
                Some(cur) if kind_rank(&cur.kind) >= kind_rank(&row.kind) => {}
                _ => {
                    manifest_map.insert(key, row);
                }
            }
            Ok(())
        })?;

        for l in &sg.laws {
            law_map
                .entry(l.law_id.clone())
                .and_modify(|cur| {
                    if cur.name == cur.law_id && l.name != l.law_id {
                        cur.name = l.name.clone();
                    }
                    if kind_rank(&l.kind) > kind_rank(&cur.kind) {
                        cur.kind = l.kind.clone();
                    }
                    if cur.effective.is_empty() && !l.effective.is_empty() {
                        cur.effective = l.effective.clone();
                    }
                })
                .or_insert_with(|| l.clone());
        }
        for a in &sg.arts {
            if let Some(l) = sg.laws.get(a.law_idx as usize) {
                art_tuples.insert((l.law_id.clone(), a.jo, a.jo_br, a.ord));
            }
        }
        for (u_idx, src_law) in sg.laws.iter().enumerate() {
            for (v_idx, meta) in sg.cites(u_idx as u32) {
                let vi = v_idx as usize;
                if vi < sg.laws.len() {
                    raw_edges.push(EdgeInput {
                        src_law: src_law.law_id.clone(),
                        dst_law: sg.laws[vi].law_id.clone(),
                        kind: meta.kind,
                        src_art_jo: meta.src_art_jo,
                        dst_art_jo: meta.dst_art_jo,
                        is_external: false,
                    });
                } else {
                    let ext_nm = sg.ext_sentinels[vi - sg.laws.len()].clone();
                    raw_edges.push(EdgeInput {
                        src_law: src_law.law_id.clone(),
                        dst_law: ext_nm,
                        kind: meta.kind,
                        src_art_jo: meta.src_art_jo,
                        dst_art_jo: meta.dst_art_jo,
                        is_external: true,
                    });
                }
            }
        }
        sub_loaded.push((sd, sm));
    }

    // 샤드 간 외부 미해석 법령명이 전역 법령 테이블에서 유일한 이름으로 존재하면 내부 법령 ID 로 승격
    let mut name_to_unique_id: HashMap<String, Option<String>> = HashMap::new();
    for l in law_map.values() {
        name_to_unique_id
            .entry(l.name.clone())
            .and_modify(|slot| *slot = None)
            .or_insert_with(|| Some(l.law_id.clone()));
    }
    for e in &mut raw_edges {
        if e.is_external {
            if law_map.contains_key(&e.dst_law) {
                e.is_external = false;
            } else if let Some(Some(resolved_id)) = name_to_unique_id.get(&e.dst_law) {
                if resolved_id != &e.src_law {
                    e.dst_law = resolved_id.clone();
                    e.is_external = false;
                }
            }
        }
    }

    let version = next_generation_version(out_store);
    let gen_prefix = format!("v{version}");

    // 규범·충돌·프로비넌스·표면 어절 스트리밍 병합 (중복 제거 포함) + 통합 KLWS 역색인 생성
    let norms_fname = format!("norms.{gen_prefix}.jsonl");
    let mut norms_hw = HashingWriter::new(BufWriter::with_capacity(
        1 << 20,
        File::create(out_store.join(&norms_fname)).map_err(|e| e.to_string())?,
    ));
    let mut sidx_builder = NormSearchIndexBuilder::new();
    let mut nidx_builder = NormIndexBuilder::new();
    let mut seen_norms: HashSet<(String, String)> = HashSet::new();
    // 같은 규범이 종류만 다르게 칠해져 두 하위 스토어에 들어간 경우(법령 빌드 안의
    // 행정규칙과 행정규칙 전용 빌드) norm_key가 달라지므로 내용으로도 중복을 거른다.
    let mut seen_norm_contents: HashSet<[u8; 16]> = HashSet::new();
    let mut norms_count = 0usize;
    let mut line_buf = Vec::with_capacity(1024);

    let conflicts_fname = format!("conflicts.{gen_prefix}.jsonl");
    let mut conflicts_hw = HashingWriter::new(BufWriter::with_capacity(
        256 * 1024,
        File::create(out_store.join(&conflicts_fname)).map_err(|e| e.to_string())?,
    ));
    let mut seen_conflicts: HashSet<String> = HashSet::new();
    let mut conflicts_count = 0usize;

    let surfaces_fname = format!("unit_surfaces.{gen_prefix}.jsonl");
    let mut surfaces_hw = HashingWriter::new(BufWriter::with_capacity(
        1 << 20,
        File::create(out_store.join(&surfaces_fname)).map_err(|e| e.to_string())?,
    ));
    let mut merged_prov: Vec<Provenance12> = Vec::new();
    let mut total_units_submitted = 0usize;
    let mut pack_readers: Vec<UnitPackReader> = Vec::new();

    for (sd, sm) in &sub_loaded {
        total_units_submitted += sm.total_units_count;
        if let Some(nf) = &sm.norms_file {
            let fh = File::open(sd.join(nf)).map_err(|e| e.to_string())?;
            for ln in BufReader::new(fh).lines() {
                let ln = ln.map_err(|e| e.to_string())?;
                let t = ln.trim();
                if t.is_empty() {
                    continue;
                }
                let sn: StoredNorm = serde_json::from_str(t).map_err(|e| e.to_string())?;
                let content_key = {
                    let mut h = Sha256::new();
                    h.update(b"klaw.norm_content.v1\0");
                    for part in [
                        sn.law_id.as_str(),
                        sn.rec_kind.as_str(),
                        sn.modality.as_str(),
                        sn.subj.as_str(),
                        sn.act.as_str(),
                        sn.text.as_str(),
                    ] {
                        h.update((part.len() as u32).to_le_bytes());
                        h.update(part.as_bytes());
                    }
                    for n in [sn.jo, sn.jo_br as u32, sn.para as u32, sn.item as u32] {
                        h.update(n.to_le_bytes());
                    }
                    let d = h.finalize();
                    let mut k = [0u8; 16];
                    k.copy_from_slice(&d[..16]);
                    k
                };
                if seen_norms.insert((sn.norm_key.clone(), sn.rec_kind.clone()))
                    && seen_norm_contents.insert(content_key)
                {
                    line_buf.clear();
                    serde_json::to_writer(&mut line_buf, &sn).map_err(|e| e.to_string())?;
                    line_buf.push(b'\n');
                    let off = norms_hw.bytes_written();
                    let len = u32::try_from(line_buf.len()).map_err(|_| "norm > 4GiB")?;
                    norms_hw.write_all(&line_buf).map_err(|e| e.to_string())?;
                    sidx_builder.add_norm(off, len, &sn)?;
                    nidx_builder.add_line(&sn.law_id, off, len)?;
                    norms_count += 1;
                }
            }
        }
        if let Some(cf) = &sm.conflicts_file {
            let fh = File::open(sd.join(cf)).map_err(|e| e.to_string())?;
            for ln in BufReader::new(fh).lines() {
                let ln = ln.map_err(|e| e.to_string())?;
                let t = ln.trim();
                if t.is_empty() {
                    continue;
                }
                if seen_conflicts.insert(t.to_string()) {
                    conflicts_hw
                        .write_all(t.as_bytes())
                        .map_err(|e| e.to_string())?;
                    conflicts_hw.write_all(b"\n").map_err(|e| e.to_string())?;
                    conflicts_count += 1;
                }
            }
        }
        if let (Some(pf), Some(uf)) = (&sm.provenance_file, &sm.unit_surfaces_file) {
            let pbytes = fs::read(sd.join(pf)).map_err(|e| e.to_string())?;
            let sub_prov = decode_provenance_auto(&pbytes)?;
            let base_idx = merged_prov.len() as u32;
            let mut surf_cnt = 0usize;
            let fh = File::open(sd.join(uf)).map_err(|e| e.to_string())?;
            for ln in BufReader::new(fh).lines() {
                let ln = ln.map_err(|e| e.to_string())?;
                let t = ln.trim();
                if t.is_empty() {
                    continue;
                }
                let mut sf: StoredUnitSurface =
                    serde_json::from_str(t).map_err(|e| e.to_string())?;
                sf.idx = base_idx + (surf_cnt as u32);
                surf_cnt += 1;
                line_buf.clear();
                serde_json::to_writer(&mut line_buf, &sf).map_err(|e| e.to_string())?;
                line_buf.push(b'\n');
                surfaces_hw
                    .write_all(&line_buf)
                    .map_err(|e| e.to_string())?;
            }
            if surf_cnt != sub_prov.len() {
                return Err(format!(
                    "하위 스토어 {}: unit_surfaces 개수({})와 provenance 개수({})가 일치하지 않습니다",
                    sd.display(),
                    surf_cnt,
                    sub_prov.len()
                ));
            }
            merged_prov.extend(sub_prov);
        }
        if let (Some(pk), Some(ix)) = (&sm.units_pack_file, &sm.units_idx_file) {
            pack_readers.push(UnitPackReader::open(&sd.join(pk), &sd.join(ix))?);
        }
    }

    let (mut nbw, norms_sha256) = norms_hw.finish();
    nbw.flush().map_err(|e| e.to_string())?;
    nbw.into_inner()
        .map_err(|e| e.error().to_string())?
        .sync_all()
        .map_err(|e| e.to_string())?;
    let norms_len = fs::metadata(out_store.join(&norms_fname))
        .map_err(|e| e.to_string())?
        .len();
    let nidx_prewritten =
        nidx_builder.write_to_store(out_store, &gen_prefix, norms_len, &norms_sha256)?;
    let sidx_prewritten = sidx_builder.write_to_store(out_store, &gen_prefix)?;

    let (mut cbw, conflicts_sha256) = conflicts_hw.finish();
    cbw.flush().map_err(|e| e.to_string())?;
    cbw.into_inner()
        .map_err(|e| e.error().to_string())?
        .sync_all()
        .map_err(|e| e.to_string())?;

    let (mut sbw, surfaces_sha256) = surfaces_hw.finish();
    sbw.flush().map_err(|e| e.to_string())?;
    sbw.into_inner()
        .map_err(|e| e.error().to_string())?
        .sync_all()
        .map_err(|e| e.to_string())?;

    let mut bare_to_merged_id: HashMap<String, String> = HashMap::new();
    for r in manifest_map.values() {
        if !r.superseded {
            bare_to_merged_id
                .entry(r.bare_id.clone())
                .or_insert_with(|| r.law_id.clone());
        }
    }
    let mut merged_abrvs = collect_abbreviations_from_sources(
        &[out_store.join("_ls_abrv.jsonl")],
        &bare_to_merged_id,
        &law_map,
    )?;
    for (sd, sm) in &sub_loaded {
        for mut a in load_store_abbreviations(sd, sm)? {
            if !law_map.contains_key(&a.law_id) {
                if let Some(mapped) = bare_to_merged_id.get(&a.bare_id) {
                    a.law_id = mapped.clone();
                }
            }
            merged_abrvs.insert(a);
        }
    }
    // 판례 메타데이터 병합(#922): 하위 스토어 cases 파일을 law_id 기준 중복 제거해 합친다.
    let mut merged_cases: BTreeMap<String, StoredCaseMeta> = BTreeMap::new();
    for (sd, sm) in &sub_loaded {
        if let Some(cf) = &sm.cases_file {
            read_jsonl_for_each(&sd.join(cf), |v| {
                let row: StoredCaseMeta = serde_json::from_value(v).map_err(|e| e.to_string())?;
                merged_cases.entry(row.law_id.clone()).or_insert(row);
                Ok(())
            })?;
        }
    }
    let merged_cases_vec: Vec<StoredCaseMeta> = merged_cases.into_values().collect();
    let merged_cases_bytes = if merged_cases_vec.is_empty() {
        None
    } else {
        Some(case_meta_bytes(&merged_cases_vec)?)
    };

    let merged_abrv_bytes = if merged_abrvs.is_empty() {
        None
    } else {
        let vec_a: Vec<StoredAbbreviation> = merged_abrvs.into_iter().collect();
        Some(serde_json::to_vec(&vec_a).map_err(|e| e.to_string())?)
    };

    let laws_vec: Vec<LawNode> = law_map.into_values().collect();
    let temp_idx: HashMap<&str, u32> = laws_vec
        .iter()
        .enumerate()
        .map(|(i, l)| (l.law_id.as_str(), i as u32))
        .collect();
    let mut arts_vec = Vec::with_capacity(art_tuples.len());
    for (lid, jo, jo_br, ord) in art_tuples {
        if let Some(&lidx) = temp_idx.get(lid.as_str()) {
            arts_vec.push(ArtNode {
                law_idx: lidx,
                jo,
                jo_br,
                ord,
            });
        }
    }
    let graph = KlawGraph::build(&snap_date, laws_vec, arts_vec, raw_edges);
    let manifest_rows: Vec<LawManifestRow> = manifest_map.into_values().collect();
    let pack_stats = merge_unit_packfiles(
        out_store,
        &gen_prefix,
        total_units_submitted,
        &mut pack_readers,
    )?;

    commit_generation_full(
        out_store,
        version,
        &graph,
        &manifest_rows,
        Some(&merged_prov),
        ExtraStoreFiles {
            pack: Some(pack_stats),
            norms_prewritten: Some(PrewrittenArtifact {
                file_name: norms_fname,
                sha256: norms_sha256,
                count: norms_count,
            }),
            norms_search_idx_prewritten: Some(sidx_prewritten),
            norms_idx_prewritten: Some(PrewrittenArtifact {
                file_name: nidx_prewritten.0,
                sha256: nidx_prewritten.1,
                count: norms_count,
            }),
            conflicts_prewritten: Some(PrewrittenArtifact {
                file_name: conflicts_fname,
                sha256: conflicts_sha256,
                count: conflicts_count,
            }),
            unit_surfaces_prewritten: Some((surfaces_fname, surfaces_sha256)),
            abbreviations_bytes: merged_abrv_bytes.as_deref(),
            cases_bytes: merged_cases_bytes
                .as_deref()
                .map(|b| (merged_cases_vec.len(), b)),
            ingest_src_hash: Some(INGEST_SRC_HASH.to_string()),
            ingest_fingerprint: Some(merge_fp),
            ..Default::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_ingest_skips_unchanged_build_dir_and_rebuilds_on_change() {
        let root = std::env::temp_dir().join(format!("klaw_ingest_inc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        fs::create_dir_all(build_out.join("shards")).unwrap();
        fs::create_dir_all(build_out.join("sem")).unwrap();

        fs::write(
            build_out.join("laws_manifest.jsonl"),
            "{\"kind\":\"law\",\"bare_id\":\"001\",\"law_id\":\"law:001\",\"mst\":\"1\",\"effective\":\"20260101\",\"promulgated\":\"20250101\",\"sha256\":\"aa\",\"ordin_shard\":null,\"superseded\":false}\n",
        )
        .unwrap();
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            "{\"law\":\"law:001\",\"law_name\":\"A법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"관리자\",\"act\":\"기록\",\"text\":\"기록하여야 한다.\"}\n",
        )
        .unwrap();
        fs::write(
            build_out.join("sem/00.jsonl"),
            "{\"law\":\"law:001\",\"art\":1000,\"unit\":\"text\",\"text\":\"기록하여야 한다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
        )
        .unwrap();

        let m1 = ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
        assert_eq!(m1.version, 1);
        assert!(m1.ingest_fingerprint.is_some());

        // 동일 입력 재실행 시 세대 증가 없이 v1 그대로 fast-path 반환
        let m1_again = ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
        assert_eq!(m1_again.version, 1);
        assert_eq!(m1_again.ingest_fingerprint, m1.ingest_fingerprint);
        assert!(!store_dir.join("manifest.v2.json").exists());

        // 샤드 내용 변경 시 새 세대 v2 적재
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            "{\"law\":\"law:001\",\"law_name\":\"A법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"관리자\",\"act\":\"보존\",\"text\":\"보존하여야 한다.\"}\n",
        )
        .unwrap();
        let m2 = ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
        assert_eq!(m2.version, 2);
        assert_ne!(m2.ingest_fingerprint, m1.ingest_fingerprint);

        // 세대 적재는 `law_id -> offset` 색인(`norms.v{N}.idx`)을 함께 쓴다(로드맵 N3 후속).
        let cur = crate::manifest::load_current_manifest(&store_dir).unwrap();
        let nidx = cur
            .norms_idx_file
            .clone()
            .expect("매니페스트에 norms_idx_file 이 없다");
        let nidx_path = store_dir.join(&nidx);
        assert!(nidx_path.is_file(), "색인 파일이 쓰이지 않았다: {nidx}");
        // 매니페스트 검증이 색인 해시·길이·문서 수를 함께 본다(불일치면 열리지 않는다).
        crate::manifest::open_store_backing(&store_dir, crate::manifest::GraphBackingMode::View)
            .expect("색인을 포함한 세대가 검증을 통과하지 못했다");
        // 색인으로 연 적재기와 스캔 적재기가 같은 레코드를 준다.
        let norms_path = store_dir.join(cur.norms_file.as_ref().unwrap());
        let art = crate::norms::NormStore::open_indexed(
            &norms_path,
            Some(&nidx_path),
            cur.norms_sha256.as_deref(),
            crate::norms::NormCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(
            art.index_source(),
            crate::norms::NormIndexSource::Artifact,
            "세대 색인을 쓰지 않았다: {:?}",
            art.index_note()
        );
        let scan =
            crate::norms::NormStore::open(&norms_path, crate::norms::NormCacheLimits::default())
                .unwrap();
        assert_eq!(art.total_count(), scan.total_count());
        assert_eq!(art.total_count(), cur.norms_count);
        for law in ["law:001", "law:999"] {
            assert_eq!(
                art.get_law(law).unwrap().map(|v| (*v).clone()),
                scan.get_law(law).unwrap().map(|v| (*v).clone())
            );
        }

        // 다른 세대의 색인을 갖다 붙이면 스캔으로 되돌아간다(다른 세대를 서빙하지 않는다).
        let v1_idx = store_dir.join("norms.v1.idx");
        if v1_idx.is_file() {
            let stale = crate::norms::NormStore::open_indexed(
                &norms_path,
                Some(&v1_idx),
                cur.norms_sha256.as_deref(),
                crate::norms::NormCacheLimits::default(),
            )
            .unwrap();
            assert_eq!(stale.index_source(), crate::norms::NormIndexSource::Scan);
            assert_eq!(stale.total_count(), cur.norms_count);
        }

        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn attach_cases_generation_bumps_version_and_keeps_artifacts() {
        let root = std::env::temp_dir().join(format!("klaw_attach_cases_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        fs::create_dir_all(build_out.join("shards")).unwrap();
        fs::write(
            build_out.join("state.json"),
            "{\"sha256\":{\"PREC207120\":\"aa\"}}",
        )
        .unwrap();
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            "{\"law\":\"PREC207120\",\"law_name\":\"판례 2019도1503\",\"art\":200000000,\"para\":1,\"item\":0,\"sent\":0,\"idx\":0,\"mod\":\"DECL\",\"subj\":\"사람\",\"act\":\"적용\",\"text\":\"제외된다.\"}\n",
        )
        .unwrap();
        let m1 = ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
        assert_eq!(m1.cases_count, 0);
        let cases = vec![StoredCaseMeta {
            law_id: "PREC207120".into(),
            case_no: "2019도1503".into(),
            court: "대법원".into(),
            decided_on: "20190411".into(),
            ..Default::default()
        }];
        let bytes = case_meta_bytes(&cases).unwrap();
        let m2 = crate::manifest::attach_cases_generation(&store_dir, &bytes, cases.len()).unwrap();
        assert_eq!(m2.version, m1.version + 1);
        assert_eq!(m2.cases_count, 1);
        assert_eq!(m2.laws_count, m1.laws_count);
        let (mv, _) = crate::manifest::verify_store(&store_dir).unwrap();
        assert_eq!(mv.cases_count, 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn attach_cases_rerun_is_idempotent_and_changed_meta_bumps() {
        let root = std::env::temp_dir().join(format!("klaw_attach_idem_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        fs::create_dir_all(build_out.join("shards")).unwrap();
        fs::write(
            build_out.join("state.json"),
            "{\"sha256\":{\"PREC207120\":\"aa\",\"PREC207121\":\"bb\"}}",
        )
        .unwrap();
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            "{\"law\":\"PREC207120\",\"law_name\":\"판례 2019도1503\",\"art\":200000000,\"para\":1,\"item\":0,\"sent\":0,\"idx\":0,\"mod\":\"DECL\",\"subj\":\"사람\",\"act\":\"적용\",\"text\":\"제외된다.\"}\n",
        )
        .unwrap();
        let m1 = ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
        let one = vec![StoredCaseMeta {
            law_id: "PREC207120".into(),
            case_no: "2019도1503".into(),
            court: "대법원".into(),
            ..Default::default()
        }];
        let one_bytes = case_meta_bytes(&one).unwrap();
        let m2 =
            crate::manifest::attach_cases_generation(&store_dir, &one_bytes, one.len()).unwrap();
        assert_eq!(m2.version, m1.version + 1);
        let listed = |dir: &Path| -> Vec<String> {
            let mut v: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        let before = listed(&store_dir);
        // 같은 입력으로 다시 붙이면 새 세대·파일 없이 현재 매니페스트를 그대로 돌려준다.
        let again =
            crate::manifest::attach_cases_generation(&store_dir, &one_bytes, one.len()).unwrap();
        assert_eq!(again.version, m2.version);
        assert_eq!(again.cases_file, m2.cases_file);
        assert_eq!(listed(&store_dir), before);
        let (mv, _) = crate::manifest::verify_store(&store_dir).unwrap();
        assert_eq!(mv.version, m2.version);

        // 내용이 바뀌면 새 세대를 만들고 두 건을 담는다.
        let two = vec![
            StoredCaseMeta {
                law_id: "PREC207120".into(),
                case_no: "2019도1503".into(),
                ..Default::default()
            },
            StoredCaseMeta {
                law_id: "PREC207121".into(),
                case_no: "2019도1504".into(),
                ..Default::default()
            },
        ];
        let two_bytes = case_meta_bytes(&two).unwrap();
        let m3 =
            crate::manifest::attach_cases_generation(&store_dir, &two_bytes, two.len()).unwrap();
        assert_eq!(m3.version, m2.version + 1);
        assert_eq!(m3.cases_count, 2);
        let cpath = store_dir.join(m3.cases_file.as_ref().unwrap());
        assert_eq!(fs::read(&cpath).unwrap(), two_bytes);
        let (mv3, _) = crate::manifest::verify_store(&store_dir).unwrap();
        assert_eq!(mv3.cases_count, 2);

        // 이전 세대 파일은 남아 있고 CURRENT 를 되돌리면 그대로 검증된다.
        assert!(store_dir.join("manifest.v1.json").is_file());
        assert!(store_dir.join(m2.cases_file.as_ref().unwrap()).is_file());
        let v3_manifest_before =
            fs::read(store_dir.join(format!("manifest.v{}.json", m3.version))).unwrap();
        let v3_cases_before = fs::read(store_dir.join(m3.cases_file.as_ref().unwrap())).unwrap();
        fs::write(
            store_dir.join("CURRENT"),
            format!("manifest.v{}.json\n", m2.version),
        )
        .unwrap();
        let (mv2, _) = crate::manifest::verify_store(&store_dir).unwrap();
        assert_eq!(mv2.version, m2.version);
        assert_eq!(mv2.cases_count, 1);

        // CURRENT 를 m2 로 되돌린 상태에서 새 메타를 attach 해도 보관 중이던 상위 세대(m3)를
        // 덮어쓰지 않고 그 다음 버전(m3.version + 1)으로 커밋해야 한다(INV-07).
        let three = vec![
            StoredCaseMeta {
                law_id: "PREC207120".into(),
                case_no: "2019도1503".into(),
                ..Default::default()
            },
            StoredCaseMeta {
                law_id: "PREC207122".into(),
                case_no: "2019도1505".into(),
                ..Default::default()
            },
        ];
        let three_bytes = case_meta_bytes(&three).unwrap();
        let m4 = crate::manifest::attach_cases_generation(&store_dir, &three_bytes, three.len())
            .unwrap();
        assert_eq!(m4.version, m3.version + 1);
        assert_eq!(
            fs::read(store_dir.join(format!("manifest.v{}.json", m3.version))).unwrap(),
            v3_manifest_before,
            "롤백 전 상위 세대 매니페스트가 보존되어야 한다"
        );
        assert_eq!(
            fs::read(store_dir.join(m3.cases_file.as_ref().unwrap())).unwrap(),
            v3_cases_before,
            "롤백 전 상위 세대 cases 파일이 보존되어야 한다"
        );

        // cases_count 와 실제 JSONL 행 수가 어긋나면 거부해야 한다(INV-02).
        let mismatch_err =
            crate::manifest::attach_cases_generation(&store_dir, &three_bytes, three.len() + 1)
                .unwrap_err();
        assert!(mismatch_err.contains("행 수"), "{mismatch_err}");

        // 디스크의 현재 세대 cases 파일이 변조됐으면 매니페스트 해시만 믿고 무동작(no-op)으로
        // 넘기지 않고 새 세대로 복구해야 한다(INV-03/INV-10).
        let corrupted = store_dir.join(m4.cases_file.as_ref().unwrap());
        fs::write(&corrupted, b"corrupted\n").unwrap();
        let repaired =
            crate::manifest::attach_cases_generation(&store_dir, &three_bytes, three.len())
                .unwrap();
        assert!(repaired.version > m4.version);
        let (mvr, _) = crate::manifest::verify_store(&store_dir).unwrap();
        assert_eq!(mvr.version, repaired.version);
        assert_eq!(mvr.cases_count, 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn attach_cases_rejects_empty_meta_and_keeps_current() {
        let root = std::env::temp_dir().join(format!("klaw_attach_empty_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        fs::create_dir_all(build_out.join("shards")).unwrap();
        fs::write(
            build_out.join("state.json"),
            "{\"sha256\":{\"PREC207120\":\"aa\"}}",
        )
        .unwrap();
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            "{\"law\":\"PREC207120\",\"law_name\":\"판례 2019도1503\",\"art\":200000000,\"para\":1,\"item\":0,\"sent\":0,\"idx\":0,\"mod\":\"DECL\",\"subj\":\"사람\",\"act\":\"적용\",\"text\":\"제외된다.\"}\n",
        )
        .unwrap();
        let m1 = ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
        // 판례 XML이 없는 디렉터리: 수집 결과 0건이면 오류로 드러내고 CURRENT 를 바꾸지 않는다.
        let empty_dir = root.join("empty_prec");
        fs::create_dir_all(&empty_dir).unwrap();
        let cases = collect_case_meta(&empty_dir).unwrap();
        assert!(cases.is_empty());
        let bytes = case_meta_bytes(&cases).unwrap();
        let err =
            crate::manifest::attach_cases_generation(&store_dir, &bytes, cases.len()).unwrap_err();
        assert!(err.contains("0건"), "{err}");
        assert_eq!(
            fs::read_to_string(store_dir.join("CURRENT"))
                .unwrap()
                .trim(),
            "manifest.v1.json"
        );
        let (mv, _) = crate::manifest::verify_store(&store_dir).unwrap();
        assert_eq!(mv.version, m1.version);
        assert_eq!(mv.cases_count, 0);
        assert!(mv.cases_file.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn attach_cases_seal_verifies_fast_and_detects_cases_corruption() {
        let root = std::env::temp_dir().join(format!("klaw_attach_seal_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build_out = root.join("build_out");
        let store_dir = root.join("store");
        fs::create_dir_all(build_out.join("shards")).unwrap();
        fs::write(
            build_out.join("state.json"),
            "{\"sha256\":{\"PREC207120\":\"aa\"}}",
        )
        .unwrap();
        fs::write(
            build_out.join("shards/norm-00.jsonl"),
            "{\"law\":\"PREC207120\",\"law_name\":\"판례 2019도1503\",\"art\":200000000,\"para\":1,\"item\":0,\"sent\":0,\"idx\":0,\"mod\":\"DECL\",\"subj\":\"사람\",\"act\":\"적용\",\"text\":\"제외된다.\"}\n",
        )
        .unwrap();
        ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
        // CLI 와 같은 경로(스냅샷 판례 XML 수집 → 바이트 변환 → 붙이기)로 붙인다.
        let prec = root.join("prec");
        fs::create_dir_all(prec.join("body")).unwrap();
        fs::write(
            prec.join("body/207120.xml"),
            "<PrecService><판례정보일련번호>207120</판례정보일련번호><사건번호>2019도1503</사건번호><법원명>대법원</법원명></PrecService>",
        )
        .unwrap();
        let cases = collect_case_meta(&prec).unwrap();
        assert_eq!(cases.len(), 1);
        let bytes = case_meta_bytes(&cases).unwrap();
        let m2 = crate::manifest::attach_cases_generation(&store_dir, &bytes, cases.len()).unwrap();
        // 붙인 세대의 검증 지문이 빠른 검증에서 그대로 통과해야 한다.
        let (mf, _store, rep) = crate::manifest::open_store_backing_with_verify(
            &store_dir,
            crate::manifest::GraphBackingMode::View,
            crate::manifest::StoreVerifyMode::Fast,
        )
        .unwrap();
        assert_eq!(mf.version, m2.version);
        assert_eq!(rep.effective, "seal");
        // cases 파일 변조는 전체 검증과 빠른 검증 모두에서 거부되어야 한다.
        let cf = store_dir.join(m2.cases_file.clone().unwrap());
        let mut b = fs::read(&cf).unwrap();
        let last = b.len() - 2;
        b[last] ^= 0xff;
        fs::write(&cf, &b).unwrap();
        assert!(crate::manifest::verify_store(&store_dir).is_err());
        assert!(crate::manifest::open_store_backing_with_verify(
            &store_dir,
            crate::manifest::GraphBackingMode::View,
            crate::manifest::StoreVerifyMode::Fast,
        )
        .is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_case_meta_reads_prec_xml_and_skips_others() {
        let root = std::env::temp_dir().join(format!("klaw_case_meta_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let body = root.join("prec/body");
        fs::create_dir_all(&body).unwrap();
        fs::write(
            body.join("207120.xml"),
            "<PrecService><판례정보일련번호>207120</판례정보일련번호><사건명><![CDATA[도로교통법위반]]></사건명><사건번호>2019도1503</사건번호><선고일자>20190411</선고일자><법원명>대법원</법원명><사건종류명>형사</사건종류명><판결유형>판결</판결유형><판시사항><![CDATA[주·정차된 차만 손괴한 경우<br/>제외된다]]></판시사항><참조조문><![CDATA[도로교통법 제148조]]></참조조문><참조판례><![CDATA[]]></참조판례></PrecService>",
        )
        .unwrap();
        fs::write(
            body.join("1.xml"),
            "<LawService><법령명>시험법</법령명></LawService>",
        )
        .unwrap();
        let cases = collect_case_meta(&root.join("prec")).unwrap();
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].law_id, "PREC207120");
        assert_eq!(cases[0].case_no, "2019도1503");
        assert_eq!(cases[0].court, "대법원");
        assert_eq!(cases[0].decided_on, "20190411");
        assert_eq!(cases[0].holding, "주·정차된 차만 손괴한 경우\n제외된다");
        assert_eq!(cases[0].cited_cases, "");
    }

    #[test]
    fn collect_case_meta_parallel_keeps_sorted_order_and_first_duplicate() {
        let root = std::env::temp_dir().join(format!("klaw_case_meta_par_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("prec");
        fs::create_dir_all(&dir).unwrap();
        // 기본 작업 수(8)보다 많은 파일이라 여러 청크로 나뉜다.
        for i in 1..=20 {
            let (serial, case_no) = match i {
                4 => ("900".to_string(), "먼저".to_string()),
                18 => ("900".to_string(), "나중".to_string()),
                _ => (format!("{i:03}"), format!("사건{i}")),
            };
            fs::write(
                dir.join(format!("{i:04}.xml")),
                format!(
                    "<PrecService><판례정보일련번호>{serial}</판례정보일련번호><사건번호>{case_no}</사건번호></PrecService>"
                ),
            )
            .unwrap();
        }
        let first = collect_case_meta_with_jobs(&dir, 8).unwrap();
        assert_eq!(first.len(), 19, "중복 일련번호는 한 건으로 합쳐져야 한다");
        let ids: Vec<&str> = first.iter().map(|c| c.law_id.as_str()).collect();
        let mut sorted_ids = ids.clone();
        sorted_ids.sort();
        assert_eq!(ids, sorted_ids, "결과는 law_id 오름차순이어야 한다");
        let dup = first.iter().find(|c| c.law_id == "PREC900").unwrap();
        assert_eq!(
            dup.case_no, "먼저",
            "같은 law_id는 파일 정렬 순서로 먼저 읽은 것을 유지한다"
        );
        let again = collect_case_meta_with_jobs(&dir, 1).unwrap();
        assert_eq!(
            first, again,
            "청크 병렬 수집 결과는 순차 수집과 동일하고 결정적이어야 한다"
        );
        assert_eq!(parse_ingest_jobs(None).unwrap(), 8);
        assert_eq!(parse_ingest_jobs(Some("16")).unwrap(), 16);
        assert!(parse_ingest_jobs(Some("abc")).is_err());
        assert!(parse_ingest_jobs(Some("0")).is_err());
        assert!(parse_ingest_jobs(Some("33")).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_case_meta_reports_unreadable_xml_error() {
        let root = std::env::temp_dir().join(format!("klaw_case_meta_err_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("prec");
        fs::create_dir_all(dir.join("bad.xml")).unwrap();
        let err = collect_case_meta(&dir).unwrap_err();
        assert!(
            err.contains("bad.xml"),
            "읽기 실패는 조용히 건너뛰지 않고 오류로 전파한다: {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    fn write_shard_fixture(root: &Path) {
        // 자치법규 샤드 빌드 축소판: 샤드마다 자기 법령 1건 + 문맥 법령(000001) 공통.
        for (shard, own, name) in [
            ("p00", "2000001", "가시 안전 조례"),
            ("p01", "2000002", "나시 안전 조례"),
        ] {
            let dir = root.join(shard);
            fs::create_dir_all(dir.join("shards")).unwrap();
            fs::create_dir_all(dir.join("sem")).unwrap();
            fs::write(
                dir.join("state.json"),
                format!(
                    "{{\"sha256\":{{\"000001\":\"aa\",\"{own}\":\"bb\"}},\"files_sha256\":{{}},\"args_sig\":\"x\",\"edges\":[]}}"
                ),
            )
            .unwrap();
            fs::write(
                dir.join("summary.json"),
                format!("{{\"laws\":3,\"law_articles\":{{\"{own}\":2}}}}"),
            )
            .unwrap();
            fs::write(
                dir.join("shards/norm-00.jsonl"),
                format!(
                    "{{\"law\":\"{own}\",\"law_name\":\"{name}\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"시장\",\"act\":\"점검\",\"text\":\"점검하여야 한다.\"}}\n"
                ),
            )
            .unwrap();
            fs::write(
                dir.join(format!("sem/{own}.jsonl")),
                format!(
                    "{{\"law\":\"{own}\",\"art\":1000,\"unit\":\"text\",\"text\":\"점검하여야 한다.\",\"ok\":true,\"mod\":\"OBL\"}}\n"
                ),
            )
            .unwrap();
        }
    }

    #[test]
    fn shard_build_ingest_merges_shards_and_fills_kind_for_own_laws_only() {
        let root = std::env::temp_dir().join(format!("klaw_ingest_shard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build_out = root.join("ordin");
        let store_dir = root.join("store-ordin");
        write_shard_fixture(&build_out);

        let m =
            ingest_build_dir_with_kind(&build_out, &store_dir, Some("2026-12-14"), Some("ordin"))
                .unwrap();
        // 문맥 법령 1건 + 샤드 자기 법령 2건. 샤드마다 반복되는 문맥은 한 번만 센다.
        assert_eq!(m.laws_count, 3);
        assert_eq!(m.norms_count, 2);

        let (_sm, graph) = open_store_fast(&store_dir).unwrap();
        let kind_of = |id: &str| {
            graph
                .laws
                .iter()
                .find(|l| l.law_id == id)
                .map(|l| l.kind.clone())
                .unwrap_or_default()
        };
        assert_eq!(kind_of("2000001"), "ordin");
        assert_eq!(kind_of("2000002"), "ordin");
        // 문맥 법령은 자치법규로 칠하지 않는다.
        assert_eq!(kind_of("000001"), "");

        // 같은 입력 재실행은 세대 증가 없이 fast-path로 돌아온다.
        let m2 =
            ingest_build_dir_with_kind(&build_out, &store_dir, Some("2026-12-14"), Some("ordin"))
                .unwrap();
        assert_eq!(m2.version, m.version);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ingest_with_zero_laws_is_an_error_not_an_empty_store() {
        let root = std::env::temp_dir().join(format!("klaw_ingest_zero_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build_out = root.join("empty_build");
        fs::create_dir_all(&build_out).unwrap();
        fs::write(build_out.join("summary.json"), "{\"laws\":0}").unwrap();
        let store_dir = root.join("store");
        let err =
            ingest_build_dir_with_kind(&build_out, &store_dir, Some("2026-12-14"), Some("ordin"))
                .unwrap_err();
        assert!(
            err.contains("0건"),
            "오류 메시지가 0건을 드러내야 한다: {err}"
        );
        assert!(!store_dir.join("CURRENT").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_prefers_specific_kind_and_dedups_norms_by_content() {
        let root = std::env::temp_dir().join(format!("klaw_merge_kind_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // 법령 빌드 안에 행정규칙 90001이 종류 없이 들어간 상태와,
        // 행정규칙 전용 빌드에서 같은 법령·같은 규범이 admrul로 칠해진 상태를 흉내 낸다.
        let mk = |name: &str, own: &str| {
            let dir = root.join(name);
            fs::create_dir_all(dir.join("shards")).unwrap();
            fs::create_dir_all(dir.join("sem")).unwrap();
            fs::write(
                dir.join("state.json"),
                "{\"sha256\":{\"000001\":\"aa\",\"90001\":\"bb\"}}",
            )
            .unwrap();
            fs::write(
                dir.join("summary.json"),
                format!("{{\"laws\":2,\"law_articles\":{{\"{own}\":1}}}}"),
            )
            .unwrap();
            fs::write(
                dir.join("shards/norm-00.jsonl"),
                "{\"law\":\"90001\",\"law_name\":\"시험 훈령\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"기관장\",\"act\":\"기록\",\"text\":\"기록하여야 한다.\"}\n",
            )
            .unwrap();
            fs::write(
                dir.join("sem/90001.jsonl"),
                "{\"law\":\"90001\",\"art\":1000,\"unit\":\"text\",\"text\":\"기록하여야 한다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
            )
            .unwrap();
            dir
        };
        let law_build = mk("law_build", "000001");
        let adm_build = mk("adm_build", "90001");
        let law_store = root.join("store-law");
        let adm_store = root.join("store-admrul");
        ingest_build_dir(&law_build, &law_store, Some("2026-12-14")).unwrap();
        ingest_build_dir_with_kind(&adm_build, &adm_store, Some("2026-12-14"), Some("admrul"))
            .unwrap();

        let merged_store = root.join("store");
        let merged =
            merge_sub_stores(&[law_store, adm_store], &merged_store, Some("2026-12-14")).unwrap();
        assert_eq!(merged.laws_count, 2);
        // 종류만 다르게 칠해진 같은 규범은 내용 기준으로 한 번만 남는다.
        assert_eq!(merged.norms_count, 1);
        let (_sm, graph) = open_store_fast(&merged_store).unwrap();
        let kind_of = |id: &str| {
            graph
                .laws
                .iter()
                .find(|l| l.law_id == id)
                .map(|l| l.kind.clone())
                .unwrap_or_default()
        };
        assert_eq!(kind_of("90001"), "admrul");
        assert_eq!(kind_of("000001"), "");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_skips_unchanged_inputs_and_remerges_on_change() {
        let root = std::env::temp_dir().join(format!("klaw_merge_fp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let write_sub = |name: &str, law_id: &str, text: &str| {
            let build_out = root.join(format!("b_{name}"));
            let store_dir = root.join(format!("s_{name}"));
            fs::create_dir_all(build_out.join("shards")).unwrap();
            fs::write(
                build_out.join("laws_manifest.jsonl"),
                format!(
                    "{{\"kind\":\"law\",\"bare_id\":\"{law_id}\",\"law_id\":\"law:{law_id}\",\"mst\":\"1\",\"effective\":\"20260101\",\"promulgated\":\"20250101\",\"sha256\":\"aa\",\"ordin_shard\":null,\"superseded\":false}}\n"
                ),
            )
            .unwrap();
            fs::write(
                build_out.join("shards/norm-00.jsonl"),
                format!(
                    "{{\"law\":\"law:{law_id}\",\"law_name\":\"{name}법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"관리자\",\"act\":\"기록\",\"text\":\"{text}\"}}\n"
                ),
            )
            .unwrap();
            ingest_build_dir(&build_out, &store_dir, Some("2026-12-14")).unwrap();
            (build_out, store_dir)
        };
        let (_b1, s1) = write_sub("a", "001", "기록하여야 한다.");
        let (b2, s2) = write_sub("b", "002", "보존하여야 한다.");
        let out = root.join("s_all");
        let subs = vec![s1.clone(), s2.clone()];

        let m1 = merge_sub_stores(&subs, &out, Some("2026-12-14")).unwrap();
        assert_eq!(m1.version, 1);
        assert!(m1.ingest_fingerprint.is_some());

        // 동일 입력 재병합: 새 세대 없이 v1 그대로 반환
        let m1_again = merge_sub_stores(&subs, &out, Some("2026-12-14")).unwrap();
        assert_eq!(m1_again.version, 1);
        assert_eq!(m1_again.ingest_fingerprint, m1.ingest_fingerprint);
        assert!(!out.join("manifest.v2.json").exists());

        // 참조 산출물 삭제: 지문이 같아도 건너뛰지 않고 재병합해 복구
        let norms = m1.norms_file.clone().expect("norms_file 없음");
        fs::remove_file(out.join(&norms)).unwrap();
        let m2 = merge_sub_stores(&subs, &out, Some("2026-12-14")).unwrap();
        assert_eq!(m2.version, 2);
        assert_eq!(m2.ingest_fingerprint, m1.ingest_fingerprint);
        assert!(out.join(m2.norms_file.as_ref().unwrap()).is_file());
        // 복구된 세대는 다시 건너뛴다
        assert_eq!(
            merge_sub_stores(&subs, &out, Some("2026-12-14"))
                .unwrap()
                .version,
            2
        );

        // snap_date 변경: 재병합하고 지문이 달라진다
        let m3 = merge_sub_stores(&subs, &out, Some("2026-12-15")).unwrap();
        assert_eq!(m3.version, 3);
        assert_eq!(m3.snap_date, "2026-12-15");
        assert_ne!(m3.ingest_fingerprint, m2.ingest_fingerprint);

        // 하위 스토어 변경: 새 하위 세대를 병합해 새 세대 생성
        fs::write(
            b2.join("shards/norm-00.jsonl"),
            "{\"law\":\"law:002\",\"law_name\":\"b법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"관리자\",\"act\":\"공개\",\"text\":\"공개하여야 한다.\"}\n",
        )
        .unwrap();
        let sub2_v2 = ingest_build_dir(&b2, &s2, Some("2026-12-14")).unwrap();
        assert_eq!(sub2_v2.version, 2);
        let m4 = merge_sub_stores(&subs, &out, Some("2026-12-15")).unwrap();
        assert_eq!(m4.version, 4);
        assert_ne!(m4.ingest_fingerprint, m3.ingest_fingerprint);
        // 변경 반영 후 동일 입력은 다시 건너뛴다
        assert_eq!(
            merge_sub_stores(&subs, &out, Some("2026-12-15"))
                .unwrap()
                .version,
            4
        );
        assert!(!out.join("manifest.v5.json").exists());

        // _ls_abrv.jsonl 추가: 지문이 달라져 재병합하고, 이후 다시 건너뛴다
        fs::write(
            out.join("_ls_abrv.jsonl"),
            "{\"law_id\":\"law:001\",\"abrv\":\"가법\",\"name\":\"a법\"}\n",
        )
        .unwrap();
        let m5 = merge_sub_stores(&subs, &out, Some("2026-12-15")).unwrap();
        assert_eq!(m5.version, 5);
        assert_ne!(m5.ingest_fingerprint, m4.ingest_fingerprint);
        assert_eq!(
            merge_sub_stores(&subs, &out, Some("2026-12-15"))
                .unwrap()
                .version,
            5
        );

        // 하위 순서 변경: 순서가 지문에 들어가므로 재병합한다
        let reversed = vec![s2.clone(), s1.clone()];
        let m6 = merge_sub_stores(&reversed, &out, Some("2026-12-15")).unwrap();
        assert_eq!(m6.version, 6);
        assert_ne!(m6.ingest_fingerprint, m5.ingest_fingerprint);

        // CURRENT 손상: 건너뛰지 않고 재병합해 복구한다
        fs::write(out.join("CURRENT"), "manifest.v999.json\n").unwrap();
        let m7 = merge_sub_stores(&reversed, &out, Some("2026-12-15")).unwrap();
        assert_eq!(m7.version, 7);
        assert_eq!(m7.ingest_fingerprint, m6.ingest_fingerprint);
        assert_eq!(
            merge_sub_stores(&reversed, &out, Some("2026-12-15"))
                .unwrap()
                .version,
            7
        );

        // _ls_abrv.jsonl 자리에 디렉터리: 부재로 취급하지 않고 오류
        fs::remove_file(out.join("_ls_abrv.jsonl")).unwrap();
        fs::create_dir(out.join("_ls_abrv.jsonl")).unwrap();
        assert!(merge_sub_stores(&reversed, &out, Some("2026-12-15")).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn annex_doc_self_fault_is_filtered() {
        let v: Value =
            serde_json::json!({"law":"BYL1","dst":"BYL1","law_name":"시험법 시행령 별표·서식"});
        assert!(is_annex_doc_self_fault(&v));
        let v: Value =
            serde_json::json!({"law":"BYL1","dst":"001","law_name":"시험법 시행령 별표·서식"});
        assert!(!is_annex_doc_self_fault(&v));
        let v: Value = serde_json::json!({"law":"001","dst":"001","law_name":"시험법"});
        assert!(!is_annex_doc_self_fault(&v));
    }

    #[test]
    fn unverifiable_qty_self_pair_without_place_is_filtered() {
        // 판례 자기쌍 + 자리표시자 조 코드: 저장하면 검증할 수 없다.
        let v: Value = serde_json::json!({
            "grade": "C", "kind": "수치 불일치",
            "a": {"law": "PREC1", "art": 100000000, "para": 4},
            "b": {"law": "PREC1", "art": 100000000, "para": 8}
        });
        assert!(is_unverifiable_finding("qty_conflict", &v));
        // 실제 조항 위치가 있으면 남긴다.
        let v: Value = serde_json::json!({
            "a": {"law": "000001", "art": 5000},
            "b": {"law": "000001", "art": 6000}
        });
        assert!(!is_unverifiable_finding("qty_conflict", &v));
        // 다른 법령 쌍은 남긴다.
        let v: Value = serde_json::json!({
            "a": {"law": "PREC1", "art": 100000000},
            "b": {"law": "PREC2", "art": 100000000}
        });
        assert!(!is_unverifiable_finding("qty_conflict", &v));
    }

    #[test]
    fn gov_org_addendum_dangling_is_filtered_only_with_both_marks() {
        let v: Value = serde_json::json!({
            "grade": "A", "kind": "addendumDangling", "law": "010908", "dst": "010908",
            "quote": "나. 제12조제2항의 개정규정(재정경제부장관 및 재정경제부에 관한 부분으로 한정한다)",
            "msg": "최근 부칙(20251001)이 가리키는 제19조의 개정규정이 본문에 없다"
        });
        assert!(is_unverifiable_finding("fault", &v));
        // 시행일이 다르면 남긴다.
        let mut other = v.clone();
        other["msg"] =
            Value::from("최근 부칙(20260804)이 가리키는 제19조의 개정규정이 본문에 없다");
        assert!(!is_unverifiable_finding("fault", &other));
        // 한정 문구가 없으면 남긴다.
        let mut other = v.clone();
        other["quote"] = Value::from("제19조의 개정규정");
        assert!(!is_unverifiable_finding("fault", &other));
    }

    #[test]
    fn dangling_para_within_para_count_is_filtered() {
        let mk = |msg: &str, dst_para: i64| -> Value {
            serde_json::json!({
                "grade": "A", "kind": "danglingPara", "dst_para": dst_para, "msg": msg
            })
        };
        // 항 1개인 조의 제1항 인용, 인용 항이 항 개수 이하인 경우.
        assert!(is_unverifiable_finding(
            "fault",
            &mk("제32조에는 제1항이 없다 (항 1개)", 1)
        ));
        assert!(is_unverifiable_finding(
            "fault",
            &mk("제5조의2에는 제2항이 없다 (항 3개)", 2)
        ));
        // 항 개수를 넘는 인용은 진짜 결함이라 남긴다.
        assert!(!is_unverifiable_finding(
            "fault",
            &mk("제336조에는 제3항이 없다 (항 2개)", 3)
        ));
        assert!(!is_unverifiable_finding(
            "fault",
            &mk("제32조에는 제2항이 없다 (항 0개)", 2)
        ));
        // 요약과 원본 인용 항이 어긋나면 불확실하므로 남긴다.
        assert!(!is_unverifiable_finding(
            "fault",
            &mk("제32조에는 제1항이 없다 (항 1개)", 3)
        ));
        // 다른 종류는 건드리지 않는다.
        let v: Value = serde_json::json!({"kind": "danglingArticle", "msg": "제1조는 없다"});
        assert!(!is_unverifiable_finding("fault", &v));
    }

    #[test]
    fn inv10_ingest_src_hash_is_auto_generated() {
        assert!(INGEST_SRC_HASH.starts_with("KLW_INGEST_SRC_"));
        assert_eq!(INGEST_SRC_HASH.len(), "KLW_INGEST_SRC_".len() + 32);
        assert_ne!(INGEST_SRC_HASH, "KLW_INGEST_FP_V4");
    }

    fn write_valid_sem_manifest_for_test(sem_dir: &Path, items: &[(&str, &str, u64, u64)]) {
        let mut m = Sha256::new();
        m.update(b"klaw-sem-manifest-v1\n");
        let mut body = String::new();
        let mut sum_r = 0u64;
        let mut sum_b = 0u64;
        for &(lid, sha, rows, blen) in items {
            sum_r += rows;
            sum_b += blen;
            m.update(format!("{lid}\t{sha}\t{rows}\t{blen}\n").as_bytes());
            body.push_str(&format!(
                "{{\"law_id\":\"{lid}\",\"sem_sha256\":\"{sha}\",\"rows\":{rows},\"byte_len\":{blen}}}\n"
            ));
        }
        let d = m.finalize();
        let mut root = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut root, "{b:02x}");
        }
        body.push_str(&format!(
            "{{\"_merkle_root\":\"{root}\",\"count\":{},\"total_rows\":{sum_r},\"total_bytes\":{sum_b}}}\n",
            items.len()
        ));
        fs::write(sem_dir.join("_manifest.jsonl"), body).unwrap();
    }

    #[test]
    fn inv10_negative_manifest_fingerprint_opens_zero_sem_files() {
        let d = std::env::temp_dir().join(format!("klaw_store_fp_neg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let sem = d.join("sem");
        let shards = d.join("shards");
        fs::create_dir_all(&sem).unwrap();
        fs::create_dir_all(&shards).unwrap();
        let content = "{\"_meta\":true}\n{\"txt\":\"abc\"}\n";
        fs::write(sem.join("000100.jsonl"), content).unwrap();
        let sha = "a".repeat(64);
        write_valid_sem_manifest_for_test(&sem, &[("000100", &sha, 1, content.len() as u64)]);

        SEM_FILE_OPENS.with(|c| c.set(0));
        let fp1 = compute_ingest_fingerprint(&d, &d, "2026-12-19", None).unwrap();
        let fp2 = compute_ingest_fingerprint(&d, &d, "2026-12-19", None).unwrap();
        assert_eq!(fp1, fp2);
        assert_eq!(SEM_FILE_OPENS.with(|c| c.get()), 0);

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn inv10_positive_same_byte_len_edit_detected_in_manifest_and_multi_root_fallback() {
        let d = std::env::temp_dir().join(format!("klaw_store_fp_pos_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let root_a = d.join("p01");
        let sem = root_a.join("sem");
        fs::create_dir_all(&sem).unwrap();
        let law_file = sem.join("000100.jsonl");
        fs::write(&law_file, "{\"_meta\":true}\n{\"kind\":\"OBL\"}\n").unwrap();
        fs::write(root_a.join("typing.jsonl"), "{\"t\":\"AAA\"}\n").unwrap();

        let fp_fb_1 =
            compute_ingest_fingerprint_roots(&[root_a.clone()], "2026-12-19", None).unwrap();
        fs::write(&law_file, "{\"_meta\":true}\n{\"kind\":\"PRO\"}\n").unwrap();
        let fp_fb_2 =
            compute_ingest_fingerprint_roots(&[root_a.clone()], "2026-12-19", None).unwrap();
        assert_ne!(
            fp_fb_1, fp_fb_2,
            "다중 루트 폴백에서 동일 바이트 길이 내용 변경을 놓치면 안 된다"
        );

        // 루트 직속 typing.jsonl 동일 바이트 길이 수정도 내용 해시로 탐지되어야 함
        fs::write(root_a.join("typing.jsonl"), "{\"t\":\"BBB\"}\n").unwrap();
        let fp_fb_3 =
            compute_ingest_fingerprint_roots(&[root_a.clone()], "2026-12-19", None).unwrap();
        assert_ne!(
            fp_fb_2, fp_fb_3,
            "다중 루트 직속 typing.jsonl 동일 길이 변경도 탐지되어야 한다"
        );

        let edit_len = fs::metadata(&law_file).unwrap().len();
        write_valid_sem_manifest_for_test(&sem, &[("000100", &"1".repeat(64), 1, edit_len)]);
        SEM_FILE_OPENS.with(|c| c.set(0));
        let fp_m_1 =
            compute_ingest_fingerprint_roots(&[root_a.clone()], "2026-12-19", None).unwrap();
        assert_eq!(SEM_FILE_OPENS.with(|c| c.get()), 0);
        write_valid_sem_manifest_for_test(&sem, &[("000100", &"2".repeat(64), 1, edit_len)]);
        let fp_m_2 = compute_ingest_fingerprint_roots(&[root_a], "2026-12-19", None).unwrap();
        assert_ne!(
            fp_m_1, fp_m_2,
            "매니페스트 머클 루트 변경 시 지문이 바뀌어야 한다"
        );

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn stage0_repro_stale_or_corrupt_manifest_must_not_silently_bypass_files() {
        let d = std::env::temp_dir().join(format!("klaw_store_stage0_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let sem = d.join("sem");
        fs::create_dir_all(&sem).unwrap();
        let initial_sem = "{\"_meta\":true}\n{\"txt\":\"abc\"}\n";
        fs::write(sem.join("000100.jsonl"), initial_sem).unwrap();

        // 반례 1: 앞줄이 깨진 쓰레기이고 마지막 줄만 `_merkle_root` 인 손상 매니페스트를 유효로 믿으면 안 됨
        fs::write(
            sem.join("_manifest.jsonl"),
            "NOT_VALID_JSON_ENTRY\n{\"_merkle_root\":\"fake_root\"}\n",
        )
        .unwrap();
        SEM_FILE_OPENS.with(|c| c.set(0));
        let res = compute_ingest_fingerprint(&d, &d, "2026-12-19", None);
        let opens = SEM_FILE_OPENS.with(|c| c.get());
        assert!(
            res.is_err() || opens > 0,
            "corrupt _manifest.jsonl must either error or fall back to hashing sem/*.jsonl (opens={opens})"
        );

        // 반례 2: 정상 검증된 _manifest.jsonl(count=1)이 있던 상태에서 디스크에 sem/000200.jsonl 이 추가되거나 삭제되면
        // 낡은 매니페스트를 무검증 신뢰하지 않고 폴백해 지문이 바뀌어야 함
        write_valid_sem_manifest_for_test(
            &sem,
            &[("000100", &"a".repeat(64), 1, initial_sem.len() as u64)],
        );
        SEM_FILE_OPENS.with(|c| c.set(0));
        let fp_before = compute_ingest_fingerprint(&d, &d, "2026-12-19", None).unwrap();
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            0,
            "valid 1-file manifest must fast-path"
        );
        fs::write(
            sem.join("000200.jsonl"),
            "{\"_meta\":true}\n{\"txt\":\"new_law\"}\n",
        )
        .unwrap();
        let fp_after = compute_ingest_fingerprint(&d, &d, "2026-12-19", None).unwrap();
        assert!(
            SEM_FILE_OPENS.with(|c| c.get()) >= 2,
            "stale manifest must fall back to hashing all sem files"
        );
        let _ = fs::remove_dir_all(&d);
        assert_ne!(
            fp_before, fp_after,
            "adding sem/000200.jsonl under a stale _manifest.jsonl must change fingerprint"
        );
    }

    fn sha256_str_hex(s: &str) -> String {
        let d = Sha256::digest(s.as_bytes());
        let mut out = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn sync_sem_manifest_from_disk(sem_dir: &Path) {
        let mut files: Vec<(String, String, u64, u64)> = Vec::new();
        for ent in fs::read_dir(sem_dir).unwrap() {
            let ent = ent.unwrap();
            let p = ent.path();
            let nm = ent.file_name().to_string_lossy().into_owned();
            if p.is_file() && nm.ends_with(".jsonl") && !nm.starts_with('_') {
                let lid = nm.strip_suffix(".jsonl").unwrap().to_string();
                let raw = fs::read_to_string(&p).unwrap();
                let rows = raw.lines().filter(|l| !l.trim().is_empty()).count() as u64;
                files.push((lid, sha256_str_hex(&raw), rows, raw.len() as u64));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let refs: Vec<(&str, &str, u64, u64)> = files
            .iter()
            .map(|(l, s, r, b)| (l.as_str(), s.as_str(), *r, *b))
            .collect();
        write_valid_sem_manifest_for_test(sem_dir, &refs);
    }

    fn write_valid_shards_manifest_for_test(shards_dir: &Path, items: &[(&str, &str, u64, u64)]) {
        let mut m = Sha256::new();
        m.update(b"klaw-shards-manifest-v1\n");
        let mut body = String::new();
        let mut sum_r = 0u64;
        let mut sum_b = 0u64;
        for &(sf, sha, rows, blen) in items {
            sum_r += rows;
            sum_b += blen;
            m.update(format!("{sf}\t{sha}\t{rows}\t{blen}\n").as_bytes());
            body.push_str(&format!(
                "{{\"shard_file\":\"{sf}\",\"sha256\":\"{sha}\",\"rows\":{rows},\"byte_len\":{blen}}}\n"
            ));
        }
        let d = m.finalize();
        let mut root = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut root, "{b:02x}");
        }
        body.push_str(&format!(
            "{{\"_merkle_root\":\"{root}\",\"count\":{},\"total_rows\":{sum_r},\"total_bytes\":{sum_b}}}\n",
            items.len()
        ));
        fs::write(shards_dir.join("_manifest.jsonl"), body).unwrap();
    }

    fn assert_manifest_hashes_zero_diff(a: &StoreManifest, b: &StoreManifest, label: &str) {
        assert_eq!(a.snap_date, b.snap_date, "{label}: snap_date");
        assert_eq!(a.laws_count, b.laws_count, "{label}: laws_count");
        assert_eq!(a.arts_count, b.arts_count, "{label}: arts_count");
        assert_eq!(a.edges_count, b.edges_count, "{label}: edges_count");
        assert_eq!(
            a.ext_sentinels_count, b.ext_sentinels_count,
            "{label}: ext_sentinels_count"
        );
        assert_eq!(
            a.total_units_count, b.total_units_count,
            "{label}: total_units_count"
        );
        assert_eq!(
            a.unique_units_count, b.unique_units_count,
            "{label}: unique_units_count"
        );
        assert_eq!(a.norms_count, b.norms_count, "{label}: norms_count");
        assert_eq!(
            a.conflicts_count, b.conflicts_count,
            "{label}: conflicts_count"
        );
        assert_eq!(a.cases_count, b.cases_count, "{label}: cases_count");
        assert_eq!(a.graph_sha256, b.graph_sha256, "{label}: graph_sha256");
        assert_eq!(
            a.laws_manifest_sha256, b.laws_manifest_sha256,
            "{label}: laws_manifest_sha256"
        );
        assert_eq!(
            a.provenance_sha256, b.provenance_sha256,
            "{label}: provenance_sha256"
        );
        assert_eq!(
            a.units_pack_sha256, b.units_pack_sha256,
            "{label}: units_pack_sha256"
        );
        assert_eq!(
            a.units_idx_sha256, b.units_idx_sha256,
            "{label}: units_idx_sha256"
        );
        assert_eq!(
            a.unit_surfaces_sha256, b.unit_surfaces_sha256,
            "{label}: unit_surfaces_sha256"
        );
        assert_eq!(a.norms_sha256, b.norms_sha256, "{label}: norms_sha256");
        assert_eq!(
            a.norms_idx_sha256, b.norms_idx_sha256,
            "{label}: norms_idx_sha256"
        );
        assert_eq!(
            a.norms_search_idx_sha256, b.norms_search_idx_sha256,
            "{label}: norms_search_idx_sha256"
        );
        assert_eq!(
            a.conflicts_sha256, b.conflicts_sha256,
            "{label}: conflicts_sha256"
        );
        assert_eq!(
            a.abbreviations_sha256, b.abbreviations_sha256,
            "{label}: abbreviations_sha256"
        );
        assert_eq!(a.cases_sha256, b.cases_sha256, "{label}: cases_sha256");
        assert_eq!(
            a.law_slices_sha256, b.law_slices_sha256,
            "{label}: law_slices_sha256"
        );
        assert_eq!(
            a.ingest_fingerprint, b.ingest_fingerprint,
            "{label}: ingest_fingerprint"
        );
    }

    #[test]
    fn inv10_manifest_byte_len_mismatch_and_shards_manifest_and_resolve_inputs() {
        let d = std::env::temp_dir().join(format!("klaw_store_b1_b2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let bout = d.join("build");
        let sdir = d.join("store");
        fs::create_dir_all(bout.join("sem")).unwrap();
        fs::create_dir_all(bout.join("shards")).unwrap();
        fs::create_dir_all(bout.join("resolve")).unwrap();
        fs::create_dir_all(&sdir).unwrap();

        let s1 = "{\"_meta\":true}\n{\"law\":\"001\",\"art\":1000,\"unit\":\"text\",\"text\":\"초기본문\",\"ok\":true}\n";
        fs::write(bout.join("sem/001.jsonl"), s1).unwrap();
        sync_sem_manifest_from_disk(&bout.join("sem"));

        let sh1 = "{\"law\":\"001\",\"law_name\":\"가법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"갑\",\"act\":\"신고\",\"text\":\"초기본문\"}\n";
        fs::write(bout.join("shards/norm-00.jsonl"), sh1).unwrap();
        write_valid_shards_manifest_for_test(
            &bout.join("shards"),
            &[("norm-00.jsonl", &sha256_str_hex(sh1), 1, sh1.len() as u64)],
        );

        SEM_FILE_OPENS.with(|c| c.set(0));
        let fp_valid = compute_ingest_fingerprint(&bout, &sdir, "2026-12-20", None).unwrap();
        assert_eq!(SEM_FILE_OPENS.with(|c| c.get()), 0);

        // 1. 매니페스트 내부 정합성은 유지된 채 디스크 파일 길이가 달라지면 즉시 폴백해 지문이 갱신되어야 한다.
        let s1_longer = "{\"_meta\":true}\n{\"law\":\"001\",\"art\":1000,\"unit\":\"text\",\"text\":\"더길어진본문내용\",\"ok\":true}\n";
        fs::write(bout.join("sem/001.jsonl"), s1_longer).unwrap();
        SEM_FILE_OPENS.with(|c| c.set(0));
        let fp_stale_len = compute_ingest_fingerprint(&bout, &sdir, "2026-12-20", None).unwrap();
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            1,
            "byte_len mismatch must trigger fallback read"
        );
        assert_ne!(
            fp_valid, fp_stale_len,
            "byte_len mismatch under stale manifest must change fingerprint"
        );

        // shards 매니페스트도 byte_len 불일치 시 폴백해 지문이 바뀌어야 한다.
        sync_sem_manifest_from_disk(&bout.join("sem"));
        let fp_synced = compute_ingest_fingerprint(&bout, &sdir, "2026-12-20", None).unwrap();
        let sh1_longer = "{\"law\":\"001\",\"law_name\":\"가법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"갑\",\"act\":\"신고\",\"text\":\"더길어진샤드본문\"}\n";
        fs::write(bout.join("shards/norm-00.jsonl"), sh1_longer).unwrap();
        let fp_stale_shard = compute_ingest_fingerprint(&bout, &sdir, "2026-12-20", None).unwrap();
        assert_ne!(
            fp_synced, fp_stale_shard,
            "shards byte_len mismatch must change fingerprint"
        );

        // 2. 다중 루트·단일 루트 모두 resolve/junyong.jsonl, resolve/refs.jsonl, store 폴백, 양쪽 ls_abrv 변경을 탐지해야 한다.
        write_valid_shards_manifest_for_test(
            &bout.join("shards"),
            &[(
                "norm-00.jsonl",
                &sha256_str_hex(sh1_longer),
                1,
                sh1_longer.len() as u64,
            )],
        );
        let fp_r0 = compute_ingest_fingerprint_with_verified(
            std::slice::from_ref(&bout),
            Some(&sdir),
            "2026-12-20",
            Some("law"),
            None,
        )
        .unwrap()
        .0;
        fs::write(
            bout.join("resolve/junyong.jsonl"),
            "{\"src\":\"001\",\"dst\":\"002\",\"src_art\":1000,\"dst_art\":1000}\n",
        )
        .unwrap();
        let fp_r1 = compute_ingest_fingerprint_with_verified(
            std::slice::from_ref(&bout),
            Some(&sdir),
            "2026-12-20",
            Some("law"),
            None,
        )
        .unwrap()
        .0;
        assert_ne!(
            fp_r0, fp_r1,
            "resolve/junyong.jsonl addition must update multi/kind fingerprint"
        );

        fs::write(
            bout.join("resolve/refs.jsonl"),
            "{\"src\":\"001\",\"dst\":\"002\",\"src_art\":1000,\"dst_art\":1000}\n",
        )
        .unwrap();
        let fp_r2 = compute_ingest_fingerprint_with_verified(
            std::slice::from_ref(&bout),
            Some(&sdir),
            "2026-12-20",
            Some("law"),
            None,
        )
        .unwrap()
        .0;
        assert_ne!(
            fp_r1, fp_r2,
            "resolve/refs.jsonl addition must update multi/kind fingerprint"
        );

        fs::write(
            bout.join("ls_abrv.jsonl"),
            "{\"law_id\":\"001\",\"abrv\":\"가\",\"name\":\"가법\"}\n",
        )
        .unwrap();
        fs::write(
            sdir.join("_ls_abrv.jsonl"),
            "{\"law_id\":\"002\",\"abrv\":\"나\",\"name\":\"나법\"}\n",
        )
        .unwrap();
        let fp_ab1 = compute_ingest_fingerprint(&bout, &sdir, "2026-12-20", None).unwrap();
        fs::write(
            sdir.join("_ls_abrv.jsonl"),
            "{\"law_id\":\"002\",\"abrv\":\"다\",\"name\":\"나법\"}\n",
        )
        .unwrap();
        let fp_ab2 = compute_ingest_fingerprint(&bout, &sdir, "2026-12-20", None).unwrap();
        assert_ne!(fp_ab1, fp_ab2, "store _ls_abrv.jsonl edit must update fingerprint even when build_out/ls_abrv.jsonl exists");

        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;
            let stray_name = OsString::from_vec(vec![
                b's', b't', b'r', b'a', b'y', 0xff, b'.', b't', b'm', b'p',
            ]);
            fs::write(bout.join("sem").join(stray_name), b"ignore").unwrap();
            let fp_after_stray =
                compute_ingest_fingerprint(&bout, &sdir, "2026-12-20", None).unwrap();
            assert_eq!(
                fp_ab2, fp_after_stray,
                "non-UTF8 non-.jsonl stray file must not break fingerprint"
            );
        }

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn inv10_delta_ingest_matches_cold_ingest_zero_diff_across_edit_add_delete_and_multi_root() {
        let root =
            std::env::temp_dir().join(format!("klaw_store_delta_0diff_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bout = root.join("build_single");
        let store_delta = root.join("store_delta");
        fs::create_dir_all(bout.join("sem")).unwrap();
        fs::create_dir_all(bout.join("shards")).unwrap();

        let write_laws_manifest = |dir: &Path, ids: &[&str]| {
            let mut buf = String::new();
            for id in ids {
                buf.push_str(&format!(
                    "{{\"kind\":\"law\",\"bare_id\":\"{id}\",\"law_id\":\"law:{id}\",\"mst\":\"m{id}\",\"effective\":\"20260101\",\"promulgated\":\"20250101\",\"sha256\":\"aa\",\"ordin_shard\":null,\"superseded\":false}}\n"
                ));
            }
            fs::write(dir.join("laws_manifest.jsonl"), buf).unwrap();
        };

        // 공유 문장("공통 준수 문장이다.")을 00100과 00200 양쪽에 배치해 승자 교체(Case C)까지 검증한다.
        write_laws_manifest(&bout, &["00100", "00200", "00300"]);
        fs::write(
            bout.join("shards/norm-00.jsonl"),
            concat!(
                "{\"law\":\"00100\",\"law_name\":\"일번법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"갑\",\"act\":\"신고\",\"text\":\"신고하여야 한다.\"}\n",
                "{\"law\":\"00200\",\"law_name\":\"이번법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"을\",\"act\":\"보존\",\"text\":\"보존하여야 한다.\"}\n",
                "{\"law\":\"00300\",\"law_name\":\"삼번법\",\"art\":1000,\"para\":1,\"item\":0,\"sent\":1,\"idx\":0,\"mod\":\"PERM\",\"subj\":\"병\",\"act\":\"열람\",\"text\":\"열람할 수 있다.\"}\n",
            ),
        )
        .unwrap();
        fs::write(
            bout.join("sem/00100.jsonl"),
            concat!(
                "{\"_meta\":true,\"version\":\"v1\"}\n",
                "{\"law\":\"00100\",\"art\":1000,\"unit\":\"text\",\"text\":\"신고하여야 한다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
                "{\"law\":\"00100\",\"art\":2000,\"unit\":\"text\",\"text\":\"공통 준수 문장이다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
            ),
        )
        .unwrap();
        fs::write(
            bout.join("sem/00200.jsonl"),
            concat!(
                "{\"_meta\":true,\"version\":\"v1\"}\n",
                "{\"law\":\"00200\",\"art\":1000,\"unit\":\"text\",\"text\":\"보존하여야 한다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
                "{\"law\":\"00200\",\"art\":3000,\"unit\":\"text\",\"text\":\"공통 준수 문장이다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
            ),
        )
        .unwrap();
        fs::write(
            bout.join("sem/00300.jsonl"),
            concat!(
                "{\"_meta\":true,\"version\":\"v1\"}\n",
                "{\"law\":\"00300\",\"art\":1000,\"unit\":\"item\",\"text\":\"열람 기록부\",\"ok\":true,\"norm\":[\"n1\"]}\n",
            ),
        )
        .unwrap();
        sync_sem_manifest_from_disk(&bout.join("sem"));

        let v1 = ingest_build_dir(&bout, &store_delta, Some("2026-12-20")).unwrap();
        assert_eq!(v1.version, 1);
        assert!(v1.law_slices_file.is_some());
        crate::manifest::verify_store(&store_delta).unwrap();

        // [음성 대조 INV-10] 무변경 재적재: 50ms 이내에 v1 즉시 반환 + sem 파일 열람 0회
        SEM_FILE_OPENS.with(|c| c.set(0));
        let t0 = std::time::Instant::now();
        let v1_skip = ingest_build_dir(&bout, &store_delta, Some("2026-12-20")).unwrap();
        let elapsed_skip = t0.elapsed();
        assert_eq!(v1_skip.version, 1);
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            0,
            "unchanged rerun must open 0 sem files"
        );
        assert!(
            elapsed_skip < std::time::Duration::from_millis(50),
            "unchanged rerun took {:?} (>= 50ms)",
            elapsed_skip
        );

        // 30,000건 규모 합성 _manifest.jsonl 검증 소요 실측 (50ms 예산 대비 비공허 검증)
        {
            let bench_manifest = root.join("synthetic_30k_manifest.jsonl");
            let sha64 = "a".repeat(64);
            let mut merkle = Sha256::new();
            merkle.update(b"klaw-sem-manifest-v1\n");
            let mut mbody = String::with_capacity(30_000 * 130);
            let mut disk_entries = Vec::with_capacity(30_000);
            for i in 0..30_000u32 {
                let lid = format!("{i:06}");
                let fname = format!("{lid}.jsonl");
                merkle.update(format!("{lid}\t{sha64}\t10\t512\n").as_bytes());
                mbody.push_str(&format!(
                    "{{\"law_id\":\"{lid}\",\"sem_sha256\":\"{sha64}\",\"rows\":10,\"byte_len\":512}}\n"
                ));
                disk_entries.push((fname.clone(), PathBuf::from(fname), 512u64, (0, 0, 0, 0)));
            }
            let d = merkle.finalize();
            let mut rhex = String::with_capacity(64);
            for b in d {
                use std::fmt::Write as _;
                let _ = write!(&mut rhex, "{b:02x}");
            }
            mbody.push_str(&format!(
                "{{\"_merkle_root\":\"{rhex}\",\"count\":30000,\"total_rows\":300000,\"total_bytes\":15360000}}\n"
            ));
            fs::write(&bench_manifest, mbody).unwrap();
            let t_m = std::time::Instant::now();
            let vm = try_verified_manifest_meta(&bench_manifest, &disk_entries, false).unwrap();
            let dt_m = t_m.elapsed();
            assert_eq!(vm.count, 30_000);
            assert_eq!(vm.merkle_root, rhex);
            eprintln!(
                "[bench-18] 30,000-law try_verified_manifest_meta elapsed: {:?}",
                dt_m
            );
        }

        // [양성 대조 1: 동일 바이트 길이 1법령 수정] 00200.jsonl 만 열람(1회), 00100/00300 승계 + Cold 0-Diff
        fs::write(
            bout.join("sem/00200.jsonl"),
            concat!(
                "{\"_meta\":true,\"version\":\"v1\"}\n",
                "{\"law\":\"00200\",\"art\":1000,\"unit\":\"text\",\"text\":\"보존하여야 한다.\",\"ok\":true,\"mod\":\"PRO\"}\n",
                "{\"law\":\"00200\",\"art\":3000,\"unit\":\"text\",\"text\":\"공통 준수 문장이다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
            ),
        )
        .unwrap();
        sync_sem_manifest_from_disk(&bout.join("sem"));
        SEM_FILE_OPENS.with(|c| c.set(0));
        let v2_delta = ingest_build_dir(&bout, &store_delta, Some("2026-12-20")).unwrap();
        assert_eq!(v2_delta.version, 2);
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            1,
            "1-law delta ingest must open only the 1 changed sem file"
        );
        let cold2_dir = root.join("cold2");
        let v2_cold = ingest_build_dir(&bout, &cold2_dir, Some("2026-12-20")).unwrap();
        assert_manifest_hashes_zero_diff(&v2_delta, &v2_cold, "1-law same-len edit");
        crate::manifest::verify_store(&store_delta).unwrap();

        // [양성 대조 2: 선두 법령 00050 추가 -> 후행 전 슬라이스 idx 시프트 + 공유 문장 승자 선점]
        write_laws_manifest(&bout, &["00050", "00100", "00200", "00300"]);
        fs::write(
            bout.join("sem/00050.jsonl"),
            concat!(
                "{\"_meta\":true,\"version\":\"v1\"}\n",
                "{\"law\":\"00050\",\"art\":1000,\"unit\":\"text\",\"text\":\"선두 신규 조항이다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
                "{\"law\":\"00050\",\"art\":2000,\"unit\":\"text\",\"text\":\"공통 준수 문장이다.\",\"ok\":true,\"mod\":\"OBL\"}\n",
            ),
        )
        .unwrap();
        sync_sem_manifest_from_disk(&bout.join("sem"));
        SEM_FILE_OPENS.with(|c| c.set(0));
        let v3_delta = ingest_build_dir(&bout, &store_delta, Some("2026-12-20")).unwrap();
        assert_eq!(v3_delta.version, 3);
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            1,
            "adding 00050 must open only 00050.jsonl while shifting 00100/00200/00300 surface indices"
        );
        let cold3_dir = root.join("cold3");
        let v3_cold = ingest_build_dir(&bout, &cold3_dir, Some("2026-12-20")).unwrap();
        assert_manifest_hashes_zero_diff(&v3_delta, &v3_cold, "front law addition + idx shift");
        crate::manifest::verify_store(&store_delta).unwrap();

        // [양성 대조 3: 선두 승자 법령 00050 삭제 -> idx 역방향 시프트 + 00100 승자 승계(Case C)]
        write_laws_manifest(&bout, &["00100", "00200", "00300"]);
        fs::remove_file(bout.join("sem/00050.jsonl")).unwrap();
        sync_sem_manifest_from_disk(&bout.join("sem"));
        let v4_delta = ingest_build_dir(&bout, &store_delta, Some("2026-12-20")).unwrap();
        assert_eq!(v4_delta.version, 4);
        let cold4_dir = root.join("cold4");
        let v4_cold = ingest_build_dir(&bout, &cold4_dir, Some("2026-12-20")).unwrap();
        assert_manifest_hashes_zero_diff(
            &v4_delta,
            &v4_cold,
            "front winner law deletion + takeover",
        );
        crate::manifest::verify_store(&store_delta).unwrap();

        // [양성 대조 4: 이전 세대 아티팩트 변조 시 페일세이프 자기치유 복구 (INV-07)]
        let surf_v4 = store_delta.join(v4_delta.unit_surfaces_file.as_ref().unwrap());
        fs::write(&surf_v4, b"corrupted_surface_bytes\n").unwrap();
        fs::write(
            bout.join("sem/00300.jsonl"),
            concat!(
                "{\"_meta\":true,\"version\":\"v1\"}\n",
                "{\"law\":\"00300\",\"art\":1000,\"unit\":\"item\",\"text\":\"열람 대장\",\"ok\":true,\"norm\":[\"n1\"]}\n",
            ),
        )
        .unwrap();
        sync_sem_manifest_from_disk(&bout.join("sem"));
        let v5_healed = ingest_build_dir(&bout, &store_delta, Some("2026-12-20")).unwrap();
        let cold5_dir = root.join("cold5");
        let v5_cold = ingest_build_dir(&bout, &cold5_dir, Some("2026-12-20")).unwrap();
        assert_manifest_hashes_zero_diff(
            &v5_healed,
            &v5_cold,
            "self-heal after prev artifact corruption",
        );
        crate::manifest::verify_store(&store_delta).unwrap();

        // [양성 대조 5: 다중 샤드 루트(p00, p01) 동일 바이트 길이 수정 -> 변경 샤드 1파일만 열람 + Cold 0-Diff]
        let multi_out = root.join("build_multi");
        let p00 = multi_out.join("p00");
        let p01 = multi_out.join("p01");
        for (pdir, lid, mod_tok) in [(&p00, "10100", "OBL"), (&p01, "20100", "OBL")] {
            fs::create_dir_all(pdir.join("sem")).unwrap();
            fs::create_dir_all(pdir.join("shards")).unwrap();
            write_laws_manifest(pdir, &[lid]);
            fs::write(
                pdir.join("sem").join(format!("{lid}.jsonl")),
                format!(
                    "{{\"_meta\":true,\"version\":\"v1\"}}\n{{\"law\":\"{lid}\",\"art\":1000,\"unit\":\"text\",\"text\":\"샤드 조항 본문.\",\"ok\":true,\"mod\":\"{mod_tok}\"}}\n"
                ),
            )
            .unwrap();
            sync_sem_manifest_from_disk(&pdir.join("sem"));
        }
        let m_store_delta = root.join("multi_store_delta");
        let mv1 = ingest_build_dir_with_kind(
            &multi_out,
            &m_store_delta,
            Some("2026-12-20"),
            Some("ordin"),
        )
        .unwrap();
        assert_eq!(mv1.version, 1);

        // p01의 20100.jsonl 만 동일 바이트 길이("OBL" -> "PRO")로 수정
        fs::write(
            p01.join("sem/20100.jsonl"),
            "{\"_meta\":true,\"version\":\"v1\"}\n{\"law\":\"20100\",\"art\":1000,\"unit\":\"text\",\"text\":\"샤드 조항 본문.\",\"ok\":true,\"mod\":\"PRO\"}\n",
        )
        .unwrap();
        sync_sem_manifest_from_disk(&p01.join("sem"));
        SEM_FILE_OPENS.with(|c| c.set(0));
        let mv2_delta = ingest_build_dir_with_kind(
            &multi_out,
            &m_store_delta,
            Some("2026-12-20"),
            Some("ordin"),
        )
        .unwrap();
        assert_eq!(mv2_delta.version, 2);
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            1,
            "multi-root 1-law edit must open only the 1 edited sem file"
        );
        let m_cold_dir = root.join("multi_store_cold");
        let mv2_cold =
            ingest_build_dir_with_kind(&multi_out, &m_cold_dir, Some("2026-12-20"), Some("ordin"))
                .unwrap();
        assert_manifest_hashes_zero_diff(
            &mv2_delta,
            &mv2_cold,
            "multi-root same-byte-len delta vs cold",
        );
        crate::manifest::verify_store(&m_store_delta).unwrap();
        assert_eq!(mv2_delta.ingest_src_hash.as_deref(), Some(INGEST_SRC_HASH));

        // [음성 대조 6: 이전 세대가 다른 적재 코드로 만들어졌으면 슬라이스 승계 금지]
        // manifest의 ingest_src_hash만 구 코드 값으로 되돌리고 p00 1파일을 수정하면,
        // 미변경 p01까지 전수 파싱(2파일 열람)해야 하며 결과는 콜드와 0-Diff여야 한다.
        let mv2_manifest_path = m_store_delta.join("manifest.v2.json");
        let mut mv2_manifest: Value =
            serde_json::from_slice(&fs::read(&mv2_manifest_path).unwrap()).unwrap();
        mv2_manifest["ingest_src_hash"] = Value::String("KLW_INGEST_SRC_stale_code".into());
        fs::write(
            &mv2_manifest_path,
            serde_json::to_vec(&mv2_manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            p00.join("sem/10100.jsonl"),
            "{\"_meta\":true,\"version\":\"v1\"}\n{\"law\":\"10100\",\"art\":1000,\"unit\":\"text\",\"text\":\"샤드 조항 본문.\",\"ok\":true,\"mod\":\"PRO\"}\n",
        )
        .unwrap();
        sync_sem_manifest_from_disk(&p00.join("sem"));
        SEM_FILE_OPENS.with(|c| c.set(0));
        let mv3_full = ingest_build_dir_with_kind(
            &multi_out,
            &m_store_delta,
            Some("2026-12-20"),
            Some("ordin"),
        )
        .unwrap();
        assert_eq!(mv3_full.version, 3);
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            2,
            "stale ingest code hash must disable slice inheritance and parse all sem files"
        );
        let m_cold3_dir = root.join("multi_store_cold3");
        let mv3_cold =
            ingest_build_dir_with_kind(&multi_out, &m_cold3_dir, Some("2026-12-20"), Some("ordin"))
                .unwrap();
        assert_manifest_hashes_zero_diff(
            &mv3_full,
            &mv3_cold,
            "stale code hash full parse vs cold",
        );
        crate::manifest::verify_store(&m_store_delta).unwrap();

        // [음성 대조 7: 입력 무변경 + 산출물 손상 시 no-op 반환 금지, 자기치유 재적재 (INV-07)]
        let surf_v3 = m_store_delta.join(mv3_full.unit_surfaces_file.as_ref().unwrap());
        fs::write(&surf_v3, b"corrupted_same_input\n").unwrap();
        let mv4_healed = ingest_build_dir_with_kind(
            &multi_out,
            &m_store_delta,
            Some("2026-12-20"),
            Some("ordin"),
        )
        .unwrap();
        assert_eq!(
            mv4_healed.version, 4,
            "corrupted artifact under unchanged input must not early-return"
        );
        assert_manifest_hashes_zero_diff(
            &mv4_healed,
            &mv3_cold,
            "no-op corruption self-heal vs cold",
        );
        crate::manifest::verify_store(&m_store_delta).unwrap();

        // [양성 대조 8: 매니페스트 미갱신 + 동일 바이트 길이 수정도 stat 신원으로 탐지]
        // p01 sem 본문만 OBL->PRO(동일 길이)로 바꾸고 _manifest.jsonl은 낡은 채 둔다.
        // 지문이 달라져 새 세대가 커밋되고, 수정 파일 1개만 파싱하며 콜드와 0-Diff여야 한다.
        #[cfg(unix)]
        let orig_mtime = {
            use std::os::unix::fs::MetadataExt;
            let m = fs::metadata(p01.join("sem/20100.jsonl")).unwrap();
            (m.mtime(), m.mtime_nsec())
        };
        fs::write(
            p01.join("sem/20100.jsonl"),
            "{\"_meta\":true,\"version\":\"v1\"}\n{\"law\":\"20100\",\"art\":1000,\"unit\":\"text\",\"text\":\"샤드 조항 본문.\",\"ok\":true,\"mod\":\"OBL\"}\n",
        )
        .unwrap();
        // mtime까지 원래 값으로 복원해도 ctime 변화로 탐지돼야 한다.
        #[cfg(unix)]
        {
            let stamp = format!("@{}.{:09}", orig_mtime.0, orig_mtime.1);
            let st = std::process::Command::new("touch")
                .args(["-d", &stamp])
                .arg(p01.join("sem/20100.jsonl"))
                .status()
                .unwrap();
            assert!(st.success());
        }
        SEM_FILE_OPENS.with(|c| c.set(0));
        let mv5_stale = ingest_build_dir_with_kind(
            &multi_out,
            &m_store_delta,
            Some("2026-12-20"),
            Some("ordin"),
        )
        .unwrap();
        assert_eq!(
            mv5_stale.version, 5,
            "same-length edit under stale manifest must commit a new generation"
        );
        assert_eq!(
            SEM_FILE_OPENS.with(|c| c.get()),
            1,
            "stale-manifest same-length edit must parse only the edited sem file"
        );
        let m_cold5_dir = root.join("multi_store_cold5");
        let mv5_cold =
            ingest_build_dir_with_kind(&multi_out, &m_cold5_dir, Some("2026-12-20"), Some("ordin"))
                .unwrap();
        assert_manifest_hashes_zero_diff(
            &mv5_stale,
            &mv5_cold,
            "stale manifest same-length edit vs cold",
        );
        crate::manifest::verify_store(&m_store_delta).unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn inv10_case_meta_fingerprint_covers_xml_under_unchanged_index() {
        let d = std::env::temp_dir().join(format!("klaw_case_meta_fp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("body")).unwrap();
        fs::write(d.join("manifest.jsonl"), "{\"id\":\"1\"}\n").unwrap();
        let xml_v1 = "<PrecService><판례정보일련번호>1</판례정보일련번호><사건명>가나다</사건명></PrecService>";
        fs::write(d.join("body/1.xml"), xml_v1).unwrap();
        let fp1 = case_meta_fingerprint(&d).unwrap();
        // 목록 파일 무변경 + XML 동일 바이트 길이 수정 -> 지문 갱신 필수
        let xml_v2 = "<PrecService><판례정보일련번호>1</판례정보일련번호><사건명>라마바</사건명></PrecService>";
        assert_eq!(xml_v1.len(), xml_v2.len());
        fs::write(d.join("body/1.xml"), xml_v2).unwrap();
        let fp2 = case_meta_fingerprint(&d).unwrap();
        assert_ne!(
            fp1, fp2,
            "same-length XML edit under unchanged index must change case-meta fingerprint"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn inv10_non_unix_stat_trust_boundary_rejects_restored_mtime_and_preserves_delta_slices() {
        let write_laws_manifest = |dir: &Path, ids: &[&str]| {
            let mut buf = String::new();
            for id in ids {
                buf.push_str(&format!(
                    "{{\"kind\":\"law\",\"bare_id\":\"{id}\",\"law_id\":\"law:{id}\",\"mst\":\"m{id}\",\"effective\":\"20260101\",\"promulgated\":\"20250101\",\"sha256\":\"aa\",\"ordin_shard\":null,\"superseded\":false}}\n"
                ));
            }
            fs::write(dir.join("laws_manifest.jsonl"), buf).unwrap();
        };
        let root = std::env::temp_dir().join(format!(
            "klaw_store_non_unix_trust_inv10_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let multi_out = root.join("build_multi");
        let p00 = multi_out.join("p00");
        let p01 = multi_out.join("p01");
        for (pdir, lid, pad_seed) in [(&p00, "10100", "A"), (&p01, "20100", "B")] {
            fs::create_dir_all(pdir.join("sem")).unwrap();
            fs::create_dir_all(pdir.join("shards")).unwrap();
            write_laws_manifest(pdir, &[lid]);
            let mut body = String::from("{\"_meta\":true,\"version\":\"v1\"}\n");
            for idx in 1..=90u32 {
                let text = format!(
                    "제{idx}조 {pad_seed} 비표본 구간 검증용 정본 규범 문장 ({})",
                    pad_seed.repeat(120)
                );
                body.push_str(&format!(
                    "{{\"law\":\"{lid}\",\"art\":{},\"unit\":\"text\",\"text\":\"{text}\",\"ok\":true,\"mod\":\"OBL\"}}\n",
                    idx * 1000
                ));
            }
            fs::write(pdir.join("sem").join(format!("{lid}.jsonl")), body).unwrap();
            sync_sem_manifest_from_disk(&pdir.join("sem"));
        }

        let target_sem = p01.join("sem/20100.jsonl");
        let store_dir = root.join("store_untrusted");

        let orig_bytes = fs::read(&target_sem).unwrap();
        let orig_meta = fs::metadata(&target_sem).unwrap();
        let orig_modified = orig_meta.modified().unwrap();
        let orig_portable_stat = portable_file_stat_id(&orig_meta);
        let edited_bytes = String::from_utf8(orig_bytes.clone())
            .unwrap()
            .replacen("\"mod\":\"OBL\"", "\"mod\":\"PRO\"", 1)
            .into_bytes();
        assert_eq!(orig_bytes.len(), edited_bytes.len());
        fs::write(&target_sem, &edited_bytes).unwrap();
        File::options()
            .write(true)
            .open(&target_sem)
            .unwrap()
            .set_modified(orig_modified)
            .unwrap();
        let restored_portable_stat = portable_file_stat_id(&fs::metadata(&target_sem).unwrap());
        assert_eq!(orig_portable_stat, restored_portable_stat);
        fs::write(&target_sem, &orig_bytes).unwrap();
        sync_sem_manifest_from_disk(&p01.join("sem"));

        with_untrusted_stat_for_test(|| {
            assert!(!stat_has_unforgeable_ctime());
            SEM_JSON_PARSES.with(|c| c.set(0));
            let v1 = ingest_build_dir_with_kind(
                &multi_out,
                &store_dir,
                Some("2026-12-20"),
                Some("ordin"),
            )
            .unwrap();
            assert_eq!(v1.version, 1);
            assert_eq!(SEM_JSON_PARSES.with(|c| c.get()), 2);

            SEM_JSON_PARSES.with(|c| c.set(0));
            let v1_warm = ingest_build_dir_with_kind(
                &multi_out,
                &store_dir,
                Some("2026-12-20"),
                Some("ordin"),
            )
            .unwrap();
            assert_eq!(v1_warm.version, 1);
            assert_eq!(SEM_JSON_PARSES.with(|c| c.get()), 0);

            let m0 = fs::metadata(&target_sem).unwrap().modified().unwrap();
            fs::write(&target_sem, &edited_bytes).unwrap();
            File::options()
                .write(true)
                .open(&target_sem)
                .unwrap()
                .set_modified(m0)
                .unwrap();

            SEM_JSON_PARSES.with(|c| c.set(0));
            let v2_delta = ingest_build_dir_with_kind(
                &multi_out,
                &store_dir,
                Some("2026-12-20"),
                Some("ordin"),
            )
            .unwrap();
            assert_eq!(v2_delta.version, 2);
            assert_eq!(SEM_JSON_PARSES.with(|c| c.get()), 1);
            let cold2_dir = root.join("store_cold2");
            let v2_cold = ingest_build_dir_with_kind(
                &multi_out,
                &cold2_dir,
                Some("2026-12-20"),
                Some("ordin"),
            )
            .unwrap();
            assert_manifest_hashes_zero_diff(
                &v2_delta,
                &v2_cold,
                "non-Unix stale-manifest restored-mtime delta vs cold",
            );
            crate::manifest::verify_store(&store_dir).unwrap();

            let surf_v2 = store_dir.join(v2_delta.unit_surfaces_file.as_ref().unwrap());
            let mut surf_bytes = fs::read(&surf_v2).unwrap();
            assert!(surf_bytes.len() > 16 * 1024);
            let surf_mtime = fs::metadata(&surf_v2).unwrap().modified().unwrap();
            surf_bytes[6000] ^= 0x01;
            fs::write(&surf_v2, &surf_bytes).unwrap();
            File::options()
                .write(true)
                .open(&surf_v2)
                .unwrap()
                .set_modified(surf_mtime)
                .unwrap();

            let (_, pm_file, pm_bytes) = load_current_manifest_raw(&store_dir).unwrap();
            assert!(
                seal::check_seal(&store_dir, v2_delta.version, &pm_file, &v2_delta, &pm_bytes)
                    .is_err()
            );
            let v3_healed = ingest_build_dir_with_kind(
                &multi_out,
                &store_dir,
                Some("2026-12-20"),
                Some("ordin"),
            )
            .unwrap();
            assert_eq!(v3_healed.version, 3);
            assert_manifest_hashes_zero_diff(
                &v3_healed,
                &v2_cold,
                "non-Unix mid-file seal corruption self-heal vs cold",
            );
            crate::manifest::verify_store(&store_dir).unwrap();
        });

        #[cfg(unix)]
        assert!(stat_has_unforgeable_ctime());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn inv10_fallback_hashes_symlinked_sem_and_shard_targets() {
        let d = std::env::temp_dir().join(format!("klaw_store_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let real_dir = d.join("real");
        let build_dir = d.join("build");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(build_dir.join("sem")).unwrap();
        fs::create_dir_all(build_dir.join("shards")).unwrap();
        let real_sem = real_dir.join("000100.jsonl");
        let real_shard = real_dir.join("norm-00.jsonl");
        fs::write(&real_sem, "{\"_meta\":true}\n{\"k\":\"AAA\"}\n").unwrap();
        fs::write(&real_shard, "{\"law\":\"000100\",\"k\":\"111\"}\n").unwrap();
        std::os::unix::fs::symlink(&real_sem, build_dir.join("sem/000100.jsonl")).unwrap();
        std::os::unix::fs::symlink(&real_shard, build_dir.join("shards/norm-00.jsonl")).unwrap();

        let fp1 =
            compute_ingest_fingerprint_roots(&[build_dir.clone()], "2026-12-19", None).unwrap();
        fs::write(&real_sem, "{\"_meta\":true}\n{\"k\":\"BBB\"}\n").unwrap();
        let fp2 =
            compute_ingest_fingerprint_roots(&[build_dir.clone()], "2026-12-19", None).unwrap();
        fs::write(&real_shard, "{\"law\":\"000100\",\"k\":\"222\"}\n").unwrap();
        let fp3 = compute_ingest_fingerprint_roots(&[build_dir], "2026-12-19", None).unwrap();
        let _ = fs::remove_dir_all(&d);
        assert_ne!(
            fp1, fp2,
            "same-length edit through symlinked sem/*.jsonl must change fingerprint"
        );
        assert_ne!(
            fp2, fp3,
            "same-length edit through symlinked shards/*.jsonl must change fingerprint"
        );
    }

    #[test]
    fn inv10_hash_file_into_rejects_concurrent_size_mismatch_and_matches_exact_size() {
        let d = std::env::temp_dir().join(format!("klaw_store_hash_len_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let file_path = d.join("sample.jsonl");
        let payload = b"{\"law\":\"000100\",\"k\":\"exact-len\"}\n";
        fs::write(&file_path, payload).unwrap();

        let mut got_outer = Sha256::new();
        hash_file_into(&mut got_outer, "sem/000100.jsonl", &file_path).unwrap();

        let mut exp_outer = Sha256::new();
        exp_outer.update(b"sem/000100.jsonl");
        exp_outer.update(b"\0");
        exp_outer.update((payload.len() as u64).to_le_bytes());
        exp_outer.update(Sha256::digest(payload));
        assert_eq!(got_outer.finalize(), exp_outer.finalize());

        let mut trunc_outer = Sha256::new();
        let err_short = hash_reader_into(
            &mut trunc_outer,
            "sem/000100.jsonl",
            &file_path,
            payload.len() as u64 + 1,
            &mut payload.as_slice(),
        )
        .expect_err("shorter read than metadata length must fail closed");
        assert!(
            err_short.contains("파일 크기가 해싱 중 변경됨"),
            "{err_short}"
        );
        assert_eq!(trunc_outer.finalize(), Sha256::new().finalize());

        let mut grow_outer = Sha256::new();
        let err_long = hash_reader_into(
            &mut grow_outer,
            "sem/000100.jsonl",
            &file_path,
            payload.len() as u64 - 1,
            &mut payload.as_slice(),
        )
        .expect_err("longer read than metadata length must fail closed");
        assert!(
            err_long.contains("파일 크기가 해싱 중 변경됨"),
            "{err_long}"
        );
        assert_eq!(grow_outer.finalize(), Sha256::new().finalize());

        #[cfg(target_os = "linux")]
        if Path::new("/proc/version").is_file() {
            let proc_sym = d.join("proc_version.jsonl");
            std::os::unix::fs::symlink("/proc/version", &proc_sym).unwrap();
            let mut proc_outer = Sha256::new();
            let err_proc = hash_file_into(&mut proc_outer, "sem/proc.jsonl", &proc_sym)
                .expect_err("procfs 0-metadata/non-empty-read mismatch must fail closed");
            assert!(err_proc.contains("metadata 0 != read"), "{err_proc}");
            assert_eq!(proc_outer.finalize(), Sha256::new().finalize());
        }

        let _ = fs::remove_dir_all(&d);
    }
}
