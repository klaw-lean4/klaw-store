//! Elasticsearch nori 사용자 사전 결정적 생성기 (`db/es_userdict.py` Rust 포팅, #147, #366).
//!
//! 입력 무결성 원칙(#740): 카탈로그 읽기 실패·깨진 줄·타입이 어긋난 행, XML
//! 파싱 실패는 빈 결과나 건너뜀으로 접지 않고 전체 실패로 보고한다. 일부만
//! 읽은 사전이 정상 사전처럼 배포되는 것을 막기 위해서다.

use klaw_xml::parse_law_xml;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// 유니코드 정규화를 외부 크레이트 없이 처리한다 (#879).
///
/// - 전각 영숫자·기호(U+FF01..U+FF5E)와 전각 공백(U+3000)을 ASCII 로 접는다.
///   `ＡＩ기본법` 처럼 전각 영숫자가 섞인 법령명이 문자 검사에서 탈락하지 않게 한다.
/// - NFD 로 분해된 한글 자모(초성 U+1100.., 중성 U+1161.., 종성 U+11A7..)를
///   완성형 음절(U+AC00..)로 합친다. 자모 분해된 법령명이 완성형 음절 검사에서
///   조용히 소실되지 않게 한다.
fn normalize_unicode(input: &str) -> String {
    let mapped: Vec<char> = input
        .chars()
        .map(|c| match c {
            '\u{3000}' => ' ',
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            c => c,
        })
        .collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < mapped.len() {
        let c = mapped[i];
        if ('\u{1100}'..='\u{1112}').contains(&c)
            && i + 1 < mapped.len()
            && ('\u{1161}'..='\u{1175}').contains(&mapped[i + 1])
        {
            let l = c as u32 - 0x1100;
            let v = mapped[i + 1] as u32 - 0x1161;
            let mut t = 0u32;
            let mut consumed = 2usize;
            // 현대 한글 종성은 U+11A8..=U+11C2(27자)이며 0x11A7 은 오프셋 기준(TBase, 옛 중성 ᆧ)이다.
            if i + 2 < mapped.len() && ('\u{11A8}'..='\u{11C2}').contains(&mapped[i + 2]) {
                t = mapped[i + 2] as u32 - 0x11A7;
                consumed = 3;
            }
            if let Some(syllable) = char::from_u32(0xAC00 + (l * 21 + v) * 28 + t) {
                out.push(syllable);
                i += consumed;
                continue;
            }
        }
        // 부분 분해된 LV 완성형 음절(종성 없음) + 종성 자모(U+11A8..=U+11C2)도 LVT 로 합친다.
        if ('\u{AC00}'..='\u{D7A3}').contains(&c)
            && (c as u32 - 0xAC00) % 28 == 0
            && i + 1 < mapped.len()
            && ('\u{11A8}'..='\u{11C2}').contains(&mapped[i + 1])
        {
            let t = mapped[i + 1] as u32 - 0x11A7;
            if let Some(syllable) = char::from_u32(c as u32 + t) {
                out.push(syllable);
                i += 2;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

pub fn normalize_dict_term(term: &str) -> Option<String> {
    let normalized = normalize_unicode(term);
    let cleaned: String = normalized
        .trim()
        .chars()
        .filter(|c| {
            !c.is_whitespace() && !matches!(c, '·' | 'ㆍ' | '‧' | '・' | '\u{FEFF}')
        })
        .collect();
    let len = cleaned.chars().count();
    if !(2..=30).contains(&len) {
        return None;
    }
    let has_hangul = cleaned.chars().any(|c| ('가'..='힣').contains(&c));
    if !has_hangul {
        return None;
    }
    let valid = cleaned.chars().all(|c| {
        ('가'..='힣').contains(&c)
            || c.is_ascii_alphanumeric()
            || matches!(c, '(' | ')' | '[' | ']')
    });
    if valid {
        Some(cleaned)
    } else {
        None
    }
}

/// 따옴표 쌍별로 대안을 나눈 정의·약칭 패턴. 여는 따옴표와 닫는 따옴표의
/// 종류가 다르면(예: `"용어'`, `“용어"`) 어느 대안에도 맞지 않아 거부된다.
/// 작은따옴표(`'용어'`, `‘용어’`)도 정의·약칭 표기로 인식한다.
///
/// 길이·문자 검사는 여기서 하드코딩하지 않고 `normalize_dict_term` 에 맡긴다.
/// 패턴은 탭·NBSP·공백을 포함한 원문을 그대로 받아 두어, 공백을 제거하면 30자
/// 이하가 되는 정의나 괄호가 든 정의가 정규화 단계에 닿기 전에 빠지지 않게 한다 (#879).
fn quoted_term_pattern() -> String {
    const RAW: &str = "{1,120}";
    // 굽은 따옴표는 캡처 안에 여는 부호를 허용하지 않는다. 닫히지 않은 선행
    // 인용이 뒤 정의어를 삼켜 하나의 용어로 만드는 것을 막기 위함이다.
    format!(
        r#"(?:["]([^"\r\n]{RAW})["]|“([^“”\r\n]{RAW})”|[']([^'\r\n]{RAW})[']|‘([^‘’\r\n]{RAW})’)"#
    )
}

/// 곧은 따옴표(`"`·`'`)는 여는 부호와 닫는 부호가 같아, 앞 인용의 닫는
/// 부호부터 다음 인용의 여는 부호까지가 정의 패턴에 맞는 역전 매칭이 생길
/// 수 있다(예: `"제1항"에 따른 "이란"이란`에서 `에 따른 `이 용어로 잡힘).
/// 같은 줄에서 이 부호 앞에 같은 부호가 홀수 개 있으면 이 부호는 닫는
/// 부호이므로 여는 부호로 보지 않는다.
fn straight_quote_is_opening(text: &str, quote_pos: usize, quote: char) -> bool {
    let line_start = text[..quote_pos].rfind('\n').map_or(0, |i| i + 1);
    text[line_start..quote_pos]
        .chars()
        .filter(|&c| c == quote)
        .count()
        % 2
        == 0
}

pub fn extract_terms_from_text(text: &str) -> BTreeSet<String> {
    static DEF_RX: OnceLock<Regex> = OnceLock::new();
    static ABBR_RX: OnceLock<Regex> = OnceLock::new();
    let normalized = normalize_unicode(text);
    let def_rx = DEF_RX.get_or_init(|| {
        Regex::new(&format!(r"{}(?:이?란|이?라\s*함은)", quoted_term_pattern())).unwrap()
    });
    let abbr_rx = ABBR_RX.get_or_init(|| {
        Regex::new(&format!(
            r"이하\s*(?:(?:이\s*(?:법|영|규칙|조례|장|절|관|조|항|호|목)|제\d+조(?:의\d+)?(?:\s*제\d+항)?)\s*에서\s*)?{}(?:이?라\s*한다)",
            quoted_term_pattern()
        ))
        .unwrap()
    });
    let mut terms = BTreeSet::new();
    for (is_abbr, rx) in [(false, def_rx), (true, abbr_rx)] {
        // 역전 매칭을 버릴 때 그 안에 소비된 실제 정의어를 다시 찾을 수 있게
        // 수동으로 스캔 위치를 옮긴다. captures_iter 로 버리기만 하면 실제
        // 정의어가 함께 소실된다.
        let mut pos = 0usize;
        while pos < normalized.len() {
            let Some(c) = rx.captures_at(&normalized, pos) else {
                break;
            };
            let whole = c.get(0).unwrap();
            // 따옴표 대안 넷 중 실제로 맞은 캡처 하나만 값이 있다.
            let Some((group, m)) = (1..=4).find_map(|i| c.get(i).map(|m| (i, m))) else {
                pos = whole.end().max(pos + 1);
                continue;
            };
            // 곧은 따옴표 대안(1·3)은 여는 부호 자리인지 짝·홀수로 확인한다.
            // 약칭은 `이하` 앵커가 있어 역전 매칭이 사실상 불가능하므로 제외하고,
            // 역전 부호는 앞 인용의 닫는 부호라 바로 앞 글자가 용어 문자라는
            // 점으로 인치 부호 뒤 정상 여는 부호와 가른다. 캡처 앞뒤 공백만으로는
            // 역전으로 보지 않는다(공백 든 정상 정의를 정규화 단계로 보낸다).
            let straight_quote = match group {
                1 => Some('"'),
                3 => Some('\''),
                _ => None,
            };
            // 캡처는 여는 ASCII 따옴표 바로 뒤에서 시작하므로, 따옴표 위치는
            // 앞 글자가 한글이어도 항상 문자 경계다. 캡처 시작 위치를 그대로
            // 넘기면 여는 부호까지 세어 짝·홀수 판정이 뒤집히고, 앞 글자도
            // 따옴표 자체가 되어 역전 검사가 무력해진다.
            let reversed = !is_abbr
                && straight_quote.is_some_and(|quote| {
                    let Some(quote_pos) = m.start().checked_sub(quote.len_utf8()) else {
                        return false;
                    };
                    debug_assert!(normalized[quote_pos..].starts_with(quote));
                    !straight_quote_is_opening(&normalized, quote_pos, quote)
                        && normalized[..quote_pos]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_alphanumeric() || c == ')')
                });
            if reversed {
                // 닫는 부호 다음 글자부터 다시 찾아 실제 여는 부호를 잡는다.
                pos = m.start().max(pos + 1);
                continue;
            }
            if let Some(t) = normalize_dict_term(m.as_str()) {
                terms.insert(t);
            }
            pos = whole.end().max(pos + 1);
        }
    }
    terms
}

/// `--levels` 대조 기준을 하나로 통일한다. 카탈로그 `kind` 칸과 XML에서
/// 파싱한 종류(법종구분 등)는 같은 값 공간(법률·대통령령·조례 등)이므로,
/// 양쪽 모두 공백을 모두 제거한 뒤 비교한다. 허용 목록 쪽 표기도 같은
/// 정규화를 거쳐 호출자가 정규화했는지에 기대지 않는다.
fn normalize_level(value: &str) -> String {
    value.chars().filter(|c| !c.is_whitespace()).collect()
}

fn level_allowed(allowed_levels: Option<&HashSet<String>>, kind: &str) -> bool {
    match allowed_levels {
        None => true,
        Some(allowed) => {
            let target = normalize_level(kind);
            !target.is_empty()
                && (allowed.contains(&target)
                    || allowed.iter().any(|a| normalize_level(a) == target))
        }
    }
}

/// 카탈로그에서 법령명 용어를 뽑는다. 읽기 실패, 깨진 JSON 줄, 객체가
/// 아닌 행, `kind`·`name` 칸이 없거나 문자열이 아닌 행은 건너뛰지 않고
/// 집계해 전체 오류로 돌려준다. 데이터 행이 하나도 없는 카탈로그도
/// 구조 오류로 본다.
pub fn extract_terms_from_catalog(
    catalog_path: &Path,
    allowed_levels: Option<&HashSet<String>>,
) -> Result<BTreeSet<String>, String> {
    let txt = fs::read_to_string(catalog_path)
        .map_err(|e| format!("카탈로그를 읽지 못함: {}: {e}", catalog_path.display()))?;
    let mut terms = BTreeSet::new();
    let mut rows = 0usize;
    let mut bad = 0usize;
    let mut examples: Vec<String> = Vec::new();
    let mut note_bad = |line_no: usize, why: String| {
        bad += 1;
        if examples.len() < 5 {
            examples.push(format!("{line_no}번째 줄: {why}"));
        }
    };
    for (idx, ln) in txt.lines().enumerate() {
        if ln.trim().is_empty() {
            continue;
        }
        rows += 1;
        let line_no = idx + 1;
        let row: Value = match serde_json::from_str(ln) {
            Ok(row) => row,
            Err(e) => {
                note_bad(line_no, format!("JSON 파싱 실패: {e}"));
                continue;
            }
        };
        let Some(obj) = row.as_object() else {
            note_bad(line_no, "행이 JSON 객체가 아님".to_string());
            continue;
        };
        let kind = match obj.get("kind") {
            Some(Value::String(s)) => s.as_str(),
            Some(_) => {
                note_bad(line_no, "`kind` 칸이 문자열이 아님".to_string());
                continue;
            }
            None => {
                note_bad(line_no, "`kind` 칸이 없음".to_string());
                continue;
            }
        };
        let name = match obj.get("name") {
            Some(Value::String(s)) => s.as_str(),
            Some(_) => {
                note_bad(line_no, "`name` 칸이 문자열이 아님".to_string());
                continue;
            }
            None => {
                note_bad(line_no, "`name` 칸이 없음".to_string());
                continue;
            }
        };
        if !level_allowed(allowed_levels, kind) {
            continue;
        }
        if let Some(t) = normalize_dict_term(name) {
            terms.insert(t);
        }
    }
    if bad > 0 {
        return Err(format!(
            "카탈로그 손상: {}: 데이터 {rows}행 중 {bad}행이 깨짐({})",
            catalog_path.display(),
            examples.join("; ")
        ));
    }
    if rows == 0 {
        return Err(format!(
            "카탈로그에 데이터 행이 없음: {}",
            catalog_path.display()
        ));
    }
    Ok(terms)
}

/// XML 추출 집계. `files_attempted`는 읽으려 한 파일 수, `files_failed`는
/// 그중 파싱에 실패한 수다.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct XmlExtractStats {
    pub files_attempted: usize,
    pub files_failed: usize,
}

fn is_xml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
}

/// 디렉터리 아래 XML 파일을 재귀적으로 모은다. 대문자 `.XML`과 하위
/// 디렉터리 XML도 포함하되, 목록 페이지 XML이 모이는 `list` 디렉터리는
/// 위치·대소문자와 관계없이 본문에서 제외한다 (#879).
/// 디렉터리를 읽지 못하거나 링크가 끊긴 항목이 있으면 오류로 돌려준다.
fn collect_xml_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        // 링크 순환으로 무한히 돌거나 DAG 중복 경로를 이중 계수하는 것을 막는다.
        let canonical = fs::canonicalize(&current)
            .map_err(|e| format!("XML 디렉터리를 확인하지 못함: {}: {e}", current.display()))?;
        if !visited.insert(canonical) {
            continue;
        }
        let rd = fs::read_dir(&current)
            .map_err(|e| format!("XML 디렉터리를 읽지 못함: {}: {e}", current.display()))?;
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| {
                format!("XML 디렉터리 항목을 읽지 못함: {}: {e}", current.display())
            })?;
            entries.push(entry.path());
        }
        entries.sort();
        for path in entries {
            // 링크는 따라가되, 끊긴 링크는 침묵 제외하지 않고 오류로 본다.
            let meta = fs::metadata(&path)
                .map_err(|e| format!("XML 입력 항목을 확인하지 못함: {}: {e}", path.display()))?;
            if meta.is_dir() {
                // 목록 페이지 XML 이 모이는 list 디렉터리는 body 아래든 kind 루트든,
                // 대소문자와관계없이 본문에서 제외한다 (#879).
                let is_list = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("list"));
                if !is_list {
                    stack.push(path);
                }
            } else if meta.is_file() && is_xml_path(&path) {
                files.push(path);
            } else if is_xml_path(&path) {
                return Err(format!("XML 입력이 일반 파일이 아님: {}", path.display()));
            }
        }
    }
    files.sort();
    Ok(files)
}

fn extract_terms_from_xml_files(
    mut files: Vec<PathBuf>,
    allowed_levels: Option<&HashSet<String>>,
    limit: usize,
) -> Result<(BTreeSet<String>, XmlExtractStats), String> {
    files.sort();
    if limit > 0 {
        files.truncate(limit);
    }
    let mut terms = BTreeSet::new();
    let mut stats = XmlExtractStats {
        files_attempted: files.len(),
        files_failed: 0,
    };
    let mut examples: Vec<String> = Vec::new();
    for p in &files {
        let parsed = match parse_law_xml(&p.to_string_lossy(), false, None, false) {
            Ok(parsed) => parsed,
            Err(e) => {
                stats.files_failed += 1;
                if examples.len() < 5 {
                    examples.push(format!("{}: {e}", p.display()));
                }
                continue;
            }
        };
        // `--levels` 로 제외한 비대상 법종 문서는 본칙 조문이 없어도 전체
        // 사전 생성을 중단시키지 않는다. 종류가 비어 제외 여부를 알 수 없는
        // 문서는 아래 무결성 검사로 넘긴다.
        if allowed_levels.is_some() && parsed.kind.trim().is_empty() {
            stats.files_failed += 1;
            if examples.len() < 5 {
                examples.push(format!(
                    "{}: 법종구분이 비어 --levels 판정 불가",
                    p.display()
                ));
            }
            continue;
        }
        if !level_allowed(allowed_levels, &parsed.kind) {
            continue;
        }
        // 일부만 읽힌 XML(이름만 있거나 조문만 있음)은 성공으로 세지 않는다 (#879).
        // 다만 부칙만 있는 문서는 적재 자체가 정상이므로 법령명과 부칙 정의만
        // 뽑고 실패로 세지 않는다.
        let addendum_only = parsed.articles.is_empty() && !parsed.addendum.trim().is_empty();
        if parsed.name.trim().is_empty() || (parsed.articles.is_empty() && !addendum_only) {
            stats.files_failed += 1;
            if examples.len() < 5 {
                let why = if parsed.name.trim().is_empty() && parsed.articles.is_empty() {
                    "법령명과 조문이 모두 비어 있음"
                } else if parsed.name.trim().is_empty() {
                    "법령명이 비어 있음"
                } else {
                    "조문이 비어 있음"
                };
                examples.push(format!("{}: {why}", p.display()));
            }
            continue;
        }
        if let Some(t) = normalize_dict_term(&parsed.name) {
            terms.insert(t);
        }
        for art in &parsed.articles {
            let mut chunks = vec![art.text.as_str()];
            for para in &art.paras {
                chunks.push(para.text.as_str());
                for it in &para.items {
                    chunks.push(it.text.as_str());
                    for sub in &it.subs {
                        chunks.push(sub.text.as_str());
                    }
                }
            }
            terms.extend(extract_terms_from_text(&chunks.join("\n")));
        }
        if !parsed.addendum.trim().is_empty() {
            terms.extend(extract_terms_from_text(&parsed.addendum));
        }
    }
    if stats.files_failed > 0 {
        return Err(format!(
            "XML 파싱 실패: 파일 {}개를 읽어 {}개 실패({})",
            stats.files_attempted,
            stats.files_failed,
            examples.join("; ")
        ));
    }
    Ok((terms, stats))
}

/// 디렉터리 아래 XML(하위 디렉터리·대문자 확장자 포함)에서 용어를 뽑는다.
/// 파일 단위 파싱 실패가 하나라도 있으면 읽은 수·실패 수를 담아 전체
/// 오류로 돌려준다.
#[allow(dead_code)]
pub fn extract_terms_from_xml_dir(
    xml_dir: &Path,
    allowed_levels: Option<&HashSet<String>>,
    limit: usize,
) -> Result<(BTreeSet<String>, XmlExtractStats), String> {
    let files = collect_xml_files(xml_dir)?;
    extract_terms_from_xml_files(files, allowed_levels, limit)
}

/// 출력 경로가 심볼릭 링크이면 링크를 따라 실제 대상 경로를 돌려준다.
/// 링크 자체를 일반 파일로 바꾸면 링크 대상은 낡은 내용으로 남으므로,
/// 대상을 직접 원자적으로 갈아쓴다 (#879).
fn resolve_output_symlink(path: &Path) -> std::io::Result<PathBuf> {
    let mut cur = path.to_path_buf();
    for _ in 0..40 {
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link = fs::read_link(&cur)?;
                cur = if link.is_absolute() {
                    link
                } else {
                    cur.parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                        .join(link)
                };
            }
            Ok(_) => return Ok(cur),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(cur),
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("심볼릭 링크가 너무 깊음: {}", path.display()),
    ))
}

/// 원자 쓰기. 임시 파일은 예측할 수 없는 유일 이름으로 `create_new`
/// (O_EXCL 상당)해 미리 심어 둔 링크를 따라가지 않고, 실패하면 임시
/// 파일을 정리한다. 기존 출력 파일이 있으면 그 권한을 새 파일에 옮긴다.
fn write_file_atomic(out: &Path, body: &str) -> std::io::Result<()> {
    let resolved = resolve_output_symlink(out)?;
    let out = resolved.as_path();
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let existing_perms = match fs::metadata(out) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("출력 경로가 디렉터리임: {}", out.display()),
                ));
            }
            Some(meta.permissions())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let file_name = out
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("userdict.txt"));
    let mut tmp: Option<PathBuf> = None;
    let mut tmp_file: Option<fs::File> = None;
    for _ in 0..128 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut name = OsString::from(".");
        name.push(file_name);
        name.push(format!(".tmp.{}-{nanos}-{seq}", std::process::id()));
        let candidate = out.with_file_name(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (Some(tmp), Some(mut file)) = (tmp, tmp_file) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "임시 파일 이름을 만들지 못함",
        ));
    };
    let result = (|| -> std::io::Result<()> {
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if let Some(perms) = existing_perms {
            fs::set_permissions(&tmp, perms)?;
        }
        fs::rename(&tmp, out)
    })();
    if result.is_err() {
        // 정리 실패는 원래 오류를 가리지 않는다.
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// 옵션 값을 꺼낸다. 값이 없거나 다음 토큰이 다른 옵션이면, 그 옵션을 값으로
/// 흡수하지 않고 오류를 낸다 (#740).
fn option_value(args: &[String], i: usize, opt: &str) -> Result<String, String> {
    match args.get(i + 1) {
        None => Err(format!("{opt} 값이 필요합니다")),
        Some(v) if v.starts_with("--") => {
            Err(format!("{opt} 값이 다음 옵션을 흡수할 수 없습니다: {v}"))
        }
        Some(v) => Ok(v.clone()),
    }
}

/// 같은 옵션을 두 번 주면 뒤의 값이 앞의 값을 조용히 덮지 않도록 거부한다 (#740).
fn claim_option(seen: &mut Vec<&'static str>, opt: &'static str) -> Result<(), String> {
    if seen.contains(&opt) {
        return Err(format!("{opt} 옵션이 중복됐습니다"));
    }
    seen.push(opt);
    Ok(())
}

pub fn run(args: &[String]) -> i32 {
    let mut raw: Option<PathBuf> = None;
    let mut kinds = "law".to_string();
    let mut levels = String::new();
    let mut no_xml = false;
    let mut limit = 0usize;
    let mut out: Option<PathBuf> = None;
    let mut seen: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                eprintln!("usage: klaw-db es-userdict --raw DIR --out FILE [--kinds law] [--levels ...] [--no-xml] [--limit N]");
                return 0;
            }
            "--no-xml" => {
                if let Err(e) = claim_option(&mut seen, "--no-xml") {
                    eprintln!("es-userdict: {e}");
                    return 2;
                }
                no_xml = true;
                i += 1;
            }
            other => {
                let opt: &'static str = match other {
                    "--raw" => "--raw",
                    "--kinds" => "--kinds",
                    "--levels" => "--levels",
                    "--limit" => "--limit",
                    "--out" => "--out",
                    _ => {
                        eprintln!("es-userdict: 알 수 없는 인자: {other}");
                        return 2;
                    }
                };
                if let Err(e) = claim_option(&mut seen, opt) {
                    eprintln!("es-userdict: {e}");
                    return 2;
                }
                let value = match option_value(args, i, opt) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("es-userdict: {e}");
                        return 2;
                    }
                };
                match opt {
                    "--raw" => raw = Some(PathBuf::from(value)),
                    "--kinds" => kinds = value,
                    "--levels" => levels = value,
                    "--limit" => match super::parse_positive_usize("--limit", &value) {
                        Ok(v) => limit = v,
                        Err(e) => {
                            eprintln!("es-userdict: {e}");
                            return 2;
                        }
                    },
                    _ => out = Some(PathBuf::from(value)),
                }
                i += 2;
            }
        }
    }
    let (Some(raw), Some(out)) = (raw, out) else {
        eprintln!("--raw 및 --out 필요");
        return 2;
    };
    let mut seen_kinds = HashSet::new();
    let kind_list: Vec<String> = kinds
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|s| seen_kinds.insert(s.to_string()))
        .map(str::to_string)
        .collect();
    if kind_list.is_empty() {
        eprintln!("es-userdict: --kinds 가 비어 있음");
        return 2;
    }
    if !raw.is_dir() {
        eprintln!(
            "es-userdict: --raw 경로가 디렉터리가 아님: {}",
            raw.display()
        );
        return 1;
    }
    let allowed: Option<HashSet<String>> = {
        let s: HashSet<String> = levels
            .split(',')
            .map(normalize_level)
            .filter(|x| !x.is_empty())
            .collect();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let mut terms = BTreeSet::new();
    let mut xml_stats = XmlExtractStats::default();
    for k in &kind_list {
        // kind는 raw 아래 디렉터리 이름 하나여야 한다. 경로 구분자나
        // 상위 이동이 섞이면 raw 밖을 읽게 되므로 거부한다.
        if k.contains('/') || k.contains('\\') || k == "." || k == ".." {
            eprintln!("es-userdict: --kinds 항목이 디렉터리 이름이 아님: {k}");
            return 2;
        }
        let kind_dir = raw.join(k);
        // 요청한 kind 디렉터리가 없으면 원본 루트로 폴백하지 않고 오류다.
        // 루트를 읽으면 다른 kind의 입력이 섞여 들어간다.
        if !kind_dir.is_dir() {
            eprintln!(
                "es-userdict: 요청한 kind 디렉터리가 없음: {}",
                kind_dir.display()
            );
            return 1;
        }
        let catalog = kind_dir.join("catalog.jsonl");
        let catalog_exists = fs::symlink_metadata(&catalog).is_ok();
        if catalog_exists && !catalog.is_file() {
            eprintln!(
                "es-userdict: catalog.jsonl이 파일이 아님: {}",
                catalog.display()
            );
            return 1;
        }
        let body = kind_dir.join("body");
        let body_exists = fs::symlink_metadata(&body).is_ok();
        if body_exists && !body.is_dir() {
            eprintln!("es-userdict: body가 디렉터리가 아님: {}", body.display());
            return 1;
        }
        // 본문 디렉터리가 있으면 그 아래를, 없으면 kind 디렉터리 아래를
        // 재귀적으로 읽되 목록 페이지가 모이는 list는 제외한다.
        let xml_dir = if body.is_dir() {
            body
        } else {
            kind_dir.clone()
        };
        let xml_files = if no_xml {
            Vec::new()
        } else {
            match collect_xml_files(&xml_dir) {
                Ok(files) => files,
                Err(e) => {
                    eprintln!("es-userdict: {e}");
                    return 1;
                }
            }
        };
        if !catalog_exists && xml_files.is_empty() {
            eprintln!(
                "es-userdict: {k} 입력(catalog.jsonl 또는 XML)을 찾지 못함: {}",
                kind_dir.display()
            );
            return 1;
        }
        if catalog_exists {
            match extract_terms_from_catalog(&catalog, allowed.as_ref()) {
                Ok(found) => terms.extend(found),
                Err(e) => {
                    eprintln!("es-userdict: {e}");
                    return 1;
                }
            }
        }
        if !xml_files.is_empty() {
            match extract_terms_from_xml_files(xml_files, allowed.as_ref(), limit) {
                Ok((found, stats)) => {
                    terms.extend(found);
                    xml_stats.files_attempted += stats.files_attempted;
                    xml_stats.files_failed += stats.files_failed;
                }
                Err(e) => {
                    eprintln!("es-userdict: {e}");
                    return 1;
                }
            }
        }
    }
    if terms.is_empty() {
        eprintln!("es-userdict: 추출된 용어가 0건이므로 기존 출력 파일을 변경하지 않습니다");
        return 2;
    }
    let body = terms.iter().map(|t| format!("{t}\n")).collect::<String>();
    if let Err(e) = write_file_atomic(&out, &body) {
        eprintln!("es-userdict 쓰기 실패: {e}");
        return 1;
    }
    println!(
        "사용자 사전 생성 완료: {} ({}건, XML {}개 읽음, 실패 {}개)",
        out.display(),
        terms.len(),
        xml_stats.files_attempted,
        xml_stats.files_failed
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("klaw_es_userdict_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn law_xml(name: &str, kind: &str, article: &str) -> String {
        format!(
            r#"<법령><기본정보><법령ID>001</법령ID><법령명_한글>{name}</법령명_한글><법종구분>{kind}</법종구분><시행일자>20250101</시행일자></기본정보><조문><조문단위><조문번호>1</조문번호><조문여부>조문</조문여부><조문내용><![CDATA[{article}]]></조문내용></조문단위></조문></법령>"#
        )
    }

    #[test]
    fn extracts_defined_and_abbreviated_terms() {
        let txt = r#"1. "개인·정보처리자"란 업무를 목적으로... (이하 "처리자"라 한다)"#;
        let terms = extract_terms_from_text(txt);
        assert!(terms.contains("개인정보처리자"));
        assert!(terms.contains("처리자"));
    }

    #[test]
    fn extracts_scoped_abbreviated_terms() {
        let txt = r#"국가기관(이하 이 법에서 "공공기관"이라 한다), 제1항에 따른 자(이하 이 조에서 "사업자"라 한다), 신청한 자(이하 제3조에서 "청구인"이라 한다)"#;
        let terms = extract_terms_from_text(txt);
        assert!(terms.contains("공공기관"));
        assert!(terms.contains("사업자"));
        assert!(terms.contains("청구인"));
    }

    #[test]
    fn extracts_single_quoted_terms_and_rejects_mismatched_quotes() {
        let txt = "'개인정보처리자'란 업무를 목적으로 하는 자를 말한다. ‘공공기관’이라 함은 국가기관을 말한다. 신청한 자(이하 '청구인'이라 한다).";
        let terms = extract_terms_from_text(txt);
        assert!(
            terms.contains("개인정보처리자"),
            "작은따옴표 정의를 인식해야 함: {terms:?}"
        );
        assert!(
            terms.contains("공공기관"),
            "굽은 작은따옴표 정의를 인식해야 함: {terms:?}"
        );
        assert!(
            terms.contains("청구인"),
            "작은따옴표 약칭을 인식해야 함: {terms:?}"
        );

        // 여는/닫는 따옴표 종류가 어긋나면 정의·약칭으로 보지 않는다.
        let mismatched = "\"사업자'란 영업을 하는 자를 말한다. “수탁자\"라 함은 위탁받은 자를 말한다. (이하 ‘대리인'이라 한다)";
        let terms = extract_terms_from_text(mismatched);
        assert!(
            !terms.contains("사업자"),
            "따옴표 불일치는 거부해야 함: {terms:?}"
        );
        assert!(
            !terms.contains("수탁자"),
            "따옴표 불일치는 거부해야 함: {terms:?}"
        );
        assert!(
            !terms.contains("대리인"),
            "따옴표 불일치는 거부해야 함: {terms:?}"
        );
    }

    #[test]
    fn reversed_quote_match_does_not_swallow_defined_term_884() {
        // 앞 인용의 닫는 부호부터 다음 여는 부호까지가 용어로 잡히면 안 되고,
        // 그 안에 소비됐던 실제 정의어는 다시 찾아야 한다.
        let terms = extract_terms_from_text(
            "\"제1항\"에 따른(제2항 포함) \"이란\"이란 이란을 말한다. \"대한민국\"과 교역국인 \"이란\"에 대하여도 같다.",
        );
        assert!(terms.contains("이란"), "{terms:?}");
        assert!(
            !terms.iter().any(|t| t.contains("따른") || t.contains("교역국인")),
            "역전 매칭 용어가 남음: {terms:?}"
        );

        let terms = extract_terms_from_text("'제1항'에 따른 '이란'이란 이란을 말한다.");
        assert!(terms.contains("이란"), "{terms:?}");
        assert_eq!(terms.len(), 1, "{terms:?}");

        // 공백 든 정상 정의와 인치 부호 뒤 정의, 닫히지 않은 인용 뒤 약칭은 살린다.
        let terms = extract_terms_from_text("\" 사업자 \"란 영업을 하는 자를 말한다.");
        assert!(terms.contains("사업자"), "{terms:?}");
        let terms = extract_terms_from_text("5\" 화면에서 \"사업자\"란 영업을 하는 자를 말한다.");
        assert!(terms.contains("사업자"), "{terms:?}");
        let terms = extract_terms_from_text("\"닫히지 않은 인용 뒤의 자(이하 \"처리자\"라 한다)");
        assert!(terms.contains("처리자"), "{terms:?}");

        // 닫히지 않은 굽은 인용이 뒤 정의어를 삼키지 않는다.
        let terms = extract_terms_from_text("“인용이 닫히지 않은 채 “사업자”란 영업을 하는 자를 말한다.");
        assert!(terms.contains("사업자"), "{terms:?}");
        assert_eq!(terms.len(), 1, "{terms:?}");
    }

    #[test]
    fn addendum_only_and_level_excluded_xml_do_not_abort_884() {
        let tmp = test_dir("addendum_only");
        // 본칙 없이 부칙만 있는 문서: 법령명과 부칙 정의를 뽑고 실패로 세지 않는다.
        fs::write(
            tmp.join("addendum.xml"),
            "<법령><기본정보><법령ID>001</법령ID><법령명_한글>부칙시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자></기본정보><부칙><부칙단위><부칙공포일자>20250101</부칙공포일자><부칙내용>\"경과조치\"란 종전 규정을 말한다.</부칙내용></부칙단위></부칙></법령>",
        )
        .unwrap();
        // `--levels` 제외 대상인데 조문이 없는 문서도 전체를 중단시키지 않는다.
        fs::write(
            tmp.join("excluded.xml"),
            "<법령><기본정보><법령ID>002</법령ID><법령명_한글>제외시험령</법령명_한글><법종구분>대통령령</법종구분><시행일자>20250101</시행일자></기본정보></법령>",
        )
        .unwrap();
        let allowed: HashSet<String> = ["법률".to_string()].into_iter().collect();
        let (terms, stats) = extract_terms_from_xml_dir(&tmp, Some(&allowed), 0).unwrap();
        assert_eq!(stats.files_failed, 0);
        assert!(terms.contains("부칙시험법"), "{terms:?}");
        assert!(terms.contains("경과조치"), "{terms:?}");
        assert!(!terms.contains("제외시험령"), "{terms:?}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn catalog_read_failure_and_broken_rows_are_errors() {
        let tmp = test_dir("catalog");
        let missing = tmp.join("no_such_catalog.jsonl");
        assert!(
            extract_terms_from_catalog(&missing, None).is_err(),
            "카탈로그 읽기 실패를 빈 집합으로 접으면 안 됨"
        );

        let catalog = tmp.join("catalog.jsonl");
        // 깨진 줄 하나와 타입이 어긋난 행 둘을 집계해 실패해야 한다.
        fs::write(
            &catalog,
            "{\"kind\":\"법률\",\"name\":\"개인정보보호법\"}\n깨진 줄\n{\"kind\":3,\"name\":\"형법\"}\n{\"kind\":\"법률\"}\n",
        )
        .unwrap();
        let err = extract_terms_from_catalog(&catalog, None).unwrap_err();
        assert!(
            err.contains("3행이 깨짐"),
            "깨진 행 수를 집계해야 함: {err}"
        );

        // 행이 객체가 아니거나 데이터 행이 없어도 실패다.
        fs::write(&catalog, "[1,2]\n").unwrap();
        assert!(extract_terms_from_catalog(&catalog, None).is_err());
        fs::write(&catalog, "\n\n").unwrap();
        assert!(extract_terms_from_catalog(&catalog, None).is_err());

        // 정상 카탈로그는 그대로 읽힌다.
        fs::write(
            &catalog,
            "{\"kind\":\"법률\",\"name\":\"개인정보보호법\"}\n{\"kind\":\"대통령령\",\"name\":\"개인정보보호법시행령\"}\n",
        )
        .unwrap();
        let terms = extract_terms_from_catalog(&catalog, None).unwrap();
        assert!(terms.contains("개인정보보호법"));
        assert!(terms.contains("개인정보보호법시행령"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn levels_filter_uses_one_normalized_criterion_for_catalog_and_xml() {
        let tmp = test_dir("levels");
        let catalog = tmp.join("catalog.jsonl");
        fs::write(
            &catalog,
            "{\"kind\":\" 대통령 령 \",\"name\":\"개인정보보호법시행령\"}\n{\"kind\":\"법률\",\"name\":\"개인정보보호법\"}\n",
        )
        .unwrap();
        let allowed: HashSet<String> = ["대통령령".to_string()].into_iter().collect();
        let terms = extract_terms_from_catalog(&catalog, Some(&allowed)).unwrap();
        assert!(
            terms.contains("개인정보보호법시행령"),
            "공백 표기 차이는 같은 등급이어야 함: {terms:?}"
        );
        assert!(!terms.contains("개인정보보호법"));

        // XML 쪽 종류도 같은 정규화로 대조한다.
        let body = tmp.join("body");
        fs::create_dir_all(&body).unwrap();
        fs::write(
            body.join("1.xml"),
            law_xml(
                "개인정보보호법시행령",
                "대통령 령",
                "제1조(목적) 이 영은 목적을 정한다.",
            ),
        )
        .unwrap();
        fs::write(
            body.join("2.xml"),
            law_xml(
                "개인정보보호법",
                "법률",
                "제1조(목적) 이 법은 목적을 정한다.",
            ),
        )
        .unwrap();
        let (terms, stats) = extract_terms_from_xml_dir(&body, Some(&allowed), 0).unwrap();
        assert_eq!(stats.files_attempted, 2);
        assert_eq!(stats.files_failed, 0);
        assert!(terms.contains("개인정보보호법시행령"), "{terms:?}");
        assert!(!terms.contains("개인정보보호법"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn xml_dir_includes_uppercase_and_nested_and_reports_parse_failures() {
        let tmp = test_dir("xml_dir");
        let nested = tmp.join("sub").join("deep");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            tmp.join("UPPER.XML"),
            law_xml("상위법", "법률", "제1조(목적) 이 법은 목적을 정한다."),
        )
        .unwrap();
        fs::write(
            nested.join("nested.xml"),
            law_xml(
                "하위법",
                "법률",
                "제2조(정의) \"정보주체\"란 처리되는 정보를 말한다.",
            ),
        )
        .unwrap();
        let (terms, stats) = extract_terms_from_xml_dir(&tmp, None, 0).unwrap();
        assert_eq!(
            stats.files_attempted, 2,
            "대문자 확장자와 하위 디렉터리를 포함해야 함"
        );
        assert!(terms.contains("상위법"), "{terms:?}");
        assert!(terms.contains("하위법"), "{terms:?}");
        assert!(terms.contains("정보주체"), "{terms:?}");

        // 깨진 XML이 섞이면 건너뛰지 않고 읽은 수·실패 수와 함께 실패한다.
        fs::write(nested.join("broken.xml"), "<법령><기본정보>").unwrap();
        let err = extract_terms_from_xml_dir(&tmp, None, 0).unwrap_err();
        assert!(
            err.contains("파일 3개를 읽어 1개 실패"),
            "읽은 수·실패 수를 보고해야 함: {err}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn run_rejects_missing_kind_dir_without_root_fallback() {
        let tmp = test_dir("missing_kind");
        // 원본 루트에 XML이 있어도 요청한 kind 디렉터리가 없으면 읽지 않는다.
        fs::write(
            tmp.join("root.xml"),
            law_xml("루트법", "법률", "제1조(목적) 이 법은 목적을 정한다."),
        )
        .unwrap();
        let out = tmp.join("dict.txt");
        let rc = run(&[
            "--raw".into(),
            tmp.to_string_lossy().into_owned(),
            "--kinds".into(),
            "law".into(),
            "--out".into(),
            out.to_string_lossy().into_owned(),
        ]);
        assert_ne!(rc, 0, "kind 디렉터리가 없으면 오류여야 함");
        assert!(!out.exists(), "루트로 폴백해 사전을 쓰면 안 됨");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn run_fails_on_broken_catalog_or_xml_without_touching_out() {
        let tmp = test_dir("broken_inputs");
        let law = tmp.join("raw").join("law");
        fs::create_dir_all(law.join("body")).unwrap();
        let out = tmp.join("dict.txt");
        fs::write(&out, "기존용어\n").unwrap();
        let run_args = |out: &Path| {
            vec![
                "--raw".to_string(),
                tmp.join("raw").to_string_lossy().into_owned(),
                "--out".to_string(),
                out.to_string_lossy().into_owned(),
            ]
        };

        // 깨진 카탈로그 줄이 있으면 XML이 멀쩡해도 전체 실패다.
        fs::write(
            law.join("catalog.jsonl"),
            "{\"kind\":\"법률\",\"name\":\"개인정보보호법\"}\n깨진 줄\n",
        )
        .unwrap();
        fs::write(
            law.join("body").join("1.xml"),
            law_xml(
                "개인정보보호법",
                "법률",
                "제1조(목적) 이 법은 목적을 정한다.",
            ),
        )
        .unwrap();
        assert_ne!(run(&run_args(&out)), 0);
        assert_eq!(fs::read_to_string(&out).unwrap(), "기존용어\n");

        // 깨진 XML이 섞여도 전체 실패이고 기존 출력은 그대로다.
        fs::write(
            law.join("catalog.jsonl"),
            "{\"kind\":\"법률\",\"name\":\"개인정보보호법\"}\n",
        )
        .unwrap();
        fs::write(law.join("body").join("broken.XML"), "<법령>").unwrap();
        assert_ne!(run(&run_args(&out)), 0);
        assert_eq!(fs::read_to_string(&out).unwrap(), "기존용어\n");

        // 손상을 치우면 정상 생성된다.
        fs::remove_file(law.join("body").join("broken.XML")).unwrap();
        assert_eq!(run(&run_args(&out)), 0);
        assert!(fs::read_to_string(&out).unwrap().contains("개인정보보호법"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_preserves_permissions_and_ignores_planted_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = test_dir("atomic");
        let out = tmp.join("dict.txt");
        fs::write(&out, "기존용어\n").unwrap();
        fs::set_permissions(&out, fs::Permissions::from_mode(0o640)).unwrap();
        // 예측 가능한 옛 임시 이름에 링크를 심어 둬도 따라가지 않는다.
        let victim = tmp.join("victim.txt");
        fs::write(&victim, "피해자\n").unwrap();
        let planted = tmp.join(format!(".dict.txt.tmp.{}", std::process::id()));
        std::os::unix::fs::symlink(&victim, &planted).unwrap();

        write_file_atomic(&out, "새용어\n").unwrap();
        assert_eq!(fs::read_to_string(&out).unwrap(), "새용어\n");
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "피해자\n",
            "심어 둔 링크를 따라가면 안 됨"
        );
        let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "기존 출력 권한을 보존해야 함");
        // 임시 파일이 남지 않는다(심어 둔 링크 제외).
        let leftovers: Vec<_> = fs::read_dir(&tmp)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp.") && !n.ends_with(&std::process::id().to_string()))
            .collect();
        assert!(leftovers.is_empty(), "임시 파일이 남음: {leftovers:?}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn run_preserves_existing_out_on_missing_or_empty_raw() {
        let tmp =
            std::env::temp_dir().join(format!("klaw_es_userdict_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let out = tmp.join("dict.txt");
        fs::write(&out, "기존용어\n").unwrap();

        // 존재하지 않는 --raw
        let rc_missing = run(&[
            "--raw".into(),
            tmp.join("does_not_exist").to_string_lossy().into(),
            "--out".into(),
            out.to_string_lossy().into(),
        ]);
        assert_ne!(rc_missing, 0);
        assert_eq!(fs::read_to_string(&out).unwrap(), "기존용어\n");

        // 비어 있는 --raw
        let empty_raw = tmp.join("empty_raw");
        fs::create_dir_all(&empty_raw).unwrap();
        let rc_empty = run(&[
            "--raw".into(),
            empty_raw.to_string_lossy().into(),
            "--out".into(),
            out.to_string_lossy().into(),
        ]);
        assert_ne!(rc_empty, 0);
        assert_eq!(fs::read_to_string(&out).unwrap(), "기존용어\n");

        // 잘못된 --limit
        let rc_limit = run(&[
            "--raw".into(),
            empty_raw.to_string_lossy().into(),
            "--limit".into(),
            "abc".into(),
            "--out".into(),
            out.to_string_lossy().into(),
        ]);
        assert_eq!(rc_limit, 2);
        assert_eq!(fs::read_to_string(&out).unwrap(), "기존용어\n");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn missing_input_empty_kinds_and_bad_limit_are_rejected_without_zero_byte_success() {
        let tmp = std::env::temp_dir().join(format!("klaw_db_637_userdict_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let out = tmp.join("userdict.txt");
        let out_s = out.to_string_lossy().into_owned();
        let missing = tmp.join("no_such_dir").to_string_lossy().into_owned();

        let rc = run(&[
            "--raw".into(),
            missing.clone(),
            "--out".into(),
            out_s.clone(),
        ]);
        assert_ne!(rc, 0, "없는 입력 경로는 오류로 보고해야 함");
        assert!(
            !out.exists(),
            "입력이 없으면 0바이트 사용자 사전을 쓰면 안 됨"
        );

        let empty = tmp.join("empty").to_string_lossy().into_owned();
        fs::create_dir_all(&empty).unwrap();
        let rc = run(&["--raw".into(), empty.clone(), "--out".into(), out_s.clone()]);
        assert_ne!(rc, 0, "XML·카탈로그가 없는 입력은 오류로 보고해야 함");
        assert!(!out.exists());

        let rc = run(&[
            "--raw".into(),
            empty.clone(),
            "--kinds".into(),
            ",".into(),
            "--out".into(),
            out_s.clone(),
        ]);
        assert_eq!(rc, 2, "빈 kind 목록은 사용 오류여야 함");

        for bad in ["abc", "0", "-1", "1.5"] {
            let rc = run(&[
                "--raw".into(),
                empty.clone(),
                "--out".into(),
                out_s.clone(),
                "--limit".into(),
                bad.into(),
            ]);
            assert_eq!(rc, 2, "es-userdict --limit {bad} 손상값은 거부해야 함");
        }

        // 일부 kind 만 입력이 없는 경우에도 조용히 빈손으로 성공하면 안 됨.
        let law_body = tmp.join("partial").join("law").join("body");
        fs::create_dir_all(&law_body).unwrap();
        fs::write(
            law_body.join("1.xml"),
            r#"<법령><기본정보><법령ID>001</법령ID><법령명_한글>사전시험법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자></기본정보><조문></조문></법령>"#,
        )
        .unwrap();
        let rc = run(&[
            "--raw".into(),
            tmp.join("partial").to_string_lossy().into_owned(),
            "--kinds".into(),
            "law,admrul".into(),
            "--out".into(),
            out_s.clone(),
        ]);
        assert_ne!(rc, 0, "요청한 kind 의 입력이 없으면 오류로 보고해야 함");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn run_rejects_duplicate_and_absorbed_options() {
        let tmp = test_dir("dup_and_absorb_opts");
        let raw_s = tmp.to_string_lossy().into_owned();
        let out_s = tmp.join("out.txt").to_string_lossy().into_owned();

        // 중복 옵션 거부
        let rc_dup = run(&[
            "--raw".into(),
            raw_s.clone(),
            "--raw".into(),
            raw_s.clone(),
            "--out".into(),
            out_s.clone(),
        ]);
        assert_eq!(rc_dup, 2);

        let rc_dup_flag = run(&[
            "--raw".into(),
            raw_s.clone(),
            "--no-xml".into(),
            "--no-xml".into(),
            "--out".into(),
            out_s.clone(),
        ]);
        assert_eq!(rc_dup_flag, 2);

        // 값 자리에 다음 옵션이 오면 흡수하지 않고 거부
        let rc_absorb = run(&["--raw".into(), "--out".into(), out_s.clone()]);
        assert_eq!(rc_absorb, 2);

        let rc_missing_val = run(&["--raw".into(), raw_s, "--out".into()]);
        assert_eq!(rc_missing_val, 2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn collect_xml_files_skips_dag_duplicate_and_cycle_symlinks() {
        let tmp = test_dir("symlink_dag");
        let real_sub = tmp.join("real");
        fs::create_dir_all(&real_sub).unwrap();
        fs::write(
            real_sub.join("1.xml"),
            law_xml(
                "개인정보보호법",
                "법률",
                "제1조(목적) 이 법은 목적을 정한다.",
            ),
        )
        .unwrap();
        // 같은 디렉터리를 가리키는 링크(DAG)와 상위 디렉터리를 가리키는 순환 링크
        std::os::unix::fs::symlink(&real_sub, tmp.join("alias")).unwrap();
        std::os::unix::fs::symlink(&tmp, real_sub.join("loop_back")).unwrap();

        let (terms, stats) = extract_terms_from_xml_dir(&tmp, None, 0).unwrap();
        assert_eq!(
            stats.files_attempted, 1,
            "DAG 중복·순환 링크를 건너뛰어 파일을 한 번만 읽어야 함"
        );
        assert_eq!(stats.files_failed, 0);
        assert!(terms.contains("개인정보보호법"), "{terms:?}");
        let _ = fs::remove_dir_all(&tmp);
    }

    fn nfd(s: &str) -> String {
        let mut out = String::new();
        for ch in s.chars() {
            let code = ch as u32;
            if (0xAC00..=0xD7A3).contains(&code) {
                let idx = code - 0xAC00;
                let l = idx / 588;
                let v = (idx % 588) / 28;
                let t = idx % 28;
                out.push(char::from_u32(0x1100 + l).unwrap());
                out.push(char::from_u32(0x1161 + v).unwrap());
                if t > 0 {
                    out.push(char::from_u32(0x11A7 + t).unwrap());
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn normalizes_nfd_and_fullwidth_and_accepts_spaces_tabs_parens_879() {
        // NFD 로 분해된 한글 법령명과 LV+T 부분 분해, BOM 이 섞인 법령명이 완성형으로 합쳐져야 한다.
        assert_eq!(
            normalize_dict_term(&nfd("개인정보보호법")).as_deref(),
            Some("개인정보보호법")
        );
        assert_eq!(
            normalize_dict_term("\u{FEFF}가\u{11A8}법").as_deref(),
            Some("각법")
        );
        // 옛 중성 U+11A7 은 종성으로 잘못 삼켜져 사라지면 안 된다.
        assert_eq!(normalize_unicode("\u{1100}\u{1161}\u{11A7}"), "가\u{11A7}");
        // 앞선 항·호에 닫히지 않은 따옴표가 있어도 줄바꿈을 넘어 다음 호와 합쳐지지 않는다.
        let cross_line = "1. '닫히지않은인용\n2. 다른문장'란 정의가 아니다. \"정상용어\"란 정의다.";
        let cross_terms = extract_terms_from_text(cross_line);
        assert!(cross_terms.contains("정상용어"), "{cross_terms:?}");
        assert_eq!(cross_terms.len(), 1, "{cross_terms:?}");
        // 전각 영숫자는 ASCII 로 접힌다.
        assert_eq!(
            normalize_dict_term("ＡＩ기본법").as_deref(),
            Some("AI기본법")
        );
        // 탭·NBSP·괄호가 든 정의도 정규화 단계에서 살아남는다.
        let txt = "\"개인\u{00a0}정보\t처리자\"란 업무를 목적으로 한다. \"위험물(위해물질)\"이란 것을 말한다.";
        let terms = extract_terms_from_text(txt);
        assert!(terms.contains("개인정보처리자"), "{terms:?}");
        assert!(terms.contains("위험물(위해물질)"), "{terms:?}");
        // 공백 포함 31자(제거 후 30자)도 빠지지 않는다.
        let base = "가나다라마바사아자차카타파하가나다라마바사아자차카타파하가나";
        assert_eq!(base.chars().count(), 30);
        let spaced = format!(
            "{} {}",
            &base[..base.char_indices().nth(15).unwrap().0],
            &base[base.char_indices().nth(15).unwrap().0..]
        );
        let txt = format!("\"{spaced}\"란 정의한다.");
        let terms = extract_terms_from_text(&txt);
        assert!(
            terms.contains(base),
            "공백 포함 31자 정의가 소실됨: {terms:?}"
        );
    }

    #[test]
    fn xml_with_only_name_or_only_articles_fails_879() {
        let tmp = test_dir("partial_xml");
        fs::write(
            tmp.join("name_only.xml"),
            r#"<법령><기본정보><법령ID>001</법령ID><법령명_한글>이름만법</법령명_한글><법종구분>법률</법종구분><시행일자>20250101</시행일자></기본정보><조문></조문></법령>"#,
        )
        .unwrap();
        let err = extract_terms_from_xml_dir(&tmp, None, 0).unwrap_err();
        assert!(
            err.contains("실패") && err.contains("조문이 비어 있음"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn list_directories_are_excluded_case_insensitively_879() {
        let tmp = test_dir("list_exclude");
        let body = tmp.join("body");
        fs::create_dir_all(body.join("list")).unwrap();
        fs::create_dir_all(body.join("List")).unwrap();
        fs::create_dir_all(body.join("nested").join("LIST")).unwrap();
        fs::write(
            body.join("list").join("1.xml"),
            law_xml("목록법", "법률", "제1조(목적) 이 법은 목록이다."),
        )
        .unwrap();
        fs::write(
            body.join("List").join("2.xml"),
            law_xml("대문자목록법", "법률", "제1조(목적) 이 법은 목록이다."),
        )
        .unwrap();
        fs::write(
            body.join("nested").join("LIST").join("3.xml"),
            law_xml("중첩목록법", "법률", "제1조(목적) 이 법은 목록이다."),
        )
        .unwrap();
        fs::write(
            body.join("real.xml"),
            law_xml("본문법", "법률", "제1조(목적) 이 법은 본문이다."),
        )
        .unwrap();
        let (terms, stats) = extract_terms_from_xml_dir(&body, None, 0).unwrap();
        assert_eq!(stats.files_attempted, 1, "목록 디렉터리 XML 을 제외해야 함");
        assert!(terms.contains("본문법"), "{terms:?}");
        assert!(
            !terms.contains("목록법")
                && !terms.contains("대문자목록법")
                && !terms.contains("중첩목록법")
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn writing_through_output_symlink_updates_target_879() {
        let tmp = test_dir("out_symlink");
        let target = tmp.join("real_userdict.txt");
        fs::write(&target, "기존용어\n").unwrap();
        let out = tmp.join("userdict.txt");
        std::os::unix::fs::symlink(&target, &out).unwrap();
        write_file_atomic(&out, "새용어\n").unwrap();
        assert!(
            fs::symlink_metadata(&out).unwrap().file_type().is_symlink(),
            "출력 심볼릭 링크가 일반 파일로 바뀜"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "새용어\n");
        assert_eq!(fs::read_to_string(&out).unwrap(), "새용어\n");
        let _ = fs::remove_dir_all(&tmp);
    }
}
