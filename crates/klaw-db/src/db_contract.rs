//! `db/` 계약 파일 자체를 검사하는 회귀 시험 (#695).
//!
//! PostgreSQL·Elasticsearch 없이도 돌도록 파일을 정적으로 읽어, 계약이 문서·스키마·템플릿에서
//! 서로 어긋나거나 README 가 없는 파일을 가리키는 상태를 잡는다.
//! (#879) 부분 문자열 존재만 보지 않고 주석·달러 인용 본문을 걷어낸 실제 DDL 문장,
//! 제약 본문, 중첩 매핑까지 확인한다.

use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::ES_KEYWORD_MAX_BYTES;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("저장소 루트를 찾지 못함")
}

fn schema_sql() -> String {
    std::fs::read_to_string(repo_root().join("db/schema.sql")).expect("db/schema.sql 읽기 실패")
}

fn template_json() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("db/es_index_template.json"))
            .expect("db/es_index_template.json 읽기 실패"),
    )
    .expect("db/es_index_template.json 파싱 실패")
}

fn parse_sql_dollar_tag(b: &[u8], start: usize) -> Option<usize> {
    if b.get(start) != Some(&b'$') {
        return None;
    }
    let mut j = start + 1;
    while j < b.len() {
        match b[j] {
            b'$' => return Some(j),
            c if c.is_ascii_alphabetic() || c == b'_' || (j > start + 1 && c.is_ascii_digit()) => {
                j += 1;
            }
            _ => return None,
        }
    }
    None
}

fn is_escaped_string_prefix(b: &[u8], quote_idx: usize) -> bool {
    quote_idx > 0
        && matches!(b[quote_idx - 1], b'e' | b'E')
        && (quote_idx == 1 || !(b[quote_idx - 2].is_ascii_alphanumeric() || b[quote_idx - 2] == b'_'))
}

/// SQL 주석(`-- ...`, `/* ... */`)을 뺀 SQL. 문자열 리터럴 안의 주석 기호는 건드리지 않는다.
fn strip_sql_comments(sql: &str) -> String {
    let b = sql.as_bytes();
    let len = b.len();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0usize;
    while i < len {
        match b[i] {
            b'-' if i + 1 < len && b[i + 1] == b'-' => {
                i += 2;
                while i < len && b[i] != b'\n' {
                    i += 1;
                }
                out.push('\n');
            }
            b'/' if i + 1 < len && b[i + 1] == b'*' => {
                i += 2;
                let mut depth = 1usize;
                while i < len && depth > 0 {
                    if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if i + 1 < len && b[i] == b'*' && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
            }
            b'\'' => {
                let escaped_str = is_escaped_string_prefix(b, i);
                out.push('\'');
                i += 1;
                while i < len {
                    if escaped_str && b[i] == b'\\' && i + 1 < len {
                        out.push('\\');
                        let ch_len = sql[i + 1..].chars().next().map_or(1, char::len_utf8);
                        out.push_str(&sql[i + 1..i + 1 + ch_len]);
                        i += 1 + ch_len;
                    } else if b[i] == b'\'' {
                        out.push('\'');
                        i += 1;
                        if i < len && b[i] == b'\'' {
                            out.push('\'');
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        out.push_str(&sql[i..i + ch_len]);
                        i += ch_len;
                    }
                }
            }
            b'"' => {
                out.push('"');
                i += 1;
                while i < len {
                    if b[i] == b'"' {
                        out.push('"');
                        i += 1;
                        if i < len && b[i] == b'"' {
                            out.push('"');
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        out.push_str(&sql[i..i + ch_len]);
                        i += ch_len;
                    }
                }
            }
            b'$' => {
                if let Some(tag_end) = parse_sql_dollar_tag(b, i) {
                    let tag = &b[i..=tag_end];
                    out.push_str(&sql[i..=tag_end]);
                    i = tag_end + 1;
                    while i < len {
                        if b[i..].starts_with(tag) {
                            out.push_str(&sql[i..i + tag.len()]);
                            i += tag.len();
                            break;
                        }
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        out.push_str(&sql[i..i + ch_len]);
                        i += ch_len;
                    }
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            _ => {
                let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&sql[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    out
}

/// 주석을 뺀 뒤 달러 인용 본문(함수·DO 블록)을 공백으로 바꾼 SQL.
/// 문자열 리터럴 안의 `$` 는 건드리지 않는다.
fn strip_dollar_quoted_bodies(sql: &str) -> String {
    let b = sql.as_bytes();
    let len = b.len();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0usize;
    while i < len {
        match b[i] {
            b'\'' => {
                let escaped_str = is_escaped_string_prefix(b, i);
                out.push('\'');
                i += 1;
                while i < len {
                    if escaped_str && b[i] == b'\\' && i + 1 < len {
                        out.push('\\');
                        let ch_len = sql[i + 1..].chars().next().map_or(1, char::len_utf8);
                        out.push_str(&sql[i + 1..i + 1 + ch_len]);
                        i += 1 + ch_len;
                    } else if b[i] == b'\'' {
                        out.push('\'');
                        i += 1;
                        if i < len && b[i] == b'\'' {
                            out.push('\'');
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        out.push_str(&sql[i..i + ch_len]);
                        i += ch_len;
                    }
                }
            }
            b'"' => {
                out.push('"');
                i += 1;
                while i < len {
                    if b[i] == b'"' {
                        out.push('"');
                        i += 1;
                        if i < len && b[i] == b'"' {
                            out.push('"');
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        out.push_str(&sql[i..i + ch_len]);
                        i += ch_len;
                    }
                }
            }
            b'$' => {
                if let Some(tag_end) = parse_sql_dollar_tag(b, i) {
                    let tag = &b[i..=tag_end];
                    out.push_str(&sql[i..=tag_end]);
                    out.push(' ');
                    i = tag_end + 1;
                    while i < len {
                        if b[i..].starts_with(tag) {
                            out.push(' ');
                            out.push_str(&sql[i..i + tag.len()]);
                            i += tag.len();
                            break;
                        }
                        i += 1;
                    }
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            _ => {
                let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&sql[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    out
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// 문자열 리터럴을 건너뛰며 괄호 깊이를 추적해 닫는 위치를 찾는다.
fn scan_sql_item_end(sql: &str, stop_at_top_comma: bool) -> Option<usize> {
    let b = sql.as_bytes();
    let len = b.len();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < len {
        match b[i] {
            b'\'' => {
                let escaped_str = is_escaped_string_prefix(b, i);
                i += 1;
                while i < len {
                    if escaped_str && b[i] == b'\\' && i + 1 < len {
                        let ch_len = sql[i + 1..].chars().next().map_or(1, char::len_utf8);
                        i += 1 + ch_len;
                    } else if b[i] == b'\'' {
                        i += 1;
                        if i < len && b[i] == b'\'' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < len {
                    if b[i] == b'"' {
                        i += 1;
                        if i < len && b[i] == b'"' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                }
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
                i += 1;
            }
            b',' if stop_at_top_comma && depth == 0 => {
                return Some(i);
            }
            b';' if depth == 0 => {
                return Some(i);
            }
            _ => {
                let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
        }
    }
    None
}

/// `CREATE TABLE ... public.name ( ... );` 본문을 추출한다.
fn table_definition(sql: &str, table: &str) -> Option<String> {
    let re = Regex::new(&format!(
        r"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?public\.{}\s*\(",
        regex::escape(table)
    ))
    .unwrap();
    let m = re.find(sql)?;
    let rest = &sql[m.end()..];
    let end = scan_sql_item_end(rest, false)?;
    Some(rest[..end].to_string())
}

fn constraint_clause<'a>(top_level: &'a str, name: &str) -> Option<&'a str> {
    let re = Regex::new(&format!(r"(?i)\bconstraint\s+{}\b", regex::escape(name))).unwrap();
    let m = re.find(top_level)?;
    let rest = &top_level[m.end()..];
    let end = scan_sql_item_end(rest, true).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

fn readme_paths(readme: &str) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for token in readme.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '`' | '|' | ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']'
            )
    }) {
        let idx = [token.find("db/"), token.find("rust/"), token.find("crates/")]
            .into_iter()
            .flatten()
            .min();
        let Some(idx) = idx else { continue };
        let without_anchor = token[idx..].split('#').next().unwrap_or("");
        let p = without_anchor.trim_end_matches(|c: char| {
            matches!(
                c,
                ')' | ']' | '}' | '.' | ':' | ',' | ';' | '`' | '"' | '\''
            )
        });
        if !p.is_empty() {
            paths.insert(p.to_string());
        }
    }
    paths
}

#[test]
fn readme_only_points_at_files_that_exist() {
    let root = repo_root();
    let readme =
        std::fs::read_to_string(root.join("db/README.md")).expect("db/README.md 읽기 실패");
    // 링크 문법(`[문서](db/...)`)·`./db/...`·디렉터리(`db/.../`) 표기도 경로로 읽고,
    // 같은 경로를 반복해 검사 수를 채울 수 없도록 고유 경로 집합으로 센다 (#879).
    let paths = readme_paths(&readme);
    for path in &paths {
        assert!(
            root.join(path).exists(),
            "db/README.md 가 없는 경로를 가리킴: {path}"
        );
    }
    assert!(
        paths.len() >= 4,
        "README 에서 검사한 고유 경로가 너무 적음({})",
        paths.len()
    );
    // 없어진 파이썬 구현을 실행 예로 남기지 않는다.
    for gone in [
        "pg_client.py",
        "loader.py",
        "backup_verify.py",
        "es_userdict.py",
        "es_index.py",
        "es_sync.py",
    ] {
        assert!(
            !readme.contains(&format!("db/{gone}")),
            "db/README.md 가 없는 파이썬 파일을 가리킴: db/{gone}"
        );
    }
    // 사용자 사전 설치 단계(nori user_dictionary 경로)가 README 에 있어야 한다.
    assert!(
        readme.contains("klaw/userdict_ko.txt"),
        "db/README.md 에 nori 사용자 사전 설치 경로가 없음"
    );
}

#[test]
fn schema_is_versioned_and_apply_is_not_silently_idempotent() {
    let sql = strip_sql_comments(&schema_sql());
    let top = strip_dollar_quoted_bodies(&sql);
    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS public.schema_meta"),
        "스키마 버전 표가 없음"
    );
    assert!(
        sql.contains("RAISE EXCEPTION '스키마 구조가 버전 2 와 다릅니다"),
        "적용 후 구조 대조 실패를 오류로 내지 않음"
    );
    assert!(
        sql.contains("버전 표가 없는 기존 DB 입니다"),
        "버전 표 없는 옛 DB 재적용을 거부하지 않음"
    );
    assert!(
        sql.contains("cur_ver > 2") && sql.contains("cur_ver < 2"),
        "더 새/더 오래된 스키마 버전을 구분해 거부하지 않음"
    );
    // 표·색인 이름은 모두 스키마로 한정하고 IF NOT EXISTS 로 재적용 가능해야 한다.
    // 대소문자와 UNIQUE INDEX, IF NOT EXISTS 없는 CREATE 도 빠짐없이 잡는다 (#879).
    let re_table = Regex::new(r"(?i)\bcreate\s+table\s+(if\s+not\s+exists\s+)?([^\s(]+)").unwrap();
    let mut table_count = 0usize;
    for cap in re_table.captures_iter(&top) {
        table_count += 1;
        let name = cap.get(2).unwrap().as_str();
        assert!(
            cap.get(1).is_some(),
            "CREATE TABLE 에 IF NOT EXISTS 가 없음: {name}"
        );
        assert!(
            name.starts_with("public."),
            "스키마로 한정되지 않은 CREATE TABLE: {name}"
        );
    }
    assert!(table_count >= 7, "CREATE TABLE 이 너무 적음: {table_count}");

    let re_idx = Regex::new(
        r"(?i)\bcreate\s+(unique\s+)?index\s+(if\s+not\s+exists\s+)?([^\s(]+)\s+on\s+([^\s(]+)",
    )
    .unwrap();
    let mut index_count = 0usize;
    for cap in re_idx.captures_iter(&top) {
        index_count += 1;
        let name = cap.get(3).unwrap().as_str();
        let target = cap.get(4).unwrap().as_str();
        assert!(
            cap.get(2).is_some(),
            "CREATE INDEX 에 IF NOT EXISTS 가 없음: {name}"
        );
        assert!(
            target.starts_with("public."),
            "스키마로 한정되지 않은 CREATE INDEX: {name} ON {target}"
        );
    }
    assert!(index_count >= 4, "CREATE INDEX 가 너무 적음: {index_count}");
}

#[test]
fn schema_rejects_empty_ranges_negative_numbers_and_unlogged_failures() {
    let sql = strip_sql_comments(&schema_sql());
    let top = strip_dollar_quoted_bodies(&sql);
    let collapsed = collapse_ws(&top);
    // 제약 이름만 있고 본문이 `CHECK (true)` 인 경우를 잡도록 실제 제약 절 안의
    // 조건까지 확인한다 (#879).
    let expectations: &[(&str, &[&str])] = &[
        (
            "law_version_valid_bounded",
            &["CHECK (NOT isempty(valid)", "NOT lower_inf(valid)"],
        ),
        (
            "article_valid_bounded",
            &["CHECK (NOT isempty(valid)", "NOT lower_inf(valid)"],
        ),
        (
            "law_version_valid_matches_effective",
            &["CHECK (lower(valid) = effective)"],
        ),
        ("article_jo_nonneg", &["CHECK (jo >= 0)"]),
        ("article_jo_br_nonneg", &["CHECK (jo_br >= 0)"]),
        ("article_ord_nonneg", &["CHECK (ord >= 0)"]),
        ("sync_state_last_seq_nonneg", &["CHECK (last_seq >= 0)"]),
        (
            "load_log_status_matches_finish",
            &[
                "status = 'running'",
                "finished_at IS NULL",
                "finished_at IS NOT NULL",
            ],
        ),
        (
            "load_log_finished_after_started",
            &["finished_at IS NULL OR finished_at >= started_at"],
        ),
        ("load_log_kinds_nonempty", &["cardinality(kinds) >= 1"]),
        (
            "load_log_counts_nonneg",
            &[
                "files_loaded >= 0",
                "laws_loaded >= 0",
                "articles_loaded >= 0",
                "dup_articles >= 0",
            ],
        ),
        ("raw_doc_hash_sha256", &["CHECK (hash ~ '^[0-9a-f]{64}$')"]),
    ];
    for (name, needles) in expectations {
        let clause = constraint_clause(&collapsed, name)
            .unwrap_or_else(|| panic!("스키마 계약 누락: CONSTRAINT {name}"));
        assert!(
            clause.contains("CHECK"),
            "제약 {name} 에 CHECK 가 없음: {clause}"
        );
        for needle in *needles {
            assert!(
                clause.contains(needle),
                "제약 {name} 의 CHECK 본문에 {needle:?} 가 없음: {clause}"
            );
        }
    }
}

/// 함수 정의부터 달러 인용 본문 끝(`$fn$;`)까지를 잘라낸다. 뒤에 끼어든
/// 다른 문장이나 문자열 리터럴 안의 계약 문장으로 통과하지 않게 한다.
fn function_body<'a>(sql: &'a str, header: &str) -> &'a str {
    assert_eq!(
        sql.matches(header).count(),
        1,
        "{header} 정의가 정확히 하나여야 함"
    );
    let start_pos = sql.find(header).unwrap();
    let body_start = sql[start_pos..]
        .find("$fn$")
        .map(|rel| start_pos + rel + "$fn$".len())
        .unwrap_or_else(|| panic!("{header} 본문 시작이 없음"));
    let end_pos = sql[body_start..]
        .find("$fn$;")
        .map(|rel| body_start + rel + "$fn$;".len())
        .unwrap_or_else(|| panic!("{header} 본문 끝이 없음"));
    &sql[start_pos..end_pos]
}

#[test]
fn outbox_contract_is_serialized_monotonic_and_prunable() {
    let sql = strip_sql_comments(&schema_sql());
    // 함수 이름이 아니라 실제 본문에 계약 문장이 있어야 한다. 세 함수 모두
    // 같은 기준으로 본문을 검사한다.
    let write_lock_body = function_body(
        &sql,
        "CREATE OR REPLACE FUNCTION public.klaw_outbox_write_lock()",
    );
    assert!(
        write_lock_body.contains("SELECT pg_advisory_xact_lock(6950001);"),
        "outbox 쓰기 직렬화 잠금이 함수 본문에 없음"
    );
    let start_seq_body = function_body(
        &sql,
        "CREATE OR REPLACE FUNCTION public.klaw_outbox_start_seq()",
    );
    assert!(
        start_seq_body.contains("PERFORM pg_advisory_xact_lock(6950001);"),
        "재색인 시작 워터마크가 쓰기 잠금을 먼저 잡지 않음"
    );
    assert!(
        start_seq_body
            .contains("SELECT COALESCE(max(seq), 0) INTO v FROM public.es_outbox;"),
        "재색인 시작 워터마크 본문에 max(seq) 조회가 없음"
    );
    let prune_body = function_body(
        &sql,
        "CREATE OR REPLACE FUNCTION public.klaw_outbox_prune",
    );
    assert!(
        prune_body.contains("DELETE FROM public.es_outbox WHERE seq <= v_up_to;"),
        "처리된 outbox 정리 경로가 함수 본문에 없음"
    );
    assert!(
        prune_body.contains("SELECT min(last_seq) INTO v_up_to FROM public.sync_state;"),
        "여러 consumer 를 고려한 정리 지점 계산이 함수 본문에 없음"
    );
    assert!(
        prune_body.contains("v_up_to := LEAST(keep_seq, v_up_to);"),
        "keep_seq 가 min(last_seq) 상한을 넘지 못하게 캡하지 않음"
    );
    // 순서도 계약이다: 잠금 뒤 max(seq), min·캡 뒤 DELETE.
    let lock_pos = start_seq_body.find("pg_advisory_xact_lock").unwrap();
    let max_pos = start_seq_body.find("max(seq)").unwrap();
    assert!(lock_pos < max_pos, "start_seq 가 잠금 전에 max(seq) 를 읽음");
    let min_pos = prune_body.find("min(last_seq)").unwrap();
    let cap_pos = prune_body.find("LEAST(keep_seq").unwrap();
    let delete_pos = prune_body.find("DELETE FROM public.es_outbox").unwrap();
    assert!(
        min_pos < cap_pos && cap_pos < delete_pos,
        "prune 상한 계산 순서가 DELETE 뒤에 있음"
    );
}

#[test]
fn raw_doc_identity_includes_kind_and_mst_owner_is_guarded() {
    let sql = strip_sql_comments(&schema_sql());
    let top = strip_dollar_quoted_bodies(&sql);
    let raw_doc = collapse_ws(&table_definition(&top, "raw_doc").expect("raw_doc 표가 없음"));
    assert!(
        raw_doc.contains("PRIMARY KEY (hash, kind)"),
        "raw_doc 키가 내용 해시 하나뿐임(#695 재발)"
    );
    let law_version =
        collapse_ws(&table_definition(&top, "law_version").expect("law_version 표가 없음"));
    assert!(
        law_version.contains("CONSTRAINT law_version_law_kind_fkey FOREIGN KEY (law_id, raw_kind)"),
        "판본의 law_id 와 원문 kind 정합 외래 키가 없음"
    );
    let trigger_re = Regex::new(
        r"(?is)create\s+trigger\s+law_version_mst_guard\s+.*?\bon\s+public\.law_version\b",
    )
    .unwrap();
    assert!(
        trigger_re.is_match(&top),
        "판본 소속 변경(mst 충돌) 가드 트리거가 없음"
    );
}

fn collect_keyword_paths<'a>(path: &str, v: &'a Value, out: &mut Vec<(String, &'a Value)>) {
    match v {
        Value::Object(obj) => {
            if obj.get("type").and_then(Value::as_str) == Some("keyword") {
                out.push((path.to_string(), v));
            }
            for (k, child) in obj {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                collect_keyword_paths(&child_path, child, out);
            }
        }
        Value::Array(arr) => {
            for (i, child) in arr.iter().enumerate() {
                collect_keyword_paths(&format!("{path}[{i}]"), child, out);
            }
        }
        _ => {}
    }
}

#[test]
fn template_keyword_limit_matches_schema_and_loader_constant() {
    let tpl = template_json();
    let mappings = &tpl["mappings"];
    let mut keyword_nodes = Vec::new();
    collect_keyword_paths("mappings", mappings, &mut keyword_nodes);
    assert!(
        keyword_nodes.len() >= 6,
        "keyword 필드가 너무 적음: {keyword_nodes:?}"
    );
    for (path, node) in &keyword_nodes {
        assert_eq!(
            node["ignore_above"].as_u64(),
            Some(ES_KEYWORD_MAX_BYTES as u64),
            "keyword 필드 {path} 의 ignore_above 가 적재기 상한({ES_KEYWORD_MAX_BYTES})과 다름"
        );
    }
    // 스키마도 같은 상한으로 길이를 막아야 한다(넘는 값은 색인되지 않아 식별이 깨진다).
    // 문자열 존재만 보지 않고 실제 octet_length CHECK 제약의 상한 값을 확인한다 (#879).
    let sql = strip_sql_comments(&schema_sql());
    let top = strip_dollar_quoted_bodies(&sql);
    let resolved = collapse_ws(&top);
    let re =
        Regex::new(r"(?i)octet_length\(([a-z_][a-z_0-9]*)\)\s+BETWEEN\s+1\s+AND\s+(\d+)").unwrap();
    let mut upper_by_col: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for cap in re.captures_iter(&resolved) {
        let col = cap.get(1).unwrap().as_str().to_ascii_lowercase();
        let upper: u64 = cap.get(2).unwrap().as_str().parse().unwrap();
        upper_by_col.entry(col).or_default().push(upper);
    }
    assert!(
        !upper_by_col.is_empty(),
        "스키마에 octet_length 길이 CHECK 가 없음"
    );
    for (col, uppers) in &upper_by_col {
        for upper in uppers {
            assert_eq!(
                *upper, ES_KEYWORD_MAX_BYTES as u64,
                "스키마 {col} 길이 상한이 적재기 상한({ES_KEYWORD_MAX_BYTES})과 다름"
            );
        }
    }
    for (table, required) in [
        ("law", "law_id"),
        ("law", "level"),
        ("law_version", "mst"),
        ("law_version", "law_id"),
        ("article", "part"),
        ("es_outbox", "mst"),
    ] {
        let def = collapse_ws(
            &table_definition(&top, table)
                .unwrap_or_else(|| panic!("{table} 표 정의를 찾지 못함")),
        );
        let found = re.captures_iter(&def).any(|cap| {
            cap.get(1).unwrap().as_str().eq_ignore_ascii_case(required)
                && cap.get(2).unwrap().as_str().parse::<u64>().ok()
                    == Some(ES_KEYWORD_MAX_BYTES as u64)
        });
        assert!(
            found,
            "{table}.{required} 에 상한 {ES_KEYWORD_MAX_BYTES} 인 octet_length CHECK 가 없음"
        );
    }
}

#[test]
fn contract_helpers_do_not_leak_across_tables_or_strings_879() {
    // 1) 마지막 제약이 CHECK (true) 이고 다음 표에 조건 문자열이 있어도 통과하면 안 된다.
    let fake_sql = "\
        CREATE TABLE IF NOT EXISTS public.sync_state (\n\
          consumer text PRIMARY KEY,\n\
          last_seq bigint NOT NULL DEFAULT 0,\n\
          CONSTRAINT sync_state_last_seq_nonneg CHECK (true)\n\
        );\n\
        CREATE TABLE IF NOT EXISTS public.other_tbl (\n\
          last_seq bigint CHECK (last_seq >= 0)\n\
        );\n";
    let collapsed = collapse_ws(&strip_dollar_quoted_bodies(&strip_sql_comments(fake_sql)));
    let clause = constraint_clause(&collapsed, "sync_state_last_seq_nonneg").unwrap();
    assert!(
        !clause.contains("last_seq >= 0"),
        "제약 절이 다음 표까지 새어 나감: {clause}"
    );
    // 2) 표준 문자열 리터럴 '\\' 뒤 주석은 주석으로 제거되어야 하고, 문자열 안 $$ 는 달러 본문이 아니다.
    let tricky = "SELECT '\\' -- CREATE TABLE public.bad (x int);\n, 'a$$b', 1 FROM public.ok; DO $$ BEGIN PERFORM 1; END $$; SELECT '$$';";
    let stripped = strip_dollar_quoted_bodies(&strip_sql_comments(tricky));
    assert!(!stripped.contains("public.bad"), "{stripped}");
    assert!(stripped.contains("'a$$b'") && stripped.contains("'$$'"), "{stripped}");
    assert!(!stripped.contains("PERFORM 1"), "{stripped}");
    // 3) 백틱 없는 마크다운 링크 [db/a](db/b#절) 도 두 경로를 각각 분리해 검사한다.
    let paths = readme_paths("[db/schema.sql](db/README.md#구성)");
    assert!(paths.contains("db/schema.sql") && paths.contains("db/README.md"), "{paths:?}");
}


#[test]
fn spec_md_rev_parity_and_backtick_paths_exist() {
    let root = repo_root();
    let spec = std::fs::read_to_string(root.join("SPEC.md")).expect("SPEC.md");
    let ci = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("ci.yml");
    // 1) SPEC.md klaw-spec rev must match ci.yml --rev (40-hex SHA)
    let extract_hex = |s: &str, marker: &str| -> Option<String> {
        let i = s.find(marker)? + marker.len();
        let hex: String = s[i..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() >= 7 { Some(hex) } else { None }
    };
    let spec_rev = spec.lines()
        .find_map(|l| extract_hex(l, "rev `"))
        .expect("SPEC.md must contain rev `<hex>`");
    let ci_rev = ci.lines()
        .find_map(|l| extract_hex(l, "--rev "))
        .expect("ci.yml must contain --rev <hex>");
    assert_eq!(spec_rev, ci_rev, "SPEC.md rev {spec_rev} != ci.yml rev {ci_rev}");
    // 2) Backtick paths in SPEC.md that start with crates/, db/, scripts/ must exist
    let mut checked = 0;
    for line in spec.lines() {
        let mut rest = line;
        while let Some(s) = rest.find('`') {
            let after = &rest[s+1..];
            if let Some(e) = after.find('`') {
                let p = &after[..e];
                if p.starts_with("crates/") || p.starts_with("db/") || p.starts_with("scripts/") {
                    assert!(root.join(p).exists(), "SPEC.md backtick path `{p}` missing");
                    checked += 1;
                }
                rest = &after[e+1..];
            } else { break; }
        }
    }
    assert!(checked >= 5, "expected >=5 local backtick paths in SPEC.md, got {checked}");
}
