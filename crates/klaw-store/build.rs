//! `klaw-store` 적재 산출물 결정 소스 전체(`src/**/*.rs` + `Cargo.toml`)의
//! 토큰 경계 보존 정규화 SHA-256 해시로 `KLAW_STORE_INGEST_SRC_HASH` 를 생성한다 (#18, #19).
//!
//! - 필수 적재 모듈(`ingest.rs`, `manifest.rs`, `pack.rs`, `norms_idx.rs`, `search_idx.rs`) 누락 또는
//!   읽기 실패 시 빈 문자열 침묵 폴백 없이 즉시 패닉해 빌드를 실패시킨다 (`INV-03`, `INV-05`).
//! - 문자 단위 공백 제거 대신 Rust 토큰 단위 직렬화로 `a && b` 대 `a & &b` 등 토큰 경계를 보존하고,
//!   토큰 스트림 괄호 깊이 추적으로 `#[cfg(test)]` / `#[cfg(all(test, ...))]` 아이템만 정밀 제외한다 (`INV-06`).

use std::fs;
use std::path::{Path, PathBuf};

const REQUIRED_FILES: &[&str] = &[
    "src/ingest.rs",
    "src/law_slices.rs",
    "src/manifest.rs",
    "src/pack.rs",
    "src/norms_idx.rs",
    "src/search_idx.rs",
];

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let base = Path::new(&manifest_dir);
    for req in REQUIRED_FILES {
        let p = base.join(req);
        if !p.is_file() {
            panic!(
                "klaw-store/build.rs: required source file is missing: {}",
                p.display()
            );
        }
    }

    let src_dir = base.join("src");
    println!("cargo:rerun-if-changed={}", src_dir.display());
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    // `src/lib.rs` 에서 `#[cfg(test)] mod bench;` 로만 선언된 테스트 전용 벤치 모듈은 제외한다.
    files.retain(|p| {
        let rel = rel_posix(p.strip_prefix(base).unwrap_or(p));
        rel != "src/bench.rs"
    });
    if files.is_empty() {
        panic!(
            "klaw-store/build.rs: no Rust source files under {}",
            src_dir.display()
        );
    }
    files.sort_by(|a, b| {
        let ra = a.strip_prefix(base).unwrap_or(a);
        let rb = b.strip_prefix(base).unwrap_or(b);
        rel_posix(ra).cmp(&rel_posix(rb))
    });

    let mut hasher = Sha256State::new();
    hasher.update(b"klaw-store-ingest-src-sha256-v3\0");

    // build.rs 자체 해싱 (정규화·범위 로직 변경 시 무효화 보장)
    let build_rs_path = base.join("build.rs");
    let build_rs_src = if build_rs_path.is_file() {
        println!("cargo:rerun-if-changed={}", build_rs_path.display());
        fs::read_to_string(&build_rs_path).unwrap_or_else(|e| {
            panic!(
                "klaw-store/build.rs: failed to read {}: {e}",
                build_rs_path.display()
            )
        })
    } else {
        include_str!("build.rs").to_string()
    };
    let build_rs_norm = normalize_rust_tokens(&build_rs_src);
    hasher.update(b"build.rs\0");
    hasher.update(&(build_rs_norm.len() as u64).to_le_bytes());
    hasher.update(build_rs_norm.as_bytes());
    hasher.update(&[0xffu8]);

    for path in files {
        println!("cargo:rerun-if-changed={}", path.display());
        let rel = rel_posix(path.strip_prefix(base).unwrap_or(&path));
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("klaw-store/build.rs: failed to read {}: {e}", path.display()));
        let norm = normalize_rust_tokens(&src);
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&(norm.len() as u64).to_le_bytes());
        hasher.update(norm.as_bytes());
        hasher.update(&[0xffu8]);
    }
    let cargo_toml = base.join("Cargo.toml");
    if !cargo_toml.is_file() {
        panic!(
            "klaw-store/build.rs: required manifest is missing: {}",
            cargo_toml.display()
        );
    }
    println!("cargo:rerun-if-changed={}", cargo_toml.display());
    let toml_src = fs::read_to_string(&cargo_toml)
        .unwrap_or_else(|e| panic!("klaw-store/build.rs: failed to read {}: {e}", cargo_toml.display()));
    let toml_norm = strip_toml_comments(&toml_src);
    hasher.update(b"Cargo.toml\0");
    hasher.update(&(toml_norm.len() as u64).to_le_bytes());
    hasher.update(toml_norm.as_bytes());
    hasher.update(&[0xffu8]);

    // 워크스페이스 루트 Cargo.toml([workspace.dependencies]·[profile.release]) 및 rust-toolchain.toml 해싱 (#29):
    // 멤버 Cargo.toml 이 `.workspace = true` 상속을 사용하므로 루트 매니페스트·툴체인 변경 시에도 해시를 회전시킨다.
    // 루트 매니페스트는 헤더 문자열(`[workspace]`) 부분일치가 아니라 파일 실재로 판정한다:
    // Cargo 는 `["workspace"]` 처럼 동등한 인용 헤더도 허용하므로, 문자열 게이트를 두면 그 표기에서
    // 루트 의존성 변경이 해시에 반영되지 않는다.
    let ws_toml = base.join("../../Cargo.toml");
    if ws_toml.is_file() {
        let ws_src = fs::read_to_string(&ws_toml).unwrap_or_else(|e| {
            panic!(
                "klaw-store/build.rs: failed to read {}: {e}",
                ws_toml.display()
            )
        });
        println!("cargo:rerun-if-changed={}", ws_toml.display());
        let ws_norm = strip_toml_comments(&ws_src);
        hasher.update(b"../../Cargo.toml\0");
        hasher.update(&(ws_norm.len() as u64).to_le_bytes());
        hasher.update(ws_norm.as_bytes());
        hasher.update(&[0xffu8]);

        let ws_tc = base.join("../../rust-toolchain.toml");
        if ws_tc.is_file() {
            println!("cargo:rerun-if-changed={}", ws_tc.display());
            let tc_src = fs::read_to_string(&ws_tc).unwrap_or_else(|e| {
                panic!(
                    "klaw-store/build.rs: failed to read {}: {e}",
                    ws_tc.display()
                )
            });
            let tc_norm = strip_toml_comments(&tc_src);
            hasher.update(b"../../rust-toolchain.toml\0");
            hasher.update(&(tc_norm.len() as u64).to_le_bytes());
            hasher.update(tc_norm.as_bytes());
            hasher.update(&[0xffu8]);
        }
    }

    // 워크스페이스 또는 크레이트 Cargo.lock 내 `klaw-store` 전이 의존 클로저 해싱
    // (형제 크레이트 전용 의존 변경에는 불변, klaw-store 의존 패치 업데이트에는 즉시 갱신).
    for lock_cand in [base.join("Cargo.lock"), base.join("../../Cargo.lock")] {
        if lock_cand.is_file() {
            println!("cargo:rerun-if-changed={}", lock_cand.display());
            let lock_src = fs::read_to_string(&lock_cand).unwrap_or_else(|e| {
                panic!(
                    "klaw-store/build.rs: failed to read {}: {e}",
                    lock_cand.display()
                )
            });
            let lock_closure = extract_crate_lock_closure(&lock_src, "klaw-store");
            hasher.update(b"Cargo.lock:klaw-store\0");
            hasher.update(&(lock_closure.len() as u64).to_le_bytes());
            hasher.update(lock_closure.as_bytes());
            hasher.update(&[0xffu8]);
            break;
        }
    }

    let hex = hasher.finalize_hex();
    let sig = format!("KLW_INGEST_SRC_{}", &hex[..32]);
    println!("cargo:rustc-env=KLAW_STORE_INGEST_SRC_HASH={sig}");
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let rd = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("klaw-store/build.rs: failed to read dir {}: {e}", dir.display()));
    for ent in rd {
        let ent = ent.unwrap_or_else(|e| {
            panic!("klaw-store/build.rs: dir entry error in {}: {e}", dir.display())
        });
        let p = ent.path();
        if p.is_dir() {
            println!("cargo:rerun-if-changed={}", p.display());
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn rel_posix(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn strip_toml_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let mut in_str = false;
        let mut esc = false;
        let mut cut = line.len();
        for (idx, ch) in line.char_indices() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else if ch == '"' {
                in_str = true;
            } else if ch == '#' {
                cut = idx;
                break;
            }
        }
        let trimmed = line[..cut].trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut in_q = false;
        let mut q_esc = false;
        let mut prev_ws = false;
        for ch in trimmed.chars() {
            if in_q {
                out.push(ch);
                if q_esc {
                    q_esc = false;
                } else if ch == '\\' {
                    q_esc = true;
                } else if ch == '"' {
                    in_q = false;
                }
                prev_ws = false;
            } else if ch == '"' {
                in_q = true;
                prev_ws = false;
                out.push(ch);
            } else if ch.is_whitespace() {
                prev_ws = true;
            } else {
                if prev_ws
                    && !out.ends_with(['=', '[', ']', '{', '}', ',', '\n'])
                    && !matches!(ch, '=' | '[' | ']' | '{' | '}' | ',')
                {
                    out.push(' ');
                }
                prev_ws = false;
                out.push(ch);
            }
        }
        out.push('\n');
    }
    out
}

fn extract_crate_lock_closure(lock_src: &str, root_pkg: &str) -> String {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    #[derive(Default)]
    struct LockPkg {
        name: String,
        version: String,
        source: String,
        checksum: String,
        deps: Vec<String>,
    }

    let mut pkgs: Vec<LockPkg> = Vec::new();
    let mut cur: Option<LockPkg> = None;
    let mut in_deps = false;
    for raw_line in lock_src.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if let Some(p) = cur.take() {
                if !p.name.is_empty() {
                    pkgs.push(p);
                }
            }
            cur = Some(LockPkg::default());
            in_deps = false;
            continue;
        }
        let Some(p) = cur.as_mut() else {
            continue;
        };
        if in_deps {
            if line.starts_with(']') {
                in_deps = false;
                continue;
            }
            if let Some(s) = line.trim_end_matches(',').trim().strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
                let dep_name = s.split_whitespace().next().unwrap_or(s).to_string();
                if !dep_name.is_empty() {
                    p.deps.push(dep_name);
                }
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("name = \"").and_then(|s| s.strip_suffix('"')) {
            p.name = v.to_string();
        } else if let Some(v) = line.strip_prefix("version = \"").and_then(|s| s.strip_suffix('"')) {
            p.version = v.to_string();
        } else if let Some(v) = line.strip_prefix("source = \"").and_then(|s| s.strip_suffix('"')) {
            p.source = v.to_string();
        } else if let Some(v) = line.strip_prefix("checksum = \"").and_then(|s| s.strip_suffix('"')) {
            p.checksum = v.to_string();
        } else if let Some(rest) = line.strip_prefix("dependencies = [") {
            if let Some(inner) = rest.strip_suffix(']') {
                for item in inner.split(',') {
                    if let Some(s) = item.trim().strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
                        let dep_name = s.split_whitespace().next().unwrap_or(s).to_string();
                        if !dep_name.is_empty() {
                            p.deps.push(dep_name);
                        }
                    }
                }
            } else {
                in_deps = true;
            }
        }
    }
    if let Some(p) = cur.take() {
        if !p.name.is_empty() {
            pkgs.push(p);
        }
    }

    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, p) in pkgs.iter().enumerate() {
        by_name.entry(p.name.clone()).or_default().push(idx);
    }

    let mut visited_names: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    if by_name.contains_key(root_pkg) {
        visited_names.insert(root_pkg.to_string());
        queue.push_back(root_pkg.to_string());
    }
    while let Some(nm) = queue.pop_front() {
        if let Some(indices) = by_name.get(&nm) {
            for &idx in indices {
                for dep in &pkgs[idx].deps {
                    if visited_names.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                }
            }
        }
    }

    let mut rows: Vec<String> = Vec::new();
    for nm in visited_names {
        if nm == root_pkg {
            continue;
        }
        if let Some(indices) = by_name.get(&nm) {
            for &idx in indices {
                let p = &pkgs[idx];
                rows.push(format!(
                    "{}\t{}\t{}\t{}",
                    p.name, p.version, p.source, p.checksum
                ));
            }
        }
    }
    rows.sort();
    rows.join("\n")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    Punct(&'a str),
    Literal(&'a str),
}

impl<'a> Tok<'a> {
    fn as_str(self) -> &'a str {
        match self {
            Tok::Ident(s) | Tok::Punct(s) | Tok::Literal(s) => s,
        }
    }
}

pub fn normalize_rust_tokens(src: &str) -> String {
    let Ok(tokens) = lex_rust_tokens(src) else {
        return format!("RAW\0{src}");
    };
    let Ok(filtered) = filter_cfg_test_tokens(&tokens) else {
        return format!("RAW\0{src}");
    };
    let mut out = String::with_capacity(src.len());
    for (idx, tok) in filtered.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(tok.as_str());
    }
    out
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn prev_is_ident_byte(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return false;
    }
    let b = bytes[i - 1];
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn lex_rust_tokens(src: &str) -> Result<Vec<Tok<'_>>, ()> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1i32;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(());
            }
            continue;
        }
        if !prev_is_ident_byte(bytes, i) {
            if let Some(end) = match_raw_string(bytes, i)? {
                out.push(Tok::Literal(&src[i..end]));
                i = end;
                continue;
            }
        }
        if !prev_is_ident_byte(bytes, i)
            && bytes[i] == b'b'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
        {
            let end = match_char_literal(bytes, i + 1).ok_or(())?;
            out.push(Tok::Literal(&src[i..end]));
            i = end;
            continue;
        }
        if bytes[i] == b'"'
            || (!prev_is_ident_byte(bytes, i)
                && (bytes[i] == b'b' || bytes[i] == b'c')
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'"')
        {
            let start = i;
            if bytes[i] != b'"' {
                i += 1;
            }
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(());
                    }
                    let ch = src[i..].chars().next().ok_or(())?;
                    i += ch.len_utf8();
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch = src[i..].chars().next().ok_or(())?;
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(());
            }
            out.push(Tok::Literal(&src[start..i]));
            continue;
        }
        if bytes[i] == b'\'' {
            if let Some(end) = match_char_literal(bytes, i) {
                out.push(Tok::Literal(&src[i..end]));
                i = end;
                continue;
            }
            if let Some(ch) = src[i + 1..].chars().next() {
                if ch.is_alphabetic() || ch == '_' {
                    let mut j = i + 1 + ch.len_utf8();
                    while j < bytes.len() {
                        let c = src[j..].chars().next().unwrap();
                        if is_ident_char(c) {
                            j += c.len_utf8();
                        } else {
                            break;
                        }
                    }
                    out.push(Tok::Literal(&src[i..j]));
                    i = j;
                    continue;
                }
            }
            out.push(Tok::Punct("'"));
            i += 1;
            continue;
        }
        let ch = src[i..].chars().next().ok_or(())?;
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if is_ident_char(ch) {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                if is_ident_char(c) {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            out.push(Tok::Ident(&src[start..i]));
            continue;
        }
        let rem = &src[i..];
        let multi = [
            "<<=", ">>=", "..=", "...", "&&", "||", "<<", ">>", "<=", ">=", "==", "!=", "->",
            "=>", "::", "..", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
        ];
        if let Some(op) = multi.into_iter().find(|op| rem.starts_with(op)) {
            out.push(Tok::Punct(op));
            i += op.len();
        } else {
            let len = ch.len_utf8();
            out.push(Tok::Punct(&src[i..i + len]));
            i += len;
        }
    }
    Ok(out)
}

fn match_raw_string(bytes: &[u8], i: usize) -> Result<Option<usize>, ()> {
    let mut j = i;
    if bytes[j] == b'b' || bytes[j] == b'c' {
        j += 1;
        if j >= bytes.len() {
            return Ok(None);
        }
    }
    if bytes[j] != b'r' {
        return Ok(None);
    }
    j += 1;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return Ok(None);
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut ok = true;
            for k in 0..hashes {
                if j + 1 + k >= bytes.len() || bytes[j + 1 + k] != b'#' {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Ok(Some(j + 1 + hashes));
            }
        }
        j += 1;
    }
    Err(())
}

fn match_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 2 >= bytes.len() {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        let mut j = i + 2;
        while j < bytes.len() && j <= i + 16 {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            if bytes[j] == b'\n' || bytes[j] == b'\r' {
                return None;
            }
            j += 1;
        }
        None
    } else {
        let s = std::str::from_utf8(&bytes[i + 1..]).ok()?;
        let ch = s.chars().next()?;
        if ch == '\'' || ch == '\n' || ch == '\r' {
            return None;
        }
        let after = i + 1 + ch.len_utf8();
        (after < bytes.len() && bytes[after] == b'\'').then_some(after + 1)
    }
}

fn filter_cfg_test_tokens<'a>(tokens: &[Tok<'a>]) -> Result<Vec<Tok<'a>>, ()> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        if match_outer_attr(tokens, i)?.is_some() {
            let mut j = i;
            let mut has_test_cfg = false;
            while let Some(attr_end) = match_outer_attr(tokens, j)? {
                if is_test_only_cfg(&tokens[j + 2..attr_end - 1]) {
                    has_test_cfg = true;
                }
                j = attr_end;
            }
            if has_test_cfg {
                i = skip_annotated_item(tokens, j)?;
                continue;
            }
            out.extend_from_slice(&tokens[i..j]);
            i = j;
            continue;
        }
        out.push(tokens[i]);
        i += 1;
    }
    Ok(out)
}

fn match_outer_attr(tokens: &[Tok<'_>], i: usize) -> Result<Option<usize>, ()> {
    if i + 2 >= tokens.len() || tokens[i] != Tok::Punct("#") || tokens[i + 1] != Tok::Punct("[") {
        return Ok(None);
    }
    let mut d = 0i32;
    let mut j = i + 1;
    while j < tokens.len() {
        match tokens[j] {
            Tok::Punct("[") => d += 1,
            Tok::Punct("]") => {
                d -= 1;
                if d == 0 {
                    return Ok(Some(j + 1));
                }
            }
            _ => {}
        }
        j += 1;
    }
    Err(())
}

fn is_test_only_cfg(inner: &[Tok<'_>]) -> bool {
    if inner.len() < 4
        || inner[0] != Tok::Ident("cfg")
        || inner[1] != Tok::Punct("(")
        || inner[inner.len() - 1] != Tok::Punct(")")
    {
        return false;
    }
    let args = &inner[2..inner.len() - 1];
    if args == [Tok::Ident("test")] {
        return true;
    }
    if args.len() >= 4
        && args[0] == Tok::Ident("all")
        && args[1] == Tok::Punct("(")
        && args[args.len() - 1] == Tok::Punct(")")
    {
        let mut depth = 0i32;
        for sl in args[2..args.len() - 1].split(|t| match t {
            Tok::Punct("(") => {
                depth += 1;
                false
            }
            Tok::Punct(")") => {
                depth -= 1;
                false
            }
            Tok::Punct(",") if depth == 0 => true,
            _ => false,
        }) {
            if sl == [Tok::Ident("test")] {
                return true;
            }
        }
    }
    false
}

fn skip_annotated_item(tokens: &[Tok<'_>], start: usize) -> Result<usize, ()> {
    let mut j = start;
    if j < tokens.len() && tokens[j] == Tok::Ident("pub") {
        j += 1;
        if j < tokens.len() && tokens[j] == Tok::Punct("(") {
            let mut d = 0i32;
            while j < tokens.len() {
                match tokens[j] {
                    Tok::Punct("(") => d += 1,
                    Tok::Punct(")") => {
                        d -= 1;
                        if d == 0 {
                            j += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
        }
    }
    while j < tokens.len() {
        match tokens[j] {
            Tok::Ident("default") | Tok::Ident("async") | Tok::Ident("unsafe") => j += 1,
            Tok::Ident("extern") => {
                j += 1;
                if j < tokens.len() && matches!(tokens[j], Tok::Literal(_)) {
                    j += 1;
                }
            }
            _ => break,
        }
    }
    if j >= tokens.len() {
        return Err(());
    }
    let must_semi = match tokens[j] {
        Tok::Ident("use") | Tok::Ident("type") | Tok::Ident("static") => true,
        Tok::Ident("const") => !matches!(
            tokens.get(j + 1).copied(),
            Some(Tok::Ident("fn"))
                | Some(Tok::Ident("unsafe"))
                | Some(Tok::Ident("async"))
                | Some(Tok::Ident("extern"))
        ),
        _ => false,
    };
    let is_macro = tokens[j] == Tok::Ident("macro_rules");
    let (mut p, mut b, mut c) = (0i32, 0i32, 0i32);
    let mut k = j;
    while k < tokens.len() {
        match tokens[k] {
            Tok::Punct("(") => p += 1,
            Tok::Punct(")") => {
                p -= 1;
                if p < 0 {
                    return Err(());
                }
            }
            Tok::Punct("[") => b += 1,
            Tok::Punct("]") => {
                b -= 1;
                if b < 0 {
                    return Err(());
                }
            }
            Tok::Punct("{") => c += 1,
            Tok::Punct("}") => {
                c -= 1;
                if c < 0 {
                    return Err(());
                }
                if !must_semi && c == 0 && p == 0 && b == 0 {
                    if is_macro && tokens.get(k + 1) == Some(&Tok::Punct(";")) {
                        return Ok(k + 2);
                    }
                    return Ok(k + 1);
                }
            }
            Tok::Punct(";") if p == 0 && b == 0 && c == 0 => return Ok(k + 1),
            _ => {}
        }
        k += 1;
    }
    Err(())
}

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for (&wi, &ki) in w.iter().zip(Self::K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            Self::compress(&mut self.h, &block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.h, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.h, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.h, &block);

        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for word in self.h {
            for byte in word.to_be_bytes() {
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
        out
    }
}
