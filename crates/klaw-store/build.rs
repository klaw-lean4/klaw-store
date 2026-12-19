use std::fs;
use std::path::Path;

/// `src/ingest.rs`, `src/manifest.rs`, `src/pack.rs` 의 정규화 소스 해시로
/// `KLAW_STORE_INGEST_SRC_HASH` 를 자동 생성한다 (#18, #19).
/// 주석·비유의미 공백·`#[cfg(test)]` 꼬리를 제거해 의미 토큰 기준으로만 해싱한다.
fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let base = Path::new(&manifest_dir);
    let files = [
        "src/ingest.rs",
        "src/manifest.rs",
        "src/pack.rs",
    ];
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a 64-bit
    let mut h2: u64 = 0x1000_0000_01b3_1991;
    for rel in files {
        let p = base.join(rel);
        println!("cargo:rerun-if-changed={}", p.display());
        let src = fs::read_to_string(&p).unwrap_or_default();
        let norm = strip_rust_for_hash(&src);
        for b in rel.as_bytes() {
            h1 ^= u64::from(*b);
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
            h2 ^= u64::from(*b);
            h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        for b in [0u8] {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
        }
        for b in norm.as_bytes() {
            h1 ^= u64::from(*b);
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
            h2 ^= u64::from(*b).rotate_left(17);
            h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }
    let sig = format!("KLW_INGEST_SRC_{h1:016x}{h2:016x}");
    println!("cargo:rustc-env=KLAW_STORE_INGEST_SRC_HASH={sig}");
}

fn strip_rust_for_hash(src: &str) -> String {
    let code = src.split_once("#[cfg(test)]").map(|(a, _)| a).unwrap_or(src);
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut prev_ws = false;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&code[start..i]);
            prev_ws = false;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            prev_ws = true;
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
            prev_ws = true;
            continue;
        }
        let ch = code[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            prev_ws = true;
        } else {
            let is_ident = |c: char| c.is_alphanumeric() || c == '_';
            if prev_ws && out.chars().last().is_some_and(is_ident) && is_ident(ch) {
                out.push(' ');
            }
            out.push(ch);
            prev_ws = false;
        }
        i += ch.len_utf8();
    }
    out
}
