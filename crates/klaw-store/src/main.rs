//! `klaw-store` CLI (`#388` Part 2):
//! - `klaw-store verify [--store] <STORE_DIR>`
//! - `klaw-store ingest --build-out <OUT_DIR> --store <STORE_DIR> [--snap-date YYYY-MM-DD] [--kind KIND] [--abrv CATALOG.jsonl] [--case-meta-dir SNAP_PREC_DIR]`
//! - `klaw-store attach-cases --store <STORE_DIR> --case-meta-dir SNAP_PREC_DIR`
//! - `klaw-store merge --sub-stores <DIR1,DIR2,...> --store <STORE_DIR> [--snap-date YYYY-MM-DD] [--abrv CATALOG.jsonl]`
//! - `klaw-store export-report --store <STORE_DIR> --out <OUT_DIR>`
//! - `klaw-store export-lean --store <STORE_DIR> --out <OUT_DIR>`

use klaw_store::export::{export_lean, export_report};
use klaw_store::ingest::{
    case_meta_bytes, collect_case_meta, ingest_build_dir_with_options, merge_sub_stores,
};
use klaw_store::manifest::{attach_cases_generation, verify_store};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage:\n  klaw-store --cache-sig\n  klaw-store verify [--store] <STORE_DIR>\n  klaw-store ingest --build-out <OUT_DIR> --store <STORE_DIR> [--snap-date YYYY-MM-DD] [--kind KIND] [--abrv CATALOG.jsonl] [--case-meta-dir SNAP_PREC_DIR]\n  klaw-store attach-cases --store <STORE_DIR> --case-meta-dir SNAP_PREC_DIR\n  klaw-store merge --sub-stores <DIR1,DIR2,...> --store <STORE_DIR> [--snap-date YYYY-MM-DD] [--abrv CATALOG.jsonl]\n  klaw-store export-report --store <STORE_DIR> --out <OUT_DIR>\n  klaw-store export-lean --store <STORE_DIR> --out <OUT_DIR>"
    );
}

/// `--abrv` 카탈로그를 스토어의 `_ls_abrv.jsonl`로 원자적으로 복사한다. 실패를 버리면
/// 옛 파일 기준으로 지문이 맞아 적재·병합을 건너뛰므로, 실패는 오류로 드러낸다.
/// 같은 파일이면 먼저 절삭하지 않도록 거부하고, 임시 파일에 복사한 뒤 rename으로 교체한다.
fn copy_abrv_catalog(src: &str, store_dir: &str) -> Result<(), String> {
    use std::io::Write;
    let store = Path::new(store_dir);
    let src_path = Path::new(src);
    let md = std::fs::metadata(src_path)
        .map_err(|e| format!("--abrv 원본을 열 수 없음: {src}: {e}"))?;
    if !md.is_file() {
        return Err(format!("--abrv 원본이 파일이 아니다: {src}"));
    }
    std::fs::create_dir_all(store).map_err(|e| format!("스토어 디렉터리 생성 실패: {e}"))?;
    let dst = store.join("_ls_abrv.jsonl");
    if let (Ok(src_canon), Ok(dst_canon)) =
        (std::fs::canonicalize(src_path), std::fs::canonicalize(&dst))
    {
        if src_canon == dst_canon {
            return Err("--abrv 원본과 대상이 같은 파일이다".into());
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut tmp_opt: Option<(PathBuf, std::fs::File)> = None;
    for attempt in 0..100u32 {
        let tmp = store.join(format!(
            "._ls_abrv.jsonl.{}.{}.{}.tmp",
            std::process::id(),
            nanos,
            attempt
        ));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => {
                tmp_opt = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("--abrv 임시 파일 생성 실패: {e}")),
        }
    }
    let Some((tmp_path, mut tmp_f)) = tmp_opt else {
        return Err("--abrv 임시 파일 이름을 만들지 못했다".into());
    };
    let copied = (|| -> std::io::Result<()> {
        let mut src_f = std::fs::File::open(src_path)?;
        std::io::copy(&mut src_f, &mut tmp_f)?;
        tmp_f.flush()?;
        tmp_f.sync_all()?;
        Ok(())
    })();
    drop(tmp_f);
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("--abrv 복사 실패: {e}"));
    }
    if let Err(e) = std::fs::rename(&tmp_path, &dst) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("--abrv 교체 실패: {e}"));
    }
    Ok(())
}

fn cache_sig_json() -> String {
    let h = env!("KLAW_STORE_INGEST_SRC_HASH");
    format!(
        "{{\"bin\":\"klaw-store\",\"schema\":1,\"code_sem_hash\":\"{h}\",\"sub_hashes\":{{\"ingest\":\"{h}\"}}}}"
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--cache-sig") => {
            if args.len() != 1 {
                usage();
                return ExitCode::from(2);
            }
            println!("{}", cache_sig_json());
            return ExitCode::SUCCESS;
        }
        Some("verify") => {
            let store_opt = if args.len() == 2 && !args[1].starts_with('-') {
                Some(args[1].as_str())
            } else if args.len() == 3 && args[1] == "--store" {
                Some(args[2].as_str())
            } else {
                None
            };
            let Some(sdir) = store_opt else {
                usage();
                return ExitCode::from(2);
            };
            match verify_store(Path::new(sdir)) {
                Ok((m, _)) => {
                    println!(
                        "klaw-store verify OK (v{}, snap={}, laws={}, arts={}, edges={}, ext={}, units_uniq={}, norms={}, conflicts={}, cases={})",
                        m.version,
                        m.snap_date,
                        m.laws_count,
                        m.arts_count,
                        m.edges_count,
                        m.ext_sentinels_count,
                        m.unique_units_count,
                        m.norms_count,
                        m.conflicts_count,
                        m.cases_count
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("klaw-store verify FAIL: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("ingest") => {
            let mut build_out: Option<String> = None;
            let mut store_dir: Option<String> = None;
            let mut snap_date: Option<String> = None;
            let mut kind: Option<String> = None;
            let mut abrv_file: Option<String> = None;
            let mut case_meta_dir: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--build-out" if i + 1 < args.len() => {
                        build_out = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--store" if i + 1 < args.len() => {
                        store_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--snap-date" if i + 1 < args.len() => {
                        snap_date = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--kind" if i + 1 < args.len() => {
                        kind = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--abrv" if i + 1 < args.len() => {
                        abrv_file = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--case-meta-dir" if i + 1 < args.len() => {
                        case_meta_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("알 수 없는 인자: {other}");
                        usage();
                        return ExitCode::from(2);
                    }
                }
            }
            let (Some(bout), Some(sdir)) = (build_out, store_dir) else {
                usage();
                return ExitCode::from(2);
            };
            if let Some(af) = &abrv_file {
                if let Err(e) = copy_abrv_catalog(af, &sdir) {
                    eprintln!("klaw-store: {e}");
                    return ExitCode::from(1);
                }
            }
            match ingest_build_dir_with_options(
                Path::new(&bout),
                Path::new(&sdir),
                snap_date.as_deref(),
                kind.as_deref(),
                case_meta_dir.as_deref().map(Path::new),
            ) {
                Ok(m) => {
                    println!(
                        "klaw-store ingest OK (v{}, laws={}, arts={}, edges={}, units={}/{}, norms={}, conflicts={}, cases={})",
                        m.version,
                        m.laws_count,
                        m.arts_count,
                        m.edges_count,
                        m.unique_units_count,
                        m.total_units_count,
                        m.norms_count,
                        m.conflicts_count,
                        m.cases_count
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("klaw-store ingest FAIL: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("attach-cases") => {
            let mut store_dir: Option<String> = None;
            let mut case_meta_dir: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--store" if i + 1 < args.len() => {
                        if store_dir.is_some() {
                            eprintln!("중복 인자: --store");
                            usage();
                            return ExitCode::from(2);
                        }
                        store_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--case-meta-dir" if i + 1 < args.len() => {
                        if case_meta_dir.is_some() {
                            eprintln!("중복 인자: --case-meta-dir");
                            usage();
                            return ExitCode::from(2);
                        }
                        case_meta_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("알 수 없는 인자: {other}");
                        usage();
                        return ExitCode::from(2);
                    }
                }
            }
            let (Some(sdir), Some(meta)) = (store_dir, case_meta_dir) else {
                usage();
                return ExitCode::from(2);
            };
            if sdir.trim().is_empty() || meta.trim().is_empty() {
                eprintln!("빈 경로 인자는 허용되지 않습니다");
                usage();
                return ExitCode::from(2);
            }
            let run = collect_case_meta(Path::new(&meta)).and_then(|cases| {
                let bytes = case_meta_bytes(&cases)?;
                attach_cases_generation(Path::new(&sdir), &bytes, cases.len())
            });
            match run {
                Ok(m) => {
                    println!(
                        "klaw-store attach-cases OK (v{}, laws={}, cases={})",
                        m.version, m.laws_count, m.cases_count
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("klaw-store attach-cases FAIL: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("merge") => {
            let mut sub_stores_csv: Option<String> = None;
            let mut store_dir: Option<String> = None;
            let mut snap_date: Option<String> = None;
            let mut abrv_file: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--sub-stores" if i + 1 < args.len() => {
                        sub_stores_csv = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--store" if i + 1 < args.len() => {
                        store_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--snap-date" if i + 1 < args.len() => {
                        snap_date = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--abrv" if i + 1 < args.len() => {
                        abrv_file = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("알 수 없는 인자: {other}");
                        usage();
                        return ExitCode::from(2);
                    }
                }
            }
            let (Some(subs_raw), Some(sdir)) = (sub_stores_csv, store_dir) else {
                usage();
                return ExitCode::from(2);
            };
            if let Some(af) = &abrv_file {
                if let Err(e) = copy_abrv_catalog(af, &sdir) {
                    eprintln!("klaw-store: {e}");
                    return ExitCode::from(1);
                }
            }
            let subs: Vec<PathBuf> = subs_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
            match merge_sub_stores(&subs, Path::new(&sdir), snap_date.as_deref()) {
                Ok(m) => {
                    println!(
                        "klaw-store merge OK (v{}, laws={}, arts={}, edges={}, ext={}, units={}/{}, norms={}, conflicts={}, cases={})",
                        m.version,
                        m.laws_count,
                        m.arts_count,
                        m.edges_count,
                        m.ext_sentinels_count,
                        m.unique_units_count,
                        m.total_units_count,
                        m.norms_count,
                        m.conflicts_count,
                        m.cases_count
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("klaw-store merge FAIL: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some(sub @ ("export-report" | "export-lean")) => {
            let mut store_dir: Option<String> = None;
            let mut out_dir: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--store" if i + 1 < args.len() => {
                        if store_dir.is_some() {
                            eprintln!("중복 인자: --store");
                            usage();
                            return ExitCode::from(2);
                        }
                        store_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        if out_dir.is_some() {
                            eprintln!("중복 인자: --out");
                            usage();
                            return ExitCode::from(2);
                        }
                        out_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("알 수 없는 인자: {other}");
                        usage();
                        return ExitCode::from(2);
                    }
                }
            }
            let (Some(sdir), Some(odir)) = (store_dir, out_dir) else {
                usage();
                return ExitCode::from(2);
            };
            if sub == "export-report" {
                match export_report(Path::new(&sdir), Path::new(&odir)) {
                    Ok(b) => {
                        println!(
                            "klaw-store export-report OK (v{}, snap={}, files={})",
                            b.store_version,
                            b.snap_date,
                            b.files.len()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("klaw-store export-report FAIL: {e}");
                        ExitCode::from(1)
                    }
                }
            } else {
                match export_lean(Path::new(&sdir), Path::new(&odir)) {
                    Ok(m) => {
                        println!(
                            "klaw-store export-lean OK (v{}, snap={}, laws={}, arts={}, edges={}, norms={}, conflicts={})",
                            m.store_version,
                            m.snap_date,
                            m.laws_count,
                            m.arts_count,
                            m.edges_count,
                            m.norms_count,
                            m.conflicts_count
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("klaw-store export-lean FAIL: {e}");
                        ExitCode::from(1)
                    }
                }
            }
        }
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "klaw_store_main_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn copy_abrv_catalog_rejects_same_path_and_keeps_content() {
        let d = tmp_dir("same");
        let store = d.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let abrv = store.join("_ls_abrv.jsonl");
        let body = "{\"law_id\":\"001\",\"abrv\":\"가\",\"name\":\"가법\"}\n";
        std::fs::write(&abrv, body).unwrap();
        let err = copy_abrv_catalog(abrv.to_str().unwrap(), store.to_str().unwrap()).unwrap_err();
        assert!(err.contains("같은 파일"), "{err}");
        assert_eq!(std::fs::read_to_string(&abrv).unwrap(), body);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn copy_abrv_catalog_replaces_atomically_and_failure_keeps_old_file() {
        let d = tmp_dir("replace");
        let store = d.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let old = store.join("_ls_abrv.jsonl");
        std::fs::write(&old, "old\n").unwrap();
        // 없는 원본: 오류를 내고 기존 파일을 그대로 둔다.
        let err = copy_abrv_catalog(
            d.join("missing.jsonl").to_str().unwrap(),
            store.to_str().unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("--abrv"), "{err}");
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "old\n");
        // 정상 복사: 내용이 바뀌고 임시 파일이 남지 않는다.
        let src = d.join("catalog.jsonl");
        std::fs::write(&src, "new\n").unwrap();
        copy_abrv_catalog(src.to_str().unwrap(), store.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "new\n");
        let leftovers: Vec<_> = std::fs::read_dir(&store)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn inv10_cache_sig_json_schema_and_ingest_hash() {
        let raw = cache_sig_json();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(v["bin"], "klaw-store");
        assert_eq!(v["schema"], 1);
        let h = v["code_sem_hash"].as_str().expect("code_sem_hash str");
        assert!(h.starts_with("KLW_INGEST_SRC_"), "unexpected prefix: {h}");
        assert_eq!(v["sub_hashes"]["ingest"].as_str(), Some(h));
        assert_eq!(h, env!("KLAW_STORE_INGEST_SRC_HASH"));
    }

    #[test]
    fn stage0_repro_build_rs_scope_truncation_and_silent_missing_file() {
        use std::process::Command;
        let tmp = std::env::temp_dir().join(format!("klaw_store_stage0_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("src")).unwrap();

        let build_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs");
        let bin_ext = if cfg!(windows) { ".exe" } else { "" };
        let runner = tmp.join(format!("build_runner{bin_ext}"));
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let status = Command::new(rustc)
            .arg("--edition=2021")
            .arg(&build_rs)
            .arg("-o")
            .arg(&runner)
            .status()
            .expect("compile build.rs");
        assert!(status.success(), "build.rs standalone compile failed");

        let run_sig = |dir: &Path| -> Result<String, i32> {
            let out = Command::new(&runner)
                .env("CARGO_MANIFEST_DIR", dir)
                .output()
                .expect("run build_runner");
            if !out.status.success() {
                return Err(out.status.code().unwrap_or(1));
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            let line = stdout
                .lines()
                .find_map(|l| l.strip_prefix("cargo:rustc-env=KLAW_STORE_INGEST_SRC_HASH="))
                .expect("rustc-env line")
                .to_string();
            Ok(line)
        };

        // 반례 1: 필수 소스 파일 누락 시 빈 문자열 침묵 해싱 대신 빌드 실패해야 함
        let missing_res = run_sig(&tmp);
        assert!(
            missing_res.is_err(),
            "missing source files must fail build.rs instead of silent empty hashing"
        );

        for f in [
            "ingest.rs",
            "law_slices.rs",
            "manifest.rs",
            "pack.rs",
            "norms_idx.rs",
            "search_idx.rs",
            "graph.rs",
            "key.rs",
            "seal.rs",
            "main.rs",
            "lib.rs",
        ] {
            std::fs::write(tmp.join("src").join(f), "pub fn base() -> u32 { 1 }\n").unwrap();
        }
        std::fs::write(tmp.join("Cargo.toml"), "[package]\nname=\"klaw-store\"\nversion=\"0.1.0\"\n").unwrap();
        let h_base = run_sig(&tmp).expect("valid tree must succeed");

        // 반례 2 (#19 완료 조건): norms_idx.rs / search_idx.rs 변경 시 해시가 갱신되어야 함
        std::fs::write(tmp.join("src/norms_idx.rs"), "pub fn base() -> u32 { 2 }\n").unwrap();
        let h_norms = run_sig(&tmp).unwrap();
        assert_ne!(h_base, h_norms, "norms_idx.rs change must update ingest code_sem_hash");

        // 반례 3: #[cfg(test)] 뒤 프로덕션 코드 절단 금지
        std::fs::write(
            tmp.join("src/ingest.rs"),
            "#[cfg(test)]\nfn t() {}\npub fn prod() -> u32 { 10 }\n",
        )
        .unwrap();
        let h_mid1 = run_sig(&tmp).unwrap();
        std::fs::write(
            tmp.join("src/ingest.rs"),
            "#[cfg(test)]\nfn t() {}\npub fn prod() -> u32 { 20 }\n",
        )
        .unwrap();
        let h_mid2 = run_sig(&tmp).unwrap();
        assert_ne!(h_mid1, h_mid2, "production code after #[cfg(test)] must not be truncated");

        // 반례 4: 토큰 경계 접힘 금지 (`a && b` vs `a & &b`)
        std::fs::write(tmp.join("src/ingest.rs"), "pub fn f(a: bool, b: bool) -> bool { a && b }\n").unwrap();
        let h_tok1 = run_sig(&tmp).unwrap();
        std::fs::write(tmp.join("src/ingest.rs"), "pub fn f(a: bool, b: bool) -> bool { a & &b }\n").unwrap();
        let h_tok2 = run_sig(&tmp).unwrap();
        assert_ne!(h_tok1, h_tok2, "`&&` vs `& &` must produce distinct hashes");

        // 음성 대조 (INV-10): 주석·공백·#[cfg(test)] 내부 수정 및 TOML 주석 수정은 해시 불변이어야 함
        std::fs::write(
            tmp.join("src/search_idx.rs"),
            "// comment 1\npub fn idx(x: char) -> bool { x == '\"' }\n#[cfg(test)]\nmod tests { #[test] fn t() { assert_eq!(1, 1); } }\n",
        )
        .unwrap();
        let h_cos1 = run_sig(&tmp).unwrap();
        std::fs::write(
            tmp.join("src/search_idx.rs"),
            "/* block comment */\npub   fn   idx ( x : char ) -> bool { x == '\"' }\n#[cfg(test)]\nmod tests { #[test] fn t() { assert_eq!(2, 2); } }\n",
        )
        .unwrap();
        std::fs::write(tmp.join("Cargo.toml"), "# toml comment\n[package]\nname = \"klaw-store\" # inline comment\nversion = \"0.1.0\"\n").unwrap();
        std::fs::write(tmp.join("src/bench.rs"), "pub fn bench_only() -> u32 { 999 }\n").unwrap();
        std::fs::write(
            tmp.join("src/search_idx.rs"),
            "/* block comment */\npub   fn   idx ( x : char ) -> bool { x == '\"' }\n#[allow(dead_code)]\n#[cfg(test)]\nmod tests { #[test] fn t() { assert_eq!(2, 2); } }\n",
        )
        .unwrap();
        let h_cos2 = run_sig(&tmp).unwrap();
        assert_eq!(h_cos1, h_cos2, "comment/ws/cfg(test)/bench.rs/TOML-comment changes must preserve ingest hash");

        // 양성 대조: Cargo.lock 의 klaw-store 의존 패치는 해시를 갱신하되, 형제 크레이트(klaw-serve) 전용 의존 변경은 해시를 유지해야 함
        let lock_v1 = concat!(
            "[[package]]\nname = \"klaw-store\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde_json\",\n]\n\n",
            "[[package]]\nname = \"serde_json\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1111\"\n\n",
            "[[package]]\nname = \"klaw-serve\"\nversion = \"0.1.0\"\ndependencies = [\n \"only_serve_dep\",\n]\n\n",
            "[[package]]\nname = \"only_serve_dep\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaaa\"\n"
        );
        std::fs::write(tmp.join("Cargo.lock"), lock_v1).unwrap();
        let h_lock1 = run_sig(&tmp).unwrap();
        let lock_sibling_only = lock_v1.replace("checksum = \"aaaa\"", "checksum = \"bbbb\"");
        std::fs::write(tmp.join("Cargo.lock"), &lock_sibling_only).unwrap();
        let h_lock_sib = run_sig(&tmp).unwrap();
        assert_eq!(h_lock1, h_lock_sib, "sibling-only Cargo.lock update must preserve klaw-store hash");
        let lock_store_dep = lock_v1.replace("checksum = \"1111\"", "checksum = \"2222\"");
        std::fs::write(tmp.join("Cargo.lock"), &lock_store_dep).unwrap();
        let h_lock2 = run_sig(&tmp).unwrap();
        assert_ne!(h_lock1, h_lock2, "klaw-store transitive Cargo.lock update must update ingest hash");

        // 양성·음성 대조 (#29): 워크스페이스 레이아웃(ws/crates/klaw-store)에서 루트 Cargo.toml·rust-toolchain.toml
        // 의미 변경은 해시를 회전시키고, 루트 TOML 주석/공백 변경은 해시를 보존해야 함
        let ws_crate = tmp.join("ws/crates/klaw-store");
        std::fs::create_dir_all(ws_crate.join("src")).unwrap();
        for f in [
            "ingest.rs",
            "law_slices.rs",
            "manifest.rs",
            "pack.rs",
            "norms_idx.rs",
            "search_idx.rs",
            "graph.rs",
            "key.rs",
            "seal.rs",
            "main.rs",
            "lib.rs",
        ] {
            std::fs::write(ws_crate.join("src").join(f), "pub fn base() -> u32 { 1 }\n").unwrap();
        }
        std::fs::write(
            ws_crate.join("Cargo.toml"),
            "[package]\nname = \"klaw-store\"\nversion.workspace = true\n[dependencies]\nserde.workspace = true\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("ws/Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"derive\"] }\n[profile.release]\noverflow-checks = true\ndebug-assertions = true\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("ws/rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.1\"\n",
        )
        .unwrap();
        std::fs::write(tmp.join("ws/Cargo.lock"), lock_v1).unwrap();
        let h_ws1 = run_sig(&ws_crate).unwrap();

        // NEG: 루트 Cargo.toml·rust-toolchain.toml 주석 변경은 해시 불변
        std::fs::write(
            tmp.join("ws/Cargo.toml"),
            "# root comment\n[workspace]\nmembers = [\"crates/*\"] # inline\nresolver = \"2\"\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"derive\"] }\n[profile.release]\noverflow-checks = true\ndebug-assertions = true\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("ws/rust-toolchain.toml"),
            "# tc comment\n[toolchain]\nchannel = \"1.100.1\"\n",
        )
        .unwrap();
        let h_ws_comment = run_sig(&ws_crate).unwrap();
        assert_eq!(h_ws1, h_ws_comment, "workspace root TOML comment changes must preserve ingest hash");

        // POS 1: 루트 [workspace.dependencies] 피처 변경 시 해시 회전
        std::fs::write(
            tmp.join("ws/Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"derive\", \"rc\"] }\n[profile.release]\noverflow-checks = true\ndebug-assertions = true\n",
        )
        .unwrap();
        let h_ws_feat = run_sig(&ws_crate).unwrap();
        assert_ne!(h_ws1, h_ws_feat, "workspace.dependencies feature change must rotate ingest hash");

        // POS 2: rust-toolchain.toml 채널 변경 시 해시 회전
        std::fs::write(
            tmp.join("ws/rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.2\"\n",
        )
        .unwrap();
        let h_ws_tc = run_sig(&ws_crate).unwrap();
        assert_ne!(h_ws_feat, h_ws_tc, "rust-toolchain.toml channel change must rotate ingest hash");

        // POS 3 (validNB): Cargo 가 허용하는 동등한 `["workspace"]` 인용 헤더 표기에서도
        // 루트 Cargo.toml 변경이 해시에 반영되어야 함(헤더 문자열 부분일치 게이트면 누락)
        std::fs::write(
            tmp.join("ws/Cargo.toml"),
            "[\"workspace\"]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"derive\"] }\n[profile.release]\noverflow-checks = true\ndebug-assertions = true\n",
        )
        .unwrap();
        let h_ws_quoted = run_sig(&ws_crate).unwrap();
        assert_ne!(
            h_ws_tc, h_ws_quoted,
            "quoted `[\"workspace\"]` header root manifest must be hashed, not skipped"
        );
        // NEG: 인용 헤더 표기에서도 루트 TOML 주석 변경은 해시 불변
        std::fs::write(
            tmp.join("ws/Cargo.toml"),
            "# root comment\n[\"workspace\"]\nmembers = [\"crates/*\"] # inline\nresolver = \"2\"\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"derive\"] }\n[profile.release]\noverflow-checks = true\ndebug-assertions = true\n",
        )
        .unwrap();
        let h_ws_quoted_comment = run_sig(&ws_crate).unwrap();
        assert_eq!(
            h_ws_quoted, h_ws_quoted_comment,
            "quoted workspace root TOML comment changes must preserve ingest hash"
        );
        // POS: 인용 헤더 표기에서 루트 의존성 피처 변경 시 해시 회전
        std::fs::write(
            tmp.join("ws/Cargo.toml"),
            "[\"workspace\"]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"derive\", \"rc\"] }\n[profile.release]\noverflow-checks = true\ndebug-assertions = true\n",
        )
        .unwrap();
        let h_ws_quoted_feat = run_sig(&ws_crate).unwrap();
        assert_ne!(
            h_ws_quoted, h_ws_quoted_feat,
            "workspace.dependencies change under quoted `[\"workspace\"]` header must rotate ingest hash"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
