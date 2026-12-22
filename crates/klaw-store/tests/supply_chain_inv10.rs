//! 이슈 #29 공급망·워크플로·매니페스트 고정 INV-10 음성·양성 대조 시험 (`INV-06`, `INV-08`, `INV-10`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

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

fn is_lower_hex_40(s: &str) -> bool {
    s.len() == 40
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && !s.bytes().all(|b| b == b'0')
}

fn audit_supply_chain(root: &Path) -> Vec<String> {
    let mut errs = Vec::new();

    // 1. Workflows: 40-char lowercase commit SHA pinning & top-level `permissions: contents: read`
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
        let mut in_run_block: Option<usize> = None;
        let mut uses_count = 0usize;

        for (idx, raw) in text.lines().enumerate() {
            let indent = raw.len() - raw.trim_start_matches(' ').len();
            if let Some(r_indent) = in_run_block {
                if raw.trim().is_empty() || indent > r_indent {
                    continue;
                }
                in_run_block = None;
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
                        errs.push(format!("{name}:{}: non-minimal permission `{trimmed}`", idx + 1));
                    }
                    continue;
                }
            }
            if indent == 0 && trimmed == "permissions:" {
                saw_top_perm = true;
                in_top_perm = true;
                continue;
            }
            let candidate = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim_start();
            let key_indent = raw.len() - raw.trim_start_matches([' ', '-']).len();
            if let Some(rest) = candidate.strip_prefix("run:") {
                let r = rest.trim();
                if r.starts_with('|') || r.starts_with('>') {
                    in_run_block = Some(key_indent);
                }
                continue;
            }
            if let Some(rest) = candidate.strip_prefix("uses:") {
                uses_count += 1;
                let target = rest.trim().trim_matches(['"', '\'']);
                match target.rsplit_once('@') {
                    Some((act, sha)) if act.contains('/') && is_lower_hex_40(sha) => {}
                    _ => errs.push(format!(
                        "{name}:{}: unpinned action `{target}` (expected 40-char lowercase SHA)",
                        idx + 1
                    )),
                }
            }
        }
        if !saw_top_perm || !top_contents_read {
            errs.push(format!("{name}: missing top-level `permissions: contents: read`"));
        }
        if uses_count == 0 {
            errs.push(format!("{name}: zero `uses:` steps"));
        }
    }

    // 2. Dependabot
    let dep_path = root.join(".github/dependabot.yml");
    match fs::read_to_string(&dep_path) {
        Ok(dep) => {
            for req in [
                "version: 2",
                "package-ecosystem: \"cargo\"",
                "package-ecosystem: \"github-actions\"",
                "rustcrypto-digest:",
                "\"sha2\"",
                "\"md-5\"",
            ] {
                if !dep.contains(req) {
                    errs.push(format!("dependabot.yml missing `{req}`"));
                }
            }
            let target_count = dep
                .lines()
                .filter(|l| strip_yaml_comment(l).trim() == "target-branch: \"develop\"")
                .count();
            if target_count != 2 {
                errs.push(format!(
                    "dependabot.yml must pin both ecosystems to target-branch \"develop\" (got {target_count})"
                ));
            }
            let weekly_count = dep
                .lines()
                .filter(|l| strip_yaml_comment(l).trim() == "interval: \"weekly\"")
                .count();
            if weekly_count != 2 {
                errs.push(format!(
                    "dependabot.yml must set weekly schedule for both ecosystems (got {weekly_count})"
                ));
            }
            if dep.to_ascii_lowercase().contains("auto-merge") {
                errs.push("dependabot.yml must not enable auto-merge".into());
            }
        }
        Err(_) => errs.push("missing .github/dependabot.yml".into()),
    }

    // 3. Root Cargo.toml
    let root_toml = fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
    for req in [
        "[workspace.dependencies]",
        "[profile.release]",
        "overflow-checks = true",
        "debug-assertions = true",
    ] {
        if !root_toml.contains(req) {
            errs.push(format!("root Cargo.toml missing `{req}`"));
        }
    }
    if root_toml.contains("overflow-checks = false") || root_toml.contains("debug-assertions = false") {
        errs.push("root Cargo.toml weakens overflow-checks or debug-assertions".into());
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
            for req in [
                "publish = false",
                "rust-version = \"1.100\"",
                "autobins = false",
            ] {
                if !mtext.contains(req) {
                    errs.push(format!("crates/{cname}/Cargo.toml missing `{req}`"));
                }
            }
            if dir.join("src/lib.rs").is_file() && !mtext.contains("[lib]") {
                errs.push(format!("crates/{cname}/Cargo.toml missing explicit `[lib]` for src/lib.rs"));
            }
            if dir.join("src/main.rs").is_file() && !mtext.contains("[[bin]]") {
                errs.push(format!("crates/{cname}/Cargo.toml missing explicit `[[bin]]` for src/main.rs"));
            }
            let mut in_deps = false;
            for raw in mtext.lines() {
                let line = raw.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('[') {
                    in_deps = line == "[dependencies]"
                        || line == "[dev-dependencies]"
                        || line == "[build-dependencies]";
                    continue;
                }
                if in_deps && !line.contains(".workspace = true") && !line.contains("workspace = true") {
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml non-workspace dependency `{line}`"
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

    // POS 1: 워크플로에 가변 태그(`@v4`)가 재유입되면 거부해야 함
    let p1 = tmp_base.join("pos_mutable_tag");
    copy_fixture(&real_root, &p1);
    let deploy = fs::read_to_string(p1.join(".github/workflows/deploy.yml")).unwrap();
    fs::write(
        p1.join(".github/workflows/deploy.yml"),
        deploy.replacen(
            "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4",
            "actions/upload-artifact@v4",
            1,
        ),
    )
    .unwrap();
    assert!(
        audit_supply_chain(&p1)
            .iter()
            .any(|e| e.contains("unpinned action")),
        "mutable action tag must be rejected"
    );

    // POS 2: 최소 권한 `permissions: contents: read` 누락 시 거부해야 함
    let p2 = tmp_base.join("pos_missing_perm");
    copy_fixture(&real_root, &p2);
    let ci = fs::read_to_string(p2.join(".github/workflows/ci.yml")).unwrap();
    fs::write(
        p2.join(".github/workflows/ci.yml"),
        ci.replacen("permissions:\n  contents: read\n", "", 1),
    )
    .unwrap();
    assert!(
        audit_supply_chain(&p2)
            .iter()
            .any(|e| e.contains("permissions")),
        "missing permissions block must be rejected"
    );

    // POS 3: dependabot.yml 누락 또는 target-branch 가 develop 이 아니면 거부해야 함
    let p3 = tmp_base.join("pos_bad_dependabot");
    copy_fixture(&real_root, &p3);
    let dep = fs::read_to_string(p3.join(".github/dependabot.yml")).unwrap();
    fs::write(
        p3.join(".github/dependabot.yml"),
        dep.replacen("target-branch: \"develop\"", "target-branch: \"main\"", 1),
    )
    .unwrap();
    assert!(
        audit_supply_chain(&p3)
            .iter()
            .any(|e| e.contains("dependabot.yml")),
        "non-develop dependabot target-branch must be rejected"
    );

    // POS 4: 멤버 크레이트 죽은 Cargo.lock, publish=false 누락, 비-workspace 의존성, release 산술 검사 약화 거부
    let p4 = tmp_base.join("pos_bad_manifest");
    copy_fixture(&real_root, &p4);
    fs::write(p4.join("crates/klaw-serve/Cargo.lock"), "# dead lock\n").unwrap();
    let serve_toml = fs::read_to_string(p4.join("crates/klaw-serve/Cargo.toml")).unwrap();
    fs::write(
        p4.join("crates/klaw-serve/Cargo.toml"),
        serve_toml
            .replacen("publish = false\n", "", 1)
            .replacen("serde.workspace = true", "serde = \"1.0\"", 1),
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

    let _ = fs::remove_dir_all(&tmp_base);
}
