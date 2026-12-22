//! 이슈 #29 공급망·워크플로·매니페스트 고정 INV-10 음성·양성 대조 시험 (`INV-06`, `INV-08`, `INV-10`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const DEP_TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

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

/// `=` 오른쪽 값이 짝 맞는 괄호(인라인 테이블·배열)로 닫혔는지 판별한다(다중 줄 값 이어붙이기 대비).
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

#[derive(Debug)]
struct TomlEntry {
    key: String,
    value: String,
    line: usize,
}

#[derive(Debug)]
struct TomlSection {
    name: String,
    line: usize,
    entries: Vec<TomlEntry>,
}

/// 주석을 제거한 TOML 을 표(`[table]`/`[[table]]`) 단위 키-값으로 파싱한다.
/// 문자열 `contains` 검사와 달리 주석이나 다른 표에 적힌 값이 요구 조건을 대신 충족하지 못한다.
fn parse_toml_sections(text: &str) -> Vec<TomlSection> {
    let mut sections = vec![TomlSection {
        name: String::new(),
        line: 0,
        entries: Vec::new(),
    }];
    let mut pending: Option<(String, String, usize)> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_toml_comment(raw).trim();
        if let Some((key, mut value, start)) = pending.take() {
            value.push(' ');
            value.push_str(clean);
            if value_complete(&value) {
                sections.last_mut().unwrap().entries.push(TomlEntry {
                    key,
                    value,
                    line: start,
                });
            } else {
                pending = Some((key, value, start));
            }
            continue;
        }
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with("[[") && clean.ends_with("]]") && clean.len() >= 4 {
            sections.push(TomlSection {
                name: clean[2..clean.len() - 2].trim().to_string(),
                line: line_no,
                entries: Vec::new(),
            });
            continue;
        }
        if clean.starts_with('[') && clean.ends_with(']') && clean.len() >= 2 {
            sections.push(TomlSection {
                name: clean[1..clean.len() - 1].trim().to_string(),
                line: line_no,
                entries: Vec::new(),
            });
            continue;
        }
        if let Some((k, v)) = clean.split_once('=') {
            let key = k.trim().to_string();
            let value = v.trim().to_string();
            if value_complete(&value) {
                sections.last_mut().unwrap().entries.push(TomlEntry {
                    key,
                    value,
                    line: line_no,
                });
            } else {
                pending = Some((key, value, line_no));
            }
        }
    }
    sections
}

fn unquote(value: &str) -> &str {
    let v = value.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn table_has(sections: &[TomlSection], name: &str) -> bool {
    sections.iter().any(|s| s.name == name)
}

fn table_value<'a>(sections: &'a [TomlSection], table: &str, key: &str) -> Option<&'a str> {
    sections
        .iter()
        .find(|s| s.name == table)
        .and_then(|s| s.entries.iter().find(|e| e.key == key))
        .map(|e| unquote(&e.value))
}

/// `[dependencies]` 표 항목이 워크스페이스 상속(`dep.workspace = true` 또는 `{ workspace = true, .. }`)인지 판별한다.
fn is_workspace_dep(e: &TomlEntry) -> bool {
    if let Some(dep) = e.key.strip_suffix(".workspace") {
        return !dep.is_empty() && unquote(&e.value) == "true";
    }
    let compact: String = e.value.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("workspace=true")
}

/// `uses:` 줄에서 `action@<ref>` 의 `<ref>` 부분만 바꾼다. 현재 SHA 를 하드코딩하지 않고
/// 실제 줄에서 읽으므로 Dependabot 이 SHA 를 범프해도 대조 변이가 no-op 이 되지 않는다.
fn retag_action(workflow: &str, action: &str, new_ref: &str) -> Option<String> {
    let needle = format!("{action}@");
    let at = workflow.find(&needle)?;
    let line_start = workflow[..at].rfind('\n').map_or(0, |i| i + 1);
    if !workflow[line_start..at].contains("uses:") {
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
                        errs.push(format!(
                            "{name}:{}: non-minimal permission `{trimmed}`",
                            idx + 1
                        ));
                    }
                    continue;
                }
            }
            let candidate = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim_start();
            if candidate == "permissions:" || candidate.starts_with("permissions:") {
                if indent == 0 && candidate == "permissions:" {
                    saw_top_perm = true;
                    in_top_perm = true;
                } else if indent == 0 {
                    errs.push(format!(
                        "{name}:{}: top-level permissions must be block style `permissions: contents: read` (got `{candidate}`)",
                        idx + 1
                    ));
                } else {
                    errs.push(format!(
                        "{name}:{}: job-level permissions override `{candidate}` is not allowed (top-level `permissions: contents: read` only)",
                        idx + 1
                    ));
                }
                continue;
            }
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
            errs.push(format!(
                "{name}: missing top-level `permissions: contents: read`"
            ));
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

    // 3. Root Cargo.toml (주석이 아니라 실제 표의 키-값으로 확인)
    let root_toml = fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
    let root_sections = parse_toml_sections(&root_toml);
    if !table_has(&root_sections, "workspace.dependencies") {
        errs.push("root Cargo.toml missing `[workspace.dependencies]`".into());
    }
    let release_profile = root_sections.iter().find(|s| s.name == "profile.release");
    if release_profile.is_none() {
        errs.push("root Cargo.toml missing `[profile.release]`".into());
    }
    for key in ["overflow-checks", "debug-assertions"] {
        let value = release_profile
            .and_then(|p| p.entries.iter().find(|e| e.key == key))
            .map(|e| unquote(&e.value));
        match value {
            Some("true") => {}
            Some(other) => errs.push(format!(
                "root Cargo.toml weakens `{key}` (`{other}`, expected `true`)"
            )),
            None => errs.push(format!("root Cargo.toml missing `{key} = true`")),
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
            let sections = parse_toml_sections(&mtext);
            for (key, display, want) in [
                ("publish", "publish = false", "false"),
                ("rust-version", "rust-version = \"1.100\"", "1.100"),
                ("autobins", "autobins = false", "false"),
            ] {
                if table_value(&sections, "package", key) != Some(want) {
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml missing `{display}` in [package]"
                    ));
                }
            }
            if dir.join("src/lib.rs").is_file() && !table_has(&sections, "lib") {
                errs.push(format!(
                    "crates/{cname}/Cargo.toml missing explicit `[lib]` for src/lib.rs"
                ));
            }
            if dir.join("src/main.rs").is_file() && !table_has(&sections, "bin") {
                errs.push(format!(
                    "crates/{cname}/Cargo.toml missing explicit `[[bin]]` for src/main.rs"
                ));
            }
            for sec in &sections {
                if DEP_TABLES.contains(&sec.name.as_str()) {
                    for e in &sec.entries {
                        if !is_workspace_dep(e) {
                            errs.push(format!(
                                "crates/{cname}/Cargo.toml non-workspace dependency `{} = {}` in [{}] (line {})",
                                e.key, e.value, sec.name, e.line
                            ));
                        }
                    }
                    continue;
                }
                let nested_dep_table = sec.name.split('.').count() > 1
                    && sec.name.split('.').any(|seg| DEP_TABLES.contains(&seg));
                if sec.name.starts_with("target.") || nested_dep_table {
                    errs.push(format!(
                        "crates/{cname}/Cargo.toml disallowed dependency table `[{}]` (line {})",
                        sec.name, sec.line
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

    // POS 1: 워크플로에 가변 태그(`@v4`)가 재유입되면 거부해야 함.
    // 대조 변이는 실제 `uses:` 줄에서 동적으로 읽어 @<ref> 만 바꾼다. Dependabot 범프 시나리오
    // (upload-artifact SHA 를 다른 40자 소문자 hex 로 교체)에서도 고정본은 통과하고, 변이본은 거부돼야 한다.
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

    // POS 5: 잡 단위 `permissions:` 재정의(예: `contents: write`, `write-all`)는 최상위 최소 권한만 허용하는 정책에 어긋나므로 거부해야 함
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
            "job-level permissions override must be rejected: {e5:#?}"
        );
    }
    fs::write(p5.join(".github/workflows/deploy.yml"), &deploy).unwrap();
    assert!(
        audit_supply_chain(&p5).is_empty(),
        "restored deploy.yml fixture must pass audit"
    );

    // POS 6: 매니페스트 변형 — 주석 처리된 플래그, 세부/대상 한정 의존성 표, 비상속 인라인 의존성은 모두 거부해야 함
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

    // 세부 의존성 표 `[dependencies.<crate>]`
    fs::write(
        p6.join("crates/klaw-serve/Cargo.toml"),
        format!("{serve_orig}\n[dependencies.serde]\nversion = \"1.0\"\n"),
    )
    .unwrap();
    let e6b = audit_supply_chain(&p6);
    assert!(
        e6b.iter()
            .any(|e| e.contains("disallowed dependency table") && e.contains("dependencies.serde")),
        "[dependencies.serde] table must be rejected: {e6b:#?}"
    );

    // 대상 한정 의존성 표 `[target.'cfg(...)'.dependencies]`
    fs::write(
        p6.join("crates/klaw-serve/Cargo.toml"),
        format!("{serve_orig}\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n"),
    )
    .unwrap();
    let e6c = audit_supply_chain(&p6);
    assert!(
        e6c.iter().any(|e| e.contains("disallowed dependency table")
            && e.contains("target.'cfg(unix)'.dependencies")),
        "target-specific dependency table must be rejected: {e6c:#?}"
    );

    // 다중 줄 인라인 의존성(비상속)
    fs::write(
        p6.join("crates/klaw-serve/Cargo.toml"),
        serve_orig.replacen(
            "serde_json.workspace = true",
            "serde_json = {\n  version = \"1.0\"\n}",
            1,
        ),
    )
    .unwrap();
    let e6d = audit_supply_chain(&p6);
    assert!(
        e6d.iter()
            .any(|e| e.contains("non-workspace dependency") && e.contains("serde_json")),
        "multi-line inline non-workspace dependency must be rejected: {e6d:#?}"
    );

    // 원복 시 통과(음성 대조)
    fs::write(p6.join("crates/klaw-serve/Cargo.toml"), &serve_orig).unwrap();
    assert!(
        audit_supply_chain(&p6).is_empty(),
        "restored manifest fixture must pass audit"
    );

    let _ = fs::remove_dir_all(&tmp_base);
}
