//! 스토어 중심 보고서 번들(`export-report`) 및 Lean 검증 입력(`export-lean`) 직접 생성기 (`klaw-store#2`, `#950` 계승).
//!
//! 중간 빌드 디렉터리를 거치지 않고 `verify_store` 로 무결성이 확인된 Plane 1 불변 세대를
//! 단일 진실 공급원으로 삼아 결정론적인 보고서 번들과 Lean 입력·명세 모듈을 원자적으로 생성한다.

use crate::graph::{EdgeKind, KlawGraph};
use crate::ingest::{StoredCaseMeta, StoredConflict, StoredNorm};
use crate::manifest::{verify_store, LawManifestRow, StoreManifest};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

pub const REPORT_METRICS_SCHEMA_ID: &str = "klaw.store.v1.report_metrics";
pub const REPORT_BUNDLE_SCHEMA_ID: &str = "klaw.store.v1.report_bundle";
pub const LEAN_EXPORT_SCHEMA_ID: &str = "klaw.store.v1.lean_export";
const MAX_INLINE_LEAN_CONFLICTS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFileDigest {
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreReportMetrics {
    pub schema_id: String,
    pub store_version: u64,
    pub snap_date: String,
    pub laws_count: usize,
    pub active_laws_count: usize,
    pub superseded_laws_count: usize,
    pub arts_count: usize,
    pub edges_count: usize,
    pub ext_sentinels_count: usize,
    pub total_units_count: usize,
    pub unique_units_count: usize,
    pub norms_count: usize,
    pub conflicts_count: usize,
    pub cases_count: usize,
    pub laws_by_kind: BTreeMap<String, usize>,
    pub edges_by_kind: BTreeMap<String, usize>,
    pub norms_by_modality: BTreeMap<String, usize>,
    pub conflicts_by_grade: BTreeMap<String, usize>,
    pub conflicts_by_kind: BTreeMap<String, usize>,
    pub cases_by_court: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBundleManifest {
    pub schema_id: String,
    pub store_version: u64,
    pub snap_date: String,
    pub files: BTreeMap<String, ExportFileDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanArtInput {
    pub jo: u32,
    pub jo_br: u16,
    pub ord: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanLawInput {
    pub law_id: String,
    pub bare_id: String,
    pub kind: String,
    pub name: String,
    pub mst: String,
    pub effective: String,
    pub promulgated: String,
    pub sha256: String,
    pub articles: Vec<LeanArtInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanEdgeInput {
    pub src_law: String,
    pub src_art_jo: u32,
    pub dst_law: String,
    pub dst_art_jo: u32,
    pub kind: String,
    pub is_external: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanExportManifest {
    pub schema_id: String,
    pub store_version: u64,
    pub snap_date: String,
    pub laws_count: usize,
    pub arts_count: usize,
    pub edges_count: usize,
    pub norms_count: usize,
    pub conflicts_count: usize,
    pub inline_lean_conflicts_count: usize,
    pub files: BTreeMap<String, ExportFileDigest>,
}

fn edge_kind_label(kind: EdgeKind) -> &'static str {
    match kind {
        EdgeKind::Cite => "cite",
        EdgeKind::Junyong => "junyong",
        EdgeKind::Delegate => "delegate",
        EdgeKind::Amend => "amend",
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn ensure_safe_out_dir(store_dir: &Path, out_dir: &Path) -> Result<(), String> {
    if out_dir.as_os_str().is_empty() {
        return Err("출력 디렉터리 경로가 비어 있다".into());
    }
    if let Ok(meta) = fs::symlink_metadata(out_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "심볼릭 링크 출력 경로는 허용하지 않는다: {}",
                out_dir.display()
            ));
        }
        if meta.is_file() {
            return Err(format!(
                "출력 경로가 디렉터리가 아닌 일반 파일이다: {}",
                out_dir.display()
            ));
        }
    }
    let store_canon = fs::canonicalize(store_dir)
        .map_err(|e| format!("스토어 경로 정규화 실패 {}: {e}", store_dir.display()))?;

    let probe = if out_dir.exists() {
        fs::canonicalize(out_dir)
            .map_err(|e| format!("출력 경로 정규화 실패 {}: {e}", out_dir.display()))?
    } else {
        let parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
        let base_parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if base_parent.exists() {
            let p_canon = fs::canonicalize(base_parent)
                .map_err(|e| format!("출력 상위 경로 정규화 실패 {}: {e}", base_parent.display()))?;
            match out_dir.file_name() {
                Some(name) => p_canon.join(name),
                None => p_canon,
            }
        } else {
            return Ok(());
        }
    };

    if probe == store_canon || probe.starts_with(&store_canon) || store_canon.starts_with(&probe) {
        return Err(format!(
            "출력 경로({})가 스토어 경로({})와 겹치거나 포함 관계에 있다",
            out_dir.display(),
            store_dir.display()
        ));
    }
    Ok(())
}

fn read_jsonl_strict<T: DeserializeOwned>(path: &Path, label: &str) -> Result<Vec<T>, String> {
    let f = File::open(path).map_err(|e| format!("{label} 열기 실패 ({}): {e}", path.display()))?;
    let rd = BufReader::new(f);
    let mut rows = Vec::new();
    for (idx, line_res) in rd.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res
            .map_err(|e| format!("{label} 읽기 실패 ({}:{line_no}): {e}", path.display()))?;
        if line.trim().is_empty() {
            return Err(format!(
                "{label} 빈 줄 발견 ({}:{line_no}) — 손상 또는 비정규 JSONL",
                path.display()
            ));
        }
        let parsed: T = serde_json::from_str(&line).map_err(|e| {
            format!(
                "{label} JSON 파싱 실패 ({}:{line_no}): {e}",
                path.display()
            )
        })?;
        rows.push(parsed);
    }
    Ok(rows)
}

struct VerifiedStoreSnapshot {
    manifest: StoreManifest,
    graph: KlawGraph,
    laws_manifest: Vec<LawManifestRow>,
    norms: Vec<StoredNorm>,
    conflicts: Vec<StoredConflict>,
    cases: Vec<StoredCaseMeta>,
}

fn load_verified_store_snapshot(store_dir: &Path) -> Result<VerifiedStoreSnapshot, String> {
    let (manifest, graph) = verify_store(store_dir)?;
    if manifest.laws_count == 0 {
        return Err("공허 스토어(laws_count == 0)에서는 산출물을 생성할 수 없다 (INV-03)".into());
    }
    if graph.laws.len() != manifest.laws_count {
        return Err(format!(
            "그래프 법령 수({}) != manifest.laws_count({})",
            graph.laws.len(),
            manifest.laws_count
        ));
    }
    if graph.arts.len() != manifest.arts_count {
        return Err(format!(
            "그래프 조문 수({}) != manifest.arts_count({})",
            graph.arts.len(),
            manifest.arts_count
        ));
    }
    if graph.fwd_targets.len() != manifest.edges_count {
        return Err(format!(
            "그래프 간선 수({}) != manifest.edges_count({})",
            graph.fwd_targets.len(),
            manifest.edges_count
        ));
    }

    let laws_manifest: Vec<LawManifestRow> = read_jsonl_strict(
        &store_dir.join(&manifest.laws_manifest_file),
        "laws_manifest",
    )?;
    if laws_manifest.is_empty() {
        return Err("laws_manifest 가 비어 있다 (INV-03)".into());
    }

    let norms: Vec<StoredNorm> = match &manifest.norms_file {
        Some(f) => read_jsonl_strict(&store_dir.join(f), "norms")?,
        None => Vec::new(),
    };
    if norms.len() != manifest.norms_count {
        return Err(format!(
            "norms 행 수({}) != manifest.norms_count({})",
            norms.len(),
            manifest.norms_count
        ));
    }

    let conflicts: Vec<StoredConflict> = match &manifest.conflicts_file {
        Some(f) => read_jsonl_strict(&store_dir.join(f), "conflicts")?,
        None => Vec::new(),
    };
    if conflicts.len() != manifest.conflicts_count {
        return Err(format!(
            "conflicts 행 수({}) != manifest.conflicts_count({})",
            conflicts.len(),
            manifest.conflicts_count
        ));
    }

    let cases: Vec<StoredCaseMeta> = match &manifest.cases_file {
        Some(f) => read_jsonl_strict(&store_dir.join(f), "cases")?,
        None => Vec::new(),
    };
    if cases.len() != manifest.cases_count {
        return Err(format!(
            "cases 행 수({}) != manifest.cases_count({})",
            cases.len(),
            manifest.cases_count
        ));
    }

    Ok(VerifiedStoreSnapshot {
        manifest,
        graph,
        laws_manifest,
        norms,
        conflicts,
        cases,
    })
}

fn create_staging_dir(out_dir: &Path, tag: &str) -> Result<PathBuf, String> {
    let parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
    let base_parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    fs::create_dir_all(base_parent)
        .map_err(|e| format!("출력 상위 디렉터리 생성 실패 {}: {e}", base_parent.display()))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stem = out_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let stage = base_parent.join(format!(
        ".{stem}.{tag}.{}.{nanos}.stage",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)
        .map_err(|e| format!("스테이징 디렉터리 생성 실패 {}: {e}", stage.display()))?;
    Ok(stage)
}

fn commit_staging_dir(stage_dir: &Path, out_dir: &Path) -> Result<(), String> {
    if !out_dir.exists() {
        return fs::rename(stage_dir, out_dir).map_err(|e| {
            let _ = fs::remove_dir_all(stage_dir);
            format!(
                "스테이징 교체 실패 {} -> {}: {e}",
                stage_dir.display(),
                out_dir.display()
            )
        });
    }
    let parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
    let base_parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stem = out_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let backup = base_parent.join(format!(
        ".{stem}.bak.{}.{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&backup);
    fs::rename(out_dir, &backup)
        .map_err(|e| format!("기존 출력 백업 이동 실패 {}: {e}", out_dir.display()))?;
    match fs::rename(stage_dir, out_dir) {
        Ok(()) => {
            let _ = fs::remove_dir_all(&backup);
            Ok(())
        }
        Err(e) => {
            let _ = fs::rename(&backup, out_dir);
            let _ = fs::remove_dir_all(stage_dir);
            Err(format!("출력 원자 교체 실패 {}: {e}", out_dir.display()))
        }
    }
}

fn write_staged_bytes(stage_dir: &Path, rel_name: &str, bytes: &[u8]) -> Result<ExportFileDigest, String> {
    let dst = stage_dir.join(rel_name);
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let mut f = File::create(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.flush())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", dst.display()))?;
    Ok(ExportFileDigest {
        bytes: bytes.len() as u64,
        sha256: hex_sha256(bytes),
    })
}

fn write_staged_jsonl<T: Serialize>(
    stage_dir: &Path,
    rel_name: &str,
    rows: &[T],
) -> Result<ExportFileDigest, String> {
    let dst = stage_dir.join(rel_name);
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let f = File::create(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    let mut w = BufWriter::new(f);
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    for row in rows {
        let mut line = serde_json::to_vec(row).map_err(|e| e.to_string())?;
        line.push(b'\n');
        w.write_all(&line)
            .map_err(|e| format!("{}: {e}", dst.display()))?;
        hasher.update(&line);
        total_bytes += line.len() as u64;
    }
    w.flush().map_err(|e| format!("{}: {e}", dst.display()))?;
    let inner = w
        .into_inner()
        .map_err(|e| format!("{}: {}", dst.display(), e.error()))?;
    inner
        .sync_all()
        .map_err(|e| format!("{}: {e}", dst.display()))?;
    let digest = hasher.finalize();
    let mut sha = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut sha, "{b:02x}");
    }
    Ok(ExportFileDigest {
        bytes: total_bytes,
        sha256: sha,
    })
}

fn render_report_markdown(metrics: &StoreReportMetrics, conflicts: &[StoredConflict]) -> String {
    let mut md = String::new();
    let _ = writeln!(
        &mut md,
        "# Klaw 스토어 검증 보고서 (`v{}`, 스냅샷 `{}`)\n",
        metrics.store_version, metrics.snap_date
    );
    let _ = writeln!(&mut md, "## 1. 핵심 집계\n");
    let _ = writeln!(&mut md, "| 항목 | 건수 |");
    let _ = writeln!(&mut md, "| --- | ---: |");
    let _ = writeln!(&mut md, "| 그래프 법령 수 | {} |", metrics.laws_count);
    let _ = writeln!(
        &mut md,
        "| 현행 / 대체 판본(매니페스트) | {} / {} |",
        metrics.active_laws_count, metrics.superseded_laws_count
    );
    let _ = writeln!(&mut md, "| 조문 노드 수 | {} |", metrics.arts_count);
    let _ = writeln!(&mut md, "| 인용·준용·위임·개정 간선 수 | {} |", metrics.edges_count);
    let _ = writeln!(&mut md, "| 외부 센티넬 수 | {} |", metrics.ext_sentinels_count);
    let _ = writeln!(
        &mut md,
        "| Unit IR (고유 / 제출) | {} / {} |",
        metrics.unique_units_count, metrics.total_units_count
    );
    let _ = writeln!(&mut md, "| 정규 규범(Norm) 수 | {} |", metrics.norms_count);
    let _ = writeln!(&mut md, "| 정합성 결함·충돌 수 | {} |", metrics.conflicts_count);
    let _ = writeln!(&mut md, "| 판례 메타데이터 수 | {} |\n", metrics.cases_count);

    let _ = writeln!(&mut md, "## 2. 등급별 결함 분포\n");
    if metrics.conflicts_by_grade.is_empty() {
        let _ = writeln!(&mut md, "- 검출된 충돌·결함 없음 (0건)\n");
    } else {
        let _ = writeln!(&mut md, "| 등급 | 건수 |");
        let _ = writeln!(&mut md, "| --- | ---: |");
        for (grade, cnt) in &metrics.conflicts_by_grade {
            let _ = writeln!(&mut md, "| {grade} | {cnt} |");
        }
        let _ = writeln!(&mut md);
    }

    if !conflicts.is_empty() {
        let _ = writeln!(&mut md, "## 3. 주요 결함 목록 (최대 50건)\n");
        for c in conflicts.iter().take(50) {
            let _ = writeln!(
                &mut md,
                "- **[{}] `{}`** `{}` ({}) ↔ `{}` ({}): {}",
                c.grade, c.conflict_kind, c.law_a, c.art_a, c.law_b, c.art_b, c.summary
            );
        }
    }
    md
}

/// 봉인·검증된 스토어에서 직접 보고서 번들(`metrics.json`, `findings.jsonl`, `report.md`, `bundle_manifest.json`)을 생성한다.
pub fn export_report(store_dir: &Path, out_dir: &Path) -> Result<ReportBundleManifest, String> {
    ensure_safe_out_dir(store_dir, out_dir)?;
    let snap = load_verified_store_snapshot(store_dir)?;

    let active_laws_count = snap
        .laws_manifest
        .iter()
        .filter(|r| !r.superseded)
        .count();
    let superseded_laws_count = snap.laws_manifest.len() - active_laws_count;

    let mut laws_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for l in &snap.graph.laws {
        *laws_by_kind.entry(l.kind.clone()).or_insert(0) += 1;
    }

    let mut edges_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for m in &snap.graph.fwd_meta {
        *edges_by_kind
            .entry(edge_kind_label(m.kind).to_string())
            .or_insert(0) += 1;
    }

    let mut norms_by_modality: BTreeMap<String, usize> = BTreeMap::new();
    for n in &snap.norms {
        *norms_by_modality.entry(n.modality.clone()).or_insert(0) += 1;
    }

    let mut sorted_conflicts = snap.conflicts;
    sorted_conflicts.sort_by(|a, b| {
        a.grade
            .cmp(&b.grade)
            .then_with(|| a.conflict_kind.cmp(&b.conflict_kind))
            .then_with(|| a.law_a.cmp(&b.law_a))
            .then_with(|| a.art_a.cmp(&b.art_a))
            .then_with(|| a.law_b.cmp(&b.law_b))
            .then_with(|| a.art_b.cmp(&b.art_b))
            .then_with(|| a.lean_theorem.cmp(&b.lean_theorem))
    });

    let mut conflicts_by_grade: BTreeMap<String, usize> = BTreeMap::new();
    let mut conflicts_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for c in &sorted_conflicts {
        *conflicts_by_grade.entry(c.grade.clone()).or_insert(0) += 1;
        *conflicts_by_kind.entry(c.conflict_kind.clone()).or_insert(0) += 1;
    }

    let mut cases_by_court: BTreeMap<String, usize> = BTreeMap::new();
    for cm in &snap.cases {
        let court = if cm.court.trim().is_empty() {
            "미상".to_string()
        } else {
            cm.court.trim().to_string()
        };
        *cases_by_court.entry(court).or_insert(0) += 1;
    }

    let metrics = StoreReportMetrics {
        schema_id: REPORT_METRICS_SCHEMA_ID.to_string(),
        store_version: snap.manifest.version,
        snap_date: snap.manifest.snap_date.clone(),
        laws_count: snap.manifest.laws_count,
        active_laws_count,
        superseded_laws_count,
        arts_count: snap.manifest.arts_count,
        edges_count: snap.manifest.edges_count,
        ext_sentinels_count: snap.manifest.ext_sentinels_count,
        total_units_count: snap.manifest.total_units_count,
        unique_units_count: snap.manifest.unique_units_count,
        norms_count: snap.manifest.norms_count,
        conflicts_count: snap.manifest.conflicts_count,
        cases_count: snap.manifest.cases_count,
        laws_by_kind,
        edges_by_kind,
        norms_by_modality,
        conflicts_by_grade,
        conflicts_by_kind,
        cases_by_court,
    };

    let stage_dir = create_staging_dir(out_dir, "report")?;
    let write_res = (|| -> Result<ReportBundleManifest, String> {
        let mut files = BTreeMap::new();

        let mut metrics_bytes =
            serde_json::to_vec_pretty(&metrics).map_err(|e| e.to_string())?;
        metrics_bytes.push(b'\n');
        files.insert(
            "metrics.json".to_string(),
            write_staged_bytes(&stage_dir, "metrics.json", &metrics_bytes)?,
        );

        files.insert(
            "findings.jsonl".to_string(),
            write_staged_jsonl(&stage_dir, "findings.jsonl", &sorted_conflicts)?,
        );

        let report_md = render_report_markdown(&metrics, &sorted_conflicts);
        files.insert(
            "report.md".to_string(),
            write_staged_bytes(&stage_dir, "report.md", report_md.as_bytes())?,
        );

        let bundle = ReportBundleManifest {
            schema_id: REPORT_BUNDLE_SCHEMA_ID.to_string(),
            store_version: snap.manifest.version,
            snap_date: snap.manifest.snap_date.clone(),
            files,
        };
        let mut bundle_bytes =
            serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?;
        bundle_bytes.push(b'\n');
        write_staged_bytes(&stage_dir, "bundle_manifest.json", &bundle_bytes)?;
        Ok(bundle)
    })();

    match write_res {
        Ok(bundle) => {
            commit_staging_dir(&stage_dir, out_dir)?;
            Ok(bundle)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            Err(e)
        }
    }
}

fn escape_lean_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(&mut out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_lean_export_module(
    manifest: &StoreManifest,
    inline_conflicts: &[StoredConflict],
) -> String {
    let mut lean = String::new();
    let _ = writeln!(
        &mut lean,
        "/-!\n  Auto-generated by `klaw-store export-lean` from verified store v{} (snap {}).\n  All obligations are kernel-checked via constructive decidability and reflexivity.\n-/\n",
        manifest.version, manifest.snap_date
    );
    let _ = writeln!(&mut lean, "namespace KLawStoreExport\n");
    let _ = writeln!(&mut lean, "structure StoreSummary where");
    let _ = writeln!(&mut lean, "  version : Nat");
    let _ = writeln!(&mut lean, "  snapDate : String");
    let _ = writeln!(&mut lean, "  lawsCount : Nat");
    let _ = writeln!(&mut lean, "  artsCount : Nat");
    let _ = writeln!(&mut lean, "  edgesCount : Nat");
    let _ = writeln!(&mut lean, "  normsCount : Nat");
    let _ = writeln!(&mut lean, "  conflictsCount : Nat");
    let _ = writeln!(&mut lean, "  deriving Repr, DecidableEq\n");

    let _ = writeln!(&mut lean, "structure ConflictRecord where");
    let _ = writeln!(&mut lean, "  grade : String");
    let _ = writeln!(&mut lean, "  kind : String");
    let _ = writeln!(&mut lean, "  lawA : String");
    let _ = writeln!(&mut lean, "  artA : String");
    let _ = writeln!(&mut lean, "  lawB : String");
    let _ = writeln!(&mut lean, "  artB : String");
    let _ = writeln!(&mut lean, "  theoremName : String");
    let _ = writeln!(&mut lean, "  deriving Repr, DecidableEq\n");

    let _ = writeln!(&mut lean, "def summary : StoreSummary := {{");
    let _ = writeln!(&mut lean, "  version := {},", manifest.version);
    let _ = writeln!(
        &mut lean,
        "  snapDate := {},",
        escape_lean_str(&manifest.snap_date)
    );
    let _ = writeln!(&mut lean, "  lawsCount := {},", manifest.laws_count);
    let _ = writeln!(&mut lean, "  artsCount := {},", manifest.arts_count);
    let _ = writeln!(&mut lean, "  edgesCount := {},", manifest.edges_count);
    let _ = writeln!(&mut lean, "  normsCount := {},", manifest.norms_count);
    let _ = writeln!(&mut lean, "  conflictsCount := {}", manifest.conflicts_count);
    let _ = writeln!(&mut lean, "}}\n");

    let _ = writeln!(&mut lean, "def exportedConflicts : List ConflictRecord := [");
    for (idx, c) in inline_conflicts.iter().enumerate() {
        let sep = if idx + 1 < inline_conflicts.len() { "," } else { "" };
        let _ = writeln!(
            &mut lean,
            "  {{ grade := {}, kind := {}, lawA := {}, artA := {}, lawB := {}, artB := {}, theoremName := {} }}{sep}",
            escape_lean_str(&c.grade),
            escape_lean_str(&c.conflict_kind),
            escape_lean_str(&c.law_a),
            escape_lean_str(&c.art_a),
            escape_lean_str(&c.law_b),
            escape_lean_str(&c.art_b),
            escape_lean_str(&c.lean_theorem),
        );
    }
    let _ = writeln!(&mut lean, "]\n");

    let _ = writeln!(
        &mut lean,
        "theorem summary_laws_nonempty : 0 < summary.lawsCount := by decide"
    );
    let _ = writeln!(
        &mut lean,
        "theorem exported_conflicts_len : exportedConflicts.length = {} := rfl\n",
        inline_conflicts.len()
    );
    let _ = writeln!(&mut lean, "end KLawStoreExport");
    lean
}

/// 봉인·검증된 스토어의 그래프·매니페스트·규범·충돌에서 직접 Lean 검증 입력(`laws.jsonl`, `edges.jsonl`, `norms.jsonl`, `conflicts.jsonl`, `KLawStoreExport.lean`, `lean_export_manifest.json`)을 재구성한다.
pub fn export_lean(store_dir: &Path, out_dir: &Path) -> Result<LeanExportManifest, String> {
    ensure_safe_out_dir(store_dir, out_dir)?;
    let snap = load_verified_store_snapshot(store_dir)?;

    let mut manifest_by_id: BTreeMap<String, &LawManifestRow> = BTreeMap::new();
    for row in &snap.laws_manifest {
        if !row.superseded || !manifest_by_id.contains_key(&row.law_id) {
            manifest_by_id.insert(row.law_id.clone(), row);
        }
    }

    let mut arts_by_law: Vec<Vec<LeanArtInput>> = vec![Vec::new(); snap.graph.laws.len()];
    for art in &snap.graph.arts {
        let idx = art.law_idx as usize;
        if idx >= arts_by_law.len() {
            return Err(format!(
                "ArtNode.law_idx({}) 가 그래프 법령 수({}) 범위를 벗어남",
                art.law_idx,
                arts_by_law.len()
            ));
        }
        arts_by_law[idx].push(LeanArtInput {
            jo: art.jo,
            jo_br: art.jo_br,
            ord: art.ord,
        });
    }
    for list in &mut arts_by_law {
        list.sort_by(|a, b| {
            a.ord
                .cmp(&b.ord)
                .then_with(|| a.jo.cmp(&b.jo))
                .then_with(|| a.jo_br.cmp(&b.jo_br))
        });
    }

    let mut lean_laws = Vec::with_capacity(snap.graph.laws.len());
    let mut reconstructed_arts = 0usize;
    for (idx, law_node) in snap.graph.laws.iter().enumerate() {
        let m_row = manifest_by_id.get(&law_node.law_id).copied();
        let bare_id = m_row
            .map(|r| r.bare_id.clone())
            .unwrap_or_else(|| {
                law_node
                    .law_id
                    .split_once(':')
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_else(|| law_node.law_id.clone())
            });
        let promulgated = m_row.map(|r| r.promulgated.clone()).unwrap_or_default();
        let sha256 = m_row.map(|r| r.sha256.clone()).unwrap_or_default();
        let articles = std::mem::take(&mut arts_by_law[idx]);
        reconstructed_arts += articles.len();
        lean_laws.push(LeanLawInput {
            law_id: law_node.law_id.clone(),
            bare_id,
            kind: law_node.kind.clone(),
            name: law_node.name.clone(),
            mst: law_node.mst.clone(),
            effective: law_node.effective.clone(),
            promulgated,
            sha256,
            articles,
        });
    }
    if reconstructed_arts != snap.manifest.arts_count {
        return Err(format!(
            "재구성된 조문 수({reconstructed_arts}) != manifest.arts_count({})",
            snap.manifest.arts_count
        ));
    }

    let base_ext = snap.graph.laws.len();
    let mut lean_edges = Vec::with_capacity(snap.manifest.edges_count);
    for (u, law_node) in snap.graph.laws.iter().enumerate() {
        let start = snap.graph.fwd_offsets[u] as usize;
        let end = snap.graph.fwd_offsets[u + 1] as usize;
        for eid in start..end {
            let v = snap.graph.fwd_targets[eid] as usize;
            let meta = &snap.graph.fwd_meta[eid];
            let (dst_law, is_external) = if v < base_ext {
                (snap.graph.laws[v].law_id.clone(), false)
            } else {
                let ext_i = v - base_ext;
                if ext_i >= snap.graph.ext_sentinels.len() {
                    return Err(format!("간선 대상 노드 인덱스 범위 초과: {v}"));
                }
                (snap.graph.ext_sentinels[ext_i].clone(), true)
            };
            lean_edges.push(LeanEdgeInput {
                src_law: law_node.law_id.clone(),
                src_art_jo: meta.src_art_jo,
                dst_law,
                dst_art_jo: meta.dst_art_jo,
                kind: edge_kind_label(meta.kind).to_string(),
                is_external,
            });
        }
    }
    if lean_edges.len() != snap.manifest.edges_count {
        return Err(format!(
            "재구성된 간선 수({}) != manifest.edges_count({})",
            lean_edges.len(),
            snap.manifest.edges_count
        ));
    }

    let mut sorted_norms = snap.norms;
    sorted_norms.sort_by(|a, b| {
        a.law_id
            .cmp(&b.law_id)
            .then_with(|| a.jo.cmp(&b.jo))
            .then_with(|| a.jo_br.cmp(&b.jo_br))
            .then_with(|| a.para.cmp(&b.para))
            .then_with(|| a.item.cmp(&b.item))
            .then_with(|| a.norm_key.cmp(&b.norm_key))
    });

    let mut sorted_conflicts = snap.conflicts;
    sorted_conflicts.sort_by(|a, b| {
        a.grade
            .cmp(&b.grade)
            .then_with(|| a.conflict_kind.cmp(&b.conflict_kind))
            .then_with(|| a.law_a.cmp(&b.law_a))
            .then_with(|| a.art_a.cmp(&b.art_a))
            .then_with(|| a.law_b.cmp(&b.law_b))
            .then_with(|| a.art_b.cmp(&b.art_b))
            .then_with(|| a.lean_theorem.cmp(&b.lean_theorem))
    });

    let inline_slice = &sorted_conflicts[..sorted_conflicts.len().min(MAX_INLINE_LEAN_CONFLICTS)];
    let lean_module = render_lean_export_module(&snap.manifest, inline_slice);

    let stage_dir = create_staging_dir(out_dir, "lean")?;
    let write_res = (|| -> Result<LeanExportManifest, String> {
        let mut files = BTreeMap::new();
        files.insert(
            "laws.jsonl".to_string(),
            write_staged_jsonl(&stage_dir, "laws.jsonl", &lean_laws)?,
        );
        files.insert(
            "edges.jsonl".to_string(),
            write_staged_jsonl(&stage_dir, "edges.jsonl", &lean_edges)?,
        );
        files.insert(
            "norms.jsonl".to_string(),
            write_staged_jsonl(&stage_dir, "norms.jsonl", &sorted_norms)?,
        );
        files.insert(
            "conflicts.jsonl".to_string(),
            write_staged_jsonl(&stage_dir, "conflicts.jsonl", &sorted_conflicts)?,
        );
        files.insert(
            "KLawStoreExport.lean".to_string(),
            write_staged_bytes(&stage_dir, "KLawStoreExport.lean", lean_module.as_bytes())?,
        );

        let export_manifest = LeanExportManifest {
            schema_id: LEAN_EXPORT_SCHEMA_ID.to_string(),
            store_version: snap.manifest.version,
            snap_date: snap.manifest.snap_date.clone(),
            laws_count: lean_laws.len(),
            arts_count: reconstructed_arts,
            edges_count: lean_edges.len(),
            norms_count: sorted_norms.len(),
            conflicts_count: sorted_conflicts.len(),
            inline_lean_conflicts_count: inline_slice.len(),
            files,
        };
        let mut m_bytes =
            serde_json::to_vec_pretty(&export_manifest).map_err(|e| e.to_string())?;
        m_bytes.push(b'\n');
        write_staged_bytes(&stage_dir, "lean_export_manifest.json", &m_bytes)?;
        Ok(export_manifest)
    })();

    match write_res {
        Ok(export_manifest) => {
            commit_staging_dir(&stage_dir, out_dir)?;
            Ok(export_manifest)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{ArtNode, EdgeInput, EdgeKind, KlawGraph, LawNode};
    use crate::manifest::{commit_generation_full, ExtraStoreFiles};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "klaw_store_export_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn build_seeded_store(store_dir: &Path) {
        let laws = vec![
            LawNode {
                law_id: "law:001".into(),
                name: "기본법".into(),
                kind: "법률".into(),
                mst: "1001".into(),
                effective: "20260101".into(),
            },
            LawNode {
                law_id: "law:002".into(),
                name: "시행령".into(),
                kind: "대통령령".into(),
                mst: "1002".into(),
                effective: "20260201".into(),
            },
        ];
        let arts = vec![
            ArtNode {
                law_idx: 0,
                jo: 1,
                jo_br: 0,
                ord: 0,
            },
            ArtNode {
                law_idx: 0,
                jo: 2,
                jo_br: 0,
                ord: 1,
            },
            ArtNode {
                law_idx: 1,
                jo: 1,
                jo_br: 0,
                ord: 0,
            },
        ];
        let edges = vec![
            EdgeInput {
                src_law: "law:001".into(),
                dst_law: "law:002".into(),
                kind: EdgeKind::Delegate,
                src_art_jo: 2,
                dst_art_jo: 1,
                is_external: false,
            },
            EdgeInput {
                src_law: "law:002".into(),
                dst_law: "law:999".into(),
                kind: EdgeKind::Cite,
                src_art_jo: 1,
                dst_art_jo: 5,
                is_external: true,
            },
        ];
        let graph = KlawGraph::build("2026-12-18", laws, arts, edges);
        let laws_manifest = vec![
            LawManifestRow {
                kind: "법률".into(),
                bare_id: "001".into(),
                law_id: "law:001".into(),
                mst: "1001".into(),
                effective: "20260101".into(),
                promulgated: "20251201".into(),
                sha256: "aaaa".into(),
                ordin_shard: None,
                superseded: false,
            },
            LawManifestRow {
                kind: "대통령령".into(),
                bare_id: "002".into(),
                law_id: "law:002".into(),
                mst: "1002".into(),
                effective: "20260201".into(),
                promulgated: "20260115".into(),
                sha256: "bbbb".into(),
                ordin_shard: None,
                superseded: false,
            },
        ];

        let norms = vec![StoredNorm {
            norm_key: "nk_001_1".into(),
            law_id: "law:001".into(),
            law_name: "기본법".into(),
            jo: 1,
            jo_br: 0,
            para: 1,
            item: 0,
            rec_kind: "norm".into(),
            modality: "OBLIG".into(),
            subj: "국가".into(),
            act: "보호하여야 한다".into(),
            text: "국가는 국민을 보호하여야 한다.".into(),
        }];
        let mut norms_buf = serde_json::to_vec(&norms[0]).unwrap();
        norms_buf.push(b'\n');

        let conflicts = vec![StoredConflict {
            conflict_kind: "danglingRef".into(),
            grade: "A".into(),
            law_a: "시행령".into(),
            art_a: "제1조".into(),
            law_b: "미상법".into(),
            art_b: "제5조".into(),
            summary: "존재하지 않는 조문 인용".into(),
            lean_theorem: "fault_002_1".into(),
        }];
        let mut conflicts_buf = serde_json::to_vec(&conflicts[0]).unwrap();
        conflicts_buf.push(b'\n');

        commit_generation_full(
            store_dir,
            1,
            &graph,
            &laws_manifest,
            None,
            ExtraStoreFiles {
                norms_bytes: Some((1, &norms_buf)),
                conflicts_bytes: Some((1, &conflicts_buf)),
                ..ExtraStoreFiles::default()
            },
        )
        .unwrap();
    }

    #[test]
    fn export_report_and_lean_positive_determinism_and_digest_verification() {
        let root = tmp_dir("pos");
        let store = root.join("store");
        build_seeded_store(&store);

        let rep1 = root.join("report1");
        let rep2 = root.join("report2");
        let b1 = export_report(&store, &rep1).expect("export_report 1");
        let b2 = export_report(&store, &rep2).expect("export_report 2");
        assert_eq!(b1, b2, "export_report must be deterministic");

        for (fname, dig) in &b1.files {
            let bytes = fs::read(rep1.join(fname)).unwrap();
            assert_eq!(bytes.len() as u64, dig.bytes);
            assert_eq!(hex_sha256(&bytes), dig.sha256);
        }
        let metrics: StoreReportMetrics =
            serde_json::from_slice(&fs::read(rep1.join("metrics.json")).unwrap()).unwrap();
        assert_eq!(metrics.laws_count, 2);
        assert_eq!(metrics.arts_count, 3);
        assert_eq!(metrics.edges_count, 2);
        assert_eq!(metrics.norms_count, 1);
        assert_eq!(metrics.conflicts_count, 1);
        assert_eq!(metrics.conflicts_by_grade.get("A"), Some(&1));

        let lean1 = root.join("lean1");
        let lean2 = root.join("lean2");
        let l1 = export_lean(&store, &lean1).expect("export_lean 1");
        let l2 = export_lean(&store, &lean2).expect("export_lean 2");
        assert_eq!(l1, l2, "export_lean must be deterministic");
        assert_eq!(l1.laws_count, 2);
        assert_eq!(l1.arts_count, 3);
        assert_eq!(l1.edges_count, 2);
        assert_eq!(l1.norms_count, 1);
        assert_eq!(l1.conflicts_count, 1);

        for (fname, dig) in &l1.files {
            let bytes = fs::read(lean1.join(fname)).unwrap();
            assert_eq!(bytes.len() as u64, dig.bytes);
            assert_eq!(hex_sha256(&bytes), dig.sha256);
        }
        let lean_src = fs::read_to_string(lean1.join("KLawStoreExport.lean")).unwrap();
        assert!(!lean_src.contains("sorry"));
        assert!(!lean_src.contains("admit"));
        assert!(!lean_src.contains("native_decide"));
        assert!(lean_src.contains("theorem exported_conflicts_len : exportedConflicts.length = 1 := rfl"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_rejects_vacuous_tampered_and_overlapping_paths() {
        let root = tmp_dir("neg");

        // Negative control 1: 공허 스토어(laws_count == 0) 거부 (INV-03)
        let empty_store = root.join("empty_store");
        let empty_graph = KlawGraph::build("2026-12-18", vec![], vec![], vec![]);
        commit_generation_full(
            &empty_store,
            1,
            &empty_graph,
            &[],
            None,
            ExtraStoreFiles::default(),
        )
        .unwrap();
        assert!(
            export_report(&empty_store, &root.join("out_empty_rep")).is_err(),
            "vacuous store must fail export_report"
        );
        assert!(
            export_lean(&empty_store, &root.join("out_empty_lean")).is_err(),
            "vacuous store must fail export_lean"
        );

        // Negative control 2: 스토어와 겹치는 출력 경로 거부
        let valid_store = root.join("valid_store");
        build_seeded_store(&valid_store);
        assert!(
            export_report(&valid_store, &valid_store).is_err(),
            "out_dir == store_dir must fail"
        );
        assert!(
            export_lean(&valid_store, &valid_store.join("sub")).is_err(),
            "out_dir inside store_dir must fail"
        );

        // Negative control 3: 변조된 norms.v1.jsonl 은 verify_store 단계에서 즉시 차단되고 기존 출력은 보존됨
        let target_out = root.join("existing_out");
        export_report(&valid_store, &target_out).expect("initial valid export");
        let sentinel = target_out.join("report.md");
        let before = fs::read_to_string(&sentinel).unwrap();

        fs::write(valid_store.join("norms.v1.jsonl"), b"{\"corrupt\": true}\n").unwrap();
        assert!(
            export_report(&valid_store, &target_out).is_err(),
            "tampered store must fail export_report"
        );
        assert!(
            export_lean(&valid_store, &root.join("tampered_lean")).is_err(),
            "tampered store must fail export_lean"
        );
        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            before,
            "failed export must preserve prior output directory atomically"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
