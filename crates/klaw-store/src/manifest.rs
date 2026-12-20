//! 불변 세대 `manifest.v{N}.json` → `fsync` → `CURRENT.{pid}.tmp` → `rename(CURRENT)` 원자 교체 및 `verify` (`#388` 6절 계약 1, 4).

use crate::graph::{GraphStore, KlawGraph, KlawGraphView};
use crate::key::Provenance12;
use crate::law_slices::LawSliceIndex;
use crate::norms_idx::NormIndex;
use crate::pack::{decode_provenance_auto, encode_provenance_bin, PackBuildStats, UnitPackReader};
use crate::seal;
use crate::search_idx::NormSearchIndexReader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

/// `laws_manifest.jsonl` 1행 계약 (`#388` 6절 계약 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawManifestRow {
    pub kind: String,
    pub bare_id: String,
    pub law_id: String,
    pub mst: String,
    pub effective: String,
    pub promulgated: String,
    pub sha256: String,
    pub ordin_shard: Option<String>,
    pub superseded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreManifest {
    pub version: u64,
    pub snap_date: String,
    pub laws_count: usize,
    #[serde(default)]
    pub arts_count: usize,
    pub edges_count: usize,
    pub ext_sentinels_count: usize,
    pub graph_file: String,
    pub graph_sha256: String,
    pub laws_manifest_file: String,
    pub laws_manifest_sha256: String,
    pub provenance_file: Option<String>,
    pub provenance_sha256: Option<String>,
    #[serde(default)]
    pub units_pack_file: Option<String>,
    #[serde(default)]
    pub units_pack_sha256: Option<String>,
    #[serde(default)]
    pub units_idx_file: Option<String>,
    #[serde(default)]
    pub units_idx_sha256: Option<String>,
    #[serde(default)]
    pub total_units_count: usize,
    #[serde(default)]
    pub unique_units_count: usize,
    #[serde(default)]
    pub norms_file: Option<String>,
    #[serde(default)]
    pub norms_sha256: Option<String>,
    #[serde(default)]
    pub norms_count: usize,
    #[serde(default)]
    pub norms_search_idx_file: Option<String>,
    #[serde(default)]
    pub norms_search_idx_sha256: Option<String>,
    /// 규범 세대 파일의 `law_id -> offset` 색인(`norms.v{N}.idx`, 로드맵 N3 후속).
    /// 없는 세대(구 세대·역색인 없음)는 지연 적재기가 기존 스캔으로 되돌아간다.
    #[serde(default)]
    pub norms_idx_file: Option<String>,
    #[serde(default)]
    pub norms_idx_sha256: Option<String>,
    #[serde(default)]
    pub conflicts_file: Option<String>,
    #[serde(default)]
    pub conflicts_sha256: Option<String>,
    #[serde(default)]
    pub conflicts_count: usize,
    #[serde(default)]
    pub unit_surfaces_file: Option<String>,
    #[serde(default)]
    pub unit_surfaces_sha256: Option<String>,
    #[serde(default)]
    pub abbreviations_file: Option<String>,
    #[serde(default)]
    pub abbreviations_sha256: Option<String>,
    /// 판례 메타데이터(`cases.v{N}.jsonl`, #922). 없는 세대(구 세대·메타 미적재)는 `None`.
    #[serde(default)]
    pub cases_file: Option<String>,
    #[serde(default)]
    pub cases_sha256: Option<String>,
    #[serde(default)]
    pub cases_count: usize,
    /// 세대별 법령 슬라이스 색인(`law_slices.v{N}.idx`, #18). 없는 세대·병합 스토어는 `None`.
    #[serde(default)]
    pub law_slices_file: Option<String>,
    #[serde(default)]
    pub law_slices_sha256: Option<String>,
    /// 이 세대를 만든 적재 코드 의미 해시(`INGEST_SRC_HASH`, #18). 이전 세대 슬라이스 승계는
    /// 현 코드 해시와 일치할 때만 허용한다. 없는 세대(구 세대)는 승계 없이 전수 파싱한다.
    #[serde(default)]
    pub ingest_src_hash: Option<String>,
    #[serde(default)]
    pub ingest_fingerprint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PrewrittenArtifact {
    pub file_name: String,
    pub sha256: String,
    pub count: usize,
}

#[derive(Default)]
pub struct ExtraStoreFiles<'a> {
    pub pack: Option<PackBuildStats>,
    pub norms_bytes: Option<(usize, &'a [u8])>,
    pub norms_prewritten: Option<PrewrittenArtifact>,
    pub norms_search_idx_prewritten: Option<(String, String)>,
    pub norms_idx_prewritten: Option<PrewrittenArtifact>,
    pub conflicts_bytes: Option<(usize, &'a [u8])>,
    pub conflicts_prewritten: Option<PrewrittenArtifact>,
    pub unit_surfaces_bytes: Option<&'a [u8]>,
    pub unit_surfaces_prewritten: Option<(String, String)>,
    pub abbreviations_bytes: Option<&'a [u8]>,
    pub cases_bytes: Option<(usize, &'a [u8])>,
    pub law_slices_prewritten: Option<(String, String)>,
    pub ingest_src_hash: Option<String>,
    pub ingest_fingerprint: Option<String>,
}

fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn sha256_file_streaming(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).map_err(|e| format!("{}: {e}", path.display()))?;
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

fn write_fsync(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let mut f = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

pub fn next_generation_version(store_dir: &Path) -> u64 {
    let mut max_v = load_current_manifest(store_dir)
        .map(|m| m.version)
        .unwrap_or(0);
    if let Ok(rd) = fs::read_dir(store_dir) {
        for ent in rd.flatten() {
            let nm = ent.file_name().to_string_lossy().into_owned();
            for (pfx, sfx) in [
                ("manifest.v", ".json"),
                ("cases.v", ".jsonl"),
                ("seal.v", ".json"),
                ("verify.v", ".json"),
                ("law_slices.v", ".idx"),
            ] {
                if let Some(rest) = nm.strip_prefix(pfx).and_then(|s| s.strip_suffix(sfx)) {
                    if let Ok(v) = rest.parse::<u64>() {
                        max_v = max_v.max(v);
                    }
                }
            }
        }
    }
    max_v.saturating_add(1)
}

/// 기존 세대의 아티팩트는 그대로 두고 판례 메타데이터 파일만 붙인 새 세대를 커밋한다(#922).
///
/// 병합 스토어처럼 하위 스토어가 없어 전체 재적재가 비싼 경우, 메타데이터만
/// 새 세대(`cases.v{N}.jsonl` + 매니페스트 + 검증 지문)로 얹고 `CURRENT`를
/// 원자적으로 교체한다. 이전 세대는 그대로 남아 되돌릴 수 있다.
///
/// 같은 판례 메타데이터(해시·건수·파일이 모두 일치)가 현재 세대에 이미 붙어 있으면
/// 새 세대를 만들지 않고 현재 매니페스트를 그대로 돌려준다(재실행 멱등성). 붙일 메타데이터가
/// 0건이면 잘못된 입력 디렉터리로 기존 판례 메타를 덮어쓰지 않도록 오류로 드러낸다.
pub fn attach_cases_generation(
    store_dir: &Path,
    cases_bytes: &[u8],
    cases_count: usize,
) -> Result<StoreManifest, String> {
    let cur = load_current_manifest(store_dir)?;
    if cases_count == 0 || cases_bytes.is_empty() {
        return Err("붙일 판례 메타데이터가 0건입니다 (판례 XML 디렉터리 확인)".into());
    }
    let actual_lines = cases_bytes
        .split(|&b| b == b'\n')
        .filter(|line| !line.iter().all(|b| b.is_ascii_whitespace()))
        .count();
    if actual_lines != cases_count {
        return Err(format!(
            "판례 메타데이터 행 수 불일치: cases_count={cases_count}, 실제 행 수={actual_lines}"
        ));
    }
    let cases_sha256 = sha256_bytes(cases_bytes);
    if cur.cases_count == cases_count
        && cur.cases_sha256.as_deref() == Some(cases_sha256.as_str())
        && cur.cases_file.as_deref().is_some_and(|f| {
            validate_rel_filename(f).is_ok()
                && fs::read(store_dir.join(f))
                    .ok()
                    .is_some_and(|disk| disk == cases_bytes)
        })
    {
        return Ok(cur);
    }
    let version = next_generation_version(store_dir).max(cur.version + 1);
    let gen_prefix = format!("v{version}");
    let cases_file = format!("cases.{gen_prefix}.jsonl");
    write_fsync(&store_dir.join(&cases_file), cases_bytes)?;
    let mut manifest = cur;
    manifest.version = version;
    manifest.cases_sha256 = Some(cases_sha256);
    manifest.cases_file = Some(cases_file);
    manifest.cases_count = cases_count;
    let manifest_name = format!("manifest.{gen_prefix}.json");
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    write_fsync(&store_dir.join(&manifest_name), &manifest_bytes)?;
    seal::write_seal_for_generation(
        store_dir,
        version,
        &manifest_name,
        &manifest,
        &manifest_bytes,
    )?;
    let cur_tmp = store_dir.join(format!("CURRENT.{}.tmp", std::process::id()));
    let cur_dst = store_dir.join("CURRENT");
    write_fsync(&cur_tmp, format!("{manifest_name}\n").as_bytes())?;
    if let Err(e) = fs::rename(&cur_tmp, &cur_dst) {
        let _ = fs::remove_file(&cur_tmp);
        return Err(format!("CURRENT 교체 실패: {e}"));
    }
    #[cfg(unix)]
    if let Ok(dir_fh) = fs::File::open(store_dir) {
        let _ = dir_fh.sync_all();
    }
    Ok(manifest)
}

/// 새 세대(`v{N}`)를 불변 파일로 기록한 뒤 `CURRENT`를 원자적으로 교체한다.
pub fn commit_generation(
    store_dir: &Path,
    version: u64,
    graph: &KlawGraph,
    laws_manifest: &[LawManifestRow],
    provenance: Option<&[Provenance12]>,
) -> Result<StoreManifest, String> {
    commit_generation_full(
        store_dir,
        version,
        graph,
        laws_manifest,
        provenance,
        ExtraStoreFiles::default(),
    )
}

/// Unit IR Packfile·규범·충돌·표면어절 보조 파일을 포함한 전체 세대(`v{N}`) 원자 커밋.
pub fn commit_generation_full(
    store_dir: &Path,
    version: u64,
    graph: &KlawGraph,
    laws_manifest: &[LawManifestRow],
    provenance: Option<&[Provenance12]>,
    extra: ExtraStoreFiles<'_>,
) -> Result<StoreManifest, String> {
    fs::create_dir_all(store_dir).map_err(|e| e.to_string())?;
    let gen_prefix = format!("v{version}");

    let graph_file = format!("klaw.{gen_prefix}.graph");
    let graph_bytes = graph.to_bytes();
    let graph_sha256 = sha256_bytes(&graph_bytes);
    write_fsync(&store_dir.join(&graph_file), &graph_bytes)?;

    let laws_manifest_file = format!("laws_manifest.{gen_prefix}.jsonl");
    let mut lm_buf = Vec::new();
    for row in laws_manifest {
        serde_json::to_writer(&mut lm_buf, row).map_err(|e| e.to_string())?;
        lm_buf.push(b'\n');
    }
    let laws_manifest_sha256 = sha256_bytes(&lm_buf);
    write_fsync(&store_dir.join(&laws_manifest_file), &lm_buf)?;

    let (provenance_file, provenance_sha256) = if let Some(prov) = provenance {
        let pf = format!("provenance.{gen_prefix}.bin");
        let pbytes = encode_provenance_bin(prov)?;
        let psha = sha256_bytes(&pbytes);
        write_fsync(&store_dir.join(&pf), &pbytes)?;
        (Some(pf), Some(psha))
    } else {
        (None, None)
    };

    let (
        units_pack_file,
        units_pack_sha256,
        units_idx_file,
        units_idx_sha256,
        total_units_count,
        unique_units_count,
    ) = match extra.pack {
        Some(ps) => (
            Some(ps.pack_file),
            Some(ps.pack_sha256),
            Some(ps.idx_file),
            Some(ps.idx_sha256),
            ps.total_submitted,
            ps.unique_stored,
        ),
        None => (None, None, None, None, 0, 0),
    };

    let (norms_file, norms_sha256, norms_count) = if let Some(pw) = extra.norms_prewritten {
        (Some(pw.file_name), Some(pw.sha256), pw.count)
    } else if let Some((cnt, bytes)) = extra.norms_bytes {
        let nf = format!("norms.{gen_prefix}.jsonl");
        let nsha = sha256_bytes(bytes);
        write_fsync(&store_dir.join(&nf), bytes)?;
        (Some(nf), Some(nsha), cnt)
    } else {
        (None, None, 0)
    };

    let (norms_search_idx_file, norms_search_idx_sha256) = match extra.norms_search_idx_prewritten {
        Some((f, sha)) => (Some(f), Some(sha)),
        None => (None, None),
    };

    let (norms_idx_file, norms_idx_sha256) = match extra.norms_idx_prewritten {
        Some(pw) => (Some(pw.file_name), Some(pw.sha256)),
        None => (None, None),
    };

    let (conflicts_file, conflicts_sha256, conflicts_count) =
        if let Some(pw) = extra.conflicts_prewritten {
            (Some(pw.file_name), Some(pw.sha256), pw.count)
        } else if let Some((cnt, bytes)) = extra.conflicts_bytes {
            let cf = format!("conflicts.{gen_prefix}.jsonl");
            let csha = sha256_bytes(bytes);
            write_fsync(&store_dir.join(&cf), bytes)?;
            (Some(cf), Some(csha), cnt)
        } else {
            (None, None, 0)
        };

    let (unit_surfaces_file, unit_surfaces_sha256) =
        if let Some((uf, usha)) = extra.unit_surfaces_prewritten {
            (Some(uf), Some(usha))
        } else if let Some(bytes) = extra.unit_surfaces_bytes {
            let uf = format!("unit_surfaces.{gen_prefix}.jsonl");
            let usha = sha256_bytes(bytes);
            write_fsync(&store_dir.join(&uf), bytes)?;
            (Some(uf), Some(usha))
        } else {
            (None, None)
        };

    let (abbreviations_file, abbreviations_sha256) = match extra.abbreviations_bytes {
        Some(bytes) => {
            let af = format!("abbreviations.{gen_prefix}.json");
            let asha = sha256_bytes(bytes);
            write_fsync(&store_dir.join(&af), bytes)?;
            (Some(af), Some(asha))
        }
        None => (None, None),
    };

    let (cases_file, cases_sha256, cases_count) = match extra.cases_bytes {
        Some((cnt, bytes)) => {
            let cf = format!("cases.{gen_prefix}.jsonl");
            let csha = sha256_bytes(bytes);
            write_fsync(&store_dir.join(&cf), bytes)?;
            (Some(cf), Some(csha), cnt)
        }
        None => (None, None, 0),
    };

    let (law_slices_file, law_slices_sha256) = match extra.law_slices_prewritten {
        Some((f, sha)) => (Some(f), Some(sha)),
        None => (None, None),
    };

    let manifest = StoreManifest {
        version,
        snap_date: graph.snap_date.clone(),
        laws_count: graph.laws.len(),
        arts_count: graph.arts.len(),
        edges_count: graph.edge_count(),
        ext_sentinels_count: graph.ext_sentinels.len(),
        graph_file,
        graph_sha256,
        laws_manifest_file,
        laws_manifest_sha256,
        provenance_file,
        provenance_sha256,
        units_pack_file,
        units_pack_sha256,
        units_idx_file,
        units_idx_sha256,
        total_units_count,
        unique_units_count,
        norms_file,
        norms_sha256,
        norms_count,
        norms_search_idx_file,
        norms_search_idx_sha256,
        norms_idx_file,
        norms_idx_sha256,
        conflicts_file,
        conflicts_sha256,
        conflicts_count,
        unit_surfaces_file,
        unit_surfaces_sha256,
        abbreviations_file,
        abbreviations_sha256,
        cases_file,
        cases_sha256,
        cases_count,
        law_slices_file,
        law_slices_sha256,
        ingest_src_hash: extra.ingest_src_hash,
        ingest_fingerprint: extra.ingest_fingerprint,
    };

    let manifest_name = format!("manifest.{gen_prefix}.json");
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    write_fsync(&store_dir.join(&manifest_name), &manifest_bytes)?;

    // 로드맵 S1: 세대 검증 지문(`verify.v{N}.json`). 다음 기동부터 아티팩트 전체를
    // SHA-256 으로 다시 해싱하지 않고도 무결성을 지킬 수 있게, 아티팩트 크기·메타데이터·
    // 헤더/표본 해시를 이 세대 매니페스트에 묶어 남긴다.
    seal::write_seal_for_generation(
        store_dir,
        version,
        &manifest_name,
        &manifest,
        &manifest_bytes,
    )?;

    // CURRENT.{pid}.tmp -> fsync -> rename(CURRENT) -> 부모 디렉터리 fsync 원자 교체
    let cur_tmp = store_dir.join(format!("CURRENT.{}.tmp", std::process::id()));
    let cur_dst = store_dir.join("CURRENT");
    write_fsync(&cur_tmp, format!("{manifest_name}\n").as_bytes())?;
    if let Err(e) = fs::rename(&cur_tmp, &cur_dst) {
        let _ = fs::remove_file(&cur_tmp);
        return Err(format!("CURRENT 교체 실패: {e}"));
    }
    #[cfg(unix)]
    if let Ok(dir_fh) = fs::File::open(store_dir) {
        let _ = dir_fh.sync_all();
    }
    Ok(manifest)
}

pub(crate) fn validate_rel_filename(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(format!("허용되지 않는 매니페스트 상대 파일명: {name}"));
    }
    Ok(())
}

/// `CURRENT` → 매니페스트 파일명과 그 원문 바이트까지 같이 읽는다(검증 지문 대조용).
pub fn load_current_manifest_raw(
    store_dir: &Path,
) -> Result<(StoreManifest, String, Vec<u8>), String> {
    let cur_name = fs::read_to_string(store_dir.join("CURRENT"))
        .map_err(|e| format!("CURRENT 읽기 실패: {e}"))?;
    let cur_name = cur_name.trim().to_string();
    validate_rel_filename(&cur_name)?;
    let bytes = fs::read(store_dir.join(&cur_name))
        .map_err(|e| format!("{cur_name} 읽기 실패: {e}"))?;
    let manifest: StoreManifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("{cur_name} 파싱 실패: {e}"))?;
    Ok((manifest, cur_name, bytes))
}

pub fn load_current_manifest(store_dir: &Path) -> Result<StoreManifest, String> {
    Ok(load_current_manifest_raw(store_dir)?.0)
}

pub fn load_generation_manifest(store_dir: &Path, version: u64) -> Result<StoreManifest, String> {
    let name = format!("manifest.v{version}.json");
    let bytes = fs::read(store_dir.join(&name)).map_err(|e| format!("{name} 읽기 실패: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{name} 파싱 실패: {e}"))
}

fn check_optional_pair(
    store_dir: &Path,
    label: &str,
    file_opt: &Option<String>,
    sha_opt: &Option<String>,
) -> Result<Option<String>, String> {
    match (file_opt, sha_opt) {
        (Some(f), Some(exp)) => {
            validate_rel_filename(f)?;
            let got = sha256_file_streaming(&store_dir.join(f))?;
            if &got != exp {
                return Err(format!("{label} SHA-256 불일치: expected {exp}, got {got}"));
            }
            Ok(Some(f.clone()))
        }
        (None, None) => Ok(None),
        _ => Err(format!("매니페스트 {label} 파일명·해시 비대칭")),
    }
}

/// 단발 질의 CLI(`kq`)용 빠른 스토어 열기: `CURRENT` 매니페스트·파일 존재성·`klaw.graph` 구조 불변식을
/// `< 5 ms` 안에 검증하고, 수백 MiB 보조 파일의 전체 스트리밍 SHA-256 해싱은 건너뛴다.
pub fn open_store_fast(store_dir: &Path) -> Result<(StoreManifest, KlawGraph), String> {
    let m = load_current_manifest(store_dir)?;
    validate_rel_filename(&m.graph_file)?;
    validate_rel_filename(&m.laws_manifest_file)?;
    if !store_dir.join(&m.laws_manifest_file).is_file() {
        return Err(format!("법령 매니페스트 파일 누락: {}", m.laws_manifest_file));
    }
    for opt_f in [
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
    ]
    .into_iter()
    .flatten()
    {
        validate_rel_filename(opt_f)?;
        if !store_dir.join(opt_f).is_file() {
            return Err(format!("스토어 아티팩트 파일 누락: {opt_f}"));
        }
    }

    let gbytes = fs::read(store_dir.join(&m.graph_file))
        .map_err(|e| format!("{} 읽기 실패: {e}", m.graph_file))?;
    let graph = KlawGraph::from_bytes(&gbytes)?;
    if graph.laws.len() != m.laws_count
        || graph.edge_count() != m.edges_count
        || graph.ext_sentinels.len() != m.ext_sentinels_count
        || (m.arts_count != 0 && graph.arts.len() != m.arts_count)
    {
        return Err("graph 노드/조문/간선/센티넬 수가 매니페스트와 불일치".into());
    }
    Ok((m, graph))
}

/// Zero-copy `KlawGraphView` 기반 빠른 스토어 열기 (`GraphBacking` 힙 백킹, 문자열·CSR/CSC 배열 힙 복사 생략).
pub fn open_store_view(store_dir: &Path) -> Result<(StoreManifest, KlawGraphView), String> {
    let m = load_current_manifest(store_dir)?;
    validate_rel_filename(&m.graph_file)?;
    validate_rel_filename(&m.laws_manifest_file)?;
    if !store_dir.join(&m.laws_manifest_file).is_file() {
        return Err(format!("법령 매니페스트 파일 누락: {}", m.laws_manifest_file));
    }
    for opt_f in [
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
    ]
    .into_iter()
    .flatten()
    {
        validate_rel_filename(opt_f)?;
        if !store_dir.join(opt_f).is_file() {
            return Err(format!("스토어 아티팩트 파일 누락: {opt_f}"));
        }
    }

    let view = KlawGraphView::from_file(&store_dir.join(&m.graph_file))?;
    if view.laws_len() != m.laws_count
        || view.edge_count() != m.edges_count
        || view.ext_sentinels_len() != m.ext_sentinels_count
        || (m.arts_count != 0 && view.arts_len() != m.arts_count)
    {
        return Err("graph 노드/조문/간선/센티넬 수가 매니페스트와 불일치".into());
    }
    Ok((m, view))
}

/// 그래프 백킹 선택 (`KLAW_SERVE_GRAPH_BACKING`).
///
/// `View` 는 `klaw.graph` 파일 바이트 한 벌만 상주시키고 문자열·CSR/CSC 배열을
/// 파싱하지 않는 제로카피 뷰다. `Owned` 는 파싱된 소유 `KlawGraph` 를 상주시킨다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphBackingMode {
    /// 힙 버퍼를 안고 있는 제로카피 뷰(파일을 한 번 읽는다).
    View,
    /// 파싱된 소유 그래프(문자열·CSR/CSC 를 힙에 펼친다).
    Owned,
    /// 읽기 전용 `mmap` 뷰(파일 페이지를 커널이 공유·회수).
    Mmap,
}

impl GraphBackingMode {
    /// 환경변수 문자열 해석. 알 수 없는 값은 `None`(호출자가 기본값으로 처리한다).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "view" | "zero-copy" | "zerocopy" => Some(Self::View),
            "owned" | "heap" | "parse" => Some(Self::Owned),
            "mmap" | "map" | "file" | "mapped" => Some(Self::Mmap),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Owned => "owned",
            Self::Mmap => "mmap",
        }
    }
}

/// 매니페스트의 상대 파일명과 아티팩트 파일 존재성을 먼저 확인한다.
fn precheck_store_files(store_dir: &Path, m: &StoreManifest) -> Result<(), String> {
    validate_rel_filename(&m.graph_file)?;
    validate_rel_filename(&m.laws_manifest_file)?;
    if !store_dir.join(&m.laws_manifest_file).is_file() {
        return Err(format!("법령 매니페스트 파일 누락: {}", m.laws_manifest_file));
    }
    for opt_f in [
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
    ]
    .into_iter()
    .flatten()
    {
        validate_rel_filename(opt_f)?;
        if !store_dir.join(opt_f).is_file() {
            return Err(format!("스토어 아티팩트 파일 누락: {opt_f}"));
        }
    }
    Ok(())
}

fn graph_count_matches(
    m: &StoreManifest,
    laws: usize,
    arts: usize,
    edges: usize,
    ext: usize,
) -> bool {
    laws == m.laws_count
        && edges == m.edges_count
        && ext == m.ext_sentinels_count
        && (m.arts_count == 0 || arts == m.arts_count)
}

/// 스토어 기동 검증 방식 (`KLAW_SERVE_VERIFY=fast|full`, 로드맵 S1).
///
/// `Fast` 는 세대 검증 지문(`verify.v{N}.json`)이 있으면 아티팩트 전체 SHA-256 재해싱을
/// 건너뛰고 크기·메타데이터·헤더/표본 해시·도메인 헤더를 대조한다. 지문이 없거나 하나라도
/// 어긋나면 **반드시 전체 SHA-256 검증(`Full`)으로 되돌아간다**. `Full` 은 매 기동 전체를
/// 다시 해싱한다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreVerifyMode {
    Fast,
    Full,
}

impl StoreVerifyMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "fast" => Some(Self::Fast),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Full => "full",
        }
    }
}

/// 기동 시 실제로 수행한 검증 결과(지표·로그용).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// 요청한 모드(`fast`/`full`).
    pub requested: StoreVerifyMode,
    /// 실제 수행한 검증(`seal` = 지문 빠른 검증, `full` = 전체 SHA-256).
    pub effective: &'static str,
    /// 전체 아티팩트 SHA-256 을 수행했는지.
    pub full_sha256: bool,
    /// 지문 빠른 검증을 건너뛰고 전체 검증으로 간 사유(정상 지문이면 None).
    pub seal_note: Option<String>,
}

/// 그래프 파일을 읽어 SHA-256·구조 불변식·개수 일치를 확인하고 소유 `KlawGraph` 를 만든다.
pub fn open_graph_owned(store_dir: &Path, m: &StoreManifest) -> Result<KlawGraph, String> {
    open_graph_owned_with(store_dir, m, true)
}

/// `check_sha256` 이 false 인 변형은 **빠른 검증이 지문으로 파일 동일성을 이미 확인한 뒤**
/// 구조 불변식·개수 일치만 다시 보는 경로다. 직접 호출하지 말고
/// [`open_store_backing_with_verify`] 를 쓴다.
pub fn open_graph_owned_with(
    store_dir: &Path,
    m: &StoreManifest,
    check_sha256: bool,
) -> Result<KlawGraph, String> {
    let gbytes = fs::read(store_dir.join(&m.graph_file))
        .map_err(|e| format!("{} 읽기 실패: {e}", m.graph_file))?;
    if check_sha256 {
        let gsha = sha256_bytes(&gbytes);
        if gsha != m.graph_sha256 {
            return Err(format!(
                "graph SHA-256 불일치: expected {}, got {}",
                m.graph_sha256, gsha
            ));
        }
    }
    let graph = KlawGraph::from_bytes(&gbytes)?;
    if !graph_count_matches(
        m,
        graph.laws.len(),
        graph.arts.len(),
        graph.edge_count(),
        graph.ext_sentinels.len(),
    ) {
        return Err("graph 노드/조문/간선/센티넬 수가 매니페스트와 불일치".into());
    }
    Ok(graph)
}

/// 그래프 파일을 읽기 전용으로 매핑해 뷰를 연다(로드맵 N7).
///
/// 파일 SHA-256 검증은 매핑한 바이트에 그대로 한다(검증을 건너뛰는 경로 없음).
/// 다만 150MB 를 힙 버퍼로 읽지 않고 페이지를 그대로 해싱하므로 복사·익명 메모리가 없다.
pub fn open_graph_mmap(store_dir: &Path, m: &StoreManifest) -> Result<KlawGraphView, String> {
    open_graph_mmap_with(store_dir, m, true)
}

/// `check_sha256` 이 false 인 변형은 [`open_graph_owned_with`] 와 같은 빠른 검증 전용이다.
pub fn open_graph_mmap_with(
    store_dir: &Path,
    m: &StoreManifest,
    check_sha256: bool,
) -> Result<KlawGraphView, String> {
    let path = store_dir.join(&m.graph_file);
    let view = KlawGraphView::from_file_mmap_with(&path, check_sha256)?;
    if check_sha256 {
        // 매핑 전에 길이를 확인하고, 매핑 뒤 해시로 같은 세대인지 고정한다.
        let mut h = Sha256::new();
        h.update(view.raw_bytes());
        let mut gsha = String::with_capacity(64);
        for b in h.finalize() {
            use std::fmt::Write as _;
            let _ = write!(&mut gsha, "{b:02x}");
        }
        if gsha != m.graph_sha256 {
            return Err(format!(
                "graph SHA-256 불일치: expected {}, got {}",
                m.graph_sha256, gsha
            ));
        }
    }
    if !graph_count_matches(
        m,
        view.laws_len(),
        view.arts_len(),
        view.edge_count(),
        view.ext_sentinels_len(),
    ) {
        return Err("graph 노드/조문/간선/센티넬 수가 매니페스트와 불일치".into());
    }
    Ok(view)
}

pub fn open_graph_view(store_dir: &Path, m: &StoreManifest) -> Result<KlawGraphView, String> {
    open_graph_view_with(store_dir, m, true)
}

/// `check_sha256` 이 false 인 변형은 [`open_graph_owned_with`] 와 같은 빠른 검증 전용이다.
pub fn open_graph_view_with(
    store_dir: &Path,
    m: &StoreManifest,
    check_sha256: bool,
) -> Result<KlawGraphView, String> {
    let raw = fs::read(store_dir.join(&m.graph_file))
        .map_err(|e| format!("{} 읽기 실패: {e}", m.graph_file))?;
    let data = std::sync::Arc::new(raw);
    if check_sha256 {
        let gsha = sha256_bytes(&data);
        if gsha != m.graph_sha256 {
            return Err(format!(
                "graph SHA-256 불일치: expected {}, got {}",
                m.graph_sha256, gsha
            ));
        }
    }
    let view = KlawGraphView::from_shared_with(data, check_sha256)?;
    if !graph_count_matches(
        m,
        view.laws_len(),
        view.arts_len(),
        view.edge_count(),
        view.ext_sentinels_len(),
    ) {
        return Err("graph 노드/조문/간선/센티넬 수가 매니페스트와 불일치".into());
    }
    Ok(view)
}

fn open_graph_backing_full(
    store_dir: &Path,
    m: &StoreManifest,
    mode: GraphBackingMode,
) -> Result<GraphStore, String> {
    match mode {
        GraphBackingMode::View => Ok(GraphStore::view(open_graph_view(store_dir, m)?)),
        GraphBackingMode::Owned => Ok(GraphStore::owned(open_graph_owned(store_dir, m)?)),
        GraphBackingMode::Mmap => Ok(GraphStore::view(open_graph_mmap(store_dir, m)?)),
    }
}

fn open_graph_backing_without_hash(
    store_dir: &Path,
    m: &StoreManifest,
    mode: GraphBackingMode,
) -> Result<GraphStore, String> {
    match mode {
        GraphBackingMode::View => Ok(GraphStore::view(open_graph_view_with(store_dir, m, false)?)),
        GraphBackingMode::Owned => Ok(GraphStore::owned(open_graph_owned_with(store_dir, m, false)?)),
        GraphBackingMode::Mmap => Ok(GraphStore::view(open_graph_mmap_with(store_dir, m, false)?)),
    }
}

/// 빠른 검증의 도메인 헤더 확인(전체 해시 없이도 다른 세대·잘린 파일을 거부한다).
///
/// - `norms.v{N}.idx`: `KLWN` 매직·버전·파일 구조 하한, 그리고 헤더에 박힌 규범 파일 길이·
///   SHA-256·문서 수가 매니페스트 및 실제 규범 파일 크기와 같은지
/// - `norms_search.v{N}.idx`: `KLWS` 매직·버전·섹션 경계·파일 길이, 문서 수
/// - `units.pack`/`units.idx`: 매직·버전·엔트리 수·파일 길이, 유닛 수
fn verify_fast_headers(store_dir: &Path, m: &StoreManifest) -> Result<(), String> {
    if let Some(nidx_f) = &m.norms_idx_file {
        let Some(nf) = &m.norms_file else {
            return Err("norms_idx 파일은 있으나 norms 파일이 없음".into());
        };
        let norms_len = fs::metadata(store_dir.join(nf))
            .map_err(|e| format!("{nf}: {e}"))?
            .len();
        let hdr = NormIndex::inspect_header(&store_dir.join(nidx_f))?;
        if hdr.doc_count != m.norms_count {
            return Err(format!(
                "norms.idx doc_count({}) != norms_count({})",
                hdr.doc_count, m.norms_count
            ));
        }
        if hdr.norms_len != norms_len {
            return Err(format!(
                "norms.idx 가 가리키는 규범 파일 길이({})가 실제({norms_len})와 다름",
                hdr.norms_len
            ));
        }
        if let Some(want) = m.norms_sha256.as_deref() {
            let got = hdr.norms_sha256_hex();
            if !want.eq_ignore_ascii_case(&got) {
                return Err(format!(
                    "norms.idx 가 다른 규범 파일을 가리킵니다: 색인 {got} != 매니페스트 {want}"
                ));
            }
        }
    }
    if let Some(sidx) = &m.norms_search_idx_file {
        let Some(nf) = &m.norms_file else {
            return Err("norms_search_idx 파일은 있으나 norms 파일이 없음".into());
        };
        // norms 파일 실제 크기는 아래 헤더 확인에서 쓰지 않지만 존재·크기를 먼저 고정한다.
        let _norms_len = fs::metadata(store_dir.join(nf))
            .map_err(|e| format!("{nf}: {e}"))?
            .len();
        let hdr = NormSearchIndexReader::inspect_header(&store_dir.join(sidx))?;
        if hdr.doc_count != m.norms_count as u32 {
            return Err(format!(
                "norms_search.idx doc_count({}) != norms_count({})",
                hdr.doc_count, m.norms_count
            ));
        }
    }
    if let (Some(pf), Some(ixf)) = (&m.units_pack_file, &m.units_idx_file) {
        let count = UnitPackReader::inspect_header(&store_dir.join(pf), &store_dir.join(ixf))?;
        if count != m.unique_units_count {
            return Err(format!(
                "units.idx 엔트리 수 불일치: {count} != {}",
                m.unique_units_count
            ));
        }
    } else if m.units_pack_file.is_some() != m.units_idx_file.is_some() {
        return Err("units_pack 과 units_idx 파일 비대칭".into());
    }
    if let Some(lsf) = &m.law_slices_file {
        let (_slice_count, total_units) = LawSliceIndex::inspect_header(&store_dir.join(lsf))?;
        if total_units != m.total_units_count {
            return Err(format!(
                "law_slices.idx total_units({total_units}) != total_units_count({})",
                m.total_units_count
            ));
        }
    }
    Ok(())
}

/// 현재 세대 매니페스트·파일 존재성 확인 뒤 지문과 도메인 헤더를 대조한다.
/// 어긋나면 사유를 돌려준다(호출자는 반드시 전체 검증으로 되돌아간다).
fn verify_store_fast(
    store_dir: &Path,
    m: &StoreManifest,
    manifest_file: &str,
    manifest_bytes: &[u8],
) -> Result<(), String> {
    seal::check_seal(store_dir, m.version, manifest_file, m, manifest_bytes)?;
    verify_fast_headers(store_dir, m)?;
    Ok(())
}

/// 그래프 백킹을 골라 스토어를 연다(전체 SHA-256 검증). 기존 호출자용 안전 기본값.
pub fn open_store_backing(
    store_dir: &Path,
    mode: GraphBackingMode,
) -> Result<(StoreManifest, GraphStore), String> {
    let (m, store, _) =
        open_store_backing_with_verify(store_dir, mode, StoreVerifyMode::Full)?;
    Ok((m, store))
}

/// 그래프 백킹과 검증 모드(`KLAW_SERVE_VERIFY=fast|full`)를 골라 스토어를 연다.
///
/// `Fast` 는 세대 검증 지문이 모든 아티팩트에 대해 맞을 때만 전체 SHA-256 을 건너뛴다.
/// 지문이 없거나 어긋나면 전체 SHA-256 검증으로 되돌아가고, 전체 검증이 통과하면 지문을
/// 갱신해 다음 기동부터 빠른 경로를 쓴다. 어느 경우에도 손상·절단·타 세대 파일은 열리지
/// 않는다.
///
/// 그래프는 두 모드 모두 매직·버전·전체 레이아웃·매니페스트 개수 대조를 거친다.
pub fn open_store_backing_with_verify(
    store_dir: &Path,
    mode: GraphBackingMode,
    verify: StoreVerifyMode,
) -> Result<(StoreManifest, GraphStore, VerifyReport), String> {
    let (m, manifest_file, manifest_bytes) = load_current_manifest_raw(store_dir)?;
    precheck_store_files(store_dir, &m)?;

    if verify == StoreVerifyMode::Fast {
        match verify_store_fast(store_dir, &m, &manifest_file, &manifest_bytes) {
            Ok(()) => {
                let store = open_graph_backing_without_hash(store_dir, &m, mode)?;
                return Ok((
                    m,
                    store,
                    VerifyReport {
                        requested: verify,
                        effective: "seal",
                        full_sha256: false,
                        seal_note: None,
                    },
                ));
            }
            Err(fast_err) => {
                let store = open_graph_backing_full(store_dir, &m, mode)?;
                verify_store_artifacts(store_dir, &m)?;
                let note = match seal::write_seal_for_generation(
                    store_dir,
                    m.version,
                    &manifest_file,
                    &m,
                    &manifest_bytes,
                ) {
                    Ok(_) => format!(
                        "지문 빠른 검증을 건너뛰고 전체 SHA-256 검증으로 진행: {fast_err}; 지문을 갱신했습니다"
                    ),
                    Err(e) => format!(
                        "지문 빠른 검증을 건너뛰고 전체 SHA-256 검증으로 진행: {fast_err}; 지문 갱신 실패: {e}"
                    ),
                };
                return Ok((
                    m,
                    store,
                    VerifyReport {
                        requested: verify,
                        effective: "full",
                        full_sha256: true,
                        seal_note: Some(note),
                    },
                ));
            }
        }
    }

    let store = open_graph_backing_full(store_dir, &m, mode)?;
    verify_store_artifacts(store_dir, &m)?;
    Ok((
        m,
        store,
        VerifyReport {
            requested: verify,
            effective: "full",
            full_sha256: true,
            seal_note: None,
        },
    ))
}

/// 현재 세대 매니페스트에 대해 검증 지문(`verify.v{N}.json`)을 다시 쓴다.
///
/// 전체 검증을 마친 오래된 스토어에 지문을 처음 붙일 때 쓴다.
pub fn refresh_verify_seal(store_dir: &Path) -> Result<seal::VerifySeal, String> {
    let (m, manifest_file, bytes) = load_current_manifest_raw(store_dir)?;
    seal::write_seal_for_generation(store_dir, m.version, &manifest_file, &m, &bytes)
}

/// 현재 세대의 모든 아티팩트(그래프·법령 매니페스트·프로비넌스·Unit Packfile·규범·역색인·충돌) SHA-256 및 역직렬화 무결성을 검증한다.
pub fn verify_store(store_dir: &Path) -> Result<(StoreManifest, KlawGraph), String> {
    let m = load_current_manifest(store_dir)?;
    precheck_store_files(store_dir, &m)?;
    let graph = open_graph_owned(store_dir, &m)?;
    verify_store_artifacts(store_dir, &m)?;
    Ok((m, graph))
}

/// 그래프 이외 아티팩트의 SHA-256 과 역직렬화 무결성을 검증한다.
fn verify_store_artifacts(store_dir: &Path, m: &StoreManifest) -> Result<(), String> {
    validate_rel_filename(&m.laws_manifest_file)?;
    let lmsha = sha256_file_streaming(&store_dir.join(&m.laws_manifest_file))?;
    if lmsha != m.laws_manifest_sha256 {
        return Err(format!(
            "laws_manifest SHA-256 불일치: expected {}, got {}",
            m.laws_manifest_sha256, lmsha
        ));
    }

    if let Some(pf) = check_optional_pair(store_dir, "provenance", &m.provenance_file, &m.provenance_sha256)? {
        let pbytes = fs::read(store_dir.join(&pf)).map_err(|e| format!("{pf}: {e}"))?;
        let _ = decode_provenance_auto(&pbytes)?;
    }

    let pack_f = check_optional_pair(store_dir, "units_pack", &m.units_pack_file, &m.units_pack_sha256)?;
    let idx_f = check_optional_pair(store_dir, "units_idx", &m.units_idx_file, &m.units_idx_sha256)?;
    match (pack_f, idx_f) {
        (Some(pf), Some(ixf)) => {
            let rd = UnitPackReader::open(&store_dir.join(pf), &store_dir.join(ixf))?;
            if rd.len() != m.unique_units_count {
                return Err(format!(
                    "units.idx 엔트리 수 불일치: {} != {}",
                    rd.len(),
                    m.unique_units_count
                ));
            }
        }
        (None, None) => {}
        _ => return Err("units_pack 과 units_idx 파일 비대칭".into()),
    }

    let norms_f = check_optional_pair(store_dir, "norms", &m.norms_file, &m.norms_sha256)?;
    let norms_sidx_f = check_optional_pair(
        store_dir,
        "norms_search_idx",
        &m.norms_search_idx_file,
        &m.norms_search_idx_sha256,
    )?;
    if let Some(sidx) = norms_sidx_f {
        let Some(nf) = norms_f.as_ref() else {
            return Err("norms_search_idx 파일은 있으나 norms 파일이 없음".into());
        };
        let norms_len = fs::metadata(store_dir.join(nf))
            .map_err(|e| format!("{nf}: {e}"))?
            .len();
        let mut s_rd = NormSearchIndexReader::open(&store_dir.join(&sidx), norms_len)?;
        if s_rd.doc_count() as usize != m.norms_count {
            return Err(format!(
                "norms_search.idx doc_count({}) != norms_count({})",
                s_rd.doc_count(),
                m.norms_count
            ));
        }
        s_rd.verify_full()?;
    }
    // 규범 `law_id -> offset` 색인: 해시·길이·문서 수가 매니페스트와 규범 파일에 모두 맞아야 한다.
    let norms_idx_f = check_optional_pair(
        store_dir,
        "norms_idx",
        &m.norms_idx_file,
        &m.norms_idx_sha256,
    )?;
    if let Some(nidx) = norms_idx_f {
        let Some(nf) = norms_f else {
            return Err("norms_idx 파일은 있으나 norms 파일이 없음".into());
        };
        let norms_len = fs::metadata(store_dir.join(&nf))
            .map_err(|e| format!("{nf}: {e}"))?
            .len();
        let idx = NormIndex::open(&store_dir.join(&nidx))?;
        if idx.doc_count() as usize != m.norms_count {
            return Err(format!(
                "norms.idx doc_count({}) != norms_count({})",
                idx.doc_count(),
                m.norms_count
            ));
        }
        if idx.norms_len() != norms_len {
            return Err(format!(
                "norms.idx 가 가리키는 규범 파일 길이({})가 실제({norms_len})와 다름",
                idx.norms_len()
            ));
        }
        if let Some(want) = m.norms_sha256.as_deref() {
            let got = idx.norms_sha256_hex();
            if !want.eq_ignore_ascii_case(&got) {
                return Err(format!(
                    "norms.idx 가 다른 규범 파일을 가리킵니다: 색인 {got} != 매니페스트 {want}"
                ));
            }
        }
    }
    check_optional_pair(store_dir, "conflicts", &m.conflicts_file, &m.conflicts_sha256)?;
    check_optional_pair(
        store_dir,
        "unit_surfaces",
        &m.unit_surfaces_file,
        &m.unit_surfaces_sha256,
    )?;
    check_optional_pair(
        store_dir,
        "abbreviations",
        &m.abbreviations_file,
        &m.abbreviations_sha256,
    )?;
    check_optional_pair(store_dir, "cases", &m.cases_file, &m.cases_sha256)?;
    if let Some(lsf) = check_optional_pair(
        store_dir,
        "law_slices",
        &m.law_slices_file,
        &m.law_slices_sha256,
    )? {
        let idx = LawSliceIndex::load(&store_dir.join(&lsf))?;
        if idx.total_units() != m.total_units_count {
            return Err(format!(
                "law_slices.idx total_units({}) != total_units_count({})",
                idx.total_units(),
                m.total_units_count
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{EdgeInput, EdgeKind, LawNode};

    #[test]
    fn open_store_backing_returns_identical_reads_for_view_and_owned() {
        let dir = std::env::temp_dir().join(format!("klaw_store_backing_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let laws = vec![
            LawNode {
                law_id: "법률:001".into(),
                name: "시험법".into(),
                kind: "법률".into(),
                mst: "100".into(),
                effective: "20260101".into(),
            },
            LawNode {
                law_id: "법률:002".into(),
                name: "다른법".into(),
                kind: "법률".into(),
                mst: "200".into(),
                effective: "20260201".into(),
            },
        ];
        let edges = vec![
            EdgeInput {
                src_law: "법률:002".into(),
                dst_law: "법률:001".into(),
                kind: EdgeKind::Cite,
                src_art_jo: 1,
                dst_art_jo: 2,
                is_external: false,
            },
            EdgeInput {
                src_law: "법률:001".into(),
                dst_law: "외부법".into(),
                kind: EdgeKind::Cite,
                src_art_jo: 1,
                dst_art_jo: 0,
                is_external: true,
            },
        ];
        let arts = vec![
            crate::graph::ArtNode { law_idx: 0, jo: 1, jo_br: 0, ord: 0 },
            crate::graph::ArtNode { law_idx: 1, jo: 2, jo_br: 0, ord: 0 },
        ];
        let g = KlawGraph::build("2026-12-17", laws, arts, edges);
        let rows = vec![
            LawManifestRow {
                kind: "법률".into(),
                bare_id: "001".into(),
                law_id: "법률:001".into(),
                mst: "법률:100".into(),
                effective: "20260101".into(),
                promulgated: "20251201".into(),
                sha256: "abc".into(),
                ordin_shard: None,
                superseded: false,
            },
            LawManifestRow {
                kind: "법률".into(),
                bare_id: "002".into(),
                law_id: "법률:002".into(),
                mst: "법률:200".into(),
                effective: "20260201".into(),
                promulgated: "20260101".into(),
                sha256: "def".into(),
                ordin_shard: None,
                superseded: false,
            },
        ];
        let prov = vec![Provenance12::pack(0x3, true, false, false, false, 0, 1, 1, 0)];
        let m = commit_generation(&dir, 1, &g, &rows, Some(&prov)).unwrap();

        let (mv, view_store) = open_store_backing(&dir, GraphBackingMode::View).unwrap();
        let (mo, owned_store) = open_store_backing(&dir, GraphBackingMode::Owned).unwrap();
        assert_eq!(mv, m);
        assert_eq!(mo, m);
        assert_eq!(view_store.kind(), "view");
        assert_eq!(owned_store.kind(), "owned");
        assert_eq!(view_store.laws_len(), owned_store.laws_len());
        assert_eq!(view_store.edge_count(), owned_store.edge_count());
        assert_eq!(view_store.snap_date(), owned_store.snap_date());
        for idx in 0..view_store.node_count() {
            assert_eq!(view_store.law(idx), owned_store.law(idx));
            assert_eq!(
                view_store.law_arts(idx as u32).collect::<Vec<_>>(),
                owned_store.law_arts(idx as u32).collect::<Vec<_>>()
            );
            assert_eq!(
                view_store.out_edges(idx as u32).count(),
                owned_store.out_edges(idx as u32).count()
            );
            assert_eq!(
                view_store.in_sources(idx as u32).collect::<Vec<_>>(),
                owned_store.in_sources(idx as u32).collect::<Vec<_>>()
            );
        }
        assert_eq!(
            GraphBackingMode::parse("VIEW"),
            Some(GraphBackingMode::View)
        );
        assert_eq!(
            GraphBackingMode::parse(" owned "),
            Some(GraphBackingMode::Owned)
        );
        assert_eq!(GraphBackingMode::parse("mmap2"), None);

        // 변조된 그래프는 두 모드 모두 거부해야 한다(뷰가 SHA 검증을 건너뛰지 않는다).
        let gpath = dir.join(&m.graph_file);
        let mut corrupt = fs::read(&gpath).unwrap();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        fs::write(&gpath, &corrupt).unwrap();
        assert!(open_store_backing(&dir, GraphBackingMode::View).is_err());
        assert!(open_store_backing(&dir, GraphBackingMode::Owned).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_generation_and_verify_detects_corruption() {
        let dir = std::env::temp_dir().join(format!("klaw_store_m_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let laws = vec![LawNode {
            law_id: "법률:001".into(),
            name: "시험법".into(),
            kind: "법률".into(),
            mst: "100".into(),
            effective: "20260101".into(),
        }];
        let edges = vec![EdgeInput {
            src_law: "법률:001".into(),
            dst_law: "외부법".into(),
            kind: EdgeKind::Cite,
            src_art_jo: 1,
            dst_art_jo: 0,
            is_external: true,
        }];
        let g = KlawGraph::build("2026-12-14", laws, vec![], edges);
        let rows = vec![LawManifestRow {
            kind: "법률".into(),
            bare_id: "001".into(),
            law_id: "법률:001".into(),
            mst: "법률:100".into(),
            effective: "20260101".into(),
            promulgated: "20251201".into(),
            sha256: "abc".into(),
            ordin_shard: None,
            superseded: false,
        }];
        let prov = vec![Provenance12::pack(0x3, true, false, false, false, 0, 1, 1, 0)];

        let m = commit_generation(&dir, 1, &g, &rows, Some(&prov)).unwrap();
        assert_eq!(m.provenance_file.as_deref(), Some("provenance.v1.bin"));
        let (vm, vg) = verify_store(&dir).unwrap();
        assert_eq!(vm, m);
        assert_eq!(vg, g);

        // 파일 변조 시 verify 실패해야 한다
        let mut corrupt = fs::read(dir.join(&m.graph_file)).unwrap();
        corrupt[0] ^= 0xff;
        fs::write(dir.join(&m.graph_file), corrupt).unwrap();
        assert!(verify_store(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deterministic_double_commit_identical_sha256() {
        let base = std::env::temp_dir().join(format!("klaw_store_det_{}", std::process::id()));
        let d1 = base.join("s1");
        let d2 = base.join("s2");
        let _ = fs::remove_dir_all(&base);

        let laws = vec![LawNode {
            law_id: "법률:001".into(),
            name: "결정성법".into(),
            kind: "법률".into(),
            mst: "100".into(),
            effective: "20260101".into(),
        }];
        let edges = vec![EdgeInput {
            src_law: "법률:001".into(),
            dst_law: "외부법".into(),
            kind: EdgeKind::Cite,
            src_art_jo: 1,
            dst_art_jo: 0,
            is_external: true,
        }];
        let g = KlawGraph::build("2026-12-14", laws, vec![], edges);
        let rows = vec![LawManifestRow {
            kind: "법률".into(),
            bare_id: "001".into(),
            law_id: "법률:001".into(),
            mst: "법률:100".into(),
            effective: "20260101".into(),
            promulgated: "20251201".into(),
            sha256: "abc".into(),
            ordin_shard: None,
            superseded: false,
        }];
        let prov = vec![Provenance12::pack(0x3, true, false, false, false, 0, 1, 1, 0)];

        let m1 = commit_generation(&d1, 1, &g, &rows, Some(&prov)).unwrap();
        let m2 = commit_generation(&d2, 1, &g, &rows, Some(&prov)).unwrap();
        assert_eq!(m1.graph_sha256, m2.graph_sha256);
        assert_eq!(m1.provenance_sha256, m2.provenance_sha256);
        assert_eq!(
            sha256_file_streaming(&d1.join(&m1.graph_file)).unwrap(),
            sha256_file_streaming(&d2.join(&m2.graph_file)).unwrap()
        );
        assert_eq!(
            sha256_file_streaming(&d1.join(m1.provenance_file.as_deref().unwrap())).unwrap(),
            sha256_file_streaming(&d2.join(m2.provenance_file.as_deref().unwrap())).unwrap()
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_32_readers_during_atomic_generation_commit() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let dir = std::env::temp_dir().join(format!("klaw_store_conc32_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let make_graph = |ver: u32| {
            let laws = vec![LawNode {
                law_id: format!("법률:{ver:03}"),
                name: format!("동시성법v{ver}"),
                kind: "법률".into(),
                mst: format!("{ver}00"),
                effective: "20260101".into(),
            }];
            KlawGraph::build("2026-12-14", laws, vec![], vec![])
        };
        let make_rows = |ver: u32| {
            vec![LawManifestRow {
                kind: "법률".into(),
                bare_id: format!("{ver:03}"),
                law_id: format!("법률:{ver:03}"),
                mst: format!("법률:{ver}00"),
                effective: "20260101".into(),
                promulgated: "20251201".into(),
                sha256: format!("sha_{ver}"),
                ordin_shard: None,
                superseded: false,
            }]
        };

        commit_generation(&dir, 1, &make_graph(1), &make_rows(1), None).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(32);
        for _ in 0..32 {
            let d = dir.clone();
            let s = Arc::clone(&stop);
            handles.push(std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    let (m, _) = verify_store(&d).expect("verify_store must succeed under concurrent commit");
                    assert!(m.version == 1 || m.version == 2);
                }
            }));
        }

        std::thread::sleep(std::time::Duration::from_millis(15));
        commit_generation(&dir, 2, &make_graph(2), &make_rows(2), None).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        stop.store(true, Ordering::Relaxed);

        for h in handles {
            h.join().expect("reader thread panicked");
        }
        let (final_m, _) = verify_store(&dir).unwrap();
        assert_eq!(final_m.version, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- 로드맵 S1: 세대 검증 지문(`verify.v{N}.json`) 빠른 검증 시험 ----

    fn s1_test_store(dir: &Path) -> StoreManifest {
        let laws = vec![
            LawNode {
                law_id: "법률:001".into(),
                name: "시험법".into(),
                kind: "법률".into(),
                mst: "100".into(),
                effective: "20260101".into(),
            },
            LawNode {
                law_id: "법률:002".into(),
                name: "다른법".into(),
                kind: "법률".into(),
                mst: "200".into(),
                effective: "20260201".into(),
            },
        ];
        let edges = vec![
            EdgeInput {
                src_law: "법률:002".into(),
                dst_law: "법률:001".into(),
                kind: EdgeKind::Cite,
                src_art_jo: 1,
                dst_art_jo: 2,
                is_external: false,
            },
            EdgeInput {
                src_law: "법률:001".into(),
                dst_law: "외부법".into(),
                kind: EdgeKind::Cite,
                src_art_jo: 1,
                dst_art_jo: 0,
                is_external: true,
            },
        ];
        let arts = vec![
            crate::graph::ArtNode { law_idx: 0, jo: 1, jo_br: 0, ord: 0 },
            crate::graph::ArtNode { law_idx: 1, jo: 2, jo_br: 0, ord: 0 },
        ];
        let g = KlawGraph::build("2026-12-17", laws, arts, edges);
        let rows = vec![
            LawManifestRow {
                kind: "법률".into(),
                bare_id: "001".into(),
                law_id: "법률:001".into(),
                mst: "법률:100".into(),
                effective: "20260101".into(),
                promulgated: "20251201".into(),
                sha256: "abc".into(),
                ordin_shard: None,
                superseded: false,
            },
            LawManifestRow {
                kind: "법률".into(),
                bare_id: "002".into(),
                law_id: "법률:002".into(),
                mst: "법률:200".into(),
                effective: "20260201".into(),
                promulgated: "20260101".into(),
                sha256: "def".into(),
                ordin_shard: None,
                superseded: false,
            },
        ];
        let prov = vec![Provenance12::pack(0x3, true, false, false, false, 0, 1, 1, 0)];
        let norms = b"{\"law\":\"l1\",\"law_name\":\"x\",\"art\":1,\"para\":1,\"item\":0,\"sent\":0,\"idx\":0,\"mod\":\"OBL\",\"subj\":\"a\",\"act\":\"b\",\"text\":\"t\"}\n";
        commit_generation_full(
            dir,
            1,
            &g,
            &rows,
            Some(&prov),
            ExtraStoreFiles {
                norms_bytes: Some((1, norms)),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn fast_verify_uses_seal_and_returns_identical_reads_for_all_backings() {
        let dir = std::env::temp_dir().join(format!("klaw_store_s1_fast_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let m = s1_test_store(&dir);
        assert!(
            dir.join(seal::seal_file_name(1)).is_file(),
            "세대 적재가 검증 지문을 쓰지 않았다"
        );
        for mode in [
            GraphBackingMode::View,
            GraphBackingMode::Owned,
            GraphBackingMode::Mmap,
        ] {
            let (mf, fast_store, rep) =
                open_store_backing_with_verify(&dir, mode, StoreVerifyMode::Fast).unwrap();
            assert_eq!(mf, m);
            assert_eq!(rep.requested, StoreVerifyMode::Fast);
            assert_eq!(rep.effective, "seal", "{mode:?}");
            assert!(!rep.full_sha256, "{mode:?}");
            assert!(rep.seal_note.is_none(), "{mode:?}");

            let (mx, full_store, rep_full) =
                open_store_backing_with_verify(&dir, mode, StoreVerifyMode::Full).unwrap();
            assert_eq!(mx, m);
            assert_eq!(rep_full.requested, StoreVerifyMode::Full);
            assert_eq!(rep_full.effective, "full");
            assert!(rep_full.full_sha256);
            assert!(rep_full.seal_note.is_none());

            assert_eq!(fast_store.kind(), full_store.kind());
            assert_eq!(fast_store.laws_len(), full_store.laws_len());
            assert_eq!(fast_store.edge_count(), full_store.edge_count());
            for i in 0..fast_store.node_count() {
                assert_eq!(fast_store.law(i), full_store.law(i));
                assert_eq!(
                    fast_store.out_edges(i as u32).count(),
                    full_store.out_edges(i as u32).count()
                );
            }
        }
        assert_eq!(StoreVerifyMode::parse("FAST"), Some(StoreVerifyMode::Fast));
        assert_eq!(StoreVerifyMode::parse(" full "), Some(StoreVerifyMode::Full));
        assert_eq!(StoreVerifyMode::parse("auto"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fast_verify_falls_back_without_seal_refreshes_it_and_full_always_hashes() {
        let dir = std::env::temp_dir().join(format!("klaw_store_s1_seal_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = s1_test_store(&dir);
        let seal_path = dir.join(seal::seal_file_name(1));
        fs::remove_file(&seal_path).unwrap();

        let (_, _, rep) =
            open_store_backing_with_verify(&dir, GraphBackingMode::View, StoreVerifyMode::Fast)
                .unwrap();
        assert_eq!(rep.effective, "full", "지문이 없으면 전체 검증으로 되돌아가야 한다");
        assert!(rep.full_sha256);
        assert!(
            rep.seal_note.as_deref().unwrap_or("").contains("전체 SHA-256"),
            "사유가 남지 않았다: {:?}",
            rep.seal_note
        );
        assert!(seal_path.is_file(), "전체 검증 뒤 지문이 갱신되지 않았다");

        let (_, _, rep2) =
            open_store_backing_with_verify(&dir, GraphBackingMode::Mmap, StoreVerifyMode::Fast)
                .unwrap();
        assert_eq!(rep2.effective, "seal");
        assert!(!rep2.full_sha256);

        // `full` 은 지문이 있어도 매번 전체 해싱한다.
        let (_, _, rep3) =
            open_store_backing_with_verify(&dir, GraphBackingMode::View, StoreVerifyMode::Full)
                .unwrap();
        assert_eq!(rep3.effective, "full");
        assert!(rep3.full_sha256);
        assert!(rep3.seal_note.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fast_verify_rejects_corruption_truncation_and_wrong_generation_files() {
        let base = std::env::temp_dir().join(format!("klaw_store_s1_corrupt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fresh = |name: &str| -> (std::path::PathBuf, StoreManifest) {
            let d = base.join(name);
            let m = s1_test_store(&d);
            (d, m)
        };

        // (1) 표본 창 밖의 가운데 한 바이트 변조: 지문 메타데이터가 달라져 전체 검증으로 간 뒤 해시에서 걸린다.
        //     표본 창(머리·꼬리·1/4·1/2·3/4 지점) 밖 바이트가 있도록 그래프를 20KB 이상으로 만든다.
        let large_dir = base.join("middle");
        let laws: Vec<LawNode> = (0..600)
            .map(|i| LawNode {
                law_id: format!("법률:{i:06}"),
                name: format!("표본밖변조시험법령이름 {i:06}"),
                kind: "법률".into(),
                mst: format!("{i:06}"),
                effective: "20260101".into(),
            })
            .collect();
        let g_large = KlawGraph::build("2026-12-17", laws, vec![], vec![]);
        let rows_large: Vec<LawManifestRow> = (0..600)
            .map(|i| LawManifestRow {
                kind: "법률".into(),
                bare_id: format!("{i:06}"),
                law_id: format!("법률:{i:06}"),
                mst: format!("{i:06}"),
                effective: "20260101".into(),
                promulgated: "20251201".into(),
                sha256: format!("s{i:06}"),
                ordin_shard: None,
                superseded: false,
            })
            .collect();
        let m = commit_generation(&large_dir, 1, &g_large, &rows_large, None).unwrap();
        let gp = large_dir.join(&m.graph_file);
        let mut gb = fs::read(&gp).unwrap();
        assert!(gb.len() > 20_000, "시험 그래프가 너무 작다: {}", gb.len());
        let windows = seal::sample_windows(gb.len() as u64);
        let off = (0..gb.len())
            .find(|&i| {
                windows
                    .iter()
                    .all(|&(o, l)| !(i as u64 >= o && (i as u64) < o + l))
            })
            .expect("표본 밖 바이트가 있어야 시험 의미가 있다");
        gb[off] ^= 0x01;
        fs::write(&gp, &gb).unwrap();
        assert!(open_store_backing_with_verify(&large_dir, GraphBackingMode::Mmap, StoreVerifyMode::Fast)
            .is_err());
        assert!(open_store_backing_with_verify(&large_dir, GraphBackingMode::View, StoreVerifyMode::Full)
            .is_err());

        // (2) 그래프 매직 손상.
        let (d, m) = fresh("magic");
        let gp = d.join(&m.graph_file);
        let mut gb = fs::read(&gp).unwrap();
        gb[0] ^= 0xff;
        fs::write(&gp, &gb).unwrap();
        assert!(open_store_backing_with_verify(&d, GraphBackingMode::Mmap, StoreVerifyMode::Fast)
            .is_err());

        // (3) 규범 파일 절단.
        let (d, m) = fresh("truncate");
        let np = d.join(m.norms_file.as_ref().unwrap());
        let nb = fs::read(&np).unwrap();
        fs::write(&np, &nb[..nb.len() - 1]).unwrap();
        assert!(open_store_backing_with_verify(&d, GraphBackingMode::Mmap, StoreVerifyMode::Fast)
            .is_err());

        // (4) 같은 크기의 다른 규범 내용(다른 세대 파일 혼입).
        let (d, m) = fresh("wronggen");
        let np = d.join(m.norms_file.as_ref().unwrap());
        let mut nb = fs::read(&np).unwrap();
        let mid = nb.len() / 2;
        nb[mid] ^= 0x7f;
        fs::write(&np, &nb).unwrap();
        let err = open_store_backing_with_verify(&d, GraphBackingMode::View, StoreVerifyMode::Fast)
            .unwrap_err();
        assert!(
            err.contains("SHA-256") || err.contains("지문") || err.contains("불일치"),
            "{err}"
        );

        // (5) 매니페스트 변조(그래프 해시 교체) — 지문의 매니페스트 바인딩이 어긋나 전체 검증으로 가고 해시 불일치.
        let (d, m) = fresh("manifest");
        let cur = fs::read_to_string(d.join("CURRENT")).unwrap();
        let mp = d.join(cur.trim());
        let txt = fs::read_to_string(&mp).unwrap();
        assert!(txt.contains(&m.graph_sha256));
        let tampered = txt.replace(&m.graph_sha256, &"0".repeat(64));
        fs::write(&mp, tampered.as_bytes()).unwrap();
        let err = open_store_backing_with_verify(&d, GraphBackingMode::View, StoreVerifyMode::Fast)
            .unwrap_err();
        assert!(!err.is_empty());

        // (6) 다른 세대(다른 매니페스트)의 지문을 갖다 붙이면 빠른 검증이 거부하고 전체 검증으로 되돌아간다.
        let (d, _) = fresh("wrongseal_a");
        let other = base.join("wrongseal_b");
        let other_graph = KlawGraph::build(
            "2026-12-17",
            vec![LawNode {
                law_id: "다른법:001".into(),
                name: "다른시험법".into(),
                kind: "법률".into(),
                mst: "900".into(),
                effective: "20260101".into(),
            }],
            vec![],
            vec![],
        );
        let other_rows = vec![LawManifestRow {
            kind: "법률".into(),
            bare_id: "001".into(),
            law_id: "다른법:001".into(),
            mst: "900".into(),
            effective: "20260101".into(),
            promulgated: "20251201".into(),
            sha256: "zzz".into(),
            ordin_shard: None,
            superseded: false,
        }];
        commit_generation(&other, 1, &other_graph, &other_rows, None).unwrap();
        fs::copy(
            other.join(seal::seal_file_name(1)),
            d.join(seal::seal_file_name(1)),
        )
        .unwrap();
        let (_, _, rep) =
            open_store_backing_with_verify(&d, GraphBackingMode::View, StoreVerifyMode::Fast)
                .unwrap();
        assert_eq!(rep.effective, "full", "다른 세대 지문을 받아들였다");
        assert!(
            rep.seal_note.as_deref().unwrap_or("").contains("매니페스트"),
            "사유: {:?}",
            rep.seal_note
        );
        let (_, _, rep2) =
            open_store_backing_with_verify(&d, GraphBackingMode::View, StoreVerifyMode::Fast)
                .unwrap();
        assert_eq!(rep2.effective, "seal");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fast_headers_validate_graph_magic_and_norms_idx_binding() {
        let dir = std::env::temp_dir().join(format!("klaw_store_s1_hdr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let norms_line1 = b"{\"law\":\"\xeb\xb2\x95\xeb\xa5\xa0:001\",\"text\":\"a\"}\n";
        let norms_line2 = b"{\"law\":\"\xeb\xb2\x95\xeb\xa5\xa0:002\",\"text\":\"b\"}\n";
        let mut norms_bytes = Vec::new();
        norms_bytes.extend_from_slice(norms_line1);
        norms_bytes.extend_from_slice(norms_line2);
        let norms_sha = sha256_bytes(&norms_bytes);
        let mut nb = crate::norms_idx::NormIndexBuilder::new();
        nb.add_line("법률:001", 0, norms_line1.len() as u32).unwrap();
        nb.add_line(
            "법률:002",
            norms_line1.len() as u64,
            norms_line2.len() as u32,
        )
        .unwrap();
        let (idx_name, idx_sha) = nb
            .write_to_store(&dir, "v1", norms_bytes.len() as u64, &norms_sha)
            .unwrap();

        let laws = vec![LawNode {
            law_id: "법률:001".into(),
            name: "시험법".into(),
            kind: "법률".into(),
            mst: "100".into(),
            effective: "20260101".into(),
        }];
        let g = KlawGraph::build("2026-12-17", laws, vec![], vec![]);
        let rows = vec![LawManifestRow {
            kind: "법률".into(),
            bare_id: "001".into(),
            law_id: "법률:001".into(),
            mst: "법률:100".into(),
            effective: "20260101".into(),
            promulgated: "20251201".into(),
            sha256: "abc".into(),
            ordin_shard: None,
            superseded: false,
        }];
        let m = commit_generation_full(
            &dir,
            1,
            &g,
            &rows,
            None,
            ExtraStoreFiles {
                norms_bytes: Some((2, &norms_bytes)),
                norms_idx_prewritten: Some(crate::manifest::PrewrittenArtifact {
                    file_name: idx_name.clone(),
                    sha256: idx_sha,
                    count: 2,
                }),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(m.norms_idx_file.as_deref(), Some(idx_name.as_str()));
        verify_fast_headers(&dir, &m).expect("정상 색인 헤더를 거부했다");

        // 1) 그래프 매직 손상: 빠른 경로(해시 생략)에서도 레이아웃 파싱이 거부해야 한다.
        let gp = dir.join(&m.graph_file);
        let mut gb = fs::read(&gp).unwrap();
        gb[0] ^= 0xff;
        fs::write(&gp, &gb).unwrap();
        assert!(open_graph_mmap_with(&dir, &m, false).is_err());
        assert!(open_graph_view_with(&dir, &m, false).is_err());
        // 원래 매직으로 되돌린다.
        gb[0] ^= 0xff;
        fs::write(&gp, &gb).unwrap();

        // 2) norms.idx 매직 손상: 헤더 검사가 거부한다.
        let ip = dir.join(&idx_name);
        let orig = fs::read(&ip).unwrap();
        let mut bad = orig.clone();
        bad[0] = b'X';
        fs::write(&ip, &bad).unwrap();
        let err = verify_fast_headers(&dir, &m).unwrap_err();
        assert!(err.contains("매직"), "{err}");

        // 3) 다른 세대 규범 파일을 가리키는 색인(헤더의 norms_sha256 불일치): 거부한다.
        let other_sha = "00".repeat(32);
        let mut nb2 = crate::norms_idx::NormIndexBuilder::new();
        nb2.add_line("법률:001", 0, norms_line1.len() as u32).unwrap();
        nb2.add_line(
            "법률:002",
            norms_line1.len() as u64,
            norms_line2.len() as u32,
        )
        .unwrap();
        let (other_name, _) = nb2
            .write_to_store(&dir, "v9", norms_bytes.len() as u64, &other_sha)
            .unwrap();
        fs::copy(dir.join(&other_name), &ip).unwrap();
        let err = verify_fast_headers(&dir, &m).unwrap_err();
        assert!(err.contains("다른 규범 파일"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }
}
