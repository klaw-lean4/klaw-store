//! 스토어 세대 검증 지문(`verify.v{N}.json`, 로드맵 S1).
//!
//! `klaw-serve` 기동마다 그래프·규범·역색인 등 수백 MB 아티팩트 전체를 SHA-256 으로
//! 다시 해싱하던 비용(합성 60k 법령 코퍼스에서 8~9초)을 없애기 위해, 세대 적재 때
//! 아티팩트별 지문을 함께 남긴다.
//!
//! 지문 한 항목은 다음을 묶는다.
//! - 매니페스트가 선언한 파일명·전체 SHA-256(세대 적재 때 이미 계산된 값)
//! - 파일 크기와 파일 시스템 신원(`dev`·`ino`·`mtime_ns`·`ctime_ns`)
//! - 헤더 4KiB 해시와 표본 블록(머리·1/4·1/2·3/4·꼬리, 각 4KiB) 해시
//!
//! 빠른 검증은 지문이 없거나 항목이 하나라도 어긋나면 **조용히 통과시키지 않고**
//! 전체 SHA-256 검증으로 되돌아간다. 지문 자체가 매니페스트 파일 내용의 SHA-256 에
//! 묶여 있어 다른 세대나 편집된 매니페스트에 갖다 쓸 수 없다. `klaw.graph` 매직·구조와
//! `norms.v{N}.idx`·`norms_search.v{N}.idx`·`units.idx` 헤더는 빠른 경로에서도
//! 원본 검증기(`manifest.rs`)가 도메인 모듈로 다시 확인한다.
//!
//! 위협 모델은 "우연한 손상·절단·다른 세대 파일 혼입"이다. 세대 파일은 불변 계약이며
//! 내용을 바꾸면 파일 시스템 `ctime` 이 바뀌므로(사용자 공간에서 되돌릴 수 없다) 지문의
//! 신원 대조에 걸린다. 표본 해시는 타임스탬프 해상도가 거친 파일 시스템에서도 머리·꼬리 등
//! 흔한 손상을 잡는 이중 방어다.

use crate::manifest::{validate_rel_filename, StoreManifest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const SEAL_VERSION: u32 = 1;
/// 헤더 해시에 쓰는 머리 바이트 수(이 안에 매직·버전·첫 레코드가 들어온다).
pub const HEAD_BYTES: u64 = 4096;
/// 표본 블록 하나의 크기.
pub const SAMPLE_BYTES: u64 = 4096;

/// 세대 매니페스트가 나열하는 아티팩트 하나의 기대값.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestArtifact {
    pub role: &'static str,
    pub file: String,
    pub sha256: String,
}

fn add_artifact(
    out: &mut Vec<ManifestArtifact>,
    role: &'static str,
    file: &str,
    sha256: &str,
) -> Result<(), String> {
    validate_rel_filename(file)?;
    out.push(ManifestArtifact {
        role,
        file: file.to_string(),
        sha256: sha256.to_string(),
    });
    Ok(())
}

fn add_optional_pair(
    out: &mut Vec<ManifestArtifact>,
    role: &'static str,
    file: &Option<String>,
    sha256: &Option<String>,
) -> Result<(), String> {
    match (file, sha256) {
        (Some(f), Some(s)) => add_artifact(out, role, f, s),
        (None, None) => Ok(()),
        _ => Err(format!("매니페스트 {role} 파일명·해시 비대칭")),
    }
}

/// 매니페스트가 가리키는 모든 아티팩트(역할·파일명·선언 SHA-256)를 나열한다.
///
/// 전체 검증([`crate::manifest::verify_store_artifacts`])과 같은 짝 규칙(파일명만 있고
/// 해시가 없는 비대칭은 거부)을 쓴다. 지문 작성·대조가 같은 목록을 쓰므로 한쪽에만 있는
/// 아티팩트가 생기지 않는다.
pub fn manifest_artifacts(m: &StoreManifest) -> Result<Vec<ManifestArtifact>, String> {
    let mut out = Vec::with_capacity(11);
    add_artifact(&mut out, "graph", &m.graph_file, &m.graph_sha256)?;
    add_artifact(
        &mut out,
        "laws_manifest",
        &m.laws_manifest_file,
        &m.laws_manifest_sha256,
    )?;
    add_optional_pair(&mut out, "provenance", &m.provenance_file, &m.provenance_sha256)?;
    add_optional_pair(&mut out, "units_pack", &m.units_pack_file, &m.units_pack_sha256)?;
    add_optional_pair(&mut out, "units_idx", &m.units_idx_file, &m.units_idx_sha256)?;
    add_optional_pair(&mut out, "norms", &m.norms_file, &m.norms_sha256)?;
    add_optional_pair(
        &mut out,
        "norms_search_idx",
        &m.norms_search_idx_file,
        &m.norms_search_idx_sha256,
    )?;
    add_optional_pair(&mut out, "norms_idx", &m.norms_idx_file, &m.norms_idx_sha256)?;
    add_optional_pair(&mut out, "conflicts", &m.conflicts_file, &m.conflicts_sha256)?;
    add_optional_pair(
        &mut out,
        "unit_surfaces",
        &m.unit_surfaces_file,
        &m.unit_surfaces_sha256,
    )?;
    add_optional_pair(
        &mut out,
        "abbreviations",
        &m.abbreviations_file,
        &m.abbreviations_sha256,
    )?;
    add_optional_pair(&mut out, "cases", &m.cases_file, &m.cases_sha256)?;
    add_optional_pair(
        &mut out,
        "law_slices",
        &m.law_slices_file,
        &m.law_slices_sha256,
    )?;
    Ok(out)
}

/// 아티팩트 하나의 검증 지문 항목.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSeal {
    pub role: String,
    pub file: String,
    pub size: u64,
    /// 매니페스트가 선언한 전체 파일 SHA-256(세대 적재 때 계산된 값).
    pub sha256: String,
    #[serde(default)]
    pub dev: u64,
    #[serde(default)]
    pub ino: u64,
    #[serde(default)]
    pub mtime_ns: i64,
    #[serde(default)]
    pub ctime_ns: i64,
    /// 머리 [`HEAD_BYTES`] 바이트의 SHA-256.
    pub head_sha256: String,
    /// 표본 블록들([`sample_windows`])의 SHA-256.
    pub sample_sha256: String,
}

/// 세대 하나의 검증 지문(`verify.v{N}.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifySeal {
    pub version: u32,
    pub store_version: u64,
    pub manifest_file: String,
    /// 매니페스트 파일 바이트의 SHA-256. 지문을 그 세대 매니페스트에 고정한다.
    pub manifest_sha256: String,
    #[serde(default)]
    pub created_unix_ns: u64,
    pub artifacts: Vec<ArtifactSeal>,
}

/// 세대 번호에 대응하는 지문 파일명.
pub fn seal_file_name(version: u64) -> String {
    format!("verify.v{version}.json")
}

fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn unix_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn stat_fields(meta: &fs::Metadata) -> (u64, u64, i64, i64) {
    crate::ingest::file_stat_id(meta)
}

fn compute_full_file_sha256(path: &Path, expected_size: u64) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f, &mut h).map_err(|e| format!("{}: {e}", path.display()))?;
    if n != expected_size {
        return Err(format!(
            "{} 크기가 전체 해싱 중 달라졌습니다: 지문 {expected_size} != 실제 {n}",
            path.display()
        ));
    }
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

/// 파일 크기로부터 표본 블록 위치 `(offset, len)` 를 결정적으로 고른다.
///
/// 머리 [`HEAD_BYTES`] 바이트(헤더), 꼬리 [`SAMPLE_BYTES`] 바이트, 그리고 파일이
/// 128KiB 보다 크면 가운데 [`SAMPLE_BYTES`] 바이트를 고른다. 콜드 오픈에서 표본
/// 한 개가 작은 디스크 읽기 한 번이므로 개수를 줄여 지연을 낮추면서도, 머리·가운데·꼬리를
/// 모두 덮는다. 크기가 머리 크기 이하면 파일 전체가 머리 표본이다.
pub fn sample_windows(size: u64) -> Vec<(u64, u64)> {
    if size == 0 {
        return Vec::new();
    }
    let head_len = HEAD_BYTES.min(size);
    let mut offs: Vec<u64> = vec![0];
    if size > HEAD_BYTES {
        let tail_off = size - SAMPLE_BYTES.min(size);
        if size > 128 * 1024 {
            let mid_off = size / 2 - SAMPLE_BYTES / 2;
            if mid_off >= head_len && mid_off + SAMPLE_BYTES <= size - SAMPLE_BYTES {
                offs.push(mid_off);
            }
        }
        if tail_off >= head_len {
            offs.push(tail_off);
        }
    }
    offs.sort_unstable();
    offs.dedup();
    offs.into_iter()
        .map(|off| {
            let max_len = size - off;
            let len = if off == 0 {
                head_len
            } else {
                SAMPLE_BYTES.min(max_len)
            };
            (off, len)
        })
        .collect()
}

/// 파일의 `(size, head_sha256, sample_sha256)` 를 계산한다.
fn compute_sample_hashes(path: &Path) -> Result<(u64, String, String), String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let size = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    let head_len = HEAD_BYTES.min(size) as usize;
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        f.read_exact(&mut head)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let head_sha256 = sha256_hex(&head);

    let mut h = Sha256::new();
    for (off, len) in sample_windows(size) {
        h.update(off.to_le_bytes());
        h.update(len.to_le_bytes());
        if off == 0 {
            // 이미 읽은 머리 바이트를 그대로 쓴다(콜드 오픈 표본 읽기 하나 절약).
            h.update(&head);
        } else {
            f.seek(SeekFrom::Start(off))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let mut buf = vec![0u8; len as usize];
            f.read_exact(&mut buf)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            h.update(&buf);
        }
    }
    let sample_sha256 = {
        let d = h.finalize();
        let mut s = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    };
    Ok((size, head_sha256, sample_sha256))
}

fn write_fsync(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut f = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

/// 현재 세대 아티팩트의 지문을 계산해 `verify.v{N}.json` 으로 원자적으로 기록한다.
///
/// `manifest_bytes` 는 디스크에 쓴 매니페스트 파일의 바이트 그대로다. 지문 작성은
/// 전체 해시를 다시 계산하지 않는다(매니페스트의 선언 해시를 그대로 옮긴다 — 그 해시가
/// 옳은지는 호출자가 전체 검증을 마쳤거나 세대 적재 직후라서 보장된다).
pub fn write_seal_for_generation(
    store_dir: &Path,
    version: u64,
    manifest_file: &str,
    manifest: &StoreManifest,
    manifest_bytes: &[u8],
) -> Result<VerifySeal, String> {
    let expected = manifest_artifacts(manifest)?;
    let mut artifacts = Vec::with_capacity(expected.len());
    for a in expected {
        let p = store_dir.join(&a.file);
        let meta = fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if !meta.is_file() {
            return Err(format!("{}: 정규 파일이 아닙니다", p.display()));
        }
        let (dev, ino, mtime_ns, ctime_ns) = stat_fields(&meta);
        let (size, head_sha256, sample_sha256) = compute_sample_hashes(&p)?;
        if size != meta.len() {
            return Err(format!(
                "{}: 크기 불일치({} != {})",
                p.display(),
                size,
                meta.len()
            ));
        }
        artifacts.push(ArtifactSeal {
            role: a.role.to_string(),
            file: a.file,
            size,
            sha256: a.sha256,
            dev,
            ino,
            mtime_ns,
            ctime_ns,
            head_sha256,
            sample_sha256,
        });
    }
    let seal = VerifySeal {
        version: SEAL_VERSION,
        store_version: version,
        manifest_file: manifest_file.to_string(),
        manifest_sha256: sha256_hex(manifest_bytes),
        created_unix_ns: unix_now_ns(),
        artifacts,
    };
    let bytes = serde_json::to_vec_pretty(&seal).map_err(|e| e.to_string())?;
    let name = seal_file_name(version);
    let tmp = store_dir.join(format!("{name}.{}.tmp", std::process::id()));
    write_fsync(&tmp, &bytes)?;
    let dst = store_dir.join(&name);
    if let Err(e) = fs::rename(&tmp, &dst) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", dst.display()));
    }
    #[cfg(unix)]
    if let Ok(dir_fh) = File::open(store_dir) {
        let _ = dir_fh.sync_all();
    }
    Ok(seal)
}

/// 세대 지문을 읽는다.
pub fn load_seal(store_dir: &Path, version: u64) -> Result<VerifySeal, String> {
    let name = seal_file_name(version);
    let bytes = fs::read(store_dir.join(&name))
        .map_err(|e| format!("검증 지문 {name} 읽기 실패: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("검증 지문 {name} 파싱 실패: {e}"))
}

/// 빠른 검증: 지문이 현재 매니페스트와 모든 아티팩트의 실제 상태에 맞는지 확인한다.
///
/// 하나라도 어긋나면 `Err(사유)` 를 돌려준다. 호출자는 이때 **반드시 전체 SHA-256
/// 검증으로 되돌아가야 한다**(이 함수의 오류를 성공으로 취급하면 안 된다).
pub fn check_seal(
    store_dir: &Path,
    version: u64,
    manifest_file: &str,
    manifest: &StoreManifest,
    manifest_bytes: &[u8],
) -> Result<(), String> {
    let seal = load_seal(store_dir, version)?;
    if seal.version != SEAL_VERSION {
        return Err(format!("지원하지 않는 검증 지문 버전: {}", seal.version));
    }
    if seal.store_version != version {
        return Err(format!(
            "검증 지문 세대 불일치: {} != {version}",
            seal.store_version
        ));
    }
    if seal.manifest_file != manifest_file {
        return Err(format!(
            "검증 지문 매니페스트 파일명 불일치: {} != {manifest_file}",
            seal.manifest_file
        ));
    }
    let want_msha = sha256_hex(manifest_bytes);
    if !seal.manifest_sha256.eq_ignore_ascii_case(&want_msha) {
        return Err(format!(
            "검증 지문이 매니페스트 내용과 다릅니다: 지문 {} != 실제 {want_msha}",
            seal.manifest_sha256
        ));
    }
    let expected = manifest_artifacts(manifest)?;
    if seal.artifacts.len() != expected.len() {
        return Err(format!(
            "검증 지문 아티팩트 수 불일치: 지문 {} != 매니페스트 {}",
            seal.artifacts.len(),
            expected.len()
        ));
    }
    let mut by_role: BTreeMap<&str, &ArtifactSeal> = BTreeMap::new();
    for a in &seal.artifacts {
        if by_role.insert(a.role.as_str(), a).is_some() {
            return Err(format!("검증 지문에 중복된 역할이 있습니다: {}", a.role));
        }
    }
    for exp in &expected {
        let Some(a) = by_role.get(exp.role) else {
            return Err(format!("검증 지문에 {} 항목이 없습니다", exp.role));
        };
        if a.file != exp.file {
            return Err(format!(
                "검증 지문 {} 파일명 불일치: {} != {}",
                exp.role, a.file, exp.file
            ));
        }
        if !a.sha256.eq_ignore_ascii_case(&exp.sha256) {
            return Err(format!(
                "검증 지문 {} 해시가 매니페스트와 다릅니다: 지문 {} != 매니페스트 {}",
                exp.role, a.sha256, exp.sha256
            ));
        }
        let p = store_dir.join(&a.file);
        let meta = fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if !meta.is_file() {
            return Err(format!("{}: 정규 파일이 아닙니다", p.display()));
        }
        if meta.len() != a.size {
            return Err(format!(
                "{} 크기 불일치: 지문 {} != 실제 {}",
                a.file,
                a.size,
                meta.len()
            ));
        }
        let (dev, ino, mtime_ns, ctime_ns) = stat_fields(&meta);
        if dev != a.dev || ino != a.ino || mtime_ns != a.mtime_ns || ctime_ns != a.ctime_ns {
            return Err(format!(
                "{} 메타데이터가 지문과 다릅니다(dev/ino/mtime/ctime)",
                a.file
            ));
        }
        let (size, head_sha256, sample_sha256) = compute_sample_hashes(&p)?;
        if size != a.size {
            return Err(format!(
                "{} 크기가 읽는 중 달라졌습니다: 지문 {} != 실제 {size}",
                a.file, a.size
            ));
        }
        if head_sha256 != a.head_sha256 {
            return Err(format!("{} 헤더 해시가 지문과 다릅니다", a.file));
        }
        if sample_sha256 != a.sample_sha256 {
            return Err(format!("{} 표본 해시가 지문과 다릅니다", a.file));
        }
        if !crate::ingest::stat_has_unforgeable_ctime() {
            let full_sha = compute_full_file_sha256(&p, a.size)?;
            if !full_sha.eq_ignore_ascii_case(&a.sha256) {
                return Err(format!(
                    "{} 전체 바이트 해시가 지문과 다릅니다: 지문 {} != 실제 {full_sha}",
                    a.file, a.sha256
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_windows_are_deterministic_and_bounded() {
        assert!(sample_windows(0).is_empty());
        let small = sample_windows(100);
        assert_eq!(small, vec![(0, 100)]);
        let mid = sample_windows(6000);
        for (off, len) in &mid {
            assert!(*off + *len <= 6000);
            assert!(*len > 0);
        }
        let big = sample_windows(10_000_000);
        assert_eq!(big.first().copied(), Some((0, HEAD_BYTES)));
        for (off, len) in &big {
            assert!(*off + *len <= 10_000_000);
            assert!(*len > 0);
        }
        assert_eq!(big, sample_windows(10_000_000));
        // 머리·꼬리와 안쪽 표본이 모두 들어 있다.
        assert!(big.len() >= 3);
        assert!(big.iter().any(|(o, _)| *o > 0 && *o < 10_000_000 - SAMPLE_BYTES));
    }
}
