//! 2-모드(`Text`/`Item`) 내용주소 Unit IR 압축 Packfile(`KLWP`/`KLWI` v1) 및
//! 12B 고정 프로비넌스 바이너리(`KLWPROV1`) 직렬화 (`#388` Part 2, G0 확정 백엔드).

use crate::key::{Provenance12, UnitIrKey};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

pub const PACK_MAGIC_PREFIX: &[u8; 4] = b"KLWP";
pub const PACK_FORMAT_V1: u32 = 1;
/// 예약된 v2(zstd) 버전. 이중 읽기 전환 전까지 판별만 하고 명시적으로 거부한다.
pub const PACK_FORMAT_V2_ZSTD: u32 = 2;
pub const PACK_MAGIC: &[u8; 8] = b"KLWP\x01\x00\x00\x00";
pub const IDX_MAGIC: &[u8; 4] = b"KLWI";
pub const IDX_VERSION: u32 = 1;
pub const IDX_ENTRY_BYTES: usize = 29; // mode(1) + digest(16) + offset(8) + comp_len(4)
pub const PROV_BIN_MAGIC: &[u8; 8] = b"KLWPROV1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackFormatVersion {
    /// 현재 읽기·쓰기 포맷: `KLWP` + u32 LE 1 + Deflate 블록.
    V1Deflate,
}

/// 이 빌드의 리더가 읽을 수 있는 pack 포맷과 쓰기 포맷 목록 `(이름, 읽기 가능 여부)`.
/// Phase 5C 이중 읽기 상태를 서버 지표로 노출할 때 쓴다. v2(zstd)는 판별·거부만 하므로
/// `readable = false` 이고, 이중 읽기를 붙이는 단계에서 이 값이 같이 바뀐다.
pub const SUPPORTED_PACK_FORMATS: &[(&str, bool)] = &[("v1_deflate", true), ("v2_zstd", false)];

/// [`SUPPORTED_PACK_FORMATS`] 참조.
pub fn supported_pack_formats() -> &'static [(&'static str, bool)] {
    SUPPORTED_PACK_FORMATS
}

/// `KLWP` 매직 4바이트 + 포맷 버전 u32 LE를 판별한다.
/// 알 수 없는 매직·버전, 절단된 헤더는 패닉 없이 에러를 반환한다.
pub fn detect_pack_format(header: &[u8]) -> Result<PackFormatVersion, String> {
    if header.len() < PACK_MAGIC_PREFIX.len() {
        return Err(format!(
            "units.pack 매직 헤더 절단: {}B < {}B",
            header.len(),
            PACK_MAGIC_PREFIX.len()
        ));
    }
    if &header[0..4] != PACK_MAGIC_PREFIX {
        return Err("units.pack 매직 헤더 불일치".into());
    }
    if header.len() < 8 {
        return Err(format!("units.pack 버전 헤더 절단: {}B < 8B", header.len()));
    }
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    match version {
        PACK_FORMAT_V1 => Ok(PackFormatVersion::V1Deflate),
        PACK_FORMAT_V2_ZSTD => Err(format!(
            "units.pack 포맷 버전 {version}(zstd)은 아직 지원하지 않음 (v1 Deflate 이중 읽기 유지)"
        )),
        other => Err(format!("지원하지 않는 units.pack 포맷 버전: {other}")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackIndexEntry {
    pub mode_bit: u8,
    pub digest: [u8; 16],
    pub offset: u64,
    pub comp_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackBuildStats {
    pub total_submitted: usize,
    pub unique_stored: usize,
    pub pack_file: String,
    pub pack_sha256: String,
    pub idx_file: String,
    pub idx_sha256: String,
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

/// 내용주소 Unit IR 묶음을 중복 제거(1x 쓰기 증폭)하여 불변 `.pack` + 정렬 `.idx` 세대 파일로 기록한다.
pub fn write_unit_packfile<'a, I>(
    store_dir: &Path,
    gen_prefix: &str,
    items: I,
) -> Result<PackBuildStats, String>
where
    I: IntoIterator<Item = (u8, [u8; 16], &'a [u8])>,
{
    write_unit_packfile_at_level(store_dir, gen_prefix, items, Compression::fast())
}

/// Phase 5C 천장 측정용: 고정 압축 레벨로 동일한 결정적 packfile을 기록한다.
/// 저장 순서는 `(mode_bit, digest)` BTreeMap 정렬로 고정되므로 입력 순서와 무관하게 같은 바이트가 나온다.
fn write_unit_packfile_at_level<'a, I>(
    store_dir: &Path,
    gen_prefix: &str,
    items: I,
    compression: Compression,
) -> Result<PackBuildStats, String>
where
    I: IntoIterator<Item = (u8, [u8; 16], &'a [u8])>,
{
    fs::create_dir_all(store_dir).map_err(|e| e.to_string())?;
    let mut deduped: BTreeMap<(u8, [u8; 16]), &'a [u8]> = BTreeMap::new();
    let mut total_submitted = 0usize;
    for (mode_bit, digest, payload) in items {
        total_submitted += 1;
        deduped.entry((mode_bit, digest)).or_insert(payload);
    }

    let pack_file = format!("units.{gen_prefix}.pack");
    let idx_file = format!("units.{gen_prefix}.idx");
    let pack_path = store_dir.join(&pack_file);
    let idx_path = store_dir.join(&idx_file);

    let raw_pf = File::create(&pack_path).map_err(|e| format!("{}: {e}", pack_path.display()))?;
    let mut pf = std::io::BufWriter::with_capacity(1 << 20, raw_pf);
    pf.write_all(PACK_MAGIC).map_err(|e| e.to_string())?;
    let mut offset = PACK_MAGIC.len() as u64;
    let mut entries = Vec::with_capacity(deduped.len());

    for ((mode_bit, digest), payload) in &deduped {
        let mut enc = DeflateEncoder::new(Vec::new(), compression);
        enc.write_all(payload).map_err(|e| e.to_string())?;
        let comp = enc.finish().map_err(|e| e.to_string())?;
        let comp_len = u32::try_from(comp.len()).map_err(|_| "Unit IR 압축 블록 > 4GiB".to_string())?;
        pf.write_all(&comp).map_err(|e| e.to_string())?;
        entries.push(PackIndexEntry {
            mode_bit: *mode_bit,
            digest: *digest,
            offset,
            comp_len,
        });
        offset = offset
            .checked_add(comp_len as u64)
            .ok_or_else(|| String::from("packfile 오프셋 오버플로"))?;
    }
    pf.flush().map_err(|e| e.to_string())?;
    let pf_inner = pf.into_inner().map_err(|e| e.error().to_string())?;
    pf_inner.sync_all().map_err(|e| e.to_string())?;

    let n_entries = u32::try_from(entries.len()).map_err(|_| "Unit IR 개수 > u32::MAX".to_string())?;
    let mut idx_buf = Vec::with_capacity(12 + entries.len() * IDX_ENTRY_BYTES);
    idx_buf.extend_from_slice(IDX_MAGIC);
    idx_buf.extend_from_slice(&IDX_VERSION.to_le_bytes());
    idx_buf.extend_from_slice(&n_entries.to_le_bytes());
    for e in &entries {
        idx_buf.push(e.mode_bit);
        idx_buf.extend_from_slice(&e.digest);
        idx_buf.extend_from_slice(&e.offset.to_le_bytes());
        idx_buf.extend_from_slice(&e.comp_len.to_le_bytes());
    }
    {
        let mut idx_f = File::create(&idx_path).map_err(|e| format!("{}: {e}", idx_path.display()))?;
        idx_f.write_all(&idx_buf).map_err(|e| e.to_string())?;
        idx_f.sync_all().map_err(|e| e.to_string())?;
    }

    let pack_sha256 = sha256_file_streaming(&pack_path)?;
    let idx_sha256 = sha256_file_streaming(&idx_path)?;
    Ok(PackBuildStats {
        total_submitted,
        unique_stored: entries.len(),
        pack_file,
        pack_sha256,
        idx_file,
        idx_sha256,
    })
}

/// Zero-copy `units.v{N}.idx` 인덱스 리더 (`Arc<[u8]>` 백킹, 전체 엔트리 테이블 힙 디코딩 없이 이진 탐색).
pub struct UnitPackReader {
    pack_file: File,
    pack_len: u64,
    idx_bytes: Arc<[u8]>,
    count: usize,
}

pub struct PackIndexIter<'a> {
    chunks: std::slice::ChunksExact<'a, u8>,
}

impl<'a> Iterator for PackIndexIter<'a> {
    type Item = PackIndexEntry;

    fn next(&mut self) -> Option<Self::Item> {
        self.chunks.next().map(decode_packed_entry)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.chunks.size_hint()
    }
}

impl<'a> ExactSizeIterator for PackIndexIter<'a> {}

#[inline]
fn decode_packed_entry(chunk: &[u8]) -> PackIndexEntry {
    let mode_bit = chunk[0];
    let mut digest = [0u8; 16];
    digest.copy_from_slice(&chunk[1..17]);
    let offset = u64::from_le_bytes(chunk[17..25].try_into().unwrap());
    let comp_len = u32::from_le_bytes(chunk[25..29].try_into().unwrap());
    PackIndexEntry {
        mode_bit,
        digest,
        offset,
        comp_len,
    }
}

impl UnitPackReader {
    /// 헤더만 읽어 pack 매직·버전과 idx 매직·버전·파일 길이를 확인하고 엔트리 수를 돌려준다
    /// (로드맵 S1 빠른 검증용). 전체 색인을 읽어 항목을 순회하는 [`Self::open`] 과 달리
    /// 파일 앞 8B·12B 와 크기만 본다.
    pub fn inspect_header(pack_path: &Path, idx_path: &Path) -> Result<usize, String> {
        let mut pack_file =
            File::open(pack_path).map_err(|e| format!("{}: {e}", pack_path.display()))?;
        let pack_len = pack_file
            .metadata()
            .map_err(|e| format!("{}: {e}", pack_path.display()))?
            .len();
        if pack_len < PACK_MAGIC.len() as u64 {
            return Err("units.pack 헤더 크기 미달".into());
        }
        let mut hdr = [0u8; 8];
        pack_file
            .read_exact(&mut hdr)
            .map_err(|e| format!("{}: {e}", pack_path.display()))?;
        detect_pack_format(&hdr)?;

        let mut idx_file =
            File::open(idx_path).map_err(|e| format!("{}: {e}", idx_path.display()))?;
        let idx_len = idx_file
            .metadata()
            .map_err(|e| format!("{}: {e}", idx_path.display()))?
            .len();
        if idx_len < 12 {
            return Err("units.idx 헤더 크기 미달".into());
        }
        let mut ihdr = [0u8; 12];
        idx_file
            .read_exact(&mut ihdr)
            .map_err(|e| format!("{}: {e}", idx_path.display()))?;
        if &ihdr[0..4] != IDX_MAGIC {
            return Err("units.idx 매직 헤더 불일치".into());
        }
        let ver = u32::from_le_bytes([ihdr[4], ihdr[5], ihdr[6], ihdr[7]]);
        if ver != IDX_VERSION {
            return Err(format!("지원하지 않는 units.idx 버전: {ver}"));
        }
        let count = u32::from_le_bytes([ihdr[8], ihdr[9], ihdr[10], ihdr[11]]) as usize;
        let expected_len = count
            .checked_mul(IDX_ENTRY_BYTES)
            .and_then(|b| b.checked_add(12))
            .ok_or_else(|| String::from("units.idx 크기 오버플로"))?;
        if idx_len != expected_len as u64 {
            return Err(format!(
                "units.idx 바이트 길이 불일치: {idx_len} != {expected_len}"
            ));
        }
        Ok(count)
    }

    pub fn open(pack_path: &Path, idx_path: &Path) -> Result<Self, String> {
        let mut pack_file = File::open(pack_path).map_err(|e| format!("{}: {e}", pack_path.display()))?;
        let pack_len = pack_file.metadata().map_err(|e| e.to_string())?.len();
        if pack_len < PACK_MAGIC.len() as u64 {
            return Err("units.pack 헤더 크기 미달".into());
        }
        let mut hdr = [0u8; 8];
        pack_file.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        detect_pack_format(&hdr)?;

        let raw_idx = fs::read(idx_path).map_err(|e| format!("{}: {e}", idx_path.display()))?;
        let idx_bytes: Arc<[u8]> = Arc::from(raw_idx);
        if idx_bytes.len() < 12 || &idx_bytes[0..4] != IDX_MAGIC {
            return Err("units.idx 매직 헤더 불일치".into());
        }
        let ver = u32::from_le_bytes([idx_bytes[4], idx_bytes[5], idx_bytes[6], idx_bytes[7]]);
        if ver != IDX_VERSION {
            return Err(format!("지원하지 않는 units.idx 버전: {ver}"));
        }
        let count = u32::from_le_bytes([idx_bytes[8], idx_bytes[9], idx_bytes[10], idx_bytes[11]]) as usize;
        let expected_len = count
            .checked_mul(IDX_ENTRY_BYTES)
            .and_then(|b| b.checked_add(12))
            .ok_or_else(|| String::from("units.idx 크기 오버플로"))?;
        if idx_bytes.len() != expected_len {
            return Err(format!(
                "units.idx 바이트 길이 불일치: {} != {}",
                idx_bytes.len(),
                expected_len
            ));
        }

        // 전체 Vec<PackIndexEntry> 할당 없이 packed 바이트 슬라이스를 직접 순회 검증한다.
        let mut prev_key: Option<(u8, &[u8])> = None;
        for chunk in idx_bytes[12..].chunks_exact(IDX_ENTRY_BYTES) {
            let mode_bit = chunk[0];
            let digest_slice = &chunk[1..17];
            let offset = u64::from_le_bytes(chunk[17..25].try_into().unwrap());
            let comp_len = u32::from_le_bytes(chunk[25..29].try_into().unwrap());

            let end_off = offset
                .checked_add(comp_len as u64)
                .ok_or_else(|| String::from("units.idx 블록 오프셋 오버플로"))?;
            if offset < PACK_MAGIC.len() as u64 || end_off > pack_len {
                return Err("units.idx 블록 범위가 units.pack 파일 크기를 벗어남".into());
            }
            let key = (mode_bit, digest_slice);
            if let Some(pk) = prev_key {
                if pk >= key {
                    return Err("units.idx 키가 순증가 정렬되어 있지 않음".into());
                }
            }
            prev_key = Some(key);
        }

        Ok(Self {
            pack_file,
            pack_len,
            idx_bytes,
            count,
        })
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn pack_bytes_len(&self) -> u64 {
        self.pack_len
    }

    pub fn idx_bytes_len(&self) -> usize {
        self.idx_bytes.len()
    }

    pub fn iter_entries(&self) -> PackIndexIter<'_> {
        PackIndexIter {
            chunks: self.idx_bytes[12..].chunks_exact(IDX_ENTRY_BYTES),
        }
    }

    #[inline]
    fn entry_at(&self, idx: usize) -> PackIndexEntry {
        let start = 12 + idx * IDX_ENTRY_BYTES;
        decode_packed_entry(&self.idx_bytes[start..start + IDX_ENTRY_BYTES])
    }

    #[inline]
    fn find_entry_pos(&self, mode_bit: u8, digest: &[u8; 16]) -> Option<usize> {
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = 12 + mid * IDX_ENTRY_BYTES;
            let chunk = &self.idx_bytes[off..off + IDX_ENTRY_BYTES];
            match chunk[0].cmp(&mode_bit).then_with(|| chunk[1..17].cmp(&digest[..])) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    pub fn contains_raw(&self, mode_bit: u8, digest: &[u8; 16]) -> bool {
        self.find_entry_pos(mode_bit, digest).is_some()
    }

    pub fn read_entry_compressed(&mut self, ent: &PackIndexEntry) -> Result<Vec<u8>, String> {
        self.pack_file
            .seek(SeekFrom::Start(ent.offset))
            .map_err(|e| e.to_string())?;
        let mut comp = vec![0u8; ent.comp_len as usize];
        self.pack_file.read_exact(&mut comp).map_err(|e| e.to_string())?;
        Ok(comp)
    }

    pub fn get_compressed_raw(
        &mut self,
        mode_bit: u8,
        digest: &[u8; 16],
    ) -> Result<Option<Vec<u8>>, String> {
        let Some(pos) = self.find_entry_pos(mode_bit, digest) else {
            return Ok(None);
        };
        let ent = self.entry_at(pos);
        self.read_entry_compressed(&ent).map(Some)
    }

    pub fn get_raw(&mut self, mode_bit: u8, digest: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
        let Some(pos) = self.find_entry_pos(mode_bit, digest) else {
            return Ok(None);
        };
        let ent = self.entry_at(pos);
        self.pack_file
            .seek(SeekFrom::Start(ent.offset))
            .map_err(|e| e.to_string())?;
        let mut comp = vec![0u8; ent.comp_len as usize];
        self.pack_file.read_exact(&mut comp).map_err(|e| e.to_string())?;
        let mut dec = DeflateDecoder::new(&comp[..]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
        Ok(Some(out))
    }

    pub fn get_by_key(&mut self, key: &UnitIrKey) -> Result<Option<Vec<u8>>, String> {
        self.get_raw(key.mode_bit, &key.digest)
    }
}

fn finish_pack_and_index(
    store_dir: &Path,
    pack_file: String,
    idx_file: String,
    total_submitted: usize,
    mut pf: std::io::BufWriter<File>,
    entries: Vec<PackIndexEntry>,
) -> Result<PackBuildStats, String> {
    let pack_path = store_dir.join(&pack_file);
    let idx_path = store_dir.join(&idx_file);
    pf.flush().map_err(|e| e.to_string())?;
    let pf_inner = pf.into_inner().map_err(|e| e.error().to_string())?;
    pf_inner.sync_all().map_err(|e| e.to_string())?;

    let n_entries =
        u32::try_from(entries.len()).map_err(|_| "Unit IR 개수 > u32::MAX".to_string())?;
    let mut idx_buf = Vec::with_capacity(12 + entries.len() * IDX_ENTRY_BYTES);
    idx_buf.extend_from_slice(IDX_MAGIC);
    idx_buf.extend_from_slice(&IDX_VERSION.to_le_bytes());
    idx_buf.extend_from_slice(&n_entries.to_le_bytes());
    for e in &entries {
        idx_buf.push(e.mode_bit);
        idx_buf.extend_from_slice(&e.digest);
        idx_buf.extend_from_slice(&e.offset.to_le_bytes());
        idx_buf.extend_from_slice(&e.comp_len.to_le_bytes());
    }
    {
        let mut idx_f =
            File::create(&idx_path).map_err(|e| format!("{}: {e}", idx_path.display()))?;
        idx_f.write_all(&idx_buf).map_err(|e| e.to_string())?;
        idx_f.sync_all().map_err(|e| e.to_string())?;
    }

    let pack_sha256 = sha256_file_streaming(&pack_path)?;
    let idx_sha256 = sha256_file_streaming(&idx_path)?;
    Ok(PackBuildStats {
        total_submitted,
        unique_stored: entries.len(),
        pack_file,
        pack_sha256,
        idx_file,
        idx_sha256,
    })
}

/// 이전 세대(`prev_reader`)에 이미 존재하는 `(mode_bit, digest)` 블록은 재압축 없이 원시 Deflate 바이트를 그대로 복사하고,
/// 신규 키(`new_payloads`)만 압축하여 결정적 정렬 순서로 새 세대 Packfile 을 기록한다.
pub fn write_unit_packfile_incremental(
    store_dir: &Path,
    gen_prefix: &str,
    total_submitted: usize,
    new_payloads: &BTreeMap<(u8, [u8; 16]), Vec<u8>>,
    mut prev_reader: Option<&mut UnitPackReader>,
    reused_keys: &BTreeSet<(u8, [u8; 16])>,
) -> Result<PackBuildStats, String> {
    fs::create_dir_all(store_dir).map_err(|e| e.to_string())?;
    let pack_file = format!("units.{gen_prefix}.pack");
    let idx_file = format!("units.{gen_prefix}.idx");
    let pack_path = store_dir.join(&pack_file);

    let mut all_keys: BTreeSet<(u8, [u8; 16])> = reused_keys.clone();
    for &k in new_payloads.keys() {
        all_keys.insert(k);
    }

    let raw_pf = File::create(&pack_path).map_err(|e| format!("{}: {e}", pack_path.display()))?;
    let mut pf = std::io::BufWriter::with_capacity(1 << 20, raw_pf);
    pf.write_all(PACK_MAGIC).map_err(|e| e.to_string())?;
    let mut offset = PACK_MAGIC.len() as u64;
    let mut entries = Vec::with_capacity(all_keys.len());

    for (mode_bit, digest) in all_keys {
        let comp = if let Some(payload) = new_payloads.get(&(mode_bit, digest)) {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(payload).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())?
        } else {
            let rd = prev_reader
                .as_deref_mut()
                .ok_or_else(|| "이전 세대 Packfile 리더가 없습니다".to_string())?;
            rd.get_compressed_raw(mode_bit, &digest)?
                .ok_or_else(|| "이전 세대 Packfile 에서 재사용 키를 찾지 못함".to_string())?
        };
        let comp_len =
            u32::try_from(comp.len()).map_err(|_| "Unit IR 압축 블록 > 4GiB".to_string())?;
        pf.write_all(&comp).map_err(|e| e.to_string())?;
        entries.push(PackIndexEntry {
            mode_bit,
            digest,
            offset,
            comp_len,
        });
        offset = offset
            .checked_add(comp_len as u64)
            .ok_or_else(|| String::from("packfile 오프셋 오버플로"))?;
    }

    finish_pack_and_index(store_dir, pack_file, idx_file, total_submitted, pf, entries)
}

/// 여러 하위 스토어(`readers`)의 Packfile 들을 압축 해제/재압축 없이 원시 블록 복사로 통합 병합한다.
pub fn merge_unit_packfiles(
    store_dir: &Path,
    gen_prefix: &str,
    total_submitted: usize,
    readers: &mut [UnitPackReader],
) -> Result<PackBuildStats, String> {
    fs::create_dir_all(store_dir).map_err(|e| e.to_string())?;
    let mut index_map: BTreeMap<(u8, [u8; 16]), (usize, PackIndexEntry)> = BTreeMap::new();
    for (r_idx, rd) in readers.iter().enumerate() {
        for ent in rd.iter_entries() {
            index_map
                .entry((ent.mode_bit, ent.digest))
                .or_insert((r_idx, ent));
        }
    }

    let pack_file = format!("units.{gen_prefix}.pack");
    let idx_file = format!("units.{gen_prefix}.idx");
    let pack_path = store_dir.join(&pack_file);
    let raw_pf = File::create(&pack_path).map_err(|e| format!("{}: {e}", pack_path.display()))?;
    let mut pf = std::io::BufWriter::with_capacity(1 << 20, raw_pf);
    pf.write_all(PACK_MAGIC).map_err(|e| e.to_string())?;
    let mut offset = PACK_MAGIC.len() as u64;
    let mut entries = Vec::with_capacity(index_map.len());

    for ((mode_bit, digest), (r_idx, src_ent)) in index_map {
        let comp = readers[r_idx].read_entry_compressed(&src_ent)?;
        let comp_len =
            u32::try_from(comp.len()).map_err(|_| "Unit IR 압축 블록 > 4GiB".to_string())?;
        pf.write_all(&comp).map_err(|e| e.to_string())?;
        entries.push(PackIndexEntry {
            mode_bit,
            digest,
            offset,
            comp_len,
        });
        offset = offset
            .checked_add(comp_len as u64)
            .ok_or_else(|| String::from("packfile 오프셋 오버플로"))?;
    }

    finish_pack_and_index(store_dir, pack_file, idx_file, total_submitted, pf, entries)
}

/// 12B 고정 `Provenance12` 슬라이스를 `KLWPROV1` 리틀엔디언 바이너리(레코드당 정확히 12바이트)로 직렬화한다.
pub fn encode_provenance_bin(prov: &[Provenance12]) -> Result<Vec<u8>, String> {
    let count = u32::try_from(prov.len()).map_err(|_| "provenance 개수 > u32::MAX".to_string())?;
    let mut buf = Vec::with_capacity(12 + prov.len() * 12);
    buf.extend_from_slice(PROV_BIN_MAGIC);
    buf.extend_from_slice(&count.to_le_bytes());
    for p in prov {
        buf.extend_from_slice(&p.lattice_term_mask.to_le_bytes());
        buf.extend_from_slice(&p.flags.to_le_bytes());
        buf.extend_from_slice(&p.tail_id.to_le_bytes());
    }
    Ok(buf)
}

/// `KLWPROV1` 바이너리 또는 하위 호환 JSON 바이트에서 `Provenance12` 배열을 안전하게(OOM 경계 검증 후) 복원한다.
pub fn decode_provenance_auto(data: &[u8]) -> Result<Vec<Provenance12>, String> {
    if data.len() >= 12 && &data[0..8] == PROV_BIN_MAGIC {
        let count = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let expected = count
            .checked_mul(12)
            .and_then(|b| b.checked_add(12))
            .ok_or_else(|| String::from("provenance.bin 크기 오버플로"))?;
        if data.len() != expected {
            return Err(format!(
                "provenance.bin 길이 불일치: {} != {}",
                data.len(),
                expected
            ));
        }
        let mut out = Vec::with_capacity(count);
        let mut cur = 12usize;
        for _ in 0..count {
            let lattice_term_mask = u32::from_le_bytes(data[cur..cur + 4].try_into().unwrap());
            let flags = u32::from_le_bytes(data[cur + 4..cur + 8].try_into().unwrap());
            let tail_id = u32::from_le_bytes(data[cur + 8..cur + 12].try_into().unwrap());
            cur += 12;
            out.push(Provenance12 {
                lattice_term_mask,
                flags,
                tail_id,
            });
        }
        return Ok(out);
    }
    serde_json::from_slice(data).map_err(|e| format!("provenance 파싱 실패: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_packfile_deduplicates_and_rejects_corrupt_index() {
        let dir = std::env::temp_dir().join(format!("klaw_pack_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let k_text = UnitIrKey::compute(UnitIrKey::MODE_TEXT, "사용자는 기록하여야 한다.", "v1");
        let k_item = UnitIrKey::compute(UnitIrKey::MODE_ITEM, "사용자는 기록하여야 한다.", "v1");
        let p_text = r#"{"mod":"OBL","act":"기록"}"#.as_bytes();
        let p_item = r#"{"mod":"ITEM","np":"기록"}"#.as_bytes();

        let stats = write_unit_packfile(
            &dir,
            "v1",
            vec![
                (k_text.mode_bit, k_text.digest, p_text),
                (k_item.mode_bit, k_item.digest, p_item),
                (k_text.mode_bit, k_text.digest, p_text), // 중복 제출 -> 1회만 저장
            ],
        )
        .unwrap();
        assert_eq!(stats.total_submitted, 3);
        assert_eq!(stats.unique_stored, 2);

        let pack_p = dir.join(&stats.pack_file);
        let idx_p = dir.join(&stats.idx_file);
        let mut rd = UnitPackReader::open(&pack_p, &idx_p).unwrap();
        assert_eq!(rd.len(), 2);
        assert_eq!(rd.idx_bytes_len(), 12 + 2 * IDX_ENTRY_BYTES);
        assert_eq!(rd.iter_entries().count(), 2);
        assert!(rd.contains_raw(k_text.mode_bit, &k_text.digest));
        assert!(!rd.contains_raw(k_text.mode_bit, &[0u8; 16]));
        assert_eq!(rd.get_by_key(&k_text).unwrap().as_deref(), Some(p_text));
        assert_eq!(rd.get_by_key(&k_item).unwrap().as_deref(), Some(p_item));

        let k_miss = UnitIrKey::compute(UnitIrKey::MODE_TEXT, "없는 문장", "v1");
        assert!(rd.get_by_key(&k_miss).unwrap().is_none());

        let mut bad_idx = fs::read(&idx_p).unwrap();
        bad_idx[8..12].copy_from_slice(&999_999u32.to_le_bytes());
        let bad_p = dir.join("bad.idx");
        fs::write(&bad_p, bad_idx).unwrap();
        assert!(UnitPackReader::open(&pack_p, &bad_p).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn provenance_binary_roundtrips_and_checks_length() {
        let prov = vec![
            Provenance12::pack(0x123, true, false, true, false, 0, 11, 1, 0),
            Provenance12::pack(0x456, false, true, false, true, 3, 0, 24, 77),
        ];
        let bin = encode_provenance_bin(&prov).unwrap();
        assert_eq!(bin.len(), 12 + 2 * 12);
        assert_eq!(decode_provenance_auto(&bin).unwrap(), prov);

        // 1바이트 잘린 손상 바이너리 거부
        assert!(decode_provenance_auto(&bin[..bin.len() - 1]).is_err());
    }

    fn open_pack_err(pack: &Path, idx: &Path) -> String {
        match UnitPackReader::open(pack, idx) {
            Ok(_) => panic!("UnitPackReader::open 이 성공하면 안 되는 입력"),
            Err(e) => e,
        }
    }

    #[test]
    fn detect_pack_format_accepts_v1_and_rejects_unknown_truncated_and_v2() {
        assert_eq!(
            detect_pack_format(PACK_MAGIC).unwrap(),
            PackFormatVersion::V1Deflate
        );
        let mut v2 = *PACK_MAGIC;
        v2[4..8].copy_from_slice(&PACK_FORMAT_V2_ZSTD.to_le_bytes());
        let err = detect_pack_format(&v2).unwrap_err();
        assert!(err.contains("버전 2") && err.contains("zstd"), "{err}");

        let mut v9 = *PACK_MAGIC;
        v9[4..8].copy_from_slice(&9u32.to_le_bytes());
        assert!(detect_pack_format(&v9)
            .unwrap_err()
            .contains("지원하지 않는"));

        let mut bad_magic = *PACK_MAGIC;
        bad_magic[0..4].copy_from_slice(b"XXXX");
        assert!(detect_pack_format(&bad_magic)
            .unwrap_err()
            .contains("매직"));

        // 모든 절단 길이(0..8B)에서 패닉 없이 에러
        for cut in 0..PACK_MAGIC.len() {
            assert!(detect_pack_format(&PACK_MAGIC[..cut]).is_err(), "cut={cut}");
        }

        // 파일 열기 경로에서도 v2 매직은 명시적 거부
        let dir = std::env::temp_dir().join(format!("klaw_pack_fmt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pack_p = dir.join("units.v2.pack");
        let idx_p = dir.join("units.v2.idx");
        fs::write(&pack_p, &v2).unwrap();
        let mut idx = Vec::new();
        idx.extend_from_slice(IDX_MAGIC);
        idx.extend_from_slice(&IDX_VERSION.to_le_bytes());
        idx.extend_from_slice(&0u32.to_le_bytes());
        fs::write(&idx_p, &idx).unwrap();
        let err = open_pack_err(&pack_p, &idx_p);
        assert!(err.contains("zstd"), "{err}");

        // 헤더보다 짧은 pack 파일
        fs::write(&pack_p, &PACK_MAGIC[..5]).unwrap();
        assert!(UnitPackReader::open(&pack_p, &idx_p).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit_packfile_rejects_corrupt_truncated_and_out_of_range_inputs() {
        let dir = std::env::temp_dir().join(format!("klaw_pack_corrupt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let keys: Vec<UnitIrKey> = (0..3)
            .map(|i| UnitIrKey::compute(UnitIrKey::MODE_TEXT, &format!("손상 검증 문장 {i}"), "v1"))
            .collect();
        let payloads: Vec<Vec<u8>> = (0..3)
            .map(|i| format!("{{\"i\":{i},\"text\":\"사용자는 기록하여야 한다 {i}\"}}").into_bytes())
            .collect();
        let stats = write_unit_packfile(
            &dir,
            "v1",
            keys.iter().zip(&payloads).map(|(k, p)| (k.mode_bit, k.digest, p.as_slice())),
        )
        .unwrap();
        let pack_p = dir.join(&stats.pack_file);
        let idx_p = dir.join(&stats.idx_file);
        let pack_bytes = fs::read(&pack_p).unwrap();
        let idx_bytes = fs::read(&idx_p).unwrap();
        let pack_len = pack_bytes.len() as u64;

        // idx 절단: 모든 길이(0..len)에서 거부
        for cut in 0..idx_bytes.len() {
            let p = dir.join(format!("trunc_{cut}.idx"));
            fs::write(&p, &idx_bytes[..cut]).unwrap();
            assert!(UnitPackReader::open(&pack_p, &p).is_err(), "idx cut={cut}");
        }
        // pack 절단: 헤더 경계 및 마지막 블록 일부 제거
        for cut in [0usize, 1, 3, 4, 7, 8, pack_bytes.len() - 1] {
            let p = dir.join(format!("trunc_{cut}.pack"));
            fs::write(&p, &pack_bytes[..cut]).unwrap();
            assert!(UnitPackReader::open(&p, &idx_p).is_err(), "pack cut={cut}");
        }

        // idx 매직/버전 오류
        let mut bad_magic = idx_bytes.clone();
        bad_magic[0] = b'X';
        let p = dir.join("bad_magic.idx");
        fs::write(&p, &bad_magic).unwrap();
        assert!(open_pack_err(&pack_p, &p).contains("매직"));

        let mut bad_ver = idx_bytes.clone();
        bad_ver[4..8].copy_from_slice(&2u32.to_le_bytes());
        let p = dir.join("bad_ver.idx");
        fs::write(&p, &bad_ver).unwrap();
        assert!(open_pack_err(&pack_p, &p).contains("버전"));

        // 첫 엔트리 offset: 파일 끝 밖 / u64 오버플로
        let first_off_pos = 12 + 1 + 16;
        let mut oob = idx_bytes.clone();
        oob[first_off_pos..first_off_pos + 8].copy_from_slice(&pack_len.to_le_bytes());
        let p = dir.join("oob.idx");
        fs::write(&p, &oob).unwrap();
        assert!(open_pack_err(&pack_p, &p).contains("범위"));

        let mut ovf = idx_bytes.clone();
        ovf[first_off_pos..first_off_pos + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let p = dir.join("ovf.idx");
        fs::write(&p, &ovf).unwrap();
        assert!(open_pack_err(&pack_p, &p).contains("오버플로"));

        // 키 순증가 위반: 두 번째 엔트리 digest를 첫 번째와 같게
        let mut unsorted = idx_bytes.clone();
        let second = 12 + IDX_ENTRY_BYTES;
        let d1 = idx_bytes[13..29].to_vec();
        unsorted[second + 1..second + 17].copy_from_slice(&d1);
        let p = dir.join("unsorted.idx");
        fs::write(&p, &unsorted).unwrap();
        assert!(open_pack_err(&pack_p, &p).contains("순증가"));

        // 압축 블록 손상: 범위 안이지만 Deflate 스트림이 깨진 경우 get_raw는 에러
        let rd = UnitPackReader::open(&pack_p, &idx_p).unwrap();
        let first_ent = rd.iter_entries().next().unwrap();
        let mut corrupt_pack = pack_bytes.clone();
        let start = first_ent.offset as usize;
        let end = start + first_ent.comp_len as usize;
        for b in &mut corrupt_pack[start..end] {
            *b = 0xFF;
        }
        let cp = dir.join("corrupt_block.pack");
        fs::write(&cp, &corrupt_pack).unwrap();
        let mut rd2 = UnitPackReader::open(&cp, &idx_p).unwrap();
        assert!(rd2.get_raw(first_ent.mode_bit, &first_ent.digest).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit_packfile_is_deterministic_across_input_order_and_rewrites() {
        let dir = std::env::temp_dir().join(format!("klaw_pack_det_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let keys: Vec<UnitIrKey> = (0..8)
            .map(|i| UnitIrKey::compute(UnitIrKey::MODE_TEXT, &format!("결정적 문장 {i}"), "v1"))
            .collect();
        let payloads: Vec<Vec<u8>> = (0..8)
            .map(|i| format!("{{\"i\":{i},\"text\":\"반복 기록 보존 {}\"}}", "가".repeat(i + 1)).into_bytes())
            .collect();

        let dir_a = dir.join("a");
        let stats_a = write_unit_packfile(
            &dir_a,
            "v1",
            keys.iter().zip(&payloads).map(|(k, p)| (k.mode_bit, k.digest, p.as_slice())),
        )
        .unwrap();

        let dir_b = dir.join("b");
        let order = [5usize, 0, 7, 2, 4, 1, 6, 3];
        let stats_b = write_unit_packfile(
            &dir_b,
            "v1",
            order.iter().map(|&i| (keys[i].mode_bit, keys[i].digest, payloads[i].as_slice())),
        )
        .unwrap();

        let pack_a = fs::read(dir_a.join(&stats_a.pack_file)).unwrap();
        let pack_b = fs::read(dir_b.join(&stats_b.pack_file)).unwrap();
        let idx_a = fs::read(dir_a.join(&stats_a.idx_file)).unwrap();
        let idx_b = fs::read(dir_b.join(&stats_b.idx_file)).unwrap();
        assert_eq!(pack_a, pack_b, "입력 제출 순서와 무관하게 pack 바이트가 같아야 한다");
        assert_eq!(idx_a, idx_b, "입력 제출 순서와 무관하게 idx 바이트가 같아야 한다");
        assert_eq!(stats_a.pack_sha256, stats_b.pack_sha256);
        assert_eq!(stats_a.idx_sha256, stats_b.idx_sha256);
        assert!(pack_a.starts_with(PACK_MAGIC));

        // 같은 디렉터리·세대에 다시 써도 바이트 동일
        let stats_a2 = write_unit_packfile(
            &dir_a,
            "v1",
            keys.iter().zip(&payloads).map(|(k, p)| (k.mode_bit, k.digest, p.as_slice())),
        )
        .unwrap();
        assert_eq!(stats_a.pack_sha256, stats_a2.pack_sha256);
        assert_eq!(stats_a.idx_sha256, stats_a2.idx_sha256);

        // idx는 키 순증가·오프셋 연속·파일 크기 일치 불변식을 만족
        let rd = UnitPackReader::open(&dir_a.join(&stats_a.pack_file), &dir_a.join(&stats_a.idx_file)).unwrap();
        let mut prev: Option<(u8, [u8; 16])> = None;
        let mut expected_off = PACK_MAGIC.len() as u64;
        for e in rd.iter_entries() {
            let key = (e.mode_bit, e.digest);
            if let Some(pk) = prev {
                assert!(pk < key, "idx 키가 순증가가 아님");
            }
            assert_eq!(e.offset, expected_off);
            expected_off += e.comp_len as u64;
            prev = Some(key);
        }
        assert_eq!(expected_off, rd.pack_bytes_len());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "#528 Phase 5C Deflate 천장 측정: cargo test --release bench_528 -- --ignored --nocapture"]
    fn bench_528_pack_deflate_ceiling() {
        let n = std::env::var("KLAW_BENCH_PACK_N")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(20_000);
        let keys: Vec<UnitIrKey> = (0..n)
            .map(|i| UnitIrKey::compute(UnitIrKey::MODE_TEXT, &format!("합성 문장 {i}"), "bench528"))
            .collect();
        let payloads: Vec<Vec<u8>> = (0..n)
            .map(|i| {
                format!(
                    "{{\"i\":{i},\"mod\":\"OBL\",\"subj\":\"사용자{}\",\"act\":\"기록\",\"text\":\"{}\"}}",
                    i % 97,
                    "사용자는 안전점검 기록을 보존하여야 한다. ".repeat(12)
                )
                .into_bytes()
            })
            .collect();
        let raw_bytes: usize = payloads.iter().map(Vec::len).sum();
        let root = std::env::temp_dir().join(format!("klaw_bench528_deflate_ceiling_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let measure = |label: &str, level: u32| -> (u64, u64, u128) {
            let sub = root.join(label);
            let started = std::time::Instant::now();
            let stats = write_unit_packfile_at_level(
                &sub,
                "bench528",
                keys.iter()
                    .zip(&payloads)
                    .map(|(k, p)| (k.mode_bit, k.digest, p.as_slice())),
                Compression::new(level),
            )
            .unwrap();
            let write_ms = started.elapsed().as_millis();
            let pack_bytes = fs::metadata(sub.join(&stats.pack_file)).unwrap().len();
            (pack_bytes, raw_bytes as u64, write_ms)
        };
        let (fast_bytes, _, fast_ms) = measure("fast", 1);
        let (best_bytes, _, best_ms) = measure("best", 9);
        let best_savings_pct = if fast_bytes > 0 {
            ((fast_bytes as f64 - best_bytes as f64) / fast_bytes as f64 * 10000.0).round() / 100.0
        } else {
            0.0
        };
        println!(
            "BENCH528 {{\"kind\":\"pack_deflate_ceiling\",\"n\":{n},\"raw_bytes\":{raw_bytes},\"deflate_level_fast\":1,\"deflate_level_best\":9,\"pack_bytes_fast\":{fast_bytes},\"pack_bytes_best\":{best_bytes},\"best_savings_pct\":{best_savings_pct},\"write_ms_fast\":{fast_ms},\"write_ms_best\":{best_ms}}}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
