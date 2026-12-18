//! 규범 세대 파일의 `law_id -> offset` 색인 아티팩트 (`norms.v{N}.idx`, 로드맵 N3 후속).
//!
//! 지연 적재기([`crate::norms::NormStore`])는 세대 규범 파일(`norms.v{N}.jsonl`)을 한 번
//! 훑어 `law_id -> [(offset, len)]` 색인을 만든다. 실코퍼스 규모(조문 2,788,020건 ·
//! 규범 60만 건 · 166MB)에서 그 훑기는 기동에 2.7~3.6초를 더한다.
//!
//! 이 모듈은 그 색인을 세대 적재 때 함께 써 두고(`KLWN` v1), 기동할 때 그 파일을 읽어
//! 훑기를 없앤다. 색인 파일이 없거나 손상됐거나 규범 파일과 맞지 않으면 적재기는 기존
//! 스캔으로 되돌아간다(하위 호환).
//!
//! 바이너리 레이아웃 (리틀엔디언):
//! - Header (64B): `magic = "KLWN"` (4B) | `version = 1u32` (4B) | `law_count: u32` (4B) |
//!   `doc_count: u32` (4B) | `norms_len: u64` (8B) | `norms_sha256: [u8; 32]` (32B) | `reserved: u64` (8B)
//! - Section 1 (`law_count * 16B`, `law_id` UTF-8 바이트 오름차순): `(str_off: u32, str_len: u32,
//!   span_start: u32, span_count: u32)`
//! - Section 2: 문자열 풀 (`law_id` 바이트)
//! - Section 3 (`doc_count * 12B`, 파일 순서): `(offset: u64, len: u32)`
//!
//! `norms_len`·`norms_sha256` 는 이 색인이 어느 규범 파일에 대한 것인지 고정한다. 다른 세대
//! 파일에 색인을 갖다 붙이면 길이 또는 해시에서 걸린다.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub const NORMS_IDX_MAGIC: &[u8; 4] = b"KLWN";
pub const NORMS_IDX_VERSION: u32 = 1;
const HEADER_BYTES: usize = 64;
const LAW_ENTRY_BYTES: usize = 16;
const SPAN_BYTES: usize = 12;

/// 세대 적재 중에 모으는 `law_id -> [(offset, len)]` 색인 작성기.
#[derive(Debug, Default)]
pub struct NormIndexBuilder {
    /// `law_id` → 그 법령 규범 줄들의 (오프셋, 길이). 파일에 쓴 순서를 그대로 둔다.
    by_law: BTreeMap<String, Vec<(u64, u32)>>,
    doc_count: usize,
}

impl NormIndexBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// 규범 줄 하나를 색인에 넣는다. `offset`·`len` 은 `norms.v{N}.jsonl` 안의 위치다.
    pub fn add_line(&mut self, law_id: &str, offset: u64, len: u32) -> Result<(), String> {
        if law_id.is_empty() {
            return Err("law_id 가 빈 규범 줄은 색인에 넣을 수 없습니다".into());
        }
        if u32::try_from(self.by_law.len()).is_err() {
            return Err("법령 수가 u32::MAX 를 넘어 색인을 쓸 수 없습니다".into());
        }
        let spans = self.by_law.entry(law_id.to_string()).or_default();
        if let Some((prev_off, prev_len)) = spans.last() {
            if *prev_off + *prev_len as u64 != offset {
                // 같은 법령의 규범이 파일에서 떨어져 있으면 순서대로 읽는 최적화가 깨진다.
                // 값은 여전히 맞으므로 받아들이되, 파일 순서 보존만 지킨다.
                debug_assert!(offset >= *prev_off);
            }
        }
        spans.push((offset, len));
        self.doc_count += 1;
        Ok(())
    }

    pub fn law_count(&self) -> usize {
        self.by_law.len()
    }

    pub fn doc_count(&self) -> usize {
        self.doc_count
    }

    /// 정렬된 불변 색인 파일을 쓰고 `(파일명, sha256_hex)` 를 돌려준다.
    ///
    /// `norms_len`·`norms_sha256` 은 이 색인이 가리키는 세대 규범 파일의 길이와 해시다.
    pub fn write_to_store(
        &self,
        store_dir: &Path,
        gen_prefix: &str,
        norms_len: u64,
        norms_sha256: &str,
    ) -> Result<(String, String), String> {
        let sha_bytes = decode_sha256_hex(norms_sha256)?;
        let bytes = self.encode(norms_len, &sha_bytes)?;
        let name = format!("norms.{gen_prefix}.idx");
        let path = store_dir.join(&name);
        let mut f = File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        f.sync_all().map_err(|e| format!("{}: {e}", path.display()))?;
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&bytes);
        let mut sha = String::with_capacity(64);
        for b in h.finalize() {
            use std::fmt::Write as _;
            let _ = write!(&mut sha, "{b:02x}");
        }
        Ok((name, sha))
    }

    fn encode(&self, norms_len: u64, norms_sha256: &[u8; 32]) -> Result<Vec<u8>, String> {
        let law_count = u32::try_from(self.by_law.len())
            .map_err(|_| "법령 수가 u32::MAX 를 넘었습니다".to_string())?;
        let doc_count = u32::try_from(self.doc_count)
            .map_err(|_| "규범 줄 수가 u32::MAX 를 넘었습니다".to_string())?;
        let str_bytes: usize = self.by_law.keys().map(|k| k.len()).sum();
        let cap = HEADER_BYTES
            + self.by_law.len() * LAW_ENTRY_BYTES
            + str_bytes
            + self.doc_count * SPAN_BYTES;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(NORMS_IDX_MAGIC);
        out.extend_from_slice(&NORMS_IDX_VERSION.to_le_bytes());
        out.extend_from_slice(&law_count.to_le_bytes());
        out.extend_from_slice(&doc_count.to_le_bytes());
        out.extend_from_slice(&norms_len.to_le_bytes());
        out.extend_from_slice(norms_sha256);
        out.extend_from_slice(&0u64.to_le_bytes());

        let mut str_off = 0usize;
        let mut span_start = 0usize;
        for (law_id, spans) in &self.by_law {
            let str_len = u32::try_from(law_id.len())
                .map_err(|_| format!("law_id 가 너무 깁니다: {}", &law_id[..law_id.len().min(32)]))?;
            let start = u32::try_from(span_start)
                .map_err(|_| "규범 줄 수가 u32::MAX 를 넘었습니다".to_string())?;
            let count = u32::try_from(spans.len())
                .map_err(|_| "한 법령의 규범 줄 수가 u32::MAX 를 넘었습니다".to_string())?;
            out.extend_from_slice(&(str_off as u32).to_le_bytes());
            out.extend_from_slice(&str_len.to_le_bytes());
            out.extend_from_slice(&start.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            str_off += law_id.len();
            span_start += spans.len();
        }
        for law_id in self.by_law.keys() {
            out.extend_from_slice(law_id.as_bytes());
        }
        for spans in self.by_law.values() {
            for (off, len) in spans {
                out.extend_from_slice(&off.to_le_bytes());
                out.extend_from_slice(&len.to_le_bytes());
            }
        }
        debug_assert_eq!(out.len(), cap);
        Ok(out)
    }
}

fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], String> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return Err(format!("norms_sha256 길이가 64자가 아닙니다: {}", hex.len()));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("norms_sha256 16진 해석 실패: {hex}"))?;
        *slot = b;
    }
    Ok(out)
}

fn sha256_hex32(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for x in b {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

/// `norms.v{N}.idx` 헤더 64바이트만 읽고 검증한 결과(로드맵 S1 빠른 검증용).
///
/// 전체 색인을 읽어 `BTreeMap` 을 만드는 [`NormIndex::open`] 과 달리 파일 앞 64B 와
/// 파일 크기 하한만 확인한다. 매니페스트의 규범 파일 길이·SHA-256·문서 수와의 대조는
/// 호출자가 한다. 다른 세대 색인·매직 손상·절단은 여기서 거부된다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormIndexHeader {
    pub law_count: usize,
    pub doc_count: usize,
    pub norms_len: u64,
    norms_sha256: [u8; 32],
}

impl NormIndexHeader {
    /// 이 색인이 가리키는 규범 파일의 SHA-256(16진 64자).
    pub fn norms_sha256_hex(&self) -> String {
        sha256_hex32(&self.norms_sha256)
    }
}

/// 파일에서 읽은 `KLWN` 색인.
#[derive(Debug)]
pub struct NormIndex {
    index: BTreeMap<String, Vec<(u64, u32)>>,
    doc_count: usize,
    norms_len: u64,
    norms_sha256: [u8; 32],
}

impl NormIndex {
    /// 색인 파일의 헤더만 읽어 매직·버전·구조 하한을 확인한다(빠른 검증 경로).
    pub fn inspect_header(path: &Path) -> Result<NormIndexHeader, String> {
        let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = f
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if file_len < HEADER_BYTES as u64 {
            return Err(format!(
                "{}: norms.idx 헤더 크기 미달({}B < {HEADER_BYTES}B)",
                path.display(),
                file_len
            ));
        }
        let mut hdr = [0u8; HEADER_BYTES];
        f.read_exact(&mut hdr)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if &hdr[0..4] != NORMS_IDX_MAGIC {
            return Err(format!("{}: norms.idx 매직 헤더 불일치", path.display()));
        }
        let version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if version != NORMS_IDX_VERSION {
            return Err(format!(
                "{}: 지원하지 않는 norms.idx 버전: {version}",
                path.display()
            ));
        }
        let law_count = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let doc_count = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
        let norms_len = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let mut norms_sha256 = [0u8; 32];
        norms_sha256.copy_from_slice(&hdr[24..56]);
        let entries_min = (HEADER_BYTES as u64)
            .checked_add((law_count as u64).checked_mul(LAW_ENTRY_BYTES as u64).ok_or("norms.idx 크기 계산 넘침")?)
            .ok_or("norms.idx 크기 계산 넘침")?;
        let spans_min = (doc_count as u64)
            .checked_mul(SPAN_BYTES as u64)
            .ok_or("norms.idx 크기 계산 넘침")?;
        let min_len = entries_min
            .checked_add(spans_min)
            .ok_or("norms.idx 크기 계산 넘침")?;
        if file_len < min_len {
            return Err(format!(
                "{}: norms.idx 파일이 잘렸습니다({file_len}B < 최소 {min_len}B)",
                path.display()
            ));
        }
        Ok(NormIndexHeader {
            law_count,
            doc_count,
            norms_len,
            norms_sha256,
        })
    }

    /// 색인 파일을 읽고 구조를 검증한다(규범 파일과의 대조는 호출자가 한다).
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Self::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < HEADER_BYTES || &bytes[0..4] != NORMS_IDX_MAGIC {
            return Err("norms.idx 매직 헤더 불일치".into());
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != NORMS_IDX_VERSION {
            return Err(format!("지원하지 않는 norms.idx 버전: {version}"));
        }
        let law_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let doc_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let norms_len = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let mut norms_sha256 = [0u8; 32];
        norms_sha256.copy_from_slice(&bytes[24..56]);

        let entries_start = HEADER_BYTES;
        let entries_end = entries_start
            .checked_add(law_count * LAW_ENTRY_BYTES)
            .ok_or_else(|| "norms.idx 크기 계산 넘침".to_string())?;
        if bytes.len() < entries_end {
            return Err("norms.idx 법령 항목 구간이 잘렸습니다".into());
        }
        // 문자열 풀과 스팬 구간 길이는 법령 항목의 값으로 정해진다. 먼저 읽어 상한을 확인한다.
        let mut max_str_end = 0usize;
        let mut max_span_end = 0usize;
        for i in 0..law_count {
            let base = entries_start + i * LAW_ENTRY_BYTES;
            let str_off = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap()) as usize;
            let str_len = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap()) as usize;
            let span_start =
                u32::from_le_bytes(bytes[base + 8..base + 12].try_into().unwrap()) as usize;
            let span_count =
                u32::from_le_bytes(bytes[base + 12..base + 16].try_into().unwrap()) as usize;
            max_str_end = max_str_end.max(str_off.saturating_add(str_len));
            max_span_end = max_span_end.max(span_start.saturating_add(span_count));
        }
        if max_span_end != doc_count {
            return Err(format!(
                "norms.idx 스팬 합({max_span_end})이 doc_count({doc_count})와 다릅니다"
            ));
        }
        let str_pool_start = entries_end;
        let str_pool_end = str_pool_start
            .checked_add(max_str_end)
            .ok_or_else(|| "norms.idx 문자열 구간 넘침".to_string())?;
        let spans_end = str_pool_end
            .checked_add(doc_count * SPAN_BYTES)
            .ok_or_else(|| "norms.idx 스팬 구간 넘침".to_string())?;
        if bytes.len() != spans_end {
            return Err(format!(
                "norms.idx 크기가 맞지 않습니다: {} != {spans_end}",
                bytes.len()
            ));
        }

        let mut index: BTreeMap<String, Vec<(u64, u32)>> = BTreeMap::new();
        let mut prev_key: Option<String> = None;
        let mut seen_docs = 0usize;
        for i in 0..law_count {
            let base = entries_start + i * LAW_ENTRY_BYTES;
            let str_off = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap()) as usize;
            let str_len = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap()) as usize;
            let span_start =
                u32::from_le_bytes(bytes[base + 8..base + 12].try_into().unwrap()) as usize;
            let span_count =
                u32::from_le_bytes(bytes[base + 12..base + 16].try_into().unwrap()) as usize;
            let s = str_pool_start
                .checked_add(str_off)
                .ok_or_else(|| "norms.idx 문자열 오프셋 넘침".to_string())?;
            let e = s
                .checked_add(str_len)
                .ok_or_else(|| "norms.idx 문자열 길이 넘침".to_string())?;
            let law_id = std::str::from_utf8(&bytes[s..e])
                .map_err(|e| format!("norms.idx law_id UTF-8 오류: {e}"))?
                .to_string();
            if law_id.is_empty() {
                return Err("norms.idx 에 빈 law_id 항목이 있습니다".into());
            }
            if let Some(prev) = &prev_key {
                if prev >= &law_id {
                    return Err(format!(
                        "norms.idx 법령 항목이 law_id 오름차순이 아닙니다: {prev} 뒤 {law_id}"
                    ));
                }
            }
            prev_key = Some(law_id.clone());
            if span_start != seen_docs {
                return Err(format!(
                    "norms.idx 스팬 구간이 연속이 아닙니다: {seen_docs} 뒤 {span_start}"
                ));
            }
            let mut spans = Vec::with_capacity(span_count);
            for k in 0..span_count {
                let at = str_pool_end + (span_start + k) * SPAN_BYTES;
                let off = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
                if len == 0 {
                    return Err("norms.idx 에 길이 0 인 규범 줄이 있습니다".into());
                }
                if norms_len != 0 && off.saturating_add(len as u64) > norms_len {
                    return Err(format!(
                        "norms.idx 항목이 규범 파일 길이({norms_len})를 넘습니다: {off}+{len}"
                    ));
                }
                spans.push((off, len));
            }
            seen_docs += span_count;
            index.insert(law_id, spans);
        }
        if seen_docs != doc_count {
            return Err(format!("norms.idx 스팬 수({seen_docs}) != doc_count({doc_count})"));
        }
        Ok(Self {
            index,
            doc_count,
            norms_len,
            norms_sha256,
        })
    }

    pub fn doc_count(&self) -> usize {
        self.doc_count
    }

    pub fn norms_len(&self) -> u64 {
        self.norms_len
    }

    /// 이 색인이 가리키는 규범 파일의 SHA-256(16진 64자).
    pub fn norms_sha256_hex(&self) -> String {
        sha256_hex32(&self.norms_sha256)
    }

    /// 기동 시 쓰는 형태로 색인을 넘긴다.
    pub fn into_index(self) -> BTreeMap<String, Vec<(u64, u32)>> {
        self.index
    }
}

/// `norms.v{N}.idx` 를 읽기 전용으로 매핑한 색인 조회기(로드맵 S3).
///
/// [`NormIndex::open`] 처럼 전체를 `BTreeMap<String, Vec<(u64, u32)>>` 로 디코드하지 않고
/// 매핑한 파일 바이트에서 `law_id` 를 이분 탐색해 그 법령의 스팬 구간만 읽는다. 기동 시
/// `law_id` 문자열 6만 개와 스팬 `Vec` 6만 개를 힙에 만들던 비용(합성 60k 에서 ~22ms, 힙 ~6MB)을
/// 없앤다.
///
/// 여는 동안 구조 불변식은 할당 없이 전수 확인한다: 헤더·섹션 경계·파일 길이,
/// `law_id` 엄격 오름차순·비어 있지 않음, 스팬 구간 연속, 각 스팬의 길이 > 0 과
/// `off + len <= norms_len`. 손상·잘림·다른 세대 색인은 여기서 거부된다.
#[derive(Debug)]
pub struct NormIndexMap {
    map: memmap2::Mmap,
    law_count: usize,
    doc_count: usize,
    norms_len: u64,
    norms_sha256: [u8; 32],
    /// 문자열 풀 시작(파일 오프셋).
    str_pool_off: usize,
    /// 스팬 구간 시작(파일 오프셋).
    spans_off: usize,
}

impl NormIndexMap {
    /// 색인 파일을 매핑하고 구조를 전수 검증한다(직접 호출·시험 경로).
    pub fn open(path: &Path) -> Result<Self, String> {
        let map = Self::map_file(path)?;
        Self::from_mmap(map).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// 헤더와 섹션 경계만 확인하고 여는 얕은 경로(로드맵 S3).
    ///
    /// 호출자가 색인 구조를 이미 검증했거나(전체 검증의 `NormIndex::open`),
    /// 세대 검증 지문이 이 파일의 바이트 동일성을 고정한 빠른 검증 경로에서만 쓴다.
    /// 엔트리·스팬을 전수 확인하지 않으므로 파일 전체를 페이지 폴트하지 않는다.
    /// 대신 조회할 때 읽는 항목마다 경계·UTF-8·범위를 확인하고, 어긋나면 `Err` 를 낸다
    /// (조용히 빈 결과로 숨지 않는다).
    pub fn open_shallow(path: &Path) -> Result<Self, String> {
        let map = Self::map_file(path)?;
        Self::from_mmap_shallow(map).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn map_file(path: &Path) -> Result<memmap2::Mmap, String> {
        let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if len == 0 {
            return Err(format!("{}: 빈 norms.idx 은 매핑할 수 없습니다", path.display()));
        }
        // SAFETY: 세대 색인 파일은 불변이다(적재기가 새 파일로 쓰고 CURRENT 로 교체).
        // 매핑 구간을 자르는 경로는 저장소에 없다. 길이는 매핑 전에 확인한다.
        unsafe {
            memmap2::MmapOptions::new()
                .len(len as usize)
                .map(&file)
                .map_err(|e| format!("{}: mmap 실패: {e}", path.display()))
        }
    }

    fn parse_header(bytes: &[u8]) -> Result<(usize, usize, u64, [u8; 32]), String> {
        if bytes.len() < HEADER_BYTES || &bytes[0..4] != NORMS_IDX_MAGIC {
            return Err("norms.idx 매직 헤더 불일치".into());
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != NORMS_IDX_VERSION {
            return Err(format!("지원하지 않는 norms.idx 버전: {version}"));
        }
        let law_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let doc_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let norms_len = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let mut norms_sha256 = [0u8; 32];
        norms_sha256.copy_from_slice(&bytes[24..56]);
        Ok((law_count, doc_count, norms_len, norms_sha256))
    }

    /// 헤더·경계만 보는 얕은 열기. 문자열 풀 길이는 `파일 길이 - 항목/스팬 구간`으로 정해지므로
    /// 엔트리를 읽지 않고 `str_pool_off`·`spans_off` 를 정할 수 있다.
    fn from_mmap_shallow(map: memmap2::Mmap) -> Result<Self, String> {
        let bytes: &[u8] = &map;
        let (law_count, doc_count, norms_len, norms_sha256) = Self::parse_header(bytes)?;
        let entries_size = law_count
            .checked_mul(LAW_ENTRY_BYTES)
            .ok_or_else(|| "norms.idx 크기 계산 넘침".to_string())?;
        let entries_end = HEADER_BYTES
            .checked_add(entries_size)
            .ok_or_else(|| "norms.idx 크기 계산 넘침".to_string())?;
        if bytes.len() < entries_end {
            return Err("norms.idx 법령 항목 구간이 잘렸습니다".into());
        }
        let spans_size = doc_count
            .checked_mul(SPAN_BYTES)
            .ok_or_else(|| "norms.idx 크기 계산 넘침".to_string())?;
        let spans_off = bytes
            .len()
            .checked_sub(spans_size)
            .ok_or_else(|| "norms.idx 스팬 구간이 잘렸습니다".to_string())?;
        if spans_off < entries_end {
            return Err("norms.idx 문자열·스팬 구간이 법령 항목과 겹칩니다".into());
        }
        Ok(Self {
            map,
            law_count,
            doc_count,
            norms_len,
            norms_sha256,
            str_pool_off: entries_end,
            spans_off,
        })
    }

    fn from_mmap(map: memmap2::Mmap) -> Result<Self, String> {
        let bytes: &[u8] = &map;
        if bytes.len() < HEADER_BYTES || &bytes[0..4] != NORMS_IDX_MAGIC {
            return Err("norms.idx 매직 헤더 불일치".into());
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != NORMS_IDX_VERSION {
            return Err(format!("지원하지 않는 norms.idx 버전: {version}"));
        }
        let law_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let doc_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let norms_len = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let mut norms_sha256 = [0u8; 32];
        norms_sha256.copy_from_slice(&bytes[24..56]);

        let entries_start = HEADER_BYTES;
        let entries_size = law_count
            .checked_mul(LAW_ENTRY_BYTES)
            .ok_or_else(|| "norms.idx 크기 계산 넘침".to_string())?;
        let entries_end = entries_start
            .checked_add(entries_size)
            .ok_or_else(|| "norms.idx 크기 계산 넘침".to_string())?;
        if bytes.len() < entries_end {
            return Err("norms.idx 법령 항목 구간이 잘렸습니다".into());
        }
        let spans_size = doc_count
            .checked_mul(SPAN_BYTES)
            .ok_or_else(|| "norms.idx 크기 계산 넘침".to_string())?;

        // 1단계: 법령 항목에서 문자열 풀·스팬 구간의 상한을 구한다(할당 없음).
        let mut max_str_end = 0usize;
        let mut max_span_end = 0usize;
        for i in 0..law_count {
            let base = entries_start + i * LAW_ENTRY_BYTES;
            let str_off = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap()) as usize;
            let str_len = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap()) as usize;
            let span_start =
                u32::from_le_bytes(bytes[base + 8..base + 12].try_into().unwrap()) as usize;
            let span_count =
                u32::from_le_bytes(bytes[base + 12..base + 16].try_into().unwrap()) as usize;
            max_str_end = max_str_end.max(str_off.saturating_add(str_len));
            max_span_end = max_span_end.max(span_start.saturating_add(span_count));
        }
        if max_span_end != doc_count {
            return Err(format!(
                "norms.idx 스팬 합({max_span_end})이 doc_count({doc_count})와 다릅니다"
            ));
        }
        let str_pool_off = entries_end;
        let str_pool_end = str_pool_off
            .checked_add(max_str_end)
            .ok_or_else(|| "norms.idx 문자열 구간 넘침".to_string())?;
        let spans_off = str_pool_end;
        let spans_end = spans_off
            .checked_add(spans_size)
            .ok_or_else(|| "norms.idx 스팬 구간 넘침".to_string())?;
        if bytes.len() != spans_end {
            return Err(format!(
                "norms.idx 크기가 맞지 않습니다: {} != {spans_end}",
                bytes.len()
            ));
        }

        // 2단계: 법령 항목의 law_id 오름차순·스팬 연속·각 스팬 범위를 할당 없이 확인한다.
        let mut prev: Option<&str> = None;
        let mut seen_docs = 0usize;
        for i in 0..law_count {
            let base = entries_start + i * LAW_ENTRY_BYTES;
            let str_off = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap()) as usize;
            let str_len = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap()) as usize;
            let span_start =
                u32::from_le_bytes(bytes[base + 8..base + 12].try_into().unwrap()) as usize;
            let span_count =
                u32::from_le_bytes(bytes[base + 12..base + 16].try_into().unwrap()) as usize;
            let s = str_pool_off
                .checked_add(str_off)
                .ok_or_else(|| "norms.idx 문자열 오프셋 넘침".to_string())?;
            let e = s
                .checked_add(str_len)
                .ok_or_else(|| "norms.idx 문자열 길이 넘침".to_string())?;
            if e > str_pool_end {
                return Err("norms.idx 문자열이 문자열 풀을 벗습니다".into());
            }
            let law_id = std::str::from_utf8(&bytes[s..e])
                .map_err(|e| format!("norms.idx law_id UTF-8 오류: {e}"))?;
            if law_id.is_empty() {
                return Err("norms.idx 에 빈 law_id 항목이 있습니다".into());
            }
            if let Some(prev) = prev {
                if prev >= law_id {
                    return Err(format!(
                        "norms.idx 법령 항목이 law_id 오름차순이 아닙니다: {prev} 뒤 {law_id}"
                    ));
                }
            }
            prev = Some(law_id);
            if span_start != seen_docs {
                return Err(format!(
                    "norms.idx 스팬 구간이 연속이 아닙니다: {seen_docs} 뒤 {span_start}"
                ));
            }
            if span_count > doc_count - seen_docs {
                return Err("norms.idx 스팬 개수가 doc_count 를 넘습니다".into());
            }
            for k in 0..span_count {
                let at = spans_off + (span_start + k) * SPAN_BYTES;
                let off = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
                if len == 0 {
                    return Err("norms.idx 에 길이 0 인 규범 줄이 있습니다".into());
                }
                if norms_len != 0 && off.saturating_add(len as u64) > norms_len {
                    return Err(format!(
                        "norms.idx 항목이 규범 파일 길이({norms_len})를 넘습니다: {off}+{len}"
                    ));
                }
            }
            seen_docs += span_count;
        }
        if seen_docs != doc_count {
            return Err(format!("norms.idx 스팬 수({seen_docs}) != doc_count({doc_count})"));
        }
        Ok(Self {
            map,
            law_count,
            doc_count,
            norms_len,
            norms_sha256,
            str_pool_off,
            spans_off,
        })
    }

    pub fn law_count(&self) -> usize {
        self.law_count
    }

    pub fn doc_count(&self) -> usize {
        self.doc_count
    }

    pub fn norms_len(&self) -> u64 {
        self.norms_len
    }

    /// 이 색인이 가리키는 규범 파일의 SHA-256(16진 64자).
    pub fn norms_sha256_hex(&self) -> String {
        sha256_hex32(&self.norms_sha256)
    }

    /// `i` 번째 법령 항목의 `law_id`. 읽은 항목의 경계·UTF-8 을 확인한다(얕은 열기에서도 안전).
    #[inline]
    fn law_key_at(&self, i: usize) -> Result<&str, String> {
        let bytes: &[u8] = &self.map;
        let base = HEADER_BYTES + i * LAW_ENTRY_BYTES;
        let entry = bytes
            .get(base..base + LAW_ENTRY_BYTES)
            .ok_or_else(|| format!("norms.idx 법령 항목 {i} 이 파일을 벗어납니다"))?;
        let str_off = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
        let str_len = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize;
        let s = self
            .str_pool_off
            .checked_add(str_off)
            .ok_or_else(|| "norms.idx 문자열 오프셋 넘침".to_string())?;
        let e = s
            .checked_add(str_len)
            .ok_or_else(|| "norms.idx 문자열 길이 넘침".to_string())?;
        if e > self.spans_off {
            return Err(format!("norms.idx 문자열이 문자열 풀을 벗습니다: 항목 {i}"));
        }
        std::str::from_utf8(&bytes[s..e]).map_err(|e| format!("norms.idx law_id UTF-8 오류: {e}"))
    }

    /// `idx` 번째 스팬 `(파일 오프셋, 길이)`. 범위·길이를 확인한다.
    #[inline]
    fn span_at(&self, idx: usize) -> Result<(u64, u32), String> {
        if idx >= self.doc_count {
            return Err(format!(
                "norms.idx 스팬 인덱스 {idx} 가 doc_count({})를 넘습니다",
                self.doc_count
            ));
        }
        let bytes: &[u8] = &self.map;
        let at = self.spans_off + idx * SPAN_BYTES;
        let rec = bytes
            .get(at..at + SPAN_BYTES)
            .ok_or_else(|| "norms.idx 스팬 구간이 파일을 벗어납니다".to_string())?;
        let off = u64::from_le_bytes(rec[0..8].try_into().unwrap());
        let len = u32::from_le_bytes(rec[8..12].try_into().unwrap());
        if len == 0 {
            return Err("norms.idx 에 길이 0 인 규범 줄이 있습니다".into());
        }
        if self.norms_len != 0 && off.saturating_add(len as u64) > self.norms_len {
            return Err(format!(
                "norms.idx 항목이 규범 파일 길이({})를 넘습니다: {off}+{len}",
                self.norms_len
            ));
        }
        Ok((off, len))
    }

    /// `law_id` 의 규범 스팬 구간 `(span_start, span_count)` 을 이분 탐색으로 찾는다.
    pub fn lookup_span_range(&self, law_id: &str) -> Result<Option<(usize, usize)>, String> {
        let mut lo = 0usize;
        let mut hi = self.law_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.law_key_at(mid)?.cmp(law_id) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let bytes: &[u8] = &self.map;
                    let base = HEADER_BYTES + mid * LAW_ENTRY_BYTES;
                    let span_start =
                        u32::from_le_bytes(bytes[base + 8..base + 12].try_into().unwrap())
                            as usize;
                    let span_count =
                        u32::from_le_bytes(bytes[base + 12..base + 16].try_into().unwrap())
                            as usize;
                    if span_start
                        .checked_add(span_count)
                        .map(|e| e > self.doc_count)
                        .unwrap_or(true)
                    {
                        return Err(format!(
                            "norms.idx 스팬 구간 {span_start}+{span_count} 이 doc_count({})를 넘습니다",
                            self.doc_count
                        ));
                    }
                    return Ok(Some((span_start, span_count)));
                }
            }
        }
        Ok(None)
    }

    /// `law_id` 의 규범 스팬 `(파일 오프셋, 길이)` 목록을 파일 순서대로 돌려준다.
    pub fn lookup_spans(&self, law_id: &str) -> Result<Option<Vec<(u64, u32)>>, String> {
        let Some((start, count)) = self.lookup_span_range(law_id)? else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(count);
        for k in 0..count {
            out.push(self.span_at(start + k)?);
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builder() -> NormIndexBuilder {
        let mut b = NormIndexBuilder::new();
        b.add_line("law:02", 0, 10).unwrap();
        b.add_line("law:01", 10, 5).unwrap();
        b.add_line("law:02", 15, 7).unwrap();
        b.add_line("law:01", 22, 3).unwrap();
        b
    }

    #[test]
    fn roundtrips_and_preserves_file_order() {
        let b = builder();
        assert_eq!(b.law_count(), 2);
        assert_eq!(b.doc_count(), 4);
        let sha = "ab".repeat(32);
        let bytes = b.encode(25, &decode_sha256_hex(&sha).unwrap()).unwrap();
        let idx = NormIndex::decode(&bytes).unwrap();
        assert_eq!(idx.doc_count(), 4);
        assert_eq!(idx.norms_len(), 25);
        assert_eq!(idx.norms_sha256_hex(), sha);
        let map = idx.into_index();
        assert_eq!(map["law:01"], vec![(10, 5), (22, 3)]);
        assert_eq!(map["law:02"], vec![(0, 10), (15, 7)]);
        assert_eq!(b.law_count(), 2);
    }

    #[test]
    fn rejects_truncated_and_corrupt_files() {
        let b = builder();
        let sha = decode_sha256_hex(&"cd".repeat(32)).unwrap();
        let bytes = b.encode(25, &sha).unwrap();

        let mut short = bytes.clone();
        short.truncate(bytes.len() - 1);
        assert!(NormIndex::decode(&short).is_err(), "잘린 파일을 받아들였다");

        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(NormIndex::decode(&bad_magic).is_err(), "매직 불일치를 받아들였다");

        let mut bad_version = bytes.clone();
        bad_version[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(NormIndex::decode(&bad_version).is_err(), "모르는 버전을 받아들였다");

        // 스팬 하나가 규범 파일 길이를 넘으면 거부한다.
        let mut out_of_range = bytes.clone();
        let last = out_of_range.len() - SPAN_BYTES;
        out_of_range[last..last + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert!(NormIndex::decode(&out_of_range).is_err(), "범위 밖 오프셋을 받아들였다");

        // doc_count 를 늘리면 스팬 합과 맞지 않아 거부한다.
        let mut bad_count = bytes.clone();
        bad_count[12..16].copy_from_slice(&9u32.to_le_bytes());
        assert!(NormIndex::decode(&bad_count).is_err(), "doc_count 불일치를 받아들였다");
    }

    #[test]
    fn mapped_index_matches_decoded_index_and_rejects_corruption() {
        let mut b = NormIndexBuilder::new();
        let sha = "9a".repeat(32);
        // law:01 → (0,10),(15,7)  law:02 → (10,5),(22,3)  law:03 → (25,4)
        b.add_line("law:02", 10, 5).unwrap();
        b.add_line("law:03", 25, 4).unwrap();
        b.add_line("law:01", 0, 10).unwrap();
        b.add_line("law:02", 22, 3).unwrap();
        b.add_line("law:01", 15, 7).unwrap();
        let bytes = b.encode(29, &decode_sha256_hex(&sha).unwrap()).unwrap();
        let decoded = NormIndex::decode(&bytes).unwrap();
        let dir = std::env::temp_dir().join(format!("klaw_norms_idx_map_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("norms.v1.idx");
        std::fs::write(&path, &bytes).unwrap();

        let mapped = NormIndexMap::open(&path).unwrap();
        let doc_count = decoded.doc_count();
        let sha_hex = decoded.norms_sha256_hex();
        let norms_len = decoded.norms_len();
        assert_eq!(mapped.law_count(), 3);
        assert_eq!(mapped.doc_count(), doc_count);
        assert_eq!(mapped.norms_len(), norms_len);
        assert_eq!(mapped.norms_sha256_hex(), sha_hex);
        let decoded_map = decoded.into_index();
        for (law, want) in &decoded_map {
            assert_eq!(
                &mapped.lookup_spans(law).unwrap().unwrap(),
                want,
                "{law} 스팬 불일치"
            );
        }
        assert!(mapped.lookup_spans("law:99").unwrap().is_none());
        assert!(mapped.lookup_spans("law:02 ").unwrap().is_none());
        assert_eq!(mapped.lookup_span_range("law:01").unwrap(), Some((0, 2)));
        assert_eq!(mapped.lookup_span_range("law:03").unwrap(), Some((4, 1)));

        // 얕은 열기(S3): 헤더·경계만 보고 열어도 조회 결과는 같은 스팬을 준다.
        let shallow = NormIndexMap::open_shallow(&path).unwrap();
        assert_eq!(shallow.law_count(), 3);
        assert_eq!(shallow.doc_count(), doc_count);
        for (law, want) in &decoded_map {
            assert_eq!(&shallow.lookup_spans(law).unwrap().unwrap(), want);
        }
        assert!(shallow.lookup_spans("law:99").unwrap().is_none());

        // 잘림·꼬리 바이트 추가·매직/버전 손상.
        let mut short = bytes.clone();
        short.truncate(bytes.len() - 1);
        std::fs::write(&path, &short).unwrap();
        assert!(NormIndexMap::open(&path).is_err(), "잘린 파일을 받아들였다");
        let mut extra = bytes.clone();
        extra.push(0);
        std::fs::write(&path, &extra).unwrap();
        assert!(NormIndexMap::open(&path).is_err(), "꼬리 바이트를 받아들였다");
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        std::fs::write(&path, &bad_magic).unwrap();
        assert!(NormIndexMap::open(&path).is_err());
        let mut bad_version = bytes.clone();
        bad_version[4..8].copy_from_slice(&99u32.to_le_bytes());
        std::fs::write(&path, &bad_version).unwrap();
        assert!(NormIndexMap::open(&path).is_err());

        // law_id 오름차순 위반: 두 법령 항목을 맞바꿔 놓는다.
        let mut swapped = bytes.clone();
        let (a, b2) = (HEADER_BYTES, HEADER_BYTES + LAW_ENTRY_BYTES);
        for k in 0..LAW_ENTRY_BYTES {
            swapped.swap(a + k, b2 + k);
        }
        std::fs::write(&path, &swapped).unwrap();
        let err = NormIndexMap::open(&path).unwrap_err();
        assert!(err.contains("오름차순") || err.contains("연속"), "{err}");

        // 스팬 길이 0.
        let mut zero_len = bytes.clone();
        let spans_off_for = |bytes: &[u8]| -> usize {
            let law_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            let doc_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
            let mut max_str_end = 0usize;
            for i in 0..law_count {
                let base = HEADER_BYTES + i * LAW_ENTRY_BYTES;
                let so = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap()) as usize;
                let sl = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap()) as usize;
                max_str_end = max_str_end.max(so + sl);
            }
            let _ = doc_count;
            HEADER_BYTES + law_count * LAW_ENTRY_BYTES + max_str_end
        };
        let sp = spans_off_for(&zero_len);
        zero_len[sp + 8..sp + 12].copy_from_slice(&0u32.to_le_bytes());
        std::fs::write(&path, &zero_len).unwrap();
        let err = NormIndexMap::open(&path).unwrap_err();
        assert!(err.contains("길이 0"), "{err}");

        // 규범 파일 길이를 넘는 스팬.
        let mut out_of_range = bytes.clone();
        let last = out_of_range.len() - SPAN_BYTES;
        out_of_range[last..last + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
        std::fs::write(&path, &out_of_range).unwrap();
        let err = NormIndexMap::open(&path).unwrap_err();
        assert!(err.contains("넘습니다"), "{err}");

        // law_id 가 같은 중복 항목.
        let mut dup = bytes.clone();
        let s0_off = u32::from_le_bytes(bytes[a..a + 4].try_into().unwrap()) as usize;
        let s0_len = u32::from_le_bytes(bytes[a + 4..a + 8].try_into().unwrap());
        // 엔트리 1 의 문자열을 엔트리 0 의 것과 같게 만들 수는 없으니(풀이 다름),
        // 두 번째 항목의 str_len 을 0 으로 만든다(빈 law_id).
        let _ = (s0_off, s0_len);
        dup[b2 + 4..b2 + 8].copy_from_slice(&0u32.to_le_bytes());
        std::fs::write(&path, &dup).unwrap();
        let err = NormIndexMap::open(&path).unwrap_err();
        assert!(err.contains("빈 law_id"), "{err}");

        // 얕은 열기: 헤더·경계가 어긋나면 거부한다. 엔트리·스팬의 전수 검증(오름차순·길이 등)과
        // 문자열 풀 길이에서 오는 꼬리 바이트 차이는 열 때 보지 않고 조회·전체 검증이 잡는다.
        std::fs::write(&path, &bad_magic).unwrap();
        assert!(NormIndexMap::open_shallow(&path).is_err(), "매직 손상을 받아들였다");
        std::fs::write(&path, &bad_version).unwrap();
        assert!(NormIndexMap::open_shallow(&path).is_err(), "모르는 버전을 받아들였다");
        let mut half = bytes.clone();
        half.truncate(bytes.len() / 2);
        std::fs::write(&path, &half).unwrap();
        assert!(NormIndexMap::open_shallow(&path).is_err(), "반토막 파일을 받아들였다");
        // 엔트리는 정상이고 스팬 하나의 길이만 0 으로 깨진 파일: 열 때는 통과하지만
        // 그 스팬을 읽는 조회가 오류를 낸다(조용히 빈 결과로 숨지 않는다).
        std::fs::write(&path, &zero_len).unwrap();
        let shallow_zero = NormIndexMap::open_shallow(&path).unwrap();
        match shallow_zero.lookup_spans("law:01") {
            Err(e) => assert!(e.contains("길이 0"), "{e}"),
            other => panic!("길이 0 스팬을 조회가 받아들였다: {other:?}"),
        }
        std::fs::write(&path, &bytes).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_inspection_reads_norms_binding_and_rejects_corrupt_headers() {
        let b = builder();
        let sha = "ef".repeat(32);
        let bytes = b.encode(25, &decode_sha256_hex(&sha).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("klaw_norms_idx_hdr_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("norms.v1.idx");
        std::fs::write(&path, &bytes).unwrap();

        let h = NormIndex::inspect_header(&path).unwrap();
        assert_eq!(h.law_count, 2);
        assert_eq!(h.doc_count, 4);
        assert_eq!(h.norms_len, 25);
        assert_eq!(h.norms_sha256_hex(), sha);

        // 매직 손상·모르는 버전·헤더보다 짧은 파일은 거부한다.
        let mut bad = bytes.clone();
        bad[0] = b'X';
        std::fs::write(&path, &bad).unwrap();
        assert!(NormIndex::inspect_header(&path).is_err());

        let mut bad = bytes.clone();
        bad[4..8].copy_from_slice(&7u32.to_le_bytes());
        std::fs::write(&path, &bad).unwrap();
        assert!(NormIndex::inspect_header(&path).is_err());

        std::fs::write(&path, &bytes[..HEADER_BYTES - 1]).unwrap();
        assert!(NormIndex::inspect_header(&path).is_err());

        // 법령 항목·스팬 최소 길이보다 짧으면 거부한다.
        std::fs::write(&path, &bytes[..HEADER_BYTES + 4]).unwrap();
        assert!(NormIndex::inspect_header(&path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
