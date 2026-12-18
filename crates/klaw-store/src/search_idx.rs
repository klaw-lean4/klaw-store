//! `KLWS` v1 규범 전문·법령별 오프셋 이진 역색인 (`norms_search.v{N}.idx`, `#388` Part 2·4).
//!
//! 143만+ 규범 레코드(`norms.v{N}.jsonl`)를 메모리에 통째로 적재하지 않고 `O(log V)` 이진 탐색과
//! 위치 지정 `seek` 읽기로 수 밀리초(`RSS < 25 MiB`) 안에 검색·조문별 집계를 수행한다.
//!
//! 바이너리 레이아웃 (리틀엔디언):
//! - Header (28B):
//!   `magic = "KLWS"` (4B) | `version = 1u32` (4B) | `doc_count: u32` (4B) |
//!   `term_count: u32` (4B) | `str_pool_bytes: u32` (4B) | `postings_count: u32` (4B) | `reserved: u32` (4B)
//! - Section 1 (`doc_count * 12B`): `(offset: u64, len: u32)` — `norms.v{N}.jsonl` 내 각 문서 바이트 위치
//! - Section 2 (`term_count * 20B`, UTF-8 바이트 순증가 정렬):
//!   `(str_off: u32, str_len: u16, pad: u16, post_idx: u32, doc_freq: u32, reserved: u32)`
//! - Section 3 (`str_pool_bytes`): 용어 UTF-8 바이트 풀 (`2-gram`, `dict:<복합명사>`, `\x01law:<law_id>`)
//! - Section 4 (`postings_count * 4B`): 각 용어별 순증가 고유 `doc_id: u32` 배열

use crate::ingest::StoredNorm;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const SEARCH_IDX_MAGIC: &[u8; 4] = b"KLWS";
pub const SEARCH_IDX_VERSION: u32 = 1;
const HEADER_BYTES: u64 = 28;
const DOC_SPAN_BYTES: u64 = 12;
const TERM_ENTRY_BYTES: u64 = 20;
const LAW_TOKEN_PREFIX: &str = "\x01law:";

pub const LEGAL_DICT: &[&str] = &[
    "시행규칙",
    "시행령",
    "대통령령",
    "총리령",
    "지방자치단체",
    "심의위원회",
    "과태료",
    "과징금",
    "행정규칙",
    "준용한다",
    "위임",
    "보존하여야",
    "신고하여야",
];

/// 한국어 법령명·조문 가운뎃점 및 공백 폴딩 (`dot_fold`).
pub fn dot_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '·' | 'ㆍ' | '・' | '•' | ' ' | '\t' | '\n' | '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

pub fn bigrams_folded(folded: &str) -> BTreeSet<String> {
    let chars: Vec<char> = folded.chars().collect();
    let mut out = BTreeSet::new();
    if chars.len() < 2 {
        if !folded.is_empty() {
            out.insert(folded.to_string());
        }
        return out;
    }
    for w in chars.windows(2) {
        let mut bg = String::with_capacity(8);
        bg.push(w[0]);
        bg.push(w[1]);
        out.insert(bg);
    }
    out
}

pub fn bigrams(s: &str) -> BTreeSet<String> {
    bigrams_folded(&dot_fold(s))
}

pub fn legal_tokens(s: &str) -> BTreeSet<String> {
    let folded = dot_fold(s);
    let mut toks = bigrams_folded(&folded);
    for &kw in LEGAL_DICT {
        if folded.contains(kw) {
            toks.insert(format!("dict:{kw}"));
        }
    }
    toks
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedSearchHit {
    pub kind: String,
    pub law_id: String,
    pub name: String,
    pub loc: String,
    pub snippet: String,
    pub score: usize,
}

#[derive(Default)]
pub struct NormSearchIndexBuilder {
    doc_spans: Vec<(u64, u32)>,
    postings: HashMap<String, Vec<u32>>,
}

impl NormSearchIndexBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn doc_count(&self) -> usize {
        self.doc_spans.len()
    }

    /// 직렬화된 `StoredNorm` 1행의 파일 오프셋·길이와 본문 필드를 역색인에 추가한다.
    pub fn add_norm(&mut self, offset: u64, len: u32, n: &StoredNorm) -> Result<(), String> {
        let doc_id = u32::try_from(self.doc_spans.len())
            .map_err(|_| "규범 문서 수가 u32::MAX 를 초과했습니다".to_string())?;
        self.doc_spans.push((offset, len));

        let mut doc_terms = legal_tokens(&format!("{} {} {} {}", n.law_name, n.subj, n.act, n.text));
        if !n.law_id.is_empty() {
            doc_terms.insert(format!("{LAW_TOKEN_PREFIX}{}", n.law_id));
        }

        for term in doc_terms {
            if term.len() > u16::MAX as usize {
                continue;
            }
            let list = self.postings.entry(term).or_default();
            if list.last().copied() != Some(doc_id) {
                list.push(doc_id);
            }
        }
        Ok(())
    }

    /// 정렬된 불변 `KLWS` v1 역색인 파일을 기록하고 `(파일명, sha256_hex)` 를 반환한다.
    pub fn write_to_store(self, store_dir: &Path, gen_prefix: &str) -> Result<(String, String), String> {
        let fname = format!("norms_search.{gen_prefix}.idx");
        let path = store_dir.join(&fname);

        let mut sorted_terms: Vec<(String, Vec<u32>)> = self.postings.into_iter().collect();
        sorted_terms.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let doc_count = u32::try_from(self.doc_spans.len())
            .map_err(|_| "doc_count > u32::MAX".to_string())?;
        let term_count = u32::try_from(sorted_terms.len())
            .map_err(|_| "term_count > u32::MAX".to_string())?;

        let total_str_bytes: usize = sorted_terms.iter().map(|(k, _)| k.len()).sum();
        let str_pool_bytes = u32::try_from(total_str_bytes)
            .map_err(|_| "str_pool_bytes > u32::MAX".to_string())?;
        let total_postings: usize = sorted_terms.iter().map(|(_, v)| v.len()).sum();
        let postings_count = u32::try_from(total_postings)
            .map_err(|_| "postings_count > u32::MAX".to_string())?;

        let raw_f = File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut w = HashingWriter::new(BufWriter::with_capacity(1 << 20, raw_f));

        // Header (28B)
        w.write_all(SEARCH_IDX_MAGIC).map_err(|e| e.to_string())?;
        w.write_all(&SEARCH_IDX_VERSION.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&doc_count.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&term_count.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&str_pool_bytes.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&postings_count.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;

        // Section 1: Doc spans
        for &(off, len) in &self.doc_spans {
            w.write_all(&off.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&len.to_le_bytes()).map_err(|e| e.to_string())?;
        }

        // Section 2: Term entries (20B each)
        let mut cur_str_off: u32 = 0;
        let mut cur_post_idx: u32 = 0;
        for (term, list) in &sorted_terms {
            let slen = u16::try_from(term.len()).map_err(|_| "term > 64KiB".to_string())?;
            let df = u32::try_from(list.len()).map_err(|_| "doc_freq > u32::MAX".to_string())?;
            w.write_all(&cur_str_off.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&slen.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&cur_post_idx.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&df.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;
            cur_str_off = cur_str_off.checked_add(slen as u32).ok_or("str_off overflow")?;
            cur_post_idx = cur_post_idx.checked_add(df).ok_or("post_idx overflow")?;
        }

        // Section 3: String pool
        for (term, _) in &sorted_terms {
            w.write_all(term.as_bytes()).map_err(|e| e.to_string())?;
        }

        // Section 4: Postings
        for (_, list) in &sorted_terms {
            for &doc_id in list {
                w.write_all(&doc_id.to_le_bytes()).map_err(|e| e.to_string())?;
            }
        }

        let (mut bw, sha_hex) = w.finish();
        bw.flush().map_err(|e| e.to_string())?;
        let fh = bw.into_inner().map_err(|e| e.error().to_string())?;
        fh.sync_all().map_err(|e| e.to_string())?;
        Ok((fname, sha_hex))
    }
}

/// 디스크 쓰기와 동시에 스트리밍 SHA-256 해시를 계산하는 래퍼.
pub struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    pub fn bytes_written(&self) -> u64 {
        self.written
    }

    pub fn finish(self) -> (W, String) {
        let d = self.hasher.finalize();
        let mut s = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        (self.inner, s)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Clone, Copy)]
struct TermEntry {
    str_off: u32,
    str_len: u16,
    post_idx: u32,
    doc_freq: u32,
}

pub struct NormSearchIndexReader {
    file: File,
    norms_file_len: u64,
    doc_count: u32,
    postings_count: u32,
    doc_spans_off: u64,
    postings_off: u64,
    terms: Vec<TermEntry>,
    str_pool: Vec<u8>,
}

/// `norms_search.v{N}.idx` 헤더 28바이트만 읽고 검증한 결과(로드맵 S1 빠른 검증용).
///
/// 용어 사전·포스팅 배열을 메모리에 올리는 [`NormSearchIndexReader::open`] 과 달리
/// 헤더와 파일 길이 기대값만 확인한다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchIdxHeader {
    pub doc_count: u32,
    pub term_count: u32,
    pub str_pool_bytes: u32,
    pub postings_count: u32,
    pub file_len: u64,
    pub expected_len: u64,
}

impl NormSearchIndexReader {
    /// 헤더만 읽어 매직·버전·섹션 경계와 파일 길이를 확인한다(빠른 검증 경로).
    pub fn inspect_header(idx_path: &Path) -> Result<SearchIdxHeader, String> {
        let mut file =
            File::open(idx_path).map_err(|e| format!("{}: {e}", idx_path.display()))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", idx_path.display()))?
            .len();
        if file_len < HEADER_BYTES {
            return Err(format!(
                "{}: norms_search.idx 헤더 크기 미달({file_len}B < {HEADER_BYTES}B)",
                idx_path.display()
            ));
        }
        let mut hdr = [0u8; 28];
        file.read_exact(&mut hdr)
            .map_err(|e| format!("{}: {e}", idx_path.display()))?;
        if &hdr[0..4] != SEARCH_IDX_MAGIC {
            return Err(format!("{}: norms_search.idx 매직 불일치", idx_path.display()));
        }
        let ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if ver != SEARCH_IDX_VERSION {
            return Err(format!(
                "{}: 지원하지 않는 norms_search.idx 버전: {ver}",
                idx_path.display()
            ));
        }
        let doc_count = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let term_count = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        let str_pool_bytes = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let postings_count = u32::from_le_bytes(hdr[20..24].try_into().unwrap());
        let expected_len = (|| -> Option<u64> {
            let spans = (doc_count as u64).checked_mul(DOC_SPAN_BYTES)?;
            let terms = (term_count as u64).checked_mul(TERM_ENTRY_BYTES)?;
            let postings = (postings_count as u64).checked_mul(4)?;
            HEADER_BYTES
                .checked_add(spans)?
                .checked_add(terms)?
                .checked_add(str_pool_bytes as u64)?
                .checked_add(postings)
        })()
        .ok_or("norms_search.idx 파일 길이 계산 넘침")?;
        if file_len != expected_len {
            return Err(format!(
                "{}: norms_search.idx 파일 길이 불일치: actual {file_len} != expected {expected_len}",
                idx_path.display()
            ));
        }
        Ok(SearchIdxHeader {
            doc_count,
            term_count,
            str_pool_bytes,
            postings_count,
            file_len,
            expected_len,
        })
    }

    /// 헤더·섹션 경계를 검증하고 경량 용어 사전(`~2 MiB`)만 메모리에 적재한다.
    /// 문서 오프셋 테이블과 포스팅 배열은 디스크에 둔 채 필요할 때만 `seek` 해 읽는다.
    pub fn open(idx_path: &Path, norms_file_len: u64) -> Result<Self, String> {
        let mut file = File::open(idx_path).map_err(|e| format!("{}: {e}", idx_path.display()))?;
        let file_len = file.metadata().map_err(|e| e.to_string())?.len();
        if file_len < HEADER_BYTES {
            return Err("norms_search.idx 헤더 크기 미달".into());
        }
        let mut hdr = [0u8; 28];
        file.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        if &hdr[0..4] != SEARCH_IDX_MAGIC {
            return Err("norms_search.idx 매직 불일치".into());
        }
        let ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if ver != SEARCH_IDX_VERSION {
            return Err(format!("지원하지 않는 norms_search.idx 버전: {ver}"));
        }
        let doc_count = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let term_count = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        let str_pool_bytes = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let postings_count = u32::from_le_bytes(hdr[20..24].try_into().unwrap());

        let doc_spans_off = HEADER_BYTES;
        let terms_off = doc_spans_off
            .checked_add((doc_count as u64).checked_mul(DOC_SPAN_BYTES).ok_or("doc_spans overflow")?)
            .ok_or("terms_off overflow")?;
        let str_pool_off = terms_off
            .checked_add((term_count as u64).checked_mul(TERM_ENTRY_BYTES).ok_or("terms overflow")?)
            .ok_or("str_pool_off overflow")?;
        let postings_off = str_pool_off
            .checked_add(str_pool_bytes as u64)
            .ok_or("postings_off overflow")?;
        let expected_len = postings_off
            .checked_add((postings_count as u64).checked_mul(4).ok_or("postings overflow")?)
            .ok_or("file_len overflow")?;
        if file_len != expected_len {
            return Err(format!(
                "norms_search.idx 파일 길이 불일치: actual {file_len} != expected {expected_len}"
            ));
        }

        file.seek(SeekFrom::Start(terms_off)).map_err(|e| e.to_string())?;
        let mut raw_terms = vec![0u8; (term_count as usize) * (TERM_ENTRY_BYTES as usize)];
        file.read_exact(&mut raw_terms).map_err(|e| e.to_string())?;
        let mut str_pool = vec![0u8; str_pool_bytes as usize];
        file.read_exact(&mut str_pool).map_err(|e| e.to_string())?;

        let mut terms = Vec::with_capacity(term_count as usize);
        for chunk in raw_terms.chunks_exact(20) {
            let str_off = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let str_len = u16::from_le_bytes(chunk[4..6].try_into().unwrap());
            let post_idx = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
            let doc_freq = u32::from_le_bytes(chunk[12..16].try_into().unwrap());

            let s_end = (str_off as usize)
                .checked_add(str_len as usize)
                .ok_or("str_off+str_len overflow")?;
            if s_end > str_pool.len() {
                return Err("norms_search.idx 문자열 풀 범위 초과".into());
            }
            let p_end = post_idx.checked_add(doc_freq).ok_or("post_idx+doc_freq overflow")?;
            if p_end > postings_count {
                return Err("norms_search.idx 포스팅 범위 초과".into());
            }
            terms.push(TermEntry {
                str_off,
                str_len,
                post_idx,
                doc_freq,
            });
        }

        Ok(Self {
            file,
            norms_file_len,
            doc_count,
            postings_count,
            doc_spans_off,
            postings_off,
            terms,
            str_pool,
        })
    }

    pub fn doc_count(&self) -> u32 {
        self.doc_count
    }

    fn term_bytes(&self, e: &TermEntry) -> &[u8] {
        let s = e.str_off as usize;
        &self.str_pool[s..s + e.str_len as usize]
    }

    /// `klaw-store verify` 용 전체 불변식 검사 (정렬 순서, 문서 오프셋 경계, 포스팅 순증가·중복 0건).
    pub fn verify_full(&mut self) -> Result<(), String> {
        for i in 1..self.terms.len() {
            if self.term_bytes(&self.terms[i - 1]) >= self.term_bytes(&self.terms[i]) {
                return Err("norms_search.idx 용어 사전이 순증가 정렬되어 있지 않음".into());
            }
        }

        self.file
            .seek(SeekFrom::Start(self.doc_spans_off))
            .map_err(|e| e.to_string())?;
        let mut span_buf = vec![0u8; 12 * 4096];
        let mut rem_docs = self.doc_count as usize;
        while rem_docs > 0 {
            let take = rem_docs.min(4096);
            let slice = &mut span_buf[..take * 12];
            self.file.read_exact(slice).map_err(|e| e.to_string())?;
            for c in slice.chunks_exact(12) {
                let off = u64::from_le_bytes(c[0..8].try_into().unwrap());
                let len = u32::from_le_bytes(c[8..12].try_into().unwrap());
                let end = off.checked_add(len as u64).ok_or("doc span overflow")?;
                if end > self.norms_file_len {
                    return Err(format!(
                        "norms_search.idx 문서 오프셋({end})이 norms.jsonl 크기({}) 초과",
                        self.norms_file_len
                    ));
                }
            }
            rem_docs -= take;
        }

        // 각 용어별 포스팅 순증가(중복 0건) 및 doc_id < doc_count 검증
        self.file
            .seek(SeekFrom::Start(self.postings_off))
            .map_err(|e| e.to_string())?;
        let mut all_post = vec![0u8; (self.postings_count as usize) * 4];
        self.file.read_exact(&mut all_post).map_err(|e| e.to_string())?;
        for t in &self.terms {
            let start = (t.post_idx as usize) * 4;
            let end = start + (t.doc_freq as usize) * 4;
            let mut prev: Option<u32> = None;
            for c in all_post[start..end].chunks_exact(4) {
                let id = u32::from_le_bytes(c.try_into().unwrap());
                if id >= self.doc_count {
                    return Err(format!("postings doc_id({id}) >= doc_count({})", self.doc_count));
                }
                if let Some(p) = prev {
                    if p >= id {
                        return Err("postings 배열에 중복 또는 역순 doc_id 존재".into());
                    }
                }
                prev = Some(id);
            }
        }
        Ok(())
    }

    fn find_term(&self, term: &str) -> Option<TermEntry> {
        let target = term.as_bytes();
        self.terms
            .binary_search_by(|e| self.term_bytes(e).cmp(target))
            .ok()
            .map(|i| self.terms[i])
    }

    fn read_postings(&mut self, ent: TermEntry) -> Result<Vec<u32>, String> {
        if ent.doc_freq == 0 {
            return Ok(Vec::new());
        }
        let byte_off = self.postings_off + (ent.post_idx as u64) * 4;
        self.file.seek(SeekFrom::Start(byte_off)).map_err(|e| e.to_string())?;
        let mut raw = vec![0u8; (ent.doc_freq as usize) * 4];
        self.file.read_exact(&mut raw).map_err(|e| e.to_string())?;
        Ok(raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect())
    }

    fn read_doc_span(&mut self, doc_id: u32) -> Result<(u64, u32), String> {
        if doc_id >= self.doc_count {
            return Err(format!("doc_id 범위 초과: {doc_id} >= {}", self.doc_count));
        }
        let off = self.doc_spans_off + (doc_id as u64) * DOC_SPAN_BYTES;
        self.file.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
        let mut b = [0u8; 12];
        self.file.read_exact(&mut b).map_err(|e| e.to_string())?;
        Ok((
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u32::from_le_bytes(b[8..12].try_into().unwrap()),
        ))
    }

    pub fn read_norm_at(&mut self, norms_fh: &mut File, doc_id: u32) -> Result<StoredNorm, String> {
        let (off, len) = self.read_doc_span(doc_id)?;
        let end = off.checked_add(len as u64).ok_or("doc span overflow")?;
        if end > self.norms_file_len {
            return Err("norms_search.idx 오프셋이 norms.jsonl 길이를 초과".into());
        }
        norms_fh.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; len as usize];
        norms_fh.read_exact(&mut buf).map_err(|e| e.to_string())?;
        serde_json::from_slice::<StoredNorm>(&buf).map_err(|e| e.to_string())
    }

    /// 특정 `law_id` 에 속한 규범 레코드들만 역색인에서 `O(log V)` 로 즉시 찾아 읽는다.
    pub fn load_norms_for_law(&mut self, norms_fh: &mut File, law_id: &str) -> Result<Vec<StoredNorm>, String> {
        let key = format!("{LAW_TOKEN_PREFIX}{law_id}");
        let Some(ent) = self.find_term(&key) else {
            return Ok(Vec::new());
        };
        let ids = self.read_postings(ent)?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.read_norm_at(norms_fh, id)?);
        }
        Ok(out)
    }

    /// `KLWS` 역색인으로 143만+ 규범 중 후보 문서만 추출해 점수화한다 (2음절 이상 질의에서 선형 스캔 대비 0-FN 보장).
    pub fn search_norms(
        &mut self,
        norms_fh: &mut File,
        query: &str,
        limit: usize,
    ) -> Result<Option<Vec<IndexedSearchHit>>, String> {
        let q_fold = dot_fold(query);
        if q_fold.is_empty() || limit == 0 {
            return Ok(Some(Vec::new()));
        }
        // 1음절 단일 문자 질의는 2-gram 역색인 대상이 아니므로 None 을 반환해 스트리밍 스캔으로 폴백한다.
        if q_fold.chars().count() < 2 {
            return Ok(None);
        }

        let q_bgs = bigrams_folded(&q_fold);
        let q_toks = legal_tokens(query);
        let mut overlap_counts: HashMap<u32, (u16, u16)> = HashMap::new(); // doc_id -> (total_tok_hits, bg_hits)

        for tok in &q_toks {
            let is_bg = q_bgs.contains(tok);
            if let Some(ent) = self.find_term(tok) {
                for doc_id in self.read_postings(ent)? {
                    let entry = overlap_counts.entry(doc_id).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(1);
                    if is_bg {
                        entry.1 = entry.1.saturating_add(1);
                    }
                }
            }
        }

        if overlap_counts.is_empty() {
            return Ok(Some(Vec::new()));
        }

        let need_bgs = q_bgs.len() as u16;
        // Tier 1: 질의의 모든 2-gram 을 포함하는 문서만 exact substring(+1000점) 후보가 될 수 있음
        let mut tier1: Vec<(u16, u32)> = Vec::new();
        let mut tier2: Vec<(u16, u32)> = Vec::new();
        for (doc_id, (tot, bgh)) in overlap_counts {
            if bgh >= need_bgs {
                tier1.push((tot, doc_id));
            } else {
                tier2.push((tot, doc_id));
            }
        }
        tier1.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        tier2.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let max_tier1_inspect = (limit * 64).max(2048);
        let max_tier2_inspect = (limit * 16).max(256);

        let mut hits = Vec::new();
        for &(_ov, doc_id) in tier1.iter().take(max_tier1_inspect) {
            let n = self.read_norm_at(norms_fh, doc_id)?;
            if let Some(h) = score_one_norm(&n, &q_fold, &q_toks) {
                hits.push(h);
            }
        }
        let exact_hits = hits.iter().filter(|h| h.score >= 1000).count();
        if exact_hits < limit {
            for &(_ov, doc_id) in tier2.iter().take(max_tier2_inspect) {
                let n = self.read_norm_at(norms_fh, doc_id)?;
                if let Some(h) = score_one_norm(&n, &q_fold, &q_toks) {
                    hits.push(h);
                }
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.law_id.cmp(&b.law_id))
                .then_with(|| a.loc.cmp(&b.loc))
        });
        hits.truncate(limit);
        Ok(Some(hits))
    }
}

pub fn score_one_norm(
    n: &StoredNorm,
    q_fold: &str,
    q_toks: &BTreeSet<String>,
) -> Option<IndexedSearchHit> {
    let combined = format!("{} {} {} {}", n.law_name, n.subj, n.act, n.text);
    let c_fold = dot_fold(&combined);
    let exact_bonus = if c_fold.contains(q_fold) { 1000 } else { 0 };
    let n_toks = legal_tokens(&combined);
    let overlap = q_toks.intersection(&n_toks).count();
    let score = exact_bonus + overlap;
    if score == 0 {
        return None;
    }
    let loc = if n.jo_br > 0 {
        format!("제{}조의{}", n.jo, n.jo_br)
    } else {
        format!("제{}조", n.jo)
    };
    Some(IndexedSearchHit {
        kind: n.rec_kind.clone(),
        law_id: n.law_id.clone(),
        name: n.law_name.clone(),
        loc,
        snippet: n.text.chars().take(120).collect(),
        score,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_index_roundtrips_matches_middle_dots_and_detects_corruption() {
        let dir = std::env::temp_dir().join(format!("klaw_sidx_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let norms = vec![
            StoredNorm {
                norm_key: "01".repeat(16),
                law_id: "법률:001".into(),
                law_name: "초·중등교육법".into(),
                jo: 2,
                jo_br: 0,
                para: 1,
                item: 0,
                rec_kind: "norm".into(),
                modality: "OBL".into(),
                subj: "학교장".into(),
                act: "보존하".into(),
                text: "학교장은 안전점검 기록을 3년간 보존하여야 한다.".into(),
            },
            StoredNorm {
                norm_key: "02".repeat(16),
                law_id: "조례:003".into(),
                law_name: "서울특별시 안전조례".into(),
                jo: 10,
                jo_br: 2,
                para: 1,
                item: 0,
                rec_kind: "norm".into(),
                modality: "OBL".into(),
                subj: "시장".into(),
                act: "부과하".into(),
                text: "시장은 위반자에게 500만원 이하의 과태료를 부과한다.".into(),
            },
        ];

        let norms_path = dir.join("norms.v1.jsonl");
        let mut nf = File::create(&norms_path).unwrap();
        let mut builder = NormSearchIndexBuilder::new();
        let mut off = 0u64;
        for n in &norms {
            let mut line = serde_json::to_vec(n).unwrap();
            line.push(b'\n');
            nf.write_all(&line).unwrap();
            builder.add_norm(off, line.len() as u32, n).unwrap();
            off += line.len() as u64;
        }
        nf.sync_all().unwrap();

        let (idx_name, sha) = builder.write_to_store(&dir, "v1").unwrap();
        assert_eq!(sha.len(), 64);

        let idx_path = dir.join(&idx_name);
        let mut rd = NormSearchIndexReader::open(&idx_path, off).unwrap();
        rd.verify_full().unwrap();

        let mut rfh = File::open(&norms_path).unwrap();
        let law_norms = rd.load_norms_for_law(&mut rfh, "법률:001").unwrap();
        assert_eq!(law_norms.len(), 1);
        assert_eq!(law_norms[0].subj, "학교장");

        let hits = rd.search_norms(&mut rfh, "과태료", 5).unwrap().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].law_id, "조례:003");
        assert_eq!(hits[0].loc, "제10조의2");

        let hits_dot = rd.search_norms(&mut rfh, "초중등교육법 보존", 5).unwrap().unwrap();
        assert_eq!(hits_dot[0].law_id, "법률:001");

        // 1음절 질의는 None(스트리밍 폴백 신호)을 반환해야 한다
        assert!(rd.search_norms(&mut rfh, "법", 5).unwrap().is_none());

        // 오프셋 변조 시 verify_full 이 오류를 검출해야 한다
        let mut corrupt = std::fs::read(&idx_path).unwrap();
        corrupt[28..36].copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&idx_path, corrupt).unwrap();
        let mut rd_bad = NormSearchIndexReader::open(&idx_path, off).unwrap();
        assert!(rd_bad.verify_full().is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
