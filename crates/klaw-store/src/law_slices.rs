//! 세대별 법령 슬라이스 색인(`law_slices.v{N}.idx`, `#18`).
//!
//! 직전 세대 `v{N}` 에서 `sem_sha256` 과 법령 식별자 바인딩(`raw_law -> resolved_law_id`)이
//! 동일한 미변경 법령 슬라이스를 재파싱 없이 `provenance.v{N}.bin` · `unit_surfaces.v{N}.jsonl` ·
//! `units.v{N}.pack` 에서 스트리밍 승계하고, 변경·신규 법령(`ΔL`)만 병렬 파싱·병합해
//! 콜드 전체 적재와 바이트 `0-Diff`(`INV-06`)로 일치하는 `v{N+1}` 세대를 만든다.

use crate::search_idx::HashingWriter;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

pub const LAW_SLICES_MAGIC: &[u8; 8] = b"KLWSLIC1";
/// v2: 엔트리마다 원본 sem 파일의 stat 신원(dev/ino/mtime_ns/ctime_ns)을 기록한다.
/// 매니페스트가 낡은 채 동일 바이트 길이로 본문이 바뀌어도 stat 신원 불일치로 탐지해
/// 승계를 차단하기 위함이다. v1 색인은 읽을 수 있으나 신원이 없어 승계에 쓰지 않는다.
pub const LAW_SLICES_VERSION: u32 = 2;
pub const LAW_SLICES_HEADER_LEN: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LawSliceKeyEntry {
    pub mode_bit: u8,
    pub digest: [u8; 16],
    /// 해당 세대에서 이 `(mode_bit, digest)` 의 `units.v{N}.pack` 페이로드를 최초로 공급한 슬라이스인지 여부.
    /// 선행 승자 법령이 삭제·수정되어 후행 미변경 법령이 새 승자가 되는 희소 경계에서도 콜드 적재와 바이트 `0-Diff` 를 보장한다.
    pub was_winner_in_gen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LawSliceEntry {
    /// `build_out` 기준 POSIX 상대 경로 (예: `"sem/000100.jsonl"`, `"p00/sem/000100.jsonl"`).
    pub rel_key: String,
    pub sem_sha256: [u8; 32],
    pub unit_start: u32,
    pub unit_count: u32,
    pub surf_offset: u64,
    pub surf_len: u64,
    /// 파일 내에 등장한 `(raw_law, resolved_law_id)` 순서쌍(오름차순 정렬·중복 제거).
    pub law_bindings: Vec<(String, String)>,
    /// 파일 내에 등장한 조문 튜플 `(binding_idx, jo, jo_br)` (`jo > 0`, 오름차순 정렬).
    pub art_tuples: Vec<(u16, u32, u16)>,
    /// 파일 내 최초 등장 순서를 유지한 고유 `(mode_bit, digest)` 및 세대 승자 플래그.
    pub unique_keys: Vec<LawSliceKeyEntry>,
    /// 원본 sem 파일 stat 신원(v2). 전부 0이면 미기록(v1)으로 승계 불가.
    pub stat_dev: u64,
    pub stat_ino: u64,
    pub stat_mtime_ns: i64,
    pub stat_ctime_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LawSliceIndex {
    pub entries: Vec<LawSliceEntry>,
    pub total_units: usize,
    by_rel_key: BTreeMap<String, usize>,
}

fn validate_slice_rel_key(rel: &str) -> Result<(), String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("허용되지 않는 law_slices 상대 키: {rel}"));
    }
    Ok(())
}

impl LawSliceIndex {
    pub fn total_units(&self) -> usize {
        self.total_units
    }

    pub fn get(&self, rel_key: &str) -> Option<&LawSliceEntry> {
        self.by_rel_key.get(rel_key).map(|&i| &self.entries[i])
    }

    /// 24바이트 고정 헤더(`KLWSLIC1` + 버전 + 슬라이스 수 + 총 유닛 수)만 빠르게 검사한다.
    pub fn inspect_header(path: &Path) -> Result<(usize, usize), String> {
        use std::io::Read;
        let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = f
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if file_len < LAW_SLICES_HEADER_LEN as u64 {
            return Err(format!(
                "law_slices.idx 헤더 크기 미달: {file_len}B < {LAW_SLICES_HEADER_LEN}B"
            ));
        }
        let mut hdr = [0u8; LAW_SLICES_HEADER_LEN];
        f.read_exact(&mut hdr)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if &hdr[0..8] != LAW_SLICES_MAGIC {
            return Err("law_slices.idx 매직 헤더 불일치".into());
        }
        let ver = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if ver != 1 && ver != LAW_SLICES_VERSION {
            return Err(format!("지원하지 않는 law_slices.idx 버전: {ver}"));
        }
        let slice_count = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
        let total_units_u64 = u64::from_le_bytes([
            hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
        ]);
        let total_units = usize::try_from(total_units_u64)
            .map_err(|_| String::from("law_slices.idx total_units 오버플로"))?;
        Ok((slice_count, total_units))
    }

    pub fn write_to_store(
        store_dir: &Path,
        gen_prefix: &str,
        entries: &[LawSliceEntry],
    ) -> Result<(String, String), String> {
        fs::create_dir_all(store_dir).map_err(|e| e.to_string())?;
        let fname = format!("law_slices.{gen_prefix}.idx");
        let fpath = store_dir.join(&fname);
        let raw_f = File::create(&fpath).map_err(|e| format!("{}: {e}", fpath.display()))?;
        let mut hw = HashingWriter::new(BufWriter::with_capacity(1 << 20, raw_f));

        let slice_count =
            u32::try_from(entries.len()).map_err(|_| "law_slices 개수 > u32::MAX".to_string())?;
        let mut expected_unit_start: u32 = 0;
        let mut expected_surf_offset: u64 = 0;
        let mut prev_rel: Option<&str> = None;
        for e in entries {
            validate_slice_rel_key(&e.rel_key)?;
            if let Some(p) = prev_rel {
                if p >= e.rel_key.as_str() {
                    return Err(format!(
                        "law_slices rel_key 정렬 위반: {p} >= {}",
                        e.rel_key
                    ));
                }
            }
            prev_rel = Some(e.rel_key.as_str());
            if e.unit_start != expected_unit_start {
                return Err(format!(
                    "law_slices unit_start 불연속 ({}): {} != {expected_unit_start}",
                    e.rel_key, e.unit_start
                ));
            }
            expected_unit_start = expected_unit_start
                .checked_add(e.unit_count)
                .ok_or_else(|| String::from("law_slices 총 유닛 수 u32 오버플로"))?;
            if e.surf_offset != expected_surf_offset {
                return Err(format!(
                    "law_slices surf_offset 불연속 ({}): {} != {expected_surf_offset}",
                    e.rel_key, e.surf_offset
                ));
            }
            expected_surf_offset = expected_surf_offset
                .checked_add(e.surf_len)
                .ok_or_else(|| String::from("law_slices surf_offset u64 오버플로"))?;
        }

        hw.write_all(LAW_SLICES_MAGIC).map_err(|e| e.to_string())?;
        hw.write_all(&LAW_SLICES_VERSION.to_le_bytes())
            .map_err(|e| e.to_string())?;
        hw.write_all(&slice_count.to_le_bytes())
            .map_err(|e| e.to_string())?;
        hw.write_all(&(expected_unit_start as u64).to_le_bytes())
            .map_err(|e| e.to_string())?;

        for e in entries {
            let rk_bytes = e.rel_key.as_bytes();
            let rk_len = u16::try_from(rk_bytes.len())
                .map_err(|_| format!("rel_key 길이 > u16::MAX: {}", e.rel_key))?;
            hw.write_all(&rk_len.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(rk_bytes).map_err(|e| e.to_string())?;
            hw.write_all(&e.sem_sha256).map_err(|e| e.to_string())?;
            hw.write_all(&e.unit_start.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(&e.unit_count.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(&e.surf_offset.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(&e.surf_len.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(&e.stat_dev.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(&e.stat_ino.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(&e.stat_mtime_ns.to_le_bytes())
                .map_err(|e| e.to_string())?;
            hw.write_all(&e.stat_ctime_ns.to_le_bytes())
                .map_err(|e| e.to_string())?;

            let b_cnt = u16::try_from(e.law_bindings.len())
                .map_err(|_| format!("law_bindings 개수 > u16::MAX: {}", e.rel_key))?;
            hw.write_all(&b_cnt.to_le_bytes())
                .map_err(|e| e.to_string())?;
            for (raw_l, res_l) in &e.law_bindings {
                let rb = raw_l.as_bytes();
                let sb = res_l.as_bytes();
                let rl = u16::try_from(rb.len())
                    .map_err(|_| "raw_law 길이 > u16::MAX".to_string())?;
                let sl = u16::try_from(sb.len())
                    .map_err(|_| "resolved_law 길이 > u16::MAX".to_string())?;
                hw.write_all(&rl.to_le_bytes()).map_err(|e| e.to_string())?;
                hw.write_all(rb).map_err(|e| e.to_string())?;
                hw.write_all(&sl.to_le_bytes()).map_err(|e| e.to_string())?;
                hw.write_all(sb).map_err(|e| e.to_string())?;
            }

            let a_cnt = u32::try_from(e.art_tuples.len())
                .map_err(|_| format!("art_tuples 개수 > u32::MAX: {}", e.rel_key))?;
            hw.write_all(&a_cnt.to_le_bytes())
                .map_err(|e| e.to_string())?;
            for &(bidx, jo, jo_br) in &e.art_tuples {
                if usize::from(bidx) >= e.law_bindings.len() || jo == 0 {
                    return Err(format!("유효하지 않은 art_tuple ({})", e.rel_key));
                }
                hw.write_all(&bidx.to_le_bytes())
                    .map_err(|e| e.to_string())?;
                hw.write_all(&jo.to_le_bytes()).map_err(|e| e.to_string())?;
                hw.write_all(&jo_br.to_le_bytes())
                    .map_err(|e| e.to_string())?;
            }

            let k_cnt = u32::try_from(e.unique_keys.len())
                .map_err(|_| format!("unique_keys 개수 > u32::MAX: {}", e.rel_key))?;
            hw.write_all(&k_cnt.to_le_bytes())
                .map_err(|e| e.to_string())?;
            for uk in &e.unique_keys {
                if uk.mode_bit > 1 {
                    return Err(format!("유효하지 않은 mode_bit: {}", uk.mode_bit));
                }
                let flags = (uk.mode_bit & 0x01) | (u8::from(uk.was_winner_in_gen) << 1);
                hw.write_all(&[flags]).map_err(|e| e.to_string())?;
                hw.write_all(&uk.digest).map_err(|e| e.to_string())?;
            }
        }

        let (mut bw, sha256) = hw.finish();
        bw.flush().map_err(|e| e.to_string())?;
        bw.into_inner()
            .map_err(|e| e.error().to_string())?
            .sync_all()
            .map_err(|e| e.to_string())?;
        Ok((fname, sha256))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_bytes(&data)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < LAW_SLICES_HEADER_LEN {
            return Err("law_slices.idx 헤더 절단".into());
        }
        if &data[0..8] != LAW_SLICES_MAGIC {
            return Err("law_slices.idx 매직 헤더 불일치".into());
        }
        let ver = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        if ver != 1 && ver != LAW_SLICES_VERSION {
            return Err(format!("지원하지 않는 law_slices.idx 버전: {ver}"));
        }
        let slice_count = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
        let total_units_hdr = u64::from_le_bytes([
            data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
        ]);

        let mut cur = LAW_SLICES_HEADER_LEN;
        // 각 엔트리 최소 크기(rel_key 2+1 + sha 32 + u32*2 + u64*2 + bindings 2 + arts 4 + keys 4 = 69B)로 OOM 방지
        if slice_count.saturating_mul(if ver >= 2 { 101 } else { 69 }) > data.len() - cur {
            return Err("law_slices.idx 엔트리 개수 대비 파일 크기 부족".into());
        }

        let read_u16 = |c: &mut usize| -> Result<u16, String> {
            if *c + 2 > data.len() {
                return Err("law_slices.idx u16 절단".into());
            }
            let v = u16::from_le_bytes([data[*c], data[*c + 1]]);
            *c += 2;
            Ok(v)
        };
        let read_u32 = |c: &mut usize| -> Result<u32, String> {
            if *c + 4 > data.len() {
                return Err("law_slices.idx u32 절단".into());
            }
            let v = u32::from_le_bytes([data[*c], data[*c + 1], data[*c + 2], data[*c + 3]]);
            *c += 4;
            Ok(v)
        };
        let read_u64 = |c: &mut usize| -> Result<u64, String> {
            if *c + 8 > data.len() {
                return Err("law_slices.idx u64 절단".into());
            }
            let v = u64::from_le_bytes(data[*c..*c + 8].try_into().unwrap());
            *c += 8;
            Ok(v)
        };
        let read_str = |c: &mut usize| -> Result<String, String> {
            let n = usize::from(read_u16(c)?);
            if *c + n > data.len() {
                return Err("law_slices.idx 문자열 절단".into());
            }
            let s = std::str::from_utf8(&data[*c..*c + n])
                .map_err(|_| String::from("law_slices.idx 비UTF-8 문자열"))?
                .to_string();
            *c += n;
            Ok(s)
        };

        let mut entries = Vec::with_capacity(slice_count);
        let mut by_rel_key = BTreeMap::new();
        let mut expected_unit_start: u32 = 0;
        let mut expected_surf_offset: u64 = 0;
        let mut prev_rel: Option<String> = None;

        for idx in 0..slice_count {
            let rel_key = read_str(&mut cur)?;
            validate_slice_rel_key(&rel_key)?;
            if let Some(p) = &prev_rel {
                if p.as_str() >= rel_key.as_str() {
                    return Err("law_slices.idx rel_key 순증가 정렬 위반".into());
                }
            }
            prev_rel = Some(rel_key.clone());

            if cur + 32 > data.len() {
                return Err("law_slices.idx sem_sha256 절단".into());
            }
            let mut sem_sha256 = [0u8; 32];
            sem_sha256.copy_from_slice(&data[cur..cur + 32]);
            cur += 32;

            let unit_start = read_u32(&mut cur)?;
            let unit_count = read_u32(&mut cur)?;
            let surf_offset = read_u64(&mut cur)?;
            let surf_len = read_u64(&mut cur)?;
            let (stat_dev, stat_ino, stat_mtime_ns, stat_ctime_ns) = if ver >= 2 {
                (
                    read_u64(&mut cur)?,
                    read_u64(&mut cur)?,
                    read_u64(&mut cur)? as i64,
                    read_u64(&mut cur)? as i64,
                )
            } else {
                (0, 0, 0, 0)
            };
            if unit_start != expected_unit_start {
                return Err("law_slices.idx unit_start 불연속".into());
            }
            expected_unit_start = expected_unit_start
                .checked_add(unit_count)
                .ok_or_else(|| String::from("law_slices.idx 유닛 범위 오버플로"))?;
            if surf_offset != expected_surf_offset {
                return Err("law_slices.idx surf_offset 불연속".into());
            }
            expected_surf_offset = expected_surf_offset
                .checked_add(surf_len)
                .ok_or_else(|| String::from("law_slices.idx surf_offset 오버플로"))?;
            if unit_count == 0 && surf_len != 0 {
                return Err("law_slices.idx 0유닛 슬라이스에 비영 surf_len".into());
            }

            let b_cnt = usize::from(read_u16(&mut cur)?);
            if b_cnt.saturating_mul(4) > data.len() - cur {
                return Err("law_slices.idx law_bindings 절단".into());
            }
            let mut law_bindings = Vec::with_capacity(b_cnt);
            for _ in 0..b_cnt {
                let raw_l = read_str(&mut cur)?;
                let res_l = read_str(&mut cur)?;
                law_bindings.push((raw_l, res_l));
            }

            let a_cnt = read_u32(&mut cur)? as usize;
            if a_cnt.saturating_mul(8) > data.len() - cur {
                return Err("law_slices.idx art_tuples 절단".into());
            }
            let mut art_tuples = Vec::with_capacity(a_cnt);
            for _ in 0..a_cnt {
                let bidx = read_u16(&mut cur)?;
                let jo = read_u32(&mut cur)?;
                let jo_br = read_u16(&mut cur)?;
                if usize::from(bidx) >= b_cnt || jo == 0 {
                    return Err("law_slices.idx art_tuple 범위 위반".into());
                }
                art_tuples.push((bidx, jo, jo_br));
            }

            let k_cnt = read_u32(&mut cur)? as usize;
            if k_cnt > unit_count as usize || k_cnt.saturating_mul(17) > data.len() - cur {
                return Err("law_slices.idx unique_keys 절단 또는 개수 위반".into());
            }
            let mut unique_keys = Vec::with_capacity(k_cnt);
            let mut seen = HashSet::with_capacity(k_cnt);
            for _ in 0..k_cnt {
                let flags = data[cur];
                if flags & !0x03 != 0 {
                    return Err("law_slices.idx 예약 플래그 비트 오염".into());
                }
                let mode_bit = flags & 0x01;
                let was_winner_in_gen = (flags & 0x02) != 0;
                let mut digest = [0u8; 16];
                digest.copy_from_slice(&data[cur + 1..cur + 17]);
                cur += 17;
                if !seen.insert((mode_bit, digest)) {
                    return Err("law_slices.idx 슬라이스 내 중복 유닛 키".into());
                }
                unique_keys.push(LawSliceKeyEntry {
                    mode_bit,
                    digest,
                    was_winner_in_gen,
                });
            }

            by_rel_key.insert(rel_key.clone(), idx);
            entries.push(LawSliceEntry {
                rel_key,
                sem_sha256,
                unit_start,
                unit_count,
                surf_offset,
                surf_len,
                law_bindings,
                art_tuples,
                unique_keys,
                stat_dev,
                stat_ino,
                stat_mtime_ns,
                stat_ctime_ns,
            });
        }

        if cur != data.len() {
            return Err("law_slices.idx 후행 잔여 바이트 존재".into());
        }
        if expected_unit_start as u64 != total_units_hdr {
            return Err("law_slices.idx 헤더 total_units 불일치".into());
        }
        Ok(Self {
            entries,
            total_units: expected_unit_start as usize,
            by_rel_key,
        })
    }
}

/// 이전 세대 `unit_surfaces.v{N}.jsonl` 의 슬라이스 바이트에서 줄 앞 `{"idx":<OLD>,` 만
/// `new_unit_start + k` 로 스트리밍 치환해 기록한다 (`serde_json` 재파싱·문자열 재이스케이프 없음).
pub fn write_shifted_surface_lines<W: Write>(
    out: &mut W,
    slice_bytes: &[u8],
    new_unit_start: u32,
    expected_count: u32,
) -> Result<(), String> {
    if expected_count == 0 {
        if !slice_bytes.is_empty() {
            return Err("0유닛 슬라이스에 unit_surfaces 바이트가 존재함".into());
        }
        return Ok(());
    }
    let mut rem = slice_bytes;
    let mut idx_str_buf = String::with_capacity(12);
    for k in 0..expected_count {
        let Some(nl_pos) = rem.iter().position(|&b| b == b'\n') else {
            return Err("unit_surfaces 슬라이스 개행 누락".into());
        };
        let line = &rem[..nl_pos];
        rem = &rem[nl_pos + 1..];
        const PFX: &[u8] = b"{\"idx\":";
        if !line.starts_with(PFX) {
            return Err("unit_surfaces 슬라이스 행 접두 불일치".into());
        }
        let after_pfx = &line[PFX.len()..];
        let Some(comma_rel) = after_pfx.iter().position(|&b| b == b',') else {
            return Err("unit_surfaces 슬라이스 idx 구분 쉼표 누락".into());
        };
        if comma_rel == 0
            || !after_pfx[..comma_rel].iter().all(|b| b.is_ascii_digit())
            || !after_pfx[comma_rel..].starts_with(b",\"law_id\":")
        {
            return Err("unit_surfaces 슬라이스 idx 필드 형식 불일치".into());
        }
        let new_idx = new_unit_start
            .checked_add(k)
            .ok_or_else(|| String::from("unit_surfaces idx u32 오버플로"))?;
        idx_str_buf.clear();
        use std::fmt::Write as _;
        let _ = write!(&mut idx_str_buf, "{new_idx}");
        out.write_all(PFX).map_err(|e| e.to_string())?;
        out.write_all(idx_str_buf.as_bytes())
            .map_err(|e| e.to_string())?;
        out.write_all(&after_pfx[comma_rel..])
            .map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    if !rem.is_empty() {
        return Err("unit_surfaces 슬라이스 행 수 초과 잔여 바이트 존재".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn law_slice_index_roundtrips_and_rejects_corruption() {
        let dir = std::env::temp_dir().join(format!("klaw_law_slices_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let entries = vec![
            LawSliceEntry {
                rel_key: "sem/000100.jsonl".into(),
                sem_sha256: [0x11; 32],
                unit_start: 0,
                unit_count: 2,
                surf_offset: 0,
                surf_len: 120,
                law_bindings: vec![("000100".into(), "law:000100".into())],
                art_tuples: vec![(0, 1, 0), (0, 2, 1)],
                unique_keys: vec![LawSliceKeyEntry {
                    mode_bit: 0,
                    digest: [0xaa; 16],
                    was_winner_in_gen: true,
                }],
                stat_dev: 7,
                stat_ino: 42,
                stat_mtime_ns: 123_456_789,
                stat_ctime_ns: 987_654_321,
            },
            LawSliceEntry {
                rel_key: "sem/000200.jsonl".into(),
                sem_sha256: [0x22; 32],
                unit_start: 2,
                unit_count: 0,
                surf_offset: 120,
                surf_len: 0,
                law_bindings: Vec::new(),
                art_tuples: Vec::new(),
                unique_keys: Vec::new(),
                stat_dev: 7,
                stat_ino: 43,
                stat_mtime_ns: 123_456_790,
                stat_ctime_ns: 987_654_322,
            },
        ];
        let (fname, _sha) = LawSliceIndex::write_to_store(&dir, "v1", &entries).unwrap();
        let path = dir.join(&fname);
        assert_eq!(LawSliceIndex::inspect_header(&path).unwrap(), (2, 2));
        let loaded = LawSliceIndex::load(&path).unwrap();
        assert_eq!(loaded.total_units(), 2);
        assert_eq!(loaded.entries, entries);
        assert_eq!(loaded.get("sem/000100.jsonl"), Some(&entries[0]));

        let mut bad = fs::read(&path).unwrap();
        bad[16] ^= 0xff; // corrupt total_units header
        assert!(LawSliceIndex::from_bytes(&bad).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
