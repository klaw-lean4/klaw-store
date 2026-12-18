//! `#388` Part 1 (M0) 2번 스파이크: 랜덤 128-bit 키 Unit IR 스토리지 A/B 벤치마크.
//!
//! 비교 대상:
//! 1. `packfile_deflate`: Append-Only 압축 Packfile(`KLWP` v1) + 정렬된 고정폭 인메모리/파일 인덱스 `(key16, offset64, len32)`
//! 2. `sqlite_rowid`: SQLite `INTEGER PRIMARY KEY` (`ROWID`) + `UNIQUE(k)` 인덱스
//! 3. `sqlite_without_rowid`: SQLite `k BLOB PRIMARY KEY ... WITHOUT ROWID` 클러스터드 B-Tree

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineMetrics {
    pub engine: String,
    pub records: usize,
    pub ingest_ms: f64,
    pub disk_bytes: u64,
    pub bytes_per_record: f64,
    pub lookup_p50_us: f64,
    pub lookup_p95_us: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageAbReport {
    pub records: usize,
    pub queries: usize,
    pub packfile: EngineMetrics,
    pub sqlite_rowid: EngineMetrics,
    pub sqlite_without_rowid: EngineMetrics,
    pub verified_zero_diff: bool,
}

#[derive(Clone, Copy)]
struct IndexEntry {
    key: [u8; 16],
    offset: u64,
    comp_len: u32,
}

pub struct PackfileStore {
    data_file: File,
    index: Vec<IndexEntry>,
}

impl PackfileStore {
    pub fn build(dir: &Path, rows: &[([u8; 16], Vec<u8>)]) -> Result<(Self, u64), String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let data_path = dir.join("units.pack");
        let idx_path = dir.join("units.idx");

        let mut df = File::create(&data_path).map_err(|e| e.to_string())?;
        df.write_all(b"KLWP\x01\x00\x00\x00").map_err(|e| e.to_string())?;
        let mut offset = 8u64;
        let mut index = Vec::with_capacity(rows.len());

        for (k, payload) in rows {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(payload).map_err(|e| e.to_string())?;
            let comp = enc.finish().map_err(|e| e.to_string())?;
            df.write_all(&comp).map_err(|e| e.to_string())?;
            let clen = comp.len() as u32;
            index.push(IndexEntry {
                key: *k,
                offset,
                comp_len: clen,
            });
            offset += clen as u64;
        }
        df.sync_data().map_err(|e| e.to_string())?;

        index.sort_unstable_by_key(|e| e.key);
        index.dedup_by_key(|e| e.key);

        let mut idx_bytes = Vec::with_capacity(8 + index.len() * 28);
        idx_bytes.extend_from_slice(b"KLWI");
        idx_bytes.extend_from_slice(&(index.len() as u32).to_le_bytes());
        for e in &index {
            idx_bytes.extend_from_slice(&e.key);
            idx_bytes.extend_from_slice(&e.offset.to_le_bytes());
            idx_bytes.extend_from_slice(&e.comp_len.to_le_bytes());
        }
        fs::write(&idx_path, &idx_bytes).map_err(|e| e.to_string())?;

        let disk_bytes = fs::metadata(&data_path).map(|m| m.len()).unwrap_or(0)
            + fs::metadata(&idx_path).map(|m| m.len()).unwrap_or(0);
        let reader = File::open(&data_path).map_err(|e| e.to_string())?;
        Ok((
            Self {
                data_file: reader,
                index,
            },
            disk_bytes,
        ))
    }

    pub fn get(&mut self, key: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
        let Ok(pos) = self.index.binary_search_by(|e| e.key.cmp(key)) else {
            return Ok(None);
        };
        let entry = self.index[pos];
        self.data_file
            .seek(SeekFrom::Start(entry.offset))
            .map_err(|e| e.to_string())?;
        let mut comp = vec![0u8; entry.comp_len as usize];
        self.data_file.read_exact(&mut comp).map_err(|e| e.to_string())?;
        let mut dec = DeflateDecoder::new(&comp[..]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
        Ok(Some(out))
    }
}

fn percentile_us(samples_us: &mut [f64], p: f64) -> f64 {
    if samples_us.is_empty() {
        return 0.0;
    }
    samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((samples_us.len() - 1) as f64) * p).round() as usize;
    samples_us[idx.min(samples_us.len() - 1)]
}

fn sqlite_sidecar_path(db_path: &Path, suf: &str) -> std::path::PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suf);
    std::path::PathBuf::from(os)
}

fn sqlite_file_bytes(db_path: &Path) -> u64 {
    let mut total = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    for suf in ["-wal", "-shm"] {
        total += fs::metadata(sqlite_sidecar_path(db_path, suf))
            .map(|m| m.len())
            .unwrap_or(0);
    }
    total
}

fn bench_sqlite_variant(
    db_path: &Path,
    without_rowid: bool,
    rows: &[([u8; 16], Vec<u8>)],
    query_keys: &[[u8; 16]],
) -> Result<(EngineMetrics, Vec<Option<Vec<u8>>>), String> {
    let _ = fs::remove_file(db_path);
    for suf in ["-wal", "-shm"] {
        let _ = fs::remove_file(sqlite_sidecar_path(db_path, suf));
    }
    let t0 = Instant::now();
    let mut conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(|e| e.to_string())?;

    if without_rowid {
        conn.execute_batch(
            "CREATE TABLE unit_ir (
                k BLOB NOT NULL PRIMARY KEY,
                v BLOB NOT NULL
             ) WITHOUT ROWID;",
        )
        .map_err(|e| e.to_string())?;
    } else {
        conn.execute_batch(
            "CREATE TABLE unit_ir (
                id INTEGER PRIMARY KEY,
                k  BLOB NOT NULL UNIQUE,
                v  BLOB NOT NULL
             );",
        )
        .map_err(|e| e.to_string())?;
    }

    {
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        {
            let mut stmt = tx
                .prepare("INSERT OR REPLACE INTO unit_ir (k, v) VALUES (?1, ?2)")
                .map_err(|e| e.to_string())?;
            for (k, v) in rows {
                stmt.execute(params![&k[..], v.as_slice()]).map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
    }
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let ingest_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let disk_bytes = sqlite_file_bytes(db_path);

    let mut stmt = conn
        .prepare("SELECT v FROM unit_ir WHERE k = ?1")
        .map_err(|e| e.to_string())?;
    let mut lat_us = Vec::with_capacity(query_keys.len());
    let mut outs = Vec::with_capacity(query_keys.len());
    for qk in query_keys {
        let q0 = Instant::now();
        let mut r = stmt.query(params![&qk[..]]).map_err(|e| e.to_string())?;
        let val = match r.next().map_err(|e| e.to_string())? {
            Some(row) => Some(row.get::<_, Vec<u8>>(0).map_err(|e| e.to_string())?),
            None => None,
        };
        lat_us.push(q0.elapsed().as_secs_f64() * 1_000_000.0);
        outs.push(val);
    }

    let metrics = EngineMetrics {
        engine: if without_rowid {
            "sqlite_without_rowid".into()
        } else {
            "sqlite_rowid".into()
        },
        records: rows.len(),
        ingest_ms,
        disk_bytes,
        bytes_per_record: if rows.is_empty() {
            0.0
        } else {
            disk_bytes as f64 / rows.len() as f64
        },
        lookup_p50_us: percentile_us(&mut lat_us.clone(), 0.50),
        lookup_p95_us: percentile_us(&mut lat_us, 0.95),
    };
    Ok((metrics, outs))
}

/// 합성 또는 추출된 Unit IR 레코드 묶음으로 3종 스토리지 엔진 A/B 측정 및 바이트 일치 검증을 수행한다.
pub fn run_storage_ab(work_dir: &Path, n_records: usize, n_queries: usize) -> Result<StorageAbReport, String> {
    fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let mut rows = Vec::with_capacity(n_records);
    for i in 0..n_records {
        let d = Sha256::digest(format!("klaw-unit-key-{i}").as_bytes());
        let mut k = [0u8; 16];
        k.copy_from_slice(&d[..16]);
        let payload = format!(
            "{{\"ok\":true,\"mod\":\"OBL\",\"subj\":\"시장·군수\",\"act\":\"실시하\",\"conds\":[\"매년 {i}회\"],\"refs\":[\"제{}조\"]}}",
            (i % 90) + 1
        )
        .into_bytes();
        rows.push((k, payload));
    }

    let q_count = n_queries.min(n_records.max(1));
    let mut query_keys = Vec::with_capacity(q_count);
    for q in 0..q_count {
        let idx = (q * 7919) % rows.len();
        query_keys.push(rows[idx].0);
    }

    let pack_dir = work_dir.join("pack");
    let t_pack = Instant::now();
    let (mut pack_store, pack_disk) = PackfileStore::build(&pack_dir, &rows)?;
    let pack_ingest_ms = t_pack.elapsed().as_secs_f64() * 1000.0;

    let mut pack_lat = Vec::with_capacity(query_keys.len());
    let mut pack_outs = Vec::with_capacity(query_keys.len());
    for qk in &query_keys {
        let q0 = Instant::now();
        let v = pack_store.get(qk)?;
        pack_lat.push(q0.elapsed().as_secs_f64() * 1_000_000.0);
        pack_outs.push(v);
    }
    let pack_metrics = EngineMetrics {
        engine: "packfile_deflate".into(),
        records: rows.len(),
        ingest_ms: pack_ingest_ms,
        disk_bytes: pack_disk,
        bytes_per_record: if rows.is_empty() {
            0.0
        } else {
            pack_disk as f64 / rows.len() as f64
        },
        lookup_p50_us: percentile_us(&mut pack_lat.clone(), 0.50),
        lookup_p95_us: percentile_us(&mut pack_lat, 0.95),
    };

    let (rowid_metrics, rowid_outs) =
        bench_sqlite_variant(&work_dir.join("rowid.db"), false, &rows, &query_keys)?;
    let (worowid_metrics, worowid_outs) =
        bench_sqlite_variant(&work_dir.join("without_rowid.db"), true, &rows, &query_keys)?;

    let verified_zero_diff = pack_outs == rowid_outs && pack_outs == worowid_outs;
    if !verified_zero_diff {
        return Err("스토리지 엔진 간 조회 결과 불일치 발생".into());
    }

    Ok(StorageAbReport {
        records: rows.len(),
        queries: query_keys.len(),
        packfile: pack_metrics,
        sqlite_rowid: rowid_metrics,
        sqlite_without_rowid: worowid_metrics,
        verified_zero_diff,
    })
}
