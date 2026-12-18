//! #528 Phase 5A 측정 기반선과 Phase 5B 그래프 뷰 RSS 측정 장치.
//!
//! 합성 데이터만 사용하며, 시간 측정은 `#[ignore]` 벤치 테스트에서만 한다.
//! 출력은 한 줄 JSON(`BENCH528 {...}`)으로 고정해 실행 간 비교를 쉽게 한다.

use crate::graph::{EdgeInput, EdgeKind, KlawGraph, KlawGraphView, LawNode};
use crate::ingest::StoredNorm;
use crate::key::UnitIrKey;
use crate::pack::{write_unit_packfile, UnitPackReader};
use crate::search_idx::{NormSearchIndexBuilder, NormSearchIndexReader};
use std::fs::File;
use std::hint::black_box;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("klaw_bench528_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// 정렬된 나노초 표본에서 nearest-rank 백분위수를 구한다.
fn percentile_ns(sorted: &[u128], pct: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (pct * sorted.len()).div_ceil(100).clamp(1, sorted.len());
    sorted[rank - 1]
}

fn summarize_us(samples: &mut [Duration]) -> (u128, u128, u128) {
    let mut ns: Vec<u128> = samples.iter().map(|d| d.as_nanos()).collect();
    ns.sort_unstable();
    (
        percentile_ns(&ns, 50) / 1_000,
        percentile_ns(&ns, 95) / 1_000,
        percentile_ns(&ns, 99) / 1_000,
    )
}

/// 프로세스 메모리 스냅샷. `/proc` 이 없는 플랫폼에서는 필드가 모두 `None` 이다.
///
/// - `rss_*`: `/proc/self/status` 기준 프로세스 RSS 전체와 익명·파일·공유 메모리 분리
/// - `pss_*`/`private_*`/`shared_*`: `/proc/self/smaps_rollup` 기준 공유 페이지를 공유자 수로
///   나눈 PSS 와 프로세스 전용(`Private_*`)·공유(`Shared_*`) 페이지 분리
#[derive(Debug, Default, Clone, Copy)]
struct MemSnapshot {
    rss_bytes: Option<u64>,
    rss_anon_bytes: Option<u64>,
    rss_file_bytes: Option<u64>,
    rss_shmem_bytes: Option<u64>,
    pss_bytes: Option<u64>,
    private_clean_bytes: Option<u64>,
    private_dirty_bytes: Option<u64>,
    shared_clean_bytes: Option<u64>,
    shared_dirty_bytes: Option<u64>,
}

fn kb_field(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let mut it = v.split_whitespace();
        let n: u64 = it.next()?.parse().ok()?;
        let unit = it.next().unwrap_or("kB");
        if unit.eq_ignore_ascii_case("kb") {
            return Some(n.saturating_mul(1024));
        }
        return None;
    }
    None
}

fn mem_snapshot() -> MemSnapshot {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
    MemSnapshot {
        rss_bytes: kb_field(&status, "VmRSS"),
        rss_anon_bytes: kb_field(&status, "RssAnon"),
        rss_file_bytes: kb_field(&status, "RssFile"),
        rss_shmem_bytes: kb_field(&status, "RssShmem"),
        pss_bytes: kb_field(&rollup, "Pss"),
        private_clean_bytes: kb_field(&rollup, "Private_Clean"),
        private_dirty_bytes: kb_field(&rollup, "Private_Dirty"),
        shared_clean_bytes: kb_field(&rollup, "Shared_Clean"),
        shared_dirty_bytes: kb_field(&rollup, "Shared_Dirty"),
    }
}

fn delta_i64(before: Option<u64>, after: Option<u64>) -> Option<i64> {
    let before = i64::try_from(before?).ok()?;
    let after = i64::try_from(after?).ok()?;
    Some(after - before)
}

/// 웜 페이지 캐시와 콜드 페이지 폴트 지연을 나눠 재기 위해 파일 페이지 캐시를 비운다.
/// 반환값은 `posix_fadvise` 결과(`0` 이면 요청 성공, 미지원 플랫폼은 `-1`).
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn evict_file_cache(path: &Path) -> i32 {
    use std::ffi::{c_int, c_long};
    use std::os::fd::AsRawFd;

    extern "C" {
        fn posix_fadvise(fd: c_int, offset: c_long, len: c_long, advice: c_int) -> c_int;
    }
    const POSIX_FADV_DONTNEED: c_int = 4;
    match File::open(path) {
        // SAFETY: 열린 파일 디스크립터에 대해 페이지 캐시 해제만 요청하고, 반환 코드만 읽는다.
        Ok(f) => unsafe { posix_fadvise(f.as_raw_fd(), 0, 0, POSIX_FADV_DONTNEED) },
        Err(_) => -1,
    }
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
fn evict_file_cache(_path: &Path) -> i32 {
    -1
}

/// 결정적 xorshift64*. 벤치 입력 순서가 실행마다 같아야 한다.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

fn payload(i: usize) -> Vec<u8> {
    // 실제 Unit IR처럼 반복 구조가 많고 일부만 고유한 합성 페이로드.
    format!(
        "{{\"i\":{i},\"mod\":\"OBL\",\"subj\":\"사용자{}\",\"act\":\"기록\",\"text\":\"{}\"}}",
        i % 97,
        "사용자는 안전점검 기록을 보존하여야 한다. ".repeat(12)
    )
    .into_bytes()
}

#[test]
fn percentile_uses_nearest_rank() {
    let sorted: Vec<u128> = (1..=100).collect();
    assert_eq!(percentile_ns(&sorted, 50), 50);
    assert_eq!(percentile_ns(&sorted, 95), 95);
    assert_eq!(percentile_ns(&sorted, 99), 99);
    assert_eq!(percentile_ns(&[], 95), 0);
    assert_eq!(percentile_ns(&[7], 99), 7);
}

#[test]
fn mem_snapshot_parses_proc_status_kb_fields() {
    let status = "Name:\tklaw\nVmRSS:\t   1024 kB\nRssAnon:\t    512 kB\nRssFile:\t    256 kB\nRssShmem:\t      0 kB\n";
    assert_eq!(kb_field(status, "VmRSS"), Some(1024 * 1024));
    assert_eq!(kb_field(status, "RssAnon"), Some(512 * 1024));
    assert_eq!(kb_field(status, "RssFile"), Some(256 * 1024));
    assert_eq!(kb_field(status, "RssShmem"), Some(0));
    assert_eq!(kb_field(status, "Missing"), None);
    let snap = mem_snapshot();
    if cfg!(target_os = "linux") {
        assert!(snap.rss_bytes.is_some());
    }
    let _ = delta_i64(Some(10), Some(7));
}

#[test]
fn parse_child_rss_output_finds_marker_at_end_of_test_line() {
    let line = "test bench::rss_child_measure_graph_view ... BENCH528_CHILD {\"backing\":\"heap\",\"laws\":1}\nok\n";
    let v = parse_child_rss_output(line).unwrap();
    assert_eq!(v["backing"], "heap");
    assert_eq!(v["laws"], 1);
    assert!(parse_child_rss_output("no marker").is_none());
}

#[test]
#[ignore = "#528 Phase 5A 벤치: cargo test --release bench_528 -- --ignored --nocapture"]
fn bench_528_packfile_write_open_get() {
    let n = env_usize("KLAW_BENCH_PACK_N", 20_000);
    let gets = env_usize("KLAW_BENCH_GETS", 5_000);
    let dir = temp_dir("pack");
    let keys: Vec<UnitIrKey> = (0..n)
        .map(|i| UnitIrKey::compute(UnitIrKey::MODE_TEXT, &format!("합성 문장 {i}"), "bench528"))
        .collect();
    let payloads: Vec<Vec<u8>> = (0..n).map(payload).collect();
    let raw_bytes: usize = payloads.iter().map(Vec::len).sum();

    let started = Instant::now();
    let stats = write_unit_packfile(
        &dir,
        "bench528",
        keys.iter()
            .zip(&payloads)
            .map(|(k, p)| (k.mode_bit, k.digest, p.as_slice())),
    )
    .unwrap();
    let write_ms = started.elapsed().as_millis();

    let pack_path = dir.join(&stats.pack_file);
    let idx_path = dir.join(&stats.idx_file);
    let started = Instant::now();
    let mut reader = UnitPackReader::open(&pack_path, &idx_path).unwrap();
    let open_us = started.elapsed().as_micros();
    assert_eq!(reader.len(), n);

    let mut rng = Rng(0x5280_2026_1216);
    let mut samples = Vec::with_capacity(gets);
    let mut checksum = 0usize;
    for _ in 0..gets {
        let i = rng.below(n);
        let started = Instant::now();
        let got = reader.get_by_key(&keys[i]).unwrap().unwrap();
        samples.push(started.elapsed());
        checksum = checksum.wrapping_add(got.len());
        black_box(got);
    }
    assert!(checksum > 0);
    let (p50, p95, p99) = summarize_us(&mut samples);
    println!(
        "BENCH528 {{\"kind\":\"packfile\",\"n\":{n},\"gets\":{gets},\"raw_bytes\":{raw_bytes},\"pack_bytes\":{},\"idx_bytes\":{},\"write_ms\":{write_ms},\"open_us\":{open_us},\"get_p50_us\":{p50},\"get_p95_us\":{p95},\"get_p99_us\":{p99}}}",
        reader.pack_bytes_len(),
        reader.idx_bytes_len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "#528 Phase 5A 벤치: cargo test --release bench_528 -- --ignored --nocapture"]
fn bench_528_graph_view_open_lookup() {
    let n_laws = env_usize("KLAW_BENCH_LAWS", 5_000);
    let edges_per_law = env_usize("KLAW_BENCH_EDGES_PER_LAW", 4);
    let lookups = env_usize("KLAW_BENCH_GETS", 5_000);
    let laws: Vec<LawNode> = (0..n_laws)
        .map(|i| LawNode {
            law_id: format!("법률:{i:06}"),
            name: format!("합성법률{i}"),
            kind: "법률".into(),
            mst: format!("{}", 100_000 + i),
            effective: "20260101".into(),
        })
        .collect();
    let mut edges = Vec::with_capacity(n_laws * edges_per_law);
    for i in 0..n_laws {
        for j in 0..edges_per_law {
            edges.push(EdgeInput {
                src_law: format!("법률:{i:06}"),
                dst_law: format!("법률:{:06}", (i + j + 1) % n_laws),
                kind: EdgeKind::Cite,
                src_art_jo: (j + 1) as u32,
                dst_art_jo: 1,
                is_external: false,
            });
        }
    }
    let graph = KlawGraph::build("2026-12-16", laws, vec![], edges);
    let bytes: Arc<[u8]> = Arc::from(graph.to_bytes());

    let started = Instant::now();
    let view = KlawGraphView::from_arc(bytes.clone()).unwrap();
    let open_us = started.elapsed().as_micros();
    assert_eq!(view.laws_len(), n_laws);
    assert_eq!(view.edge_count(), n_laws * edges_per_law);

    let mut rng = Rng(0x5281_2026_1216);
    let mut samples = Vec::with_capacity(lookups);
    let mut checksum = 0usize;
    for _ in 0..lookups {
        let i = rng.below(n_laws);
        let law_id = format!("법률:{i:06}");
        let started = Instant::now();
        let idx = view.find_law_idx(&law_id).unwrap();
        let cited = view.cites_iter(idx).count();
        samples.push(started.elapsed());
        checksum = checksum.wrapping_add(idx as usize + cited);
        black_box(idx);
    }
    assert!(checksum > 0);
    let (p50, p95, p99) = summarize_us(&mut samples);
    println!(
        "BENCH528 {{\"kind\":\"graph_view\",\"backing\":\"{}\",\"laws\":{n_laws},\"edges\":{},\"bytes\":{},\"open_us\":{open_us},\"lookup_p50_us\":{p50},\"lookup_p95_us\":{p95},\"lookup_p99_us\":{p99}}}",
        view.backing_kind(),
        view.edge_count(),
        bytes.len()
    );
}

#[test]
#[ignore = "#528 Phase 5B 벤치: cargo test --release bench_528 -- --ignored --nocapture"]
fn bench_528_graph_view_rss() {
    let n_laws = env_usize("KLAW_BENCH_RSS_LAWS", 20_000);
    let edges_per_law = env_usize("KLAW_BENCH_RSS_EDGES_PER_LAW", 4);
    let lookups = env_usize("KLAW_BENCH_GETS", 5_000);
    let cold_lookups = env_usize("KLAW_BENCH_COLD_LOOKUPS", 2_000);

    let laws: Vec<LawNode> = (0..n_laws)
        .map(|i| LawNode {
            law_id: format!("법률:{i:06}"),
            name: format!("합성법률{i}"),
            kind: "법률".into(),
            mst: format!("{}", 100_000 + i),
            effective: "20260101".into(),
        })
        .collect();
    let mut edges = Vec::with_capacity(n_laws * edges_per_law);
    for i in 0..n_laws {
        for j in 0..edges_per_law {
            edges.push(EdgeInput {
                src_law: format!("법률:{i:06}"),
                dst_law: format!("법률:{:06}", (i + j + 1) % n_laws),
                kind: EdgeKind::Cite,
                src_art_jo: (j + 1) as u32,
                dst_art_jo: 1,
                is_external: false,
            });
        }
    }
    let graph = KlawGraph::build("2026-12-16", laws, vec![], edges);
    let bytes = graph.to_bytes();
    let edge_count = graph.edge_count();
    let dir = temp_dir("graph_rss");
    let path = dir.join("klaw.graph");
    {
        let mut f = File::create(&path).unwrap();
        f.write_all(&bytes).unwrap();
        f.sync_all().unwrap();
    }
    let file_bytes = bytes.len() as u64;
    drop(bytes);
    drop(graph);

    // 기동 RSS 측정은 새 프로세스에서 해야 이전 그래프 구축·해제로 남은 힙 페이지에 섞이지 않는다.
    let cache_evict_rc = evict_file_cache(&path);
    let exe = std::env::current_exe().unwrap();
    let child = std::process::Command::new(&exe)
        .args([
            "--ignored",
            "--exact",
            "bench::rss_child_measure_graph_view",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("KLAW_RSS_GRAPH_FILE", &path)
        .env("KLAW_BENCH_GETS", lookups.to_string())
        .env("KLAW_BENCH_COLD_LOOKUPS", cold_lookups.to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    let stderr = String::from_utf8_lossy(&child.stderr);
    let mut out = parse_child_rss_output(&stdout).unwrap_or_else(|| {
        panic!(
            "자식 RSS 측정 출력이 없습니다: status={:?}\nstdout={stdout}\nstderr={stderr}",
            child.status
        )
    });
    assert!(child.status.success(), "자식 RSS 측정 실패: {}", child.status);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("kind".into(), serde_json::json!("graph_view_rss"));
        obj.insert("laws".into(), serde_json::json!(n_laws));
        obj.insert("edges".into(), serde_json::json!(edge_count));
        obj.insert("bytes".into(), serde_json::json!(file_bytes));
        obj.insert("lookups".into(), serde_json::json!(lookups));
        obj.insert("cold_lookups".into(), serde_json::json!(cold_lookups));
        obj.insert("cache_evict_rc".into(), serde_json::json!(cache_evict_rc));
        obj.insert("measurement".into(), serde_json::json!("fresh_process"));
    }
    println!("BENCH528 {out}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn parse_child_rss_output(stdout: &str) -> Option<serde_json::Value> {
    stdout.lines().find_map(|line| {
        let (_, tail) = line.split_once("BENCH528_CHILD ")?;
        serde_json::from_str(tail).ok()
    })
}

#[test]
#[ignore = "#528 Phase 5B 내부 측정용: bench_528_graph_view_rss 가 새 프로세스에서 호출"]
fn rss_child_measure_graph_view() {
    let path = PathBuf::from(
        std::env::var("KLAW_RSS_GRAPH_FILE").expect("KLAW_RSS_GRAPH_FILE 환경변수가 필요합니다"),
    );
    let lookups = env_usize("KLAW_BENCH_GETS", 5_000);
    let cold_lookups = env_usize("KLAW_BENCH_COLD_LOOKUPS", 2_000);

    let before = mem_snapshot();
    let started = Instant::now();
    let view = KlawGraphView::from_file(&path).unwrap();
    let cold_open_us = started.elapsed().as_micros();
    let backing = view.backing_kind();
    let n_laws = view.laws_len();
    let edge_count = view.edge_count();
    let after_open = mem_snapshot();

    let mut rng = Rng(0x5282_2026_1216);
    let mut cold_samples = Vec::with_capacity(cold_lookups);
    let mut checksum = 0usize;
    for _ in 0..cold_lookups {
        let i = rng.below(n_laws);
        let law_id = format!("법률:{i:06}");
        let started = Instant::now();
        let idx = view.find_law_idx(&law_id).unwrap();
        let cited = view.cites_iter(idx).count();
        cold_samples.push(started.elapsed());
        checksum = checksum.wrapping_add(idx as usize + cited);
        black_box(idx);
    }
    let (cold_p50, cold_p95, cold_p99) = summarize_us(&mut cold_samples);
    let after_cold_lookup = mem_snapshot();

    let mut samples = Vec::with_capacity(lookups);
    for _ in 0..lookups {
        let i = rng.below(n_laws);
        let law_id = format!("법률:{i:06}");
        let started = Instant::now();
        let idx = view.find_law_idx(&law_id).unwrap();
        let cited = view.cites_iter(idx).count();
        samples.push(started.elapsed());
        checksum = checksum.wrapping_add(idx as usize + cited);
        black_box(idx);
    }
    assert!(checksum > 0);
    let (p50, p95, p99) = summarize_us(&mut samples);
    let after_warm_lookup = mem_snapshot();
    drop(view);

    let started = Instant::now();
    let view2 = KlawGraphView::from_file(&path).unwrap();
    let warm_open_us = started.elapsed().as_micros();
    black_box(view2.laws_len());
    drop(view2);
    let after_warm_open = mem_snapshot();

    let out = serde_json::json!({
        "backing": backing,
        "laws": n_laws,
        "edges": edge_count,
        "cold_open_us": cold_open_us,
        "warm_open_us": warm_open_us,
        "cold_lookup_p50_us": cold_p50,
        "cold_lookup_p95_us": cold_p95,
        "cold_lookup_p99_us": cold_p99,
        "lookup_p50_us": p50,
        "lookup_p95_us": p95,
        "lookup_p99_us": p99,
        "rss_before_bytes": before.rss_bytes,
        "rss_after_open_bytes": after_open.rss_bytes,
        "rss_after_cold_lookup_bytes": after_cold_lookup.rss_bytes,
        "rss_after_lookup_bytes": after_warm_lookup.rss_bytes,
        "rss_after_warm_open_bytes": after_warm_open.rss_bytes,
        "rss_delta_bytes": delta_i64(before.rss_bytes, after_warm_lookup.rss_bytes),
        "rss_anon_before_bytes": before.rss_anon_bytes,
        "rss_anon_after_bytes": after_warm_lookup.rss_anon_bytes,
        "rss_anon_delta_bytes": delta_i64(before.rss_anon_bytes, after_warm_lookup.rss_anon_bytes),
        "rss_file_before_bytes": before.rss_file_bytes,
        "rss_file_after_bytes": after_warm_lookup.rss_file_bytes,
        "rss_file_delta_bytes": delta_i64(before.rss_file_bytes, after_warm_lookup.rss_file_bytes),
        "rss_shmem_before_bytes": before.rss_shmem_bytes,
        "rss_shmem_after_bytes": after_warm_lookup.rss_shmem_bytes,
        "rss_shmem_delta_bytes": delta_i64(before.rss_shmem_bytes, after_warm_lookup.rss_shmem_bytes),
        "pss_before_bytes": before.pss_bytes,
        "pss_after_bytes": after_warm_lookup.pss_bytes,
        "pss_delta_bytes": delta_i64(before.pss_bytes, after_warm_lookup.pss_bytes),
        "private_clean_delta_bytes": delta_i64(before.private_clean_bytes, after_warm_lookup.private_clean_bytes),
        "private_dirty_delta_bytes": delta_i64(before.private_dirty_bytes, after_warm_lookup.private_dirty_bytes),
        "shared_clean_delta_bytes": delta_i64(before.shared_clean_bytes, after_warm_lookup.shared_clean_bytes),
        "shared_dirty_delta_bytes": delta_i64(before.shared_dirty_bytes, after_warm_lookup.shared_dirty_bytes)
    });
    println!("BENCH528_CHILD {out}");
}

#[test]
#[ignore = "#528 Phase 5A 벤치: cargo test --release bench_528 -- --ignored --nocapture"]
fn bench_528_search_index_open_search() {
    let n = env_usize("KLAW_BENCH_SEARCH_N", 50_000);
    let queries = env_usize("KLAW_BENCH_QUERIES", 100);
    let dir = temp_dir("search");
    let norms_path = dir.join("norms.bench528.jsonl");
    let mut norms_file = File::create(&norms_path).unwrap();
    let mut builder = NormSearchIndexBuilder::new();
    let mut offset = 0u64;
    for i in 0..n {
        let norm = StoredNorm {
            norm_key: format!("{i:032x}"),
            law_id: format!("법률:{:06}", i % 5_000),
            law_name: format!("합성법률{}", i % 5_000),
            jo: (i % 200 + 1) as u32,
            jo_br: 0,
            para: 1,
            item: 0,
            rec_kind: "norm".into(),
            modality: "OBL".into(),
            subj: format!("사용자{}", i % 97),
            act: "보존하".into(),
            text: format!(
                "사용자는 안전점검 기록 {i}을 보존하여야 하며 위반 시 과태료를 부과한다."
            ),
        };
        let mut line = serde_json::to_vec(&norm).unwrap();
        line.push(b'\n');
        norms_file.write_all(&line).unwrap();
        builder.add_norm(offset, line.len() as u32, &norm).unwrap();
        offset += line.len() as u64;
    }
    norms_file.sync_all().unwrap();
    drop(norms_file);
    let (idx_name, _sha) = builder.write_to_store(&dir, "bench528").unwrap();
    let idx_path = dir.join(idx_name);
    let idx_bytes = std::fs::metadata(&idx_path).unwrap().len();

    let started = Instant::now();
    let mut reader = NormSearchIndexReader::open(&idx_path, offset).unwrap();
    let open_us = started.elapsed().as_micros();
    assert_eq!(reader.doc_count() as usize, n);

    let mut read_file = File::open(&norms_path).unwrap();
    let query_terms = ["과태료", "안전점검 기록", "보존하여야", "합성법률123"];
    let mut samples = Vec::with_capacity(queries);
    let mut checksum = 0usize;
    for i in 0..queries {
        let query = query_terms[i % query_terms.len()];
        let started = Instant::now();
        let hits = reader
            .search_norms(&mut read_file, query, 20)
            .unwrap()
            .unwrap();
        samples.push(started.elapsed());
        checksum = checksum.wrapping_add(hits.len());
        black_box(hits);
    }
    assert!(checksum > 0);
    let (p50, p95, p99) = summarize_us(&mut samples);
    println!(
        "BENCH528 {{\"kind\":\"search_index\",\"docs\":{n},\"queries\":{queries},\"norms_bytes\":{offset},\"idx_bytes\":{idx_bytes},\"open_us\":{open_us},\"search_p50_us\":{p50},\"search_p95_us\":{p95},\"search_p99_us\":{p99}}}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
