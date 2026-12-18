//! `klaw-bench` CLI: `#388` Part 1 (M0) 4대 A/B 실측 스파이크 실행기.

use klaw_bench::dedup::profile_laws_jsonl;
use klaw_bench::graph_ab::run_graph_ab;
use klaw_bench::prov_zero_fn::run_zero_fn_suite;
use klaw_bench::run_synthetic_m0;
use klaw_bench::storage_ab::run_storage_ab;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: klaw-bench <all|dedup|storage|graph|prov> [options]\n\
         \n\
         options:\n\
           --laws <LAWS.jsonl>      실제 파싱된 laws.jsonl 로 2-모드 중복률 실측\n\
           --work-dir <DIR>         스토리지 A/B 임시 측정 경로\n\
           --scale <N>              합성 법령/노드 기준 규모 (기본: 500)\n\
           --json                   JSON 포맷 출력"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        return ExitCode::SUCCESS;
    }
    let cmd = args[0].as_str();
    let mut laws_path: Option<PathBuf> = None;
    let mut work_dir: Option<PathBuf> = None;
    let mut scale: usize = 500;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--laws" if i + 1 < args.len() => {
                laws_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--work-dir" if i + 1 < args.len() => {
                work_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--scale" if i + 1 < args.len() => {
                scale = args[i + 1].parse().unwrap_or(500);
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other => {
                eprintln!("알 수 없는 옵션: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    let tmp_default = std::env::temp_dir().join(format!("klaw_bench_cli_{}", std::process::id()));
    let wdir = work_dir.clone().unwrap_or_else(|| tmp_default.clone());

    let res: Result<(), String> = (|| {
        match cmd {
            "dedup" => {
                let rep = if let Some(lp) = &laws_path {
                    let f = File::open(lp).map_err(|e| format!("{}: {e}", lp.display()))?;
                    profile_laws_jsonl(BufReader::new(f))?
                } else {
                    let laws = klaw_bench::dedup::generate_synthetic_laws(scale);
                    klaw_bench::dedup::profile_laws_slice(&laws)
                };
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                } else {
                    println!(
                        "[dedup] laws={} units={} unique={} saving={:.2}% speedup={:.2}x",
                        rep.laws_scanned,
                        rep.total_units,
                        rep.unique_units,
                        rep.dedup_saving_ratio * 100.0,
                        rep.estimated_cold_sem_speedup
                    );
                }
            }
            "storage" => {
                let rep = run_storage_ab(&wdir, scale * 4, 500)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                } else {
                    println!(
                        "[storage] packfile={}B ({:.2}us p95) | rowid={}B ({:.2}us p95) | without_rowid={}B ({:.2}us p95)",
                        rep.packfile.disk_bytes,
                        rep.packfile.lookup_p95_us,
                        rep.sqlite_rowid.disk_bytes,
                        rep.sqlite_rowid.lookup_p95_us,
                        rep.sqlite_without_rowid.disk_bytes,
                        rep.sqlite_without_rowid.lookup_p95_us
                    );
                }
            }
            "graph" => {
                let rep = run_graph_ab(scale.max(64), 5, 200)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                } else {
                    println!(
                        "[graph] nodes={} edges={} ram={}B csr_1hop_p95={:.2}us csr_3hop_p95={:.2}us sqlite_3hop_p95={:.2}us scc={}",
                        rep.nodes,
                        rep.edges,
                        rep.csr_ram_bytes,
                        rep.csr_1hop_p95_us,
                        rep.csr_3hop_p95_us,
                        rep.sqlite_3hop_p95_us,
                        rep.scc_count
                    );
                }
            }
            "prov" => {
                let rep = run_zero_fn_suite(scale * 6)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                } else {
                    println!(
                        "[prov] cases={} false_negatives={} max_dispatch_ms={:.3}",
                        rep.cases.len(),
                        rep.total_false_negatives,
                        rep.max_dispatch_ms
                    );
                }
            }
            "all" => {
                let mut rep = run_synthetic_m0(&wdir, scale)?;
                if let Some(lp) = &laws_path {
                    let f = File::open(lp).map_err(|e| format!("{}: {e}", lp.display()))?;
                    rep.dedup = profile_laws_jsonl(BufReader::new(f))?;
                }
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                } else {
                    println!(
                        "G0 GATE: passed={} | dedup_saving={:.2}% | csr_1hop_p95={:.2}us | zero_fn={} | store={}",
                        rep.gate_g0.passed,
                        rep.dedup.dedup_saving_ratio * 100.0,
                        rep.graph.csr_1hop_p95_us,
                        rep.prov_zero_fn.total_false_negatives == 0,
                        rep.gate_g0.recommended_unit_store
                    );
                }
                if !rep.gate_g0.passed {
                    return Err("G0 게이트 기준 미달".into());
                }
            }
            other => {
                return Err(format!("알 수 없는 서브커맨드: {other}"));
            }
        }
        Ok(())
    })();

    if work_dir.is_none() {
        let _ = std::fs::remove_dir_all(&tmp_default);
    }

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("klaw-bench 실패: {e}");
            ExitCode::from(1)
        }
    }
}
