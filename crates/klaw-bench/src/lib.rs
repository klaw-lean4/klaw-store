//! `#388` Part 1 (M0): 4대 A/B 실측 스파이크 및 게이트 G0 검증 라이브러리.

pub mod dedup;
pub mod graph_ab;
pub mod prov_zero_fn;
pub mod storage_ab;

use dedup::{generate_synthetic_laws, profile_laws_slice, DedupReport};
use graph_ab::{run_graph_ab, GraphAbReport};
use prov_zero_fn::{run_zero_fn_suite, ZeroFnSuiteReport};
use serde::{Deserialize, Serialize};
use std::path::Path;
use storage_ab::{run_storage_ab, StorageAbReport};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct G0GateVerdict {
    pub rss_budget_ok: bool,
    pub one_hop_p95_under_1ms: bool,
    pub dispatch_zero_fn: bool,
    pub storage_zero_diff: bool,
    pub graph_oracle_zero_diff: bool,
    pub recommended_unit_store: String,
    pub recommended_graph_engine: String,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct M0FullReport {
    pub dedup: DedupReport,
    pub storage: StorageAbReport,
    pub graph: GraphAbReport,
    pub prov_zero_fn: ZeroFnSuiteReport,
    pub gate_g0: G0GateVerdict,
}

pub fn evaluate_g0(
    storage: &StorageAbReport,
    graph: &GraphAbReport,
    prov: &ZeroFnSuiteReport,
) -> G0GateVerdict {
    let rss_budget_ok = graph.csr_ram_bytes <= 512 * 1024 * 1024;
    let one_hop_p95_under_1ms = graph.csr_1hop_p95_us < 1000.0;
    let dispatch_zero_fn = prov.total_false_negatives == 0;
    let storage_zero_diff = storage.verified_zero_diff;
    let graph_oracle_zero_diff = graph.oracle_closure_zero_diff;
    let recommended_unit_store = if storage.packfile.disk_bytes <= storage.sqlite_without_rowid.disk_bytes {
        "packfile_deflate".to_string()
    } else {
        "sqlite_rowid".to_string()
    };
    let passed = rss_budget_ok
        && one_hop_p95_under_1ms
        && dispatch_zero_fn
        && storage_zero_diff
        && graph_oracle_zero_diff;
    G0GateVerdict {
        rss_budget_ok,
        one_hop_p95_under_1ms,
        dispatch_zero_fn,
        storage_zero_diff,
        graph_oracle_zero_diff,
        recommended_unit_store,
        recommended_graph_engine: "csr_2res_mmap".to_string(),
        passed,
    }
}

pub fn run_synthetic_m0(work_dir: &Path, scale_laws: usize) -> Result<M0FullReport, String> {
    let laws = generate_synthetic_laws(scale_laws);
    let dedup = profile_laws_slice(&laws);
    let storage = run_storage_ab(&work_dir.join("storage_ab"), scale_laws * 3, 200)?;
    let graph = run_graph_ab(scale_laws.max(32), 4, 100)?;
    let prov_zero_fn = run_zero_fn_suite(scale_laws * 5)?;
    let gate_g0 = evaluate_g0(&storage, &graph, &prov_zero_fn);
    Ok(M0FullReport {
        dedup,
        storage,
        graph,
        prov_zero_fn,
        gate_g0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_separates_text_and_item_modes_and_measures_savings() {
        let laws = generate_synthetic_laws(50);
        let rep = profile_laws_slice(&laws);
        assert_eq!(rep.laws_scanned, 50);
        // 같은 표면 문장이 para(Text)와 item(Item) 양쪽에 등장해도 도메인 분리로 각각 고유 집계된다.
        assert!(rep.cross_mode_same_surface >= 1);
        assert!(rep.dedup_saving_ratio > 0.50);
        assert!(rep.estimated_cold_sem_speedup > 2.0);
    }

    #[test]
    fn m0_full_suite_passes_g0_gate_and_oracle_checks() {
        let dir = std::env::temp_dir().join(format!("klaw_bench_g0_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rep = run_synthetic_m0(&dir, 120).expect("M0 benchmark should succeed");
        assert!(rep.gate_g0.passed, "G0 verdict failed: {:?}", rep.gate_g0);
        assert_eq!(rep.prov_zero_fn.total_false_negatives, 0);
        assert!(rep.storage.packfile.disk_bytes < rep.storage.sqlite_without_rowid.disk_bytes);
        assert!(rep.graph.scc_count >= 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
