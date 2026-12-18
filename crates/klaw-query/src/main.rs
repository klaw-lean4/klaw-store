//! `kq` CLI: Klaw Plane 1 그래프·규범·충돌·세대차이·0-FN 영향분석·재검증·검색 도구 (`#388` Part 4).

use klaw_query::{
    analyze_impact_with_surfaces, build_reverify_plan, diff_generations,
    filter_conflicts_streaming, filter_norms_indexed_or_streaming, load_abbreviations_if_present,
    load_jsonl_vec, query_articles_indexed_or_streaming, resolve_law_id_or_abrv,
    search_laws_with_abrv, search_norms_indexed_or_streaming, traverse_khop, ImpactMode,
};
use klaw_store::ingest::StoredUnitSurface;
use klaw_store::key::Provenance12;
use klaw_store::manifest::{open_store_fast, verify_store};
use klaw_store::pack::{decode_provenance_auto, UnitPackReader};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: kq <subcommand> [args...] --store <DIR> [--verify] [--json]\n\
         \n\
         subcommands:\n\
           stats\n\
           verify\n\
           law <law_id>\n\
           article <law_id> [--jo N] [--jo-br N]\n\
           cites <law_id> [--hops N]\n\
           cited-by <law_id> [--hops N]\n\
           scc\n\
           dominators <root_law_id>\n\
           norms [--law ID] [--jo N] [--kind norm|qty|def|dl|typing] [--mod OBL|PROH|...] [--limit N]\n\
           conflicts [--law ID_OR_NAME] [--grade A|B|C|M] [--kind KIND] [--limit N]\n\
           diff --from <vA> --to <vB>\n\
           impact --mode kterm|knorm|tag|pred|cfg [--term STR] [--req-mask N] [--target-id N]\n\
           reverify --mode kterm|knorm|tag|pred|cfg [--term STR] [--req-mask N] [--target-id N] [--execute] [--gpu off|cuda|rocm|wgpu|auto]\n\
           search <query> [--scope laws|norms|all] [--limit N]\n\
           serve [--bind HOST:PORT] [--plane2-snapshot FILE] [--pg-psql CMD] [--openapi FILE]"
    );
}

fn find_klaw_serve_bin_with_override(override_bin: Option<&str>) -> Option<std::path::PathBuf> {
    if let Some(ov) = override_bin.map(str::trim).filter(|s| !s.is_empty()) {
        let p = std::path::PathBuf::from(ov);
        if p.is_file() {
            return Some(p);
        }
    }
    let exe_name = format!("klaw-serve{}", std::env::consts::EXE_SUFFIX);
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let sib = dir.join(&exe_name);
            if sib.is_file() {
                return Some(sib);
            }
        }
        for anc in cur.ancestors().take(6) {
            for profile in ["release", "debug"] {
                let cand = anc
                    .join("db")
                    .join("klaw-serve")
                    .join("target")
                    .join(profile)
                    .join(&exe_name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let cand = dir.join(&exe_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn parse_ver_num(s: &str) -> Option<u64> {
    s.trim().trim_start_matches('v').parse::<u64>().ok()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        return ExitCode::SUCCESS;
    }
    let cmd = args[0].as_str();
    if cmd == "serve" {
        let env_ov = std::env::var("KLAW_SERVE_BIN").ok();
        let Some(bin) = find_klaw_serve_bin_with_override(env_ov.as_deref()) else {
            eprintln!(
                "klaw-serve 바이너리를 찾을 수 없습니다 (cargo build --manifest-path db/klaw-serve/Cargo.toml --release 실행 또는 KLAW_SERVE_BIN 환경변수 지정)"
            );
            return ExitCode::from(1);
        };
        match std::process::Command::new(&bin).args(&args[1..]).status() {
            Ok(st) => {
                let code = st.code().unwrap_or(1).clamp(0, 255) as u8;
                return ExitCode::from(code);
            }
            Err(e) => {
                eprintln!("klaw-serve 실행 실패 ({}): {e}", bin.display());
                return ExitCode::from(1);
            }
        }
    }
    let mut store_dir: Option<String> = None;
    let mut as_json = false;
    let mut full_verify = false;
    let mut mode = String::from("cfg");
    let mut term_filter: Option<String> = None;
    let mut req_mask: u32 = 0;
    let mut target_id: Option<u32> = None;
    let mut limit: usize = 20;
    let mut hops: usize = 1;
    let mut jo_filter: Option<u32> = None;
    let mut jo_br_filter: Option<u16> = None;
    let mut law_filter: Option<String> = None;
    let mut kind_filter: Option<String> = None;
    let mut mod_filter: Option<String> = None;
    let mut grade_filter: Option<String> = None;
    let mut scope = String::from("all");
    let mut from_ver: Option<u64> = None;
    let mut to_ver: Option<u64> = None;
    let mut execute_reverify = false;
    let mut gpu_opt: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--store" if i + 1 < args.len() => {
                store_dir = Some(args[i + 1].clone());
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--verify" => {
                full_verify = true;
                i += 1;
            }
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--term" if i + 1 < args.len() => {
                term_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--req-mask" if i + 1 < args.len() => {
                req_mask = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--target-id" if i + 1 < args.len() => {
                target_id = args[i + 1].parse().ok();
                i += 2;
            }
            "--limit" if i + 1 < args.len() => {
                limit = args[i + 1].parse().unwrap_or(20);
                i += 2;
            }
            "--hops" if i + 1 < args.len() => {
                hops = args[i + 1].parse::<usize>().unwrap_or(1).clamp(1, 12);
                i += 2;
            }
            "--jo" if i + 1 < args.len() => {
                jo_filter = args[i + 1].parse().ok();
                i += 2;
            }
            "--jo-br" if i + 1 < args.len() => {
                jo_br_filter = args[i + 1].parse().ok();
                i += 2;
            }
            "--law" if i + 1 < args.len() => {
                law_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--kind" if i + 1 < args.len() => {
                kind_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--mod" if i + 1 < args.len() => {
                mod_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--grade" if i + 1 < args.len() => {
                grade_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--scope" if i + 1 < args.len() => {
                scope = args[i + 1].clone();
                i += 2;
            }
            "--from" if i + 1 < args.len() => {
                from_ver = parse_ver_num(&args[i + 1]);
                i += 2;
            }
            "--to" if i + 1 < args.len() => {
                to_ver = parse_ver_num(&args[i + 1]);
                i += 2;
            }
            "--execute" => {
                execute_reverify = true;
                i += 1;
            }
            "--gpu" if i + 1 < args.len() => {
                gpu_opt = Some(args[i + 1].clone());
                i += 2;
            }
            s if !s.starts_with('-') => {
                pos.push(s.to_string());
                i += 1;
            }
            other => {
                eprintln!("알 수 없는 인자: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let Some(sdir) = store_dir else {
        eprintln!("--store <DIR> 가 필요합니다");
        return ExitCode::from(2);
    };
    let sdir_p = Path::new(&sdir);

    if cmd == "diff" {
        let (Some(fv), Some(tv)) = (from_ver, to_ver) else {
            eprintln!("kq diff 에는 --from <vA> --to <vB> 가 필요합니다");
            return ExitCode::from(2);
        };
        match diff_generations(sdir_p, fv, tv) {
            Ok(d) => {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&d).unwrap());
                } else {
                    println!(
                        "diff v{} -> v{}: +{} -{} ~{} laws | edges {:+} | units {:+} | norms {:+} | conflicts {:+}",
                        d.from_version,
                        d.to_version,
                        d.added_laws.len(),
                        d.removed_laws.len(),
                        d.modified_laws.len(),
                        d.edges_delta,
                        d.unique_units_delta,
                        d.norms_delta,
                        d.conflicts_delta
                    );
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("세대 diff 실패: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let (manifest, graph) = if full_verify || cmd == "verify" {
        match verify_store(sdir_p) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("store 검증 실패: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        match open_store_fast(sdir_p) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("store 열기 실패: {e}");
                return ExitCode::from(1);
            }
        }
    };

    if cmd == "verify" {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"verified": true, "manifest": manifest}))
                    .unwrap()
            );
        } else {
            println!(
                "verify OK: v{} ({}) laws={} arts={} edges={} units_uniq={} norms={} conflicts={}",
                manifest.version,
                manifest.snap_date,
                manifest.laws_count,
                manifest.arts_count,
                manifest.edges_count,
                manifest.unique_units_count,
                manifest.norms_count,
                manifest.conflicts_count
            );
        }
        return ExitCode::SUCCESS;
    }

    let load_surfaces = || -> Result<Vec<StoredUnitSurface>, String> {
        match &manifest.unit_surfaces_file {
            Some(uf) => load_jsonl_vec(&sdir_p.join(uf)),
            None => Ok(Vec::new()),
        }
    };
    let load_prov = || -> Result<Vec<Provenance12>, String> {
        match &manifest.provenance_file {
            Some(pf) => {
                let bytes = fs::read(sdir_p.join(pf)).map_err(|e| e.to_string())?;
                decode_provenance_auto(&bytes)
            }
            None => Ok(Vec::new()),
        }
    };

    match cmd {
        "stats" => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
            } else {
                println!(
                    "v{} ({}) laws={} arts={} edges={} ext_sentinels={} units_uniq={}/{} norms={} conflicts={}",
                    manifest.version,
                    manifest.snap_date,
                    manifest.laws_count,
                    manifest.arts_count,
                    manifest.edges_count,
                    manifest.ext_sentinels_count,
                    manifest.unique_units_count,
                    manifest.total_units_count,
                    manifest.norms_count,
                    manifest.conflicts_count
                );
            }
        }
        "law" => {
            let Some(lid) = pos.first() else {
                eprintln!("law_id 필요");
                return ExitCode::from(2);
            };
            let abrvs = load_abbreviations_if_present(sdir_p, &manifest);
            let Some(idx) = resolve_law_id_or_abrv(&graph, &abrvs, lid) else {
                eprintln!("법령 없음: {lid}");
                return ExitCode::from(1);
            };
            let l = &graph.laws[idx as usize];
            if as_json {
                println!("{}", serde_json::to_string_pretty(l).unwrap());
            } else {
                println!("{} | {} ({}) eff={}", l.law_id, l.name, l.kind, l.effective);
            }
        }
        "article" => {
            let Some(lid) = pos.first().or(law_filter.as_ref()) else {
                eprintln!("law_id 필요");
                return ExitCode::from(2);
            };
            match query_articles_indexed_or_streaming(
                sdir_p,
                &manifest,
                &graph,
                lid,
                jo_filter,
                jo_br_filter,
            ) {
                Ok(rows) => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                    } else {
                        for r in rows {
                            println!("{} {} (ord={}, norms={})", r.law_id, r.label, r.ord, r.norm_count);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            }
        }
        "cites" => {
            let Some(lid) = pos.first() else {
                eprintln!("law_id 필요");
                return ExitCode::from(2);
            };
            let Some(idx) = graph.find_law_idx(lid) else {
                eprintln!("법령 없음: {lid}");
                return ExitCode::from(1);
            };
            if hops == 1 {
                let rows: Vec<_> = graph
                    .cites(idx)
                    .into_iter()
                    .map(|(dst, m)| {
                        json!({
                            "dst": graph.node_label(dst),
                            "kind": m.kind,
                            "src_jo": m.src_art_jo,
                            "dst_jo": m.dst_art_jo
                        })
                    })
                    .collect();
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                } else {
                    for r in rows {
                        println!("{r}");
                    }
                }
            } else {
                let rows = traverse_khop(&graph, idx, hops, true);
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                } else {
                    for r in rows {
                        println!("hop={} dst={}", r.hop, r.node);
                    }
                }
            }
        }
        "cited-by" => {
            let Some(lid) = pos.first() else {
                eprintln!("law_id 필요");
                return ExitCode::from(2);
            };
            let Some(idx) = graph.find_law_idx(lid) else {
                eprintln!("법령 없음: {lid}");
                return ExitCode::from(1);
            };
            if hops == 1 {
                let rows: Vec<_> = graph
                    .cited_by(idx)
                    .into_iter()
                    .map(|(src, m)| {
                        json!({
                            "src": graph.node_label(src),
                            "kind": m.kind,
                            "src_jo": m.src_art_jo,
                            "dst_jo": m.dst_art_jo
                        })
                    })
                    .collect();
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                } else {
                    for r in rows {
                        println!("{r}");
                    }
                }
            } else {
                let rows = traverse_khop(&graph, idx, hops, false);
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                } else {
                    for r in rows {
                        println!("hop={} src={}", r.hop, r.node);
                    }
                }
            }
        }
        "scc" => {
            let sccs: Vec<Vec<String>> = graph
                .tarjan_scc()
                .into_iter()
                .map(|c| c.into_iter().map(|i| graph.node_label(i)).collect())
                .collect();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&sccs).unwrap());
            } else {
                for c in sccs {
                    println!("{}", c.join(" <-> "));
                }
            }
        }
        "dominators" => {
            let Some(lid) = pos.first() else {
                eprintln!("root_law_id 필요");
                return ExitCode::from(2);
            };
            let Some(idx) = graph.find_law_idx(lid) else {
                eprintln!("법령 없음: {lid}");
                return ExitCode::from(1);
            };
            let doms: Vec<_> = graph
                .dominators(idx)
                .into_iter()
                .map(|(u, d)| json!({"node": graph.node_label(u), "idom": graph.node_label(d)}))
                .collect();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&doms).unwrap());
            } else {
                for r in doms {
                    println!("{r}");
                }
            }
        }
        "norms" => {
            let rows = match filter_norms_indexed_or_streaming(
                sdir_p,
                &manifest,
                law_filter.as_deref(),
                jo_filter,
                kind_filter.as_deref(),
                mod_filter.as_deref(),
                limit,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("norms 조회 실패: {e}");
                    return ExitCode::from(1);
                }
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rows).unwrap());
            } else {
                for n in rows {
                    println!(
                        "[{}·{}] {} 제{}조 | subj={} act={} | {}",
                        n.rec_kind, n.modality, n.law_id, n.jo, n.subj, n.act, n.text
                    );
                }
            }
        }
        "conflicts" => {
            let rows = match &manifest.conflicts_file {
                Some(cf) => match filter_conflicts_streaming(
                    &sdir_p.join(cf),
                    law_filter.as_deref(),
                    grade_filter.as_deref(),
                    kind_filter.as_deref(),
                    limit,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("conflicts 조회 실패: {e}");
                        return ExitCode::from(1);
                    }
                },
                None => Vec::new(),
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rows).unwrap());
            } else {
                for c in rows {
                    println!(
                        "[{}·{}] {} {} <-> {} {} | {} ({})",
                        c.grade,
                        c.conflict_kind,
                        c.law_a,
                        c.art_a,
                        c.law_b,
                        c.art_b,
                        c.summary,
                        c.lean_theorem
                    );
                }
            }
        }
        "impact" | "reverify" => {
            let m = match ImpactMode::parse(&mode) {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let prov = match load_prov() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("provenance 로드 실패: {e}");
                    return ExitCode::from(1);
                }
            };
            let need_surfaces = cmd == "reverify" || term_filter.is_some();
            let surfaces = if need_surfaces {
                match load_surfaces() {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("unit_surfaces 로드 실패: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                Vec::new()
            };
            let sf_opt = if surfaces.len() == prov.len() {
                Some(surfaces.as_slice())
            } else {
                None
            };
            let rep = analyze_impact_with_surfaces(
                &prov,
                sf_opt,
                m,
                term_filter.as_deref(),
                req_mask,
                target_id,
            );
            if cmd == "impact" {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                } else {
                    println!(
                        "mode={} total={} impacted={} full_fallback={}",
                        rep.mode,
                        rep.total_units,
                        rep.impacted_indices.len(),
                        rep.full_fallback
                    );
                }
            } else {
                let mut pack_rd = match (&manifest.units_pack_file, &manifest.units_idx_file) {
                    (Some(pf), Some(ixf)) => match UnitPackReader::open(&sdir_p.join(pf), &sdir_p.join(ixf)) {
                        Ok(r) => Some(r),
                        Err(e) => {
                            eprintln!("units packfile 열기 실패: {e}");
                            return ExitCode::from(1);
                        }
                    },
                    _ => None,
                };
                match build_reverify_plan(&rep, &surfaces, pack_rd.as_mut()) {
                    Ok(plan) => {
                        if execute_reverify {
                            if let Some(ref g) = gpu_opt {
                                std::env::set_var("KLAW_GPU", g);
                                std::env::set_var("KLAW_GPU_BACKEND", g);
                            }
                            let t_rev = std::time::Instant::now();
                            let mut texts = Vec::new();
                            let mut items = Vec::new();
                            for u in &plan.tasks {
                                if u.mode_bit != 0 {
                                    items.push(u.text.clone());
                                } else {
                                    texts.push(u.text.clone());
                                }
                            }
                            let gpu_st = ksem_front::prewarm_earley_for_cleaned_units(&texts, &items);
                            use rayon::prelude::*;
                            let ok_texts = texts
                                .par_iter()
                                .filter(|t| !ksem_front::analyze_cleaned_text(t).is_empty())
                                .count();
                            let ok_items = items
                                .par_iter()
                                .filter(|it| ksem_front::analyze_cleaned_item(it).0)
                                .count();
                            let ok_units = ok_texts + ok_items;
                            ksem_front::shutdown_gpu_worker();
                            let elapsed_ms = (t_rev.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                            if as_json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&json!({
                                        "plan": plan,
                                        "executed": {
                                            "reverified_units": texts.len() + items.len(),
                                            "ok_units": ok_units,
                                            "elapsed_ms": elapsed_ms,
                                            "gpu": {
                                                "backend": gpu_st.backend,
                                                "prewarm_batches": gpu_st.batches,
                                                "prewarm_sentences": gpu_st.sentences,
                                                "earley_gpu_executed": gpu_st.gpu_executed,
                                                "dag_cache_hits": gpu_st.cache_hits,
                                            }
                                        }
                                    }))
                                    .unwrap()
                                );
                            } else {
                                println!(
                                    "reverify-exec mode={} unique_units={} ok_units={} gpu_earley={} backend={} elapsed_ms={:.2}",
                                    plan.mode,
                                    texts.len() + items.len(),
                                    ok_units,
                                    gpu_st.gpu_executed,
                                    gpu_st.backend,
                                    elapsed_ms
                                );
                            }
                        } else if as_json {
                            println!("{}", serde_json::to_string_pretty(&plan).unwrap());
                        } else {
                            println!(
                                "reverify mode={} full_fallback={} impacted_occurrences={} unique_units={}",
                                plan.mode,
                                plan.full_fallback,
                                plan.impacted_occurrences,
                                plan.unique_units_to_reverify
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("reverify 계획 생성 실패: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
        }
        "search" => {
            let Some(q) = pos.first() else {
                eprintln!("검색어 필요");
                return ExitCode::from(2);
            };
            let mut hits = Vec::new();
            if scope == "laws" || scope == "all" {
                let abrvs = load_abbreviations_if_present(sdir_p, &manifest);
                hits.extend(search_laws_with_abrv(&graph, &abrvs, q, limit));
            }
            if scope == "norms" || scope == "all" {
                let norm_hits = match search_norms_indexed_or_streaming(sdir_p, &manifest, q, limit)
                {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("norms 검색 실패: {e}");
                        return ExitCode::from(1);
                    }
                };
                hits.extend(norm_hits);
            }
            hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.law_id.cmp(&b.law_id)));
            hits.truncate(limit);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&hits).unwrap());
            } else {
                for h in hits {
                    println!(
                        "[{}] {} {} | {} | {} (score={})",
                        h.kind, h.law_id, h.loc, h.name, h.snippet, h.score
                    );
                }
            }
        }
        other => {
            eprintln!("알 수 없는 서브커맨드: {other}");
            usage();
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn parse_ver_num_accepts_v_prefix_and_plain_digits() {
        assert_eq!(parse_ver_num("v12"), Some(12));
        assert_eq!(parse_ver_num("3"), Some(3));
        assert_eq!(parse_ver_num("invalid"), None);
    }

    #[test]
    fn find_klaw_serve_bin_honors_explicit_file_override() {
        let tmp = std::env::temp_dir().join(format!("kq_serve_stub_{}", std::process::id()));
        std::fs::write(&tmp, b"stub").unwrap();
        let resolved = find_klaw_serve_bin_with_override(tmp.to_str());
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(resolved, Some(tmp));
    }
}