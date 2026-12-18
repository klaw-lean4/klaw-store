//! PostgreSQL 백업 복원 무결성 검증기 (`db/backup_verify.py` Rust 포팅, #147, #366).

use anyhow::{bail, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::pg_client::{sql_quote_str, PgClient};

const TABLES: &[&str] = &["raw_doc", "law", "law_version", "article", "es_outbox"];
const CORE_TABLES: &[&str] = &["raw_doc", "law", "law_version"];

#[allow(dead_code)]
pub fn table_counts(pg: &PgClient) -> Result<BTreeMap<String, i64>> {
    let mut out = BTreeMap::new();
    for t in TABLES {
        let v = pg
            .query_scalar(&format!("SELECT count(*) FROM public.{t}"))?
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        out.insert((*t).to_string(), v);
    }
    Ok(out)
}

#[allow(dead_code)]
pub fn verify_raw_doc_hashes(pg: &PgClient, sample_size: usize) -> Result<Value> {
    if sample_size == 0 {
        bail!("hash_sample must be >= 1");
    }
    let rows = pg.query_json(&format!(
        "SELECT hash, encode(sha256(xml), 'hex') AS computed \
         FROM (SELECT hash, xml FROM public.raw_doc ORDER BY hash, kind LIMIT {sample_size}) s"
    ))?;
    let mut bad = Vec::new();
    for r in &rows {
        let h = r.get("hash").and_then(Value::as_str).unwrap_or("");
        let c = r.get("computed").and_then(Value::as_str).unwrap_or("");
        if h != c {
            bad.push(h.to_string());
        }
    }
    Ok(json!({
        "checked": rows.len(),
        "mismatches": bad.len(),
        "bad_hashes": &bad[..bad.len().min(10)],
    }))
}

fn pit_digest_key(law_id: &str, eff: &str, mst: &str) -> String {
    format!("{law_id}@{eff}#{mst}")
}

#[allow(dead_code)]
pub fn point_in_time_digest(pg: &PgClient, sample_laws: usize) -> Result<BTreeMap<String, String>> {
    if sample_laws == 0 {
        bail!("pit_sample must be >= 1");
    }
    let targets = pg.query_json(&format!(
        "SELECT mst::text AS mst, law_id, to_char(effective, 'YYYY-MM-DD') AS eff \
         FROM public.law_version \
         WHERE effective IS NOT NULL \
         ORDER BY md5(mst::text), law_id, effective, mst \
         LIMIT {sample_laws}"
    ))?;
    let mut digests = BTreeMap::new();
    for t in targets {
        let mst = t.get("mst").and_then(Value::as_str).unwrap_or("");
        let law_id = t.get("law_id").and_then(Value::as_str).unwrap_or("");
        let eff = t.get("eff").and_then(Value::as_str).unwrap_or("");
        // 시행일 이후 유예 조문(valid 하한이 시행일 뒤)도 대조에 넣기 위해
        // valid 구간으로 거르지 않고 해당 판본(mst)의 조문 전체를 해시한다.
        let _ = eff;
        let rows = pg.query_json(&format!(
            "SELECT mst, part, jo, jo_br, ord, md5(text) AS text_md5, valid::text AS valid FROM public.article \
             WHERE mst::text = {} ORDER BY mst, part, jo, jo_br, ord",
            sql_quote_str(mst)
        ))?;
        let payload = serde_json::to_string(&rows)?;
        digests.insert(
            pit_digest_key(law_id, eff, mst),
            hex::encode(Sha256::digest(payload.as_bytes())),
        );
    }
    Ok(digests)
}

/// 한 인스턴스의 검증 자료를 한 트랜잭션 스냅샷에서 읽는다 (#879).
/// 개수·해시 표본·PIT 표본을 별도 질의로 나눠 읽으면 검증 중 변경이 섞여
/// 거짓 실패나 우연한 통과가 날 수 있어, `REPEATABLE READ READ ONLY`
/// 트랜잭션 안의 한 질의로 함께 받는다.
struct InstanceSnapshot {
    db_identity: (String, String),
    counts: BTreeMap<String, i64>,
    // (hash, kind, computed)
    hash_rows: Vec<(String, String, String)>,
    hash_total: i64,
    pit: BTreeMap<String, String>,
    pit_total: i64,
}

fn snapshot_sql(hash_sample: usize, pit_sample: usize) -> String {
    format!(
        "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY;\n\
         WITH counts AS (\n\
           SELECT json_build_object(\n\
             'raw_doc', (SELECT count(*) FROM public.raw_doc),\n\
             'law', (SELECT count(*) FROM public.law),\n\
             'law_version', (SELECT count(*) FROM public.law_version),\n\
             'article', (SELECT count(*) FROM public.article),\n\
             'es_outbox', (SELECT count(*) FROM public.es_outbox)\n\
           ) AS v\n\
         ),\n\
         hash_total AS (SELECT count(*)::bigint AS n FROM public.raw_doc),\n\
         hash_rows AS (\n\
           SELECT COALESCE(json_agg(json_build_object('hash', s.hash, 'kind', s.kind, 'computed', encode(sha256(s.xml), 'hex'))), '[]'::json) AS v\n\
           FROM (SELECT hash, kind, xml FROM public.raw_doc ORDER BY hash, kind LIMIT {hash_sample}) s\n\
         ),\n\
         pit_total AS (SELECT count(*)::bigint AS n FROM public.law_version WHERE effective IS NOT NULL),\n\
         pit_targets AS (\n\
           SELECT mst::text AS mst, law_id, to_char(effective, 'YYYY-MM-DD') AS eff\n\
           FROM public.law_version\n\
           WHERE effective IS NOT NULL\n\
           ORDER BY md5(mst::text), law_id, effective, mst\n\
           LIMIT {pit_sample}\n\
         ),\n\
         pit_rows AS (\n\
           SELECT COALESCE(json_agg(json_build_object(\n\
             'mst', t.mst, 'law_id', t.law_id, 'eff', t.eff,\n\
             'rows', COALESCE((\n\
               SELECT json_agg(r)\n\
               FROM (SELECT mst, part, jo, jo_br, ord, md5(text) AS text_md5, valid::text AS valid\n\
                     FROM public.article\n\
                     WHERE mst::text = t.mst\n\
                     ORDER BY mst, part, jo, jo_br, ord) r\n\
             ), '[]'::json)\n\
           )), '[]'::json) AS v\n\
           FROM pit_targets t\n\
         )\n\
         SELECT json_build_object(\n\
           'db_identity', json_build_object(\n\
             'datname', current_database(),\n\
             'postmaster_started_at', extract(epoch from pg_postmaster_start_time())::text\n\
           ),\n\
           'counts', counts.v,\n\
           'hash_rows', hash_rows.v,\n\
           'hash_total', hash_total.n,\n\
           'pit_rows', pit_rows.v,\n\
           'pit_total', pit_total.n\n\
         )::text\n\
         FROM counts, hash_rows, hash_total, pit_rows, pit_total;\n\
         COMMIT;\n"
    )
}

fn parse_snapshot_json(v: &Value) -> Result<InstanceSnapshot> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("스냅샷 결과가 객체가 아닙니다: {v}"))?;
    let counts_obj = obj
        .get("counts")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("스냅샷 결과에 counts 객체가 없습니다: {v}"))?;
    let mut counts = BTreeMap::new();
    for t in TABLES {
        let n = counts_obj
            .get(*t)
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow::anyhow!("스냅샷 counts.{t} 가 정수가 아닙니다"))?;
        if n < 0 {
            bail!("스냅샷 counts.{t} 가 음수입니다: {n}");
        }
        counts.insert((*t).to_string(), n);
    }
    let hash_total = obj
        .get("hash_total")
        .and_then(Value::as_i64)
        .filter(|n| *n >= 0)
        .ok_or_else(|| anyhow::anyhow!("스냅샷 hash_total 이 음수가 아닌 정수가 아닙니다"))?;
    let hash_rows_val = obj
        .get("hash_rows")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("스냅샷 결과에 hash_rows 배열이 없습니다"))?;
    let mut hash_rows = Vec::with_capacity(hash_rows_val.len());
    for row in hash_rows_val {
        let h = row
            .get("hash")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("스냅샷 hash_rows 항목에 hash 가 없습니다"))?;
        let kind = row
            .get("kind")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("스냅샷 hash_rows 항목에 kind 가 없습니다"))?;
        let c = row
            .get("computed")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("스냅샷 hash_rows 항목에 computed 가 없습니다"))?;
        hash_rows.push((h.to_string(), kind.to_string(), c.to_string()));
    }
    if hash_rows.len() as i64 > hash_total || hash_total != counts["raw_doc"] {
        bail!("스냅샷 hash_rows·hash_total·counts.raw_doc 가 서로 어긋납니다");
    }
    let pit_total = obj
        .get("pit_total")
        .and_then(Value::as_i64)
        .filter(|n| *n >= 0)
        .ok_or_else(|| anyhow::anyhow!("스냅샷 pit_total 이 음수가 아닌 정수가 아닙니다"))?;
    let pit_rows_val = obj
        .get("pit_rows")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("스냅샷 결과에 pit_rows 배열이 없습니다"))?;
    let mut pit = BTreeMap::new();
    for t in pit_rows_val {
        let mst = t.get("mst").and_then(Value::as_str).unwrap_or("");
        let law_id = t.get("law_id").and_then(Value::as_str).unwrap_or("");
        let eff = t.get("eff").and_then(Value::as_str).unwrap_or("");
        let rows = t
            .get("rows")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("스냅샷 pit_rows 항목에 rows 배열이 없습니다"))?;
        let payload = serde_json::to_string(rows)?;
        pit.insert(
            pit_digest_key(law_id, eff, mst),
            hex::encode(Sha256::digest(payload.as_bytes())),
        );
    }
    // 스냅샷 SQL 이 항상 내보내는 값이므로 누락·빈 값은 손상으로 보고
    // 오류로 올린다. None 으로 접으면 같은 DB 동일성 검사를 우회한다.
    if pit.len() as i64 > pit_total {
        bail!("스냅샷 pit_rows 가 pit_total 보다 많습니다");
    }
    let id_obj = obj
        .get("db_identity")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("스냅샷 db_identity 객체가 없습니다"))?;
    let datname = id_obj
        .get("datname")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("스냅샷 db_identity.datname 이 비어 있습니다"))?;
    let started = id_obj
        .get("postmaster_started_at")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("스냅샷 db_identity.postmaster_started_at 이 비어 있습니다")
        })?;
    let db_identity = (datname.to_string(), started.to_string());
    Ok(InstanceSnapshot {
        db_identity,
        counts,
        hash_rows,
        hash_total,
        pit,
        pit_total,
    })
}

fn fetch_instance_snapshot(
    pg: &PgClient,
    hash_sample: usize,
    pit_sample: usize,
) -> Result<InstanceSnapshot> {
    let v = pg.query_json_script(&snapshot_sql(hash_sample, pit_sample))?;
    parse_snapshot_json(&v)
}

/// 인스턴스 간 해시 집합 대조. 정렬된 다중집합이 같은지와, 한쪽에만 있는
/// 해시 예시를 돌려준다.
fn compare_hash_sets(
    live_rows: &[(String, String, String)],
    restored_rows: &[(String, String, String)],
) -> (bool, Vec<String>, Vec<String>) {
    // raw_doc 키가 (hash, kind) 이므로 쌍으로 대조하고, 중복 개수 차이도
    // 진단에 드러나게 개수 맵으로 차집합을 구한다.
    fn counts<'a>(
        rows: &'a [(String, String, String)],
    ) -> BTreeMap<(&'a str, &'a str), usize> {
        let mut map: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for (h, kind, _) in rows {
            *map.entry((h.as_str(), kind.as_str())).or_default() += 1;
        }
        map
    };
    let live_counts = counts(live_rows);
    let restored_counts = counts(restored_rows);
    let matched = live_counts == restored_counts;
    let only = |a: &BTreeMap<(&str, &str), usize>, b: &BTreeMap<(&str, &str), usize>| {
        a.iter()
            .filter(|(key, n)| b.get(key).copied().unwrap_or(0) < **n)
            .take(10)
            .map(|((h, kind), _)| format!("{h}:{kind}"))
            .collect::<Vec<_>>()
    };
    (
        matched,
        only(&live_counts, &restored_counts),
        only(&restored_counts, &live_counts),
    )
}

fn evaluate_pit_digests(
    live_pit: &BTreeMap<String, String>,
    restored_pit: &BTreeMap<String, String>,
    allow_empty: bool,
) -> bool {
    live_pit == restored_pit && (allow_empty || (!live_pit.is_empty() && !restored_pit.is_empty()))
}

fn evaluate_non_empty(counts: &BTreeMap<String, i64>, allow_empty: bool) -> (bool, Vec<String>) {
    if allow_empty {
        return (true, Vec::new());
    }
    let empty: Vec<String> = CORE_TABLES
        .iter()
        .filter(|&&t| counts.get(t).copied().unwrap_or(0) <= 0)
        .map(|&t| t.to_string())
        .collect();
    (empty.is_empty(), empty)
}

#[allow(dead_code)]
pub fn compare_instances(
    live_pg: &PgClient,
    restored_pg: &PgClient,
    hash_sample: usize,
    pit_sample: usize,
) -> Result<Value> {
    compare_instances_with_options(live_pg, restored_pg, hash_sample, pit_sample, false)
}

pub fn compare_instances_with_options(
    live_pg: &PgClient,
    restored_pg: &PgClient,
    hash_sample: usize,
    pit_sample: usize,
    allow_empty: bool,
) -> Result<Value> {
    if hash_sample == 0 {
        bail!("hash_sample must be >= 1");
    }
    if pit_sample == 0 {
        bail!("pit_sample must be >= 1");
    }
    if live_pg.same_connection(restored_pg) {
        bail!("live 와 restored 가 같은 psql 접속으로 접힙니다. 서로 다른 접속을 지정하세요");
    }
    let live = fetch_instance_snapshot(live_pg, hash_sample, pit_sample)?;
    let restored = fetch_instance_snapshot(restored_pg, hash_sample, pit_sample)?;
    if live.db_identity == restored.db_identity {
        bail!(
            "live 와 restored 가 같은 실행 중 PostgreSQL 데이터베이스({})를 가리킵니다. 서로 다른 인스턴스를 지정하세요",
            live.db_identity.0
        );
    }
    let live_counts = live.counts;
    let restored_counts = restored.counts;
    let counts_match = live_counts == restored_counts;
    let (live_non_empty, live_empty_tables) = evaluate_non_empty(&live_counts, allow_empty);
    let (restored_non_empty, restored_empty_tables) =
        evaluate_non_empty(&restored_counts, allow_empty);
    let non_empty_ok = live_non_empty && restored_non_empty;
    let counts_ok = counts_match && non_empty_ok;
    let bad: Vec<String> = restored
        .hash_rows
        .iter()
        .filter(|(h, _, c)| h != c)
        .map(|(h, _, _)| h.clone())
        .collect();
    let live_bad: Vec<String> = live
        .hash_rows
        .iter()
        .filter(|(h, _, c)| h != c)
        .map(|(h, _, _)| h.clone())
        .collect();
    let hash_checked = restored.hash_rows.len();
    // 각 DB 내부 자기 해시 일치만으로는 내용이 다른 복원을 잡지 못하므로,
    // 같은 정렬·상한으로 뽑은 해시 집합 자체를 인스턴스 간 대조한다.
    let (hash_set_match, hash_set_only_live, hash_set_only_restored) =
        compare_hash_sets(&live.hash_rows, &restored.hash_rows);
    let hashes_ok = bad.is_empty() && live_bad.is_empty() && hash_set_match;
    let hash_sampled =
        (hash_checked as i64) < restored.hash_total || (live.hash_rows.len() as i64) < live.hash_total;
    let hash_scope = if hash_sampled { "sample" } else { "full" };
    let hash_res = json!({
        "checked": hash_checked,
        "checked_live": live.hash_rows.len(),
        "checked_restored": restored.hash_rows.len(),
        "live_checked": live.hash_rows.len(),
        "mismatches": bad.len(),
        "live_mismatches": live_bad.len(),
        "bad_hashes": &bad[..bad.len().min(10)],
        "live_bad_hashes": &live_bad[..live_bad.len().min(10)],
        "set_match": hash_set_match,
        "only_live": hash_set_only_live,
        "only_restored": hash_set_only_restored,
        "total": restored.hash_total,
        "total_live": live.hash_total,
        "total_restored": restored.hash_total,
        "sampled": hash_sampled,
        "scope": hash_scope,
    });
    let live_pit = live.pit;
    let restored_pit = restored.pit;
    let pit_ok = evaluate_pit_digests(&live_pit, &restored_pit, allow_empty);
    let pit_checked = live_pit.len();
    let pit_sampled =
        (pit_checked as i64) < live.pit_total || (restored_pit.len() as i64) < restored.pit_total;
    let pit_scope = if pit_sampled { "sample" } else { "full" };
    let pit_res = json!({
        "checked": pit_checked,
        "checked_live": live_pit.len(),
        "checked_restored": restored_pit.len(),
        "total_live": live.pit_total,
        "total_restored": restored.pit_total,
        "sampled": pit_sampled,
        "scope": pit_scope,
    });
    let full_verification = hash_scope == "full" && pit_scope == "full";
    let ok = counts_ok && non_empty_ok && hashes_ok && pit_ok;
    Ok(json!({
        "ok": ok,
        "counts_ok": counts_ok,
        "counts_match": counts_match,
        "non_empty_ok": non_empty_ok,
        "empty_core_tables": {
            "live": live_empty_tables,
            "restored": restored_empty_tables,
        },
        "live_counts": live_counts,
        "restored_counts": restored_counts,
        "hashes_ok": hashes_ok,
        "hash_check": hash_res,
        "hash_scope": hash_scope,
        "hash_checked": hash_checked,
        "hash_total": restored.hash_total,
        "hash_total_live": live.hash_total,
        "hash_total_restored": restored.hash_total,
        "pit_ok": pit_ok,
        "pit_checked": pit_checked,
        "pit_check": pit_res,
        "pit_scope": pit_scope,
        "pit_total": live.pit_total,
        "pit_total_live": live.pit_total,
        "pit_total_restored": restored.pit_total,
        "full_verification": full_verification,
        "full_scope": full_verification,
        "sample_only": !full_verification,
        "sampled": !full_verification,
        "verification_scope": if full_verification { "full" } else { "sample" },
    }))
}

/// 옵션 값을 꺼낸다. 값이 없거나 다음 토큰이 옵션이면 흡수하지 않고 오류를 낸다 (#879).
fn option_value(args: &[String], i: usize, opt: &str) -> Result<String, String> {
    match args.get(i + 1) {
        None => Err(format!("{opt} 값이 필요합니다")),
        Some(v) if v.starts_with("--") || v == "-h" => {
            Err(format!("{opt} 값이 다음 옵션을 흡수할 수 없습니다: {v}"))
        }
        Some(v) => Ok(v.clone()),
    }
}

/// 같은 옵션을 두 번 주면 뒤의 값이 앞의 값을 조용히 덮지 않도록 거부한다 (#879).
fn claim_option(seen: &mut Vec<&'static str>, opt: &'static str) -> Result<(), String> {
    if seen.contains(&opt) {
        return Err(format!("{opt} 옵션이 중복됐습니다"));
    }
    seen.push(opt);
    Ok(())
}

const USAGE: &str = "usage: klaw-db backup-verify [--live-dsn ...] [--live-psql ...] [--restored-dsn ...] [--restored-psql ...] [--hash-sample 1000] [--pit-sample 10] [--allow-empty]";

pub fn run(args: &[String]) -> i32 {
    let fail = |e: String| -> i32 {
        eprintln!("backup-verify: {e}");
        2
    };
    // --help 는 단독으로만 받는다. 뒤에 다른 인자를 조용히 무시하지 않는다 (#879).
    if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help") {
        eprintln!("{USAGE}");
        return 0;
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return fail("--help 는 다른 인자와 함께 쓸 수 없습니다".to_string());
    }
    let mut live_dsn = String::new();
    let mut live_psql = String::new();
    let mut restored_dsn = String::new();
    let mut restored_psql = String::new();
    let mut hash_sample = 1000usize;
    let mut pit_sample = 10usize;
    let mut allow_empty = false;
    let mut seen: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let opt: &'static str = match args[i].as_str() {
            "--live-dsn" => "--live-dsn",
            "--live-psql" => "--live-psql",
            "--restored-dsn" => "--restored-dsn",
            "--restored-psql" => "--restored-psql",
            "--hash-sample" => "--hash-sample",
            "--pit-sample" => "--pit-sample",
            "--allow-empty" => {
                if let Err(e) = claim_option(&mut seen, "--allow-empty") {
                    return fail(e);
                }
                allow_empty = true;
                i += 1;
                continue;
            }
            other => {
                return fail(format!("알 수 없는 인자: {other}"));
            }
        };
        if let Err(e) = claim_option(&mut seen, opt) {
            return fail(e);
        }
        let value = match option_value(args, i, opt) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        match opt {
            "--live-dsn" => {
                if value.trim().is_empty() {
                    return fail("--live-dsn 이 비어 있습니다".to_string());
                }
                live_dsn = value;
            }
            "--live-psql" => {
                if value.trim().is_empty() {
                    return fail("--live-psql 이 비어 있습니다".to_string());
                }
                live_psql = value;
            }
            "--restored-dsn" => {
                if value.trim().is_empty() {
                    return fail("--restored-dsn 이 비어 있습니다".to_string());
                }
                restored_dsn = value;
            }
            "--restored-psql" => {
                if value.trim().is_empty() {
                    return fail("--restored-psql 이 비어 있습니다".to_string());
                }
                restored_psql = value;
            }
            "--hash-sample" => match super::parse_positive_usize("--hash-sample", &value) {
                Ok(v) => hash_sample = v,
                Err(e) => return fail(e.to_string()),
            },
            "--pit-sample" => match super::parse_positive_usize("--pit-sample", &value) {
                Ok(v) => pit_sample = v,
                Err(e) => return fail(e.to_string()),
            },
            _ => unreachable!(),
        }
        i += 2;
    }
    if seen.contains(&"--live-dsn") && seen.contains(&"--live-psql") {
        return fail("--live-dsn 과 --live-psql 은 함께 쓸 수 없습니다".to_string());
    }
    if seen.contains(&"--restored-dsn") && seen.contains(&"--restored-psql") {
        return fail("--restored-dsn 과 --restored-psql 은 함께 쓸 수 없습니다".to_string());
    }
    let live_pg = PgClient::new(&live_dsn, &live_psql);
    let restored_pg = PgClient::new(&restored_dsn, &restored_psql);
    if live_pg.same_connection(&restored_pg) {
        return fail(
            "live 와 restored 가 같은 psql 접속으로 접힙니다. 서로 다른 접속을 지정하세요"
                .to_string(),
        );
    }
    match compare_instances_with_options(
        &live_pg,
        &restored_pg,
        hash_sample,
        pit_sample,
        allow_empty,
    ) {
        Ok(report) => {
            println!("{report}");
            if report.get("ok").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_or_zero_sample_sizes_are_rejected() {
        for flag in ["--hash-sample", "--pit-sample"] {
            for bad in ["abc", "0", "-5", "2.5"] {
                let rc = run(&[flag.into(), bad.into()]);
                assert_eq!(rc, 2, "backup-verify {flag} {bad} 손상값은 거부해야 함");
            }
        }
    }

    #[test]
    fn evaluate_non_empty_rejects_zero_core_tables_unless_allowed() {
        let empty: BTreeMap<String, i64> = TABLES.iter().map(|&t| (t.to_string(), 0)).collect();
        let (ok, missing) = evaluate_non_empty(&empty, false);
        assert!(!ok);
        assert_eq!(missing, vec!["raw_doc", "law", "law_version"]);

        let (ok_allowed, missing_allowed) = evaluate_non_empty(&empty, true);
        assert!(ok_allowed);
        assert!(missing_allowed.is_empty());

        let populated: BTreeMap<String, i64> = [
            ("raw_doc".into(), 10),
            ("law".into(), 5),
            ("law_version".into(), 5),
            ("article".into(), 50),
            ("es_outbox".into(), 0),
        ]
        .into_iter()
        .collect();
        let (ok_pop, missing_pop) = evaluate_non_empty(&populated, false);
        assert!(ok_pop);
        assert!(missing_pop.is_empty());
    }

    #[test]
    fn pit_digest_key_distishes_or_zero_pit_samples_rejected_unless_allow_empty_708() {
        let k1 = pit_digest_key("001234", "2025-01-01", "100001");
        let k2 = pit_digest_key("001234", "2025-01-01", "100002");
        assert_ne!(k1, k2);

        let empty_pit = BTreeMap::new();
        assert!(
            !evaluate_pit_digests(&empty_pit, &empty_pit, false),
            "--allow-empty가 아니면 PIT 표본 0건은 실패로 처리되어야 함 (#708)"
        );
        assert!(evaluate_pit_digests(&empty_pit, &empty_pit, true));

        let non_empty_pit = BTreeMap::from([(k1, "abc".to_string())]);
        assert!(evaluate_pit_digests(&non_empty_pit, &non_empty_pit, false));
    }

    #[test]
    fn same_connection_and_malformed_options_are_rejected_879() {
        // 인자 없이 돌리면 live·restored 모두 기본 psql 접속으로 접히므로 거부해야 한다.
        assert_eq!(run(&[]), 2);
        // 같은 DSN·같은 psql 은 자기 비교다.
        assert_eq!(
            run(&[
                "--live-dsn".into(),
                "dbname=same".into(),
                "--restored-dsn".into(),
                "dbname=same".into()
            ]),
            2
        );
        // 중복 옵션 거부.
        assert_eq!(
            run(&[
                "--live-dsn".into(),
                "a".into(),
                "--live-dsn".into(),
                "b".into()
            ]),
            2
        );
        // 값 자리에 다음 옵션이 오면 흡수하지 않고 거부.
        assert_eq!(
            run(&["--live-dsn".into(), "--restored-dsn".into(), "x".into()]),
            2
        );
        // --help 뒤 인자를 무시하지 않는다.
        assert_eq!(run(&["--help".into(), "bogus".into()]), 2);
        assert_eq!(run(&["--help".into()]), 0);
        // 공백뿐인 DSN 이나 --live-dsn + --live-psql 동시 지정도 거부한다.
        assert_eq!(
            run(&[
                "--live-dsn".into(),
                "   ".into(),
                "--restored-dsn".into(),
                "dbname=restored".into()
            ]),
            2
        );
        assert_eq!(
            run(&[
                "--live-dsn".into(),
                "dbname=live".into(),
                "--live-psql".into(),
                "psql dbname=live".into(),
                "--restored-dsn".into(),
                "dbname=restored".into()
            ]),
            2
        );
        // 서로 다른 접속이면 인자 검사를 통과한다(접속은 하지 않는다).
        let live = PgClient::new("dbname=live", "");
        let restored = PgClient::new("dbname=restored", "");
        assert!(!live.same_connection(&restored));
        let empty = PgClient::new("", "");
        let empty2 = PgClient::new("   ", "");
        assert!(empty.same_connection(&empty2));
    }

    #[test]
    fn hash_sets_are_compared_across_instances_884() {
        let live = vec![
            ("a".to_string(), "law".to_string(), "a".to_string()),
            ("b".to_string(), "law".to_string(), "b".to_string()),
        ];
        // 행 수가 같고 각자 자기 해시가 성립해도 집합이 다르면 실패다.
        let restored = vec![
            ("a".to_string(), "law".to_string(), "a".to_string()),
            ("c".to_string(), "law".to_string(), "c".to_string()),
        ];
        let (matched, only_live, only_restored) = compare_hash_sets(&live, &restored);
        assert!(!matched);
        assert_eq!(only_live, vec!["b:law"]);
        assert_eq!(only_restored, vec!["c:law"]);

        let (matched, _, _) = compare_hash_sets(&live, &live);
        assert!(matched);

        // kind 만 다르거나 중복 개수만 달라도 집합 불일치다.
        let kind_diff = vec![
            ("a".to_string(), "law".to_string(), "a".to_string()),
            ("b".to_string(), "admrul".to_string(), "b".to_string()),
        ];
        assert!(!compare_hash_sets(&live, &kind_diff).0);
        let dup = vec![
            ("a".to_string(), "law".to_string(), "a".to_string()),
            ("a".to_string(), "law".to_string(), "a".to_string()),
        ];
        let (matched, only_live, _) = compare_hash_sets(&dup, &live[..1]);
        assert!(!matched);
        assert_eq!(only_live, vec!["a:law"]);

        // PIT 질의는 시행일 이후 유예 조문을 놓치지 않게 valid 로 거르지 않고,
        // db_identity 는 시간대에 의존하지 않는 epoch 로 대조한다.
        let sql = snapshot_sql(10, 2);
        assert!(!sql.contains("valid @>"), "{sql}");
        assert!(sql.contains("mst::text = t.mst"), "{sql}");
        assert!(sql.contains("extract(epoch from pg_postmaster_start_time())"), "{sql}");

        // 빈 psql 명령은 기본 로컬 psql 로 조용히 폴백하지 않는다.
        for flag in ["--live-psql", "--restored-psql"] {
            assert_eq!(
                run(&[flag.into(), "   ".into(), "--restored-dsn".into(), "dbname=x".into()]),
                2,
                "{flag} 공백 값을 받아들임"
            );
        }
    }

    #[test]
    fn snapshot_parsing_reports_sample_scope_and_rejects_malformed_879() {
        let v = json!({
            "db_identity": {"datname": "klaw", "postmaster_started_at": "1700000000.5"},
            "counts": {"raw_doc": 5, "law": 1, "law_version": 1, "article": 1, "es_outbox": 0},
            "hash_rows": [{"hash": "h1", "kind": "law", "computed": "h1"}],
            "hash_total": 5,
            "pit_rows": [{"mst": "M1", "law_id": "L1", "eff": "2025-01-01", "rows": []}],
            "pit_total": 5
        });
        let sql = snapshot_sql(10, 2);
        assert!(sql.contains("ISOLATION LEVEL REPEATABLE READ"), "{sql}");
        assert!(sql.contains("READ ONLY"), "{sql}");
        assert!(sql.contains("LIMIT 10") && sql.contains("LIMIT 2"), "{sql}");
        let snap = parse_snapshot_json(&v).unwrap();
        assert_eq!(snap.hash_rows.len(), 1);
        assert_eq!(snap.hash_total, 5);
        assert_eq!(snap.pit.len(), 1);
        assert_eq!(snap.pit_total, 5);
        assert_eq!(snap.counts["article"], 1);
        assert_eq!(snap.db_identity.0, "klaw");

        for bad in [
            json!([]),
            // db_identity 누락은 동일성 검사 우회라 거부한다.
            json!({"counts": {"raw_doc": 0, "law": 0, "law_version": 0, "article": 0, "es_outbox": 0}, "hash_rows": [], "hash_total": 0, "pit_rows": [], "pit_total": 0}),
            json!({"counts": {"raw_doc": 1}}),
            json!({"counts": {"raw_doc": -1, "law": 1, "law_version": 1, "article": 1, "es_outbox": 0}, "hash_rows": [], "hash_total": 0, "pit_rows": [], "pit_total": 0}),
            json!({"counts": {"raw_doc": 1, "law": 1, "law_version": 1, "article": 1, "es_outbox": 0}, "hash_rows": {}, "hash_total": 0, "pit_rows": [], "pit_total": 0}),
        ] {
            assert!(
                parse_snapshot_json(&bad).is_err(),
                "손상 스냅샷을 받아들임: {bad}"
            );
        }
    }
}
