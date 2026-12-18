//! `klaw-db-load` CLI: 법령 XML 스냅샷 → PostgreSQL 17+ `COPY BINARY` 번들 / 멱등 SQL 적재기 (`#388` Part 5).

use klaw_db_load::copy_bin::PgDate;
use klaw_db_load::{
    build_es_repeatable_read_sync_sql, load_directory, stream_copy_binary_bundle_full,
    write_copy_binary_bundle, write_idempotent_sql,
};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

fn usage() {
    eprintln!(
        "usage: klaw-db-load --raw <SNAP_DIR> [options]\n\
         \n\
         options:\n\
           --raw <DIR>              스냅샷 루트 또는 XML 디렉터리\n\
           --kinds <CSV>            적재 대상 (기본: law; 예: law,admrul,ordin 또는 all-laws)\n\
           --date <YYYY-MM-DD>      스냅샷 수집 기준일 (기본: 경로명 추출 또는 2026-12-14)\n\
           --limit <N>              종류별 최대 파일 수 (0=전체)\n\
           --jobs <N>               스트리밍 COPY BINARY 병렬 워커 수 (기본: 가용 코어 최대 8)\n\
           --copy-dir <DIR>         PostgreSQL COPY BINARY (.pgbin + load_bundle.sql) 출력 경로\n\
           --store <DIR>            Plane 1 klaw-store 연동 (002_deps·003_ir_verify .pgbin 3종 함께 출력)\n\
           --snap-meta              93종 스냅샷 확장 메타(004_snapshot_ext: 약칭·삭제이력·상태·카탈로그 4종 .pgbin) 함께 출력\n\
           --sql-out <FILE>         단일 트랜잭션 멱등 SQL 파일 출력\n\
           --psql-cmd <CMD>         생성된 SQL 을 지정한 psql 명령의 stdin 으로 즉시 파이프\n\
           --es-sync-sql <CONSUMER> REPEATABLE READ ES 증분 동기화 스냅샷 SQL 출력\n\
           --batch-limit <N>        --es-sync-sql 배치 크기 (기본: 1000)\n\
           --note <TEXT>            load_log 비고 문자열"
    );
}

fn infer_date_from_path(p: &Path) -> Option<PgDate> {
    for comp in p.components().rev() {
        if let Some(s) = comp.as_os_str().to_str() {
            if let Some(d) = PgDate::parse_flexible(s) {
                return Some(d);
            }
        }
    }
    None
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        return ExitCode::SUCCESS;
    }

    let mut raw_dir: Option<PathBuf> = None;
    let mut kinds_csv = String::from("law");
    let mut date_str = String::new();
    let mut limit: usize = 0;
    let mut jobs: usize = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(4);
    let mut copy_dir: Option<PathBuf> = None;
    let mut store_dir: Option<PathBuf> = None;
    let mut snap_meta = false;
    let mut sql_out: Option<PathBuf> = None;
    let mut psql_cmd: Option<String> = None;
    let mut es_consumer: Option<String> = None;
    let mut batch_limit: usize = 1000;
    let mut note = String::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--raw" if i + 1 < args.len() => {
                raw_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--kinds" if i + 1 < args.len() => {
                kinds_csv = args[i + 1].clone();
                i += 2;
            }
            "--date" if i + 1 < args.len() => {
                date_str = args[i + 1].clone();
                i += 2;
            }
            "--limit" if i + 1 < args.len() => {
                limit = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--jobs" if i + 1 < args.len() => {
                jobs = args[i + 1].parse::<usize>().unwrap_or(4).max(1);
                i += 2;
            }
            "--copy-dir" if i + 1 < args.len() => {
                copy_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--store" if i + 1 < args.len() => {
                store_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--snap-meta" => {
                snap_meta = true;
                i += 1;
            }
            "--sql-out" if i + 1 < args.len() => {
                sql_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--psql-cmd" if i + 1 < args.len() => {
                psql_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--es-sync-sql" if i + 1 < args.len() => {
                es_consumer = Some(args[i + 1].clone());
                i += 2;
            }
            "--batch-limit" if i + 1 < args.len() => {
                batch_limit = args[i + 1].parse().unwrap_or(1000);
                i += 2;
            }
            "--note" if i + 1 < args.len() => {
                note = args[i + 1].clone();
                i += 2;
            }
            other => {
                eprintln!("알 수 없는 인자: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    if let Some(consumer) = es_consumer {
        print!("{}", build_es_repeatable_read_sync_sql(&consumer, batch_limit));
        if raw_dir.is_none() {
            return ExitCode::SUCCESS;
        }
    }

    let Some(raw) = raw_dir else {
        eprintln!("--raw <SNAP_DIR> 가 필요합니다");
        usage();
        return ExitCode::from(2);
    };

    let kinds: Vec<String> = kinds_csv
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let fetched_on = PgDate::parse_flexible(&date_str)
        .or_else(|| infer_date_from_path(&raw))
        .unwrap_or_else(|| PgDate::new(2026, 12, 14).unwrap());

    if let (Some(cdir), None, None) = (&copy_dir, &sql_out, &psql_cmd) {
        match stream_copy_binary_bundle_full(
            &raw,
            &kinds,
            fetched_on,
            limit,
            jobs,
            cdir,
            &note,
            store_dir.as_deref(),
            snap_meta,
        ) {
            Ok(sum) => {
                println!("{}", serde_json::to_string_pretty(&sum).unwrap());
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("COPY BINARY 스트리밍 번들 생성 실패: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let records = match load_directory(&raw, &kinds, fetched_on, limit) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("XML 파싱·적재 준비 실패: {e}");
            return ExitCode::from(1);
        }
    };

    if let Some(cdir) = &copy_dir {
        match write_copy_binary_bundle(cdir, &records, fetched_on, &kinds, &note) {
            Ok(sum) => println!("{}", serde_json::to_string_pretty(&sum).unwrap()),
            Err(e) => {
                eprintln!("COPY BINARY 번들 생성 실패: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if let Some(sout) = &sql_out {
        let f = match File::create(sout) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("{}: {e}", sout.display());
                return ExitCode::from(1);
            }
        };
        let mut bw = BufWriter::new(f);
        if let Err(e) = write_idempotent_sql(&mut bw, &records, fetched_on, &kinds, &note) {
            eprintln!("SQL 작성 실패: {e}");
            return ExitCode::from(1);
        }
        let _ = bw.flush();
        println!(
            "SQL 작성 완료: {} (files={}, articles={})",
            sout.display(),
            records.len(),
            records.iter().map(|r| r.articles.len()).sum::<usize>()
        );
    }

    if let Some(cmd_str) = &psql_cmd {
        let parts: Vec<&str> = cmd_str.split_whitespace().collect();
        if parts.is_empty() {
            eprintln!("--psql-cmd 가 비어 있습니다");
            return ExitCode::from(2);
        }
        let mut child = match Command::new(parts[0])
            .args(&parts[1..])
            .stdin(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("psql 실행 실패: {e}");
                return ExitCode::from(1);
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = write_idempotent_sql(&mut stdin, &records, fetched_on, &kinds, &note) {
                eprintln!("psql 파이프 쓰기 실패: {e}");
                return ExitCode::from(1);
            }
        }
        match child.wait() {
            Ok(st) if st.success() => {
                println!("PostgreSQL 적재 완료: files={}", records.len());
            }
            Ok(st) => {
                eprintln!("psql 종료 코드 실패: {st}");
                return ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("psql 대기 실패: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if copy_dir.is_none() && sql_out.is_none() && psql_cmd.is_none() {
        let stdout = std::io::stdout();
        let mut handle = BufWriter::new(stdout.lock());
        if let Err(e) = write_idempotent_sql(&mut handle, &records, fetched_on, &kinds, &note) {
            eprintln!("stdout SQL 출력 실패: {e}");
            return ExitCode::from(1);
        }
        let _ = handle.flush();
    }

    ExitCode::SUCCESS
}
