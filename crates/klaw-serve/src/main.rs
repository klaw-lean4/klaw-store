//! `klaw-serve` CLI: `#388` Part 5 읽기 전용 Plane 1 / Plane 2 HTTP 서빙 데몬 (`db/openapi.yaml`).

use klaw_serve::{
    find_default_openapi_path, resolve_defer_store, serve_listener, Plane2Backend, Plane2Snapshot,
    ServeLoadOptions, ServeState,
};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

fn usage() {
    eprintln!(
        "usage: klaw-serve --store <DIR> [options]\n\
         \n\
         options:\n\
           --store <DIR>              Plane 1 klaw-store 디렉터리\n\
           --bind <HOST:PORT>         바인딩 주소 (기본: 127.0.0.1:8088)\n\
           --plane2-snapshot <FILE>   오프라인 시점 질의용 Plane 2 스냅샷 JSON 파일\n\
           --pg-psql <CMD>            PostgreSQL 17 시점 질의용 psql 실행 명령\n\
           --openapi <FILE>           서빙할 db/openapi.yaml 경로\n\
           --reviews-file <FILE>      포털 리뷰 JSONL 영속 파일 (기본: <store>/portal_reviews.jsonl)\n\
           --coordinator-state <FILE> ops/remote 코디네이터 state.json 또는 workers.json 경로\n\
           --defer-store              빌드 모드: 스토어 파생 인덱스를 만들지 않고 법령·판례·발견 질의를 503 으로 막음 (워커·상태 경로는 서빙)\n\
         \n\
         env:\n\
           KLAW_SERVE_DEFER_STORE    on 이면 --defer-store 와 같은 빌드 모드\n\
         \n\
         env (HTTP):\n\
           KLAW_HTTP_POOL_SIZE        HTTP 워커 스레드 풀 크기 (기본: 가용 코어 4..32, 2..256)\n\
           KLAW_SSE_MAX_CLIENTS       SSE 동시 연결 설정 상한 (기본: 64, 실제 상한은 풀 크기의 절반)\n\
         \n\
         env (--pg-psql 모드):\n\
           KLAW_PG_POOL_SIZE          psql 워커 풀 상한 (기본: 4, 1..32)\n\
           KLAW_PG_PREWARM            기동 시 사전 스폰할 워커 수 (기본: 풀 크기, 0=비활성)\n\
           KLAW_PG_QUERY_TIMEOUT_MS   쿼리 데드라인 ms (기본: 5000)\n\
           KLAW_PG_ACQUIRE_TIMEOUT_MS 풀 고갈 시 대기 한도 ms (기본: 5000)"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        return ExitCode::SUCCESS;
    }

    let mut store_dir: Option<PathBuf> = None;
    let mut bind_addr = String::from("127.0.0.1:8088");
    let mut plane2_snap: Option<PathBuf> = None;
    let mut pg_psql: Option<String> = None;
    let mut openapi_path: Option<PathBuf> = None;
    let mut reviews_file: Option<PathBuf> = None;
    let mut coord_state: Option<PathBuf> = None;
    let mut defer_store = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" if i + 1 < args.len() => {
                store_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--plane2-snapshot" if i + 1 < args.len() => {
                plane2_snap = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--pg-psql" if i + 1 < args.len() => {
                pg_psql = Some(args[i + 1].clone());
                i += 2;
            }
            "--openapi" if i + 1 < args.len() => {
                openapi_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--reviews-file" if i + 1 < args.len() => {
                reviews_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--coordinator-state" if i + 1 < args.len() => {
                coord_state = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--defer-store" => {
                defer_store = true;
                i += 1;
            }
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("klaw-serve: 알 수 없는 인자: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    let Some(sdir) = store_dir else {
        eprintln!("klaw-serve: --store <DIR> 가 필요합니다");
        usage();
        return ExitCode::from(2);
    };

    if plane2_snap.is_some() && pg_psql.is_some() {
        eprintln!("klaw-serve: --plane2-snapshot 과 --pg-psql 은 동시에 지정할 수 없습니다");
        return ExitCode::from(2);
    }

    // 빌드 모드 판정은 Plane 2 적재보다 먼저 한다 (#23). 스냅샷 전체 적재와
    // psql 풀 prewarm 이 먼저 일어나면 RSS 절감 목적이 부분적으로 무효화된다.
    let deferred = match resolve_defer_store(defer_store) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("klaw-serve: {e}");
            return ExitCode::from(1);
        }
    };
    if deferred && (plane2_snap.is_some() || pg_psql.is_some()) {
        eprintln!(
            "klaw-serve: 빌드 모드(--defer-store)에서는 Plane 2 스냅샷 적재와 psql 풀 prewarm 을 건너뜁니다"
        );
        plane2_snap = None;
        pg_psql = None;
    }

    let plane2 = if let Some(sp) = plane2_snap {
        match Plane2Snapshot::load_json(&sp) {
            Ok(snap) => Some(Plane2Backend::Snapshot(snap)),
            Err(e) => {
                eprintln!("klaw-serve: Plane 2 스냅샷 로드 실패: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        pg_psql.map(Plane2Backend::psql)
    };

    if let Some(Plane2Backend::Psql(ref pool)) = plane2 {
        match pool.prewarm() {
            Ok(n) => {
                if n > 0 {
                    println!("klaw-serve: psql pool prewarmed {n} worker(s)");
                }
            }
            Err(e) => {
                eprintln!("klaw-serve: psql 풀 사전 기동 실패: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let resolved_openapi = openapi_path.or_else(|| find_default_openapi_path(&sdir));
    let reviews_explicit = reviews_file.is_some();
    let resolved_reviews = reviews_file.unwrap_or_else(|| sdir.join("portal_reviews.jsonl"));
    let state = match ServeState::load_with_serve_options(
        &sdir,
        plane2,
        resolved_openapi.as_deref(),
        ServeLoadOptions {
            reviews_file: Some(resolved_reviews),
            reviews_file_explicit: reviews_explicit,
            coordinator_state_path: coord_state,
            defer_store: Some(deferred),
            ..ServeLoadOptions::default()
        },
    ) {
        Ok(st) => Arc::new(st),
        Err(e) => {
            eprintln!("klaw-serve: 저장소 초기화 실패: {e}");
            return ExitCode::from(1);
        }
    };

    // 로드맵 S3: 매니페스트 맵·법령 검색 색인은 기동 경로에서 빼고 백그라운드에서 미리 만든다.
    // 이 스레드가 끝나기 전에 관련 요청이 오면 그 요청이 같은 결과를 한 번만 만든다.
    state.spawn_warm_law_derived();
    // 로드맵 S3-후속 3: 지연 적재 규범의 첫 미스는 파일 페이지 미스(=디스크 대기)가 지배한다.
    // 기동 직후 한 번 훑어 페이지 캐시를 데우면 첫 미스가 캐시 적중이 된다(RSS 는 늘지 않는다).
    state.spawn_prefetch_norms();

    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("klaw-serve: {bind_addr} 바인딩 실패: {e}");
            return ExitCode::from(1);
        }
    };

    if let Some(reason) = &state.graph_backing_fallback {
        eprintln!("klaw-serve: 그래프 백킹 폴백 — {reason}");
    }
    println!(
        "klaw-serve: norms mode={} total={} cached_laws={}",
        state.norms.mode(),
        state.norms.total_count(),
        state.norms.cached().0
    );
    println!(
        "klaw-serve listening on http://{} (generation=v{}, snap_date={}, plane2={}, graph_backing={}, store_deferred={})",
        bind_addr,
        state.manifest.version,
        state.manifest.snap_date,
        state.plane2.is_some(),
        state.graph_backing_kind,
        state.store_deferred
    );

    if let Err(e) = serve_listener(listener, state, None) {
        eprintln!("klaw-serve 오류: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
