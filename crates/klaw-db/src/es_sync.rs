//! PostgreSQL es_outbox → Elasticsearch 동기화기 및 전체 재색인기 (`db/es_sync.py` Rust 포팅, #147, #366).

use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::collections::HashMap;

use crate::es_index::{article_row_to_es_doc, EsClient};
use crate::pg_client::{sql_quote_str, PgClient};

/// 같은 consumer 로 동기화·재색인을 돌리는 과정끼리 직렬화하는 잠금 (#911).
/// 잠금이 없으면 한쪽이 옛 조문을 읽고 멈춘 사이 다른 쪽이 삭제·교체를 반영해 워터마크를 올린 뒤,
/// 먼저 쪽이 늦게 bulk 를 써서 삭제됐거나 교체된 문서를 되살리고 워터마크는 지나가 재처리되지 않는다.
/// 내부 `File` 이 닫힐 때 커널이 `flock` 잠금을 자동 해제한다.
pub struct SyncRunLock(#[allow(dead_code)] Option<std::fs::File>);

#[cfg(unix)]
fn libc_free_flock(fd: i32, op: i32) -> i32 {
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    unsafe { flock(fd, op) }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

fn default_es_sync_lock_dir() -> Result<std::path::PathBuf> {
    if let Some(dir) = std::env::var("KLAW_ES_SYNC_LOCK_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(std::path::PathBuf::from)
    {
        std::fs::create_dir_all(&dir).map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
        return Ok(dir);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let uid = current_euid();
        let dir = std::env::temp_dir().join(format!("klaw-es-sync-uid-{uid}"));
        if std::fs::symlink_metadata(&dir).is_err() {
            let mut db = std::fs::DirBuilder::new();
            db.recursive(true).mode(0o700);
            db.create(&dir).map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
        }
        let md = std::fs::symlink_metadata(&dir)
            .map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
        if md.file_type().is_symlink() || !md.is_dir() {
            bail!("잠금 디렉터리 {} 가 정규 디렉터리가 아닙니다", dir.display());
        }
        if md.uid() != uid {
            bail!("잠금 디렉터리 {} 소유자가 현재 사용자({uid})가 아닙니다", dir.display());
        }
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        Ok(dir)
    }
    #[cfg(not(unix))]
    {
        Ok(std::env::temp_dir())
    }
}

fn consumer_lock_path_in(dir: &std::path::Path, consumer: &str) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(consumer.as_bytes());
    let mut hex = String::new();
    for b in h.iter().take(12) {
        hex.push_str(&format!("{b:02x}"));
    }
    // 기본 임시 디렉터리는 다중 UID 가 공유한다. 파일 이름에 UID 를 넣지 않으면
    // 먼저 만든 다른 UID 의 파일 때문에 fs.protected_regular 로 영구 EACCES 가 된다.
    // UID 가 다르면 잠금도 갈리므로, 계정을 넘나드는 직렬화가 필요하면
    // KLAW_ES_SYNC_LOCK_DIR 을 공유 디렉터리로 지정해야 한다(네임스페이스 간도 마찬가지).
    #[cfg(unix)]
    let uid = unsafe { libc_getuid() };
    #[cfg(not(unix))]
    let uid = 0u32;
    dir.join(format!("klaw-es-sync-{uid}-{hex}.lock"))
}

fn consumer_lock_path(consumer: &str) -> Result<std::path::PathBuf> {
    let dir = default_es_sync_lock_dir()?;
    Ok(consumer_lock_path_in(&dir, consumer))
}

/// 심볼릭 링크를 따라가지 않고 정규 잠금 파일을 연다 (#911).
fn open_lock_file_no_follow(path: &std::path::Path) -> Result<std::fs::File> {
    for _ in 0..8 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(f) => return Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let sm = match std::fs::symlink_metadata(path) {
                    Ok(m) => m,
                    Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e2) => {
                        return Err(anyhow::anyhow!("잠금 파일 {} 확인 실패: {e2}", path.display()))
                    }
                };
                if sm.file_type().is_symlink() || !sm.file_type().is_file() {
                    bail!("잠금 파일 {} 자리에 심볼릭 링크 또는 비정규 항목이 있습니다", path.display());
                }
                let f = match std::fs::OpenOptions::new().read(true).write(true).open(path) {
                    Ok(f) => f,
                    Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e2) => {
                        return Err(anyhow::anyhow!("잠금 파일 {} 열기 실패: {e2}", path.display()))
                    }
                };
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let fm = f
                        .metadata()
                        .map_err(|e2| anyhow::anyhow!("잠금 파일 {} 메타데이터 실패: {e2}", path.display()))?;
                    if !fm.file_type().is_file() || fm.dev() != sm.dev() || fm.ino() != sm.ino() {
                        continue;
                    }
                }
                return Ok(f);
            }
            Err(e) => return Err(anyhow::anyhow!("잠금 파일 {} 열기 실패: {e}", path.display())),
        }
    }
    bail!("잠금 파일 {} 를 안전하게 열지 못했습니다", path.display())
}

#[cfg(unix)]
fn libc_getuid() -> u32 {
    extern "C" {
        fn getuid() -> u32;
    }
    unsafe { getuid() }
}

#[cfg(test)]
fn try_acquire_consumer_lock(consumer: &str) -> Result<Option<SyncRunLock>> {
    check_consumer(consumer)?;
    let path = consumer_lock_path(consumer)?;
    let f = open_lock_file_no_follow(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        loop {
            if libc_free_flock(f.as_raw_fd(), 2 | 4) == 0 {
                return Ok(Some(SyncRunLock(Some(f))));
            }
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(anyhow::anyhow!("flock {}: {e}", path.display()));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = f;
        Ok(Some(SyncRunLock(None)))
    }
}

pub fn acquire_consumer_lock(consumer: &str) -> Result<SyncRunLock> {
    check_consumer(consumer)?;
    let path = consumer_lock_path(consumer)?;
    let f = open_lock_file_no_follow(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        loop {
            if libc_free_flock(f.as_raw_fd(), 2) == 0 {
                return Ok(SyncRunLock(Some(f)));
            }
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow::anyhow!("flock {}: {e}", path.display()));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = f;
        Ok(SyncRunLock(None))
    }
}

fn articles_by_mst_sql(mst: &str) -> String {
    format!(
        "SELECT a.mst, a.law_id, l.kind, l.level, v.name AS law_name, \
         a.part, a.jo, a.jo_br, a.ord, \
         to_char(v.promulgated, 'YYYY-MM-DD') AS promulgated, \
         to_char(v.effective, 'YYYY-MM-DD') AS effective, \
         a.valid::text AS valid, a.title, a.body, a.text \
         FROM public.article a JOIN public.law_version v ON v.mst = a.mst JOIN public.law l ON l.law_id = a.law_id \
         WHERE a.mst = {} ORDER BY a.part, a.jo, a.jo_br, a.ord",
        sql_quote_str(mst)
    )
}

fn all_articles_page_sql(
    mst: &str,
    part: &str,
    jo: i64,
    jo_br: i64,
    ord: i64,
    limit: usize,
) -> String {
    format!(
        "SELECT a.mst, a.law_id, l.kind, l.level, v.name AS law_name, \
         a.part, a.jo, a.jo_br, a.ord, \
         to_char(v.promulgated, 'YYYY-MM-DD') AS promulgated, \
         to_char(v.effective, 'YYYY-MM-DD') AS effective, \
         a.valid::text AS valid, a.title, a.body, a.text \
         FROM public.article a JOIN public.law_version v ON v.mst = a.mst JOIN public.law l ON l.law_id = a.law_id \
         WHERE (a.mst, a.part, a.jo, a.jo_br, a.ord) > ({}, {}, {jo}, {jo_br}, {ord}) \
         ORDER BY a.mst, a.part, a.jo, a.jo_br, a.ord LIMIT {limit}",
        sql_quote_str(mst),
        sql_quote_str(part)
    )
}

/// consumer 이름이 비어 있으면 거부한다. 빈 consumer 는 워터마크 행을
/// 의도한 consumer 와 분리해 같은 이벤트를 다시 처리하거나 건너뛰게 만든다 (#740).
fn check_consumer(consumer: &str) -> Result<()> {
    if consumer.trim().is_empty() {
        bail!("--consumer 가 비어 있습니다");
    }
    Ok(())
}

/// JSON 값이 0 이상의 정수인지 검사한다. null·실수·문자열을 0 으로 접지 않는다 (#740).
fn parse_nonnegative_i64(value: &Value, what: &str) -> Result<i64> {
    let Some(v) = value.as_i64() else {
        bail!("{what} 가 정수가 아닙니다: {value}");
    };
    if v < 0 {
        bail!("{what} 가 음수입니다: {v}");
    }
    Ok(v)
}

/// `sync_state` 조회 결과를 해석한다. 행이 없는 것만 정상 초기 상태(0)이고,
/// 행은 있는데 `last_seq` 가 null·비정수·음수이면 손상으로 보고 오류를 낸다 (#740).
#[cfg(test)]
fn parse_last_seq_value(val: Option<&Value>) -> Result<i64> {
    match val {
        None => Ok(0),
        Some(v) => parse_nonnegative_i64(v, "sync_state.last_seq"),
    }
}

/// `sync_state` 한 행의 워터마크와 마지막으로 기록한 색인 이름.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SyncState {
    last_seq: i64,
    index_name: String,
}

/// `sync_state` 행을 해석한다. 행이 없는 것만 정상 초기 상태(0·빈 이름)이고,
/// 행은 있는데 `last_seq` 가 null·비정수·음수이거나 `index_name` 이 문자열이
/// 아니면 손상으로 보고 오류를 낸다 (#740, #879). 스키마에서 `index_name` 은
/// `text NOT NULL DEFAULT ''` 라 null 은 레거시 초기 상태가 아니라 손상이며,
/// 빈 이름으로 접으면 어느 색인에 적용됐는지 모르는 워터마크를 대상 색인의
/// 것으로 확정하게 된다. 칸 자체가 없는 옛 모양만 빈 이름으로 받는다.
fn parse_sync_state_row(row: Option<&Value>) -> Result<SyncState> {
    let Some(row) = row else {
        return Ok(SyncState {
            last_seq: 0,
            index_name: String::new(),
        });
    };
    let Some(obj) = row.as_object() else {
        bail!("sync_state 행이 객체가 아닙니다: {row}");
    };
    let Some(last_seq_value) = obj.get("last_seq") else {
        bail!("sync_state 행에 last_seq 칸이 없습니다: {row}");
    };
    let last_seq = parse_nonnegative_i64(last_seq_value, "sync_state.last_seq")?;
    let index_name = match obj.get("index_name") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => bail!("sync_state.index_name 이 문자열이 아닙니다: {other}"),
    };
    Ok(SyncState {
        last_seq,
        index_name,
    })
}

fn get_sync_state(pg: &PgClient, consumer: &str) -> Result<SyncState> {
    check_consumer(consumer)?;
    let rows = pg.query_json(&format!(
        "SELECT last_seq, index_name FROM public.sync_state WHERE consumer = {} LIMIT 1",
        sql_quote_str(consumer)
    ))?;
    parse_sync_state_row(rows.first())
}

#[allow(dead_code)]
pub fn get_last_seq(pg: &PgClient, consumer: &str) -> Result<i64> {
    Ok(get_sync_state(pg, consumer)?.last_seq)
}

/// 워터마크 기록 SQL. `index_name` 은 이 기록의 `last_seq` 가 기존 값 이상일 때만
/// 갱신한다. 늦게 끝난 옛 과정이 뒤처진 `last_seq` 로 새 색인 이름을 되돌리지
/// 못하게 하기 위함이다 (#740).
///
/// 기존 `last_seq` 가 NULL 인 행에서 `GREATEST(NULL, 42)` 가 NULL 이 되어 값이
/// 남지 않던 문제를 막도록 `COALESCE` 로 비교한다 (#879).
fn set_sync_state_sql(consumer: &str, last_seq: i64, index_name: &str) -> String {
    set_sync_state_sql_inner(consumer, last_seq, index_name, false)
}

/// 일반 배치 기록은 기존 색인과 같거나 비어 있을 때만 갱신한다. 별칭 전환
/// 전에 시작해 옛 색인을 대상으로 늦게 끝난 동기화가 새 색인으로 확정된
/// 워터마크를 옛 색인으로 되돌리고, 새 색인에 없는 이벤트를 처리 완료로
/// 기록하는 것을 막기 위함이다. 옛 별칭 이름을 구체 색인으로 고정하는
/// 경로만 `allow_index_change` 로 예외를 허용한다.
fn set_sync_state_sql_inner(
    consumer: &str,
    last_seq: i64,
    index_name: &str,
    allow_index_change: bool,
) -> String {
    format!(
        "INSERT INTO public.sync_state (consumer, last_seq, index_name, updated_at) VALUES ({}, {last_seq}, {}, now()) \
         ON CONFLICT (consumer) DO UPDATE SET last_seq = GREATEST(COALESCE(public.sync_state.last_seq, 0), EXCLUDED.last_seq), \
         index_name = CASE WHEN EXCLUDED.index_name <> '' AND EXCLUDED.last_seq >= COALESCE(public.sync_state.last_seq, 0) \
         THEN EXCLUDED.index_name ELSE public.sync_state.index_name END, \
         updated_at = now() \
         WHERE {allow_index_change} OR public.sync_state.index_name = '' \
         OR public.sync_state.index_name = EXCLUDED.index_name;",
        sql_quote_str(consumer),
        sql_quote_str(index_name)
    )
}

/// 동기화 워터마크를 기록한다. `last_seq` 는 단조 증가만 한다 (#695).
/// 같은 consumer 를 두 과정이 돌려 늦게 끝난 쪽이 뒤처진 값으로 덮어써도 이벤트를 건너뛰지 않는다.
pub fn set_sync_state(
    pg: &PgClient,
    consumer: &str,
    last_seq: i64,
    index_name: &str,
) -> Result<()> {
    check_consumer(consumer)?;
    if last_seq < 0 {
        bail!("last_seq 가 음수입니다: {last_seq}");
    }
    if !index_name.is_empty() {
        check_index_name("index_name", index_name)?;
    }
    pg.execute_script(&set_sync_state_sql(consumer, last_seq, index_name))
}

/// 옛 별칭 이름을 같은 단일 대상 색인으로 고정할 때만 쓰는 기록 경로.
fn set_sync_state_allow_index_change(
    pg: &PgClient,
    consumer: &str,
    last_seq: i64,
    index_name: &str,
) -> Result<()> {
    check_consumer(consumer)?;
    if last_seq < 0 {
        bail!("last_seq 가 음수입니다: {last_seq}");
    }
    check_index_name("index_name", index_name)?;
    pg.execute_script(&set_sync_state_sql_inner(
        consumer,
        last_seq,
        index_name,
        true,
    ))
}

/// 전체 재색인 별칭 전환 직후나 보조 consumer 초기화처럼 대상 색인과 기준 워터마크를
/// 권위 있게 확정해야 할 때 쓰는 SQL. `es-sync prune` 으로 `es_outbox` 가 비워진 뒤
/// 재색인하거나 기존 보조 행이 남아 있어도 새 색인 이름과 워터마크가 정확히 기록된다 (#879).
fn overwrite_sync_state_sql(consumer: &str, last_seq: i64, index_name: &str) -> String {
    format!(
        "INSERT INTO public.sync_state (consumer, last_seq, index_name, updated_at) VALUES ({}, {last_seq}, {}, now()) \
         ON CONFLICT (consumer) DO UPDATE SET last_seq = EXCLUDED.last_seq, \
         index_name = EXCLUDED.index_name, \
         updated_at = now();",
        sql_quote_str(consumer),
        sql_quote_str(index_name)
    )
}

fn overwrite_sync_state(
    pg: &PgClient,
    consumer: &str,
    last_seq: i64,
    index_name: &str,
) -> Result<()> {
    check_consumer(consumer)?;
    if last_seq < 0 {
        bail!("last_seq 가 음수입니다: {last_seq}");
    }
    if !index_name.is_empty() {
        check_index_name("index_name", index_name)?;
    }
    pg.execute_script(&overwrite_sync_state_sql(consumer, last_seq, index_name))
}

/// 동기화 대상이 별칭이면 실제 단일 대상 색인으로 풀어낸다 (#879).
/// `reindex --new-index articles_v1 --alias articles` 뒤 `sync --target articles` 가
/// 워터마크 색인(`articles_v1`)과 어긋나 실패하거나, 별칭 이름을 워터마크에 적어
/// 재색인 없는 별칭 전환을 놓치는 문제를 함께 막는다.
fn resolve_sync_target_index(es: &EsClient, target_index: &str) -> Result<String> {
    let alias_targets = es.get_alias_targets(target_index)?;
    match alias_targets.as_slice() {
        [] => Ok(target_index.to_string()),
        [only] => Ok(only.clone()),
        many => bail!(
            "대상 별칭 ({target_index}) 이 여러 색인({many:?})을 가리켜 동기화 대상을 하나로 특정할 수 없습니다"
        ),
    }
}

/// 재색인 따라잡기용 보조 consumer 행을 정리한다.
fn delete_sync_state(pg: &PgClient, consumer: &str) -> Result<()> {
    check_consumer(consumer)?;
    pg.execute_script(&format!(
        "DELETE FROM public.sync_state WHERE consumer = {};",
        sql_quote_str(consumer)
    ))
}

/// 비정상 종료로 남은 같은 consumer 의 옛 재색인 보조 행을 정리한다.
/// 남으면 `klaw_outbox_prune` 의 `min(last_seq)` 상한에 걸려 outbox 정리가
/// 오류 없이 영구 정지한다. 이번 재색인의 보조 행(`keep`)은 건드리지 않고,
/// 동시 재색인의 살아 있는 행을 지우지 않도록 1시간 넘게 갱신되지 않은
/// 행만 지운다(적재 루프가 페이지마다 보조 행을 갱신해 임대를 연장한다).
/// LIKE 패턴 대신 접두사 동등 비교를 써 consumer 이름의 `%`·`_` 를 이스케이프할
/// 필요가 없게 한다.
fn delete_stale_reindex_consumers(pg: &PgClient, consumer: &str, keep: &str) -> Result<()> {
    check_consumer(consumer)?;
    let prefix = format!("{consumer}#reindex:");
    pg.execute_script(&format!(
        "DELETE FROM public.sync_state WHERE consumer <> {} AND left(consumer, {}) = {} \
         AND updated_at < now() - interval '1 hour';",
        sql_quote_str(keep),
        prefix.chars().count(),
        sql_quote_str(&prefix)
    ))
}

/// 별칭 전환 뒤 본 consumer 워터마크를 새 색인으로 확정한다.
///
/// 병행 동기화가 옛 색인에서 본 consumer 를 따라잡기 지점보다 전진시켰어도
/// 확정값은 따라잡기 지점이다. 새 색인에는 그 사이 이벤트가 적용되지 않았으므로
/// 다음 동기화가 그 구간을 새 색인에 다시 적용해야 하고, 확정 전까지 보조
/// consumer 행이 남아 prune 상한을 따라잡기 지점 이하로 묶어 그 이벤트가
/// 지워지지 않는다. 이미 같은 새 색인으로 더 전진한 확정값이 있으면 되돌리지
/// 않는다.
fn confirm_reindex_watermark(
    pg: &PgClient,
    consumer: &str,
    catchup_last_seq: i64,
    new_index: &str,
    allowed_prior_indexes: &[String],
) -> Result<()> {
    let current = get_sync_state(pg, consumer)?;
    if current.index_name == new_index && current.last_seq >= catchup_last_seq {
        return Ok(());
    }
    // 읽고-쓰는 사이 다른 재색인이 다른 색인으로 확정했으면 그 확정을
    // 되돌리지 않도록, 기존 색인이 시작 시점 값·초기 별칭 대상·새 색인·빈
    // 이름 중 하나일 때만 원자적으로 갱신하고 실제 적용을 RETURNING 으로
    // 확인한다.
    let mut allowed: Vec<String> = allowed_prior_indexes.to_vec();
    for name in [new_index, ""] {
        if !allowed.iter().any(|a| a == name) {
            allowed.push(name.to_string());
        }
    }
    let allowed_sql = allowed
        .iter()
        .map(|name| sql_quote_str(name))
        .collect::<Vec<_>>()
        .join(", ");
    let applied = pg.execute_returning(&format!(
        "INSERT INTO public.sync_state (consumer, last_seq, index_name, updated_at) VALUES ({}, {catchup_last_seq}, {}, now()) \
         ON CONFLICT (consumer) DO UPDATE SET last_seq = EXCLUDED.last_seq, \
         index_name = EXCLUDED.index_name, updated_at = now() \
         WHERE public.sync_state.index_name IN ({allowed_sql}) \
         RETURNING last_seq;",
        sql_quote_str(consumer),
        sql_quote_str(new_index)
    ))?;
    if applied.trim().is_empty() {
        bail!(
            "본 consumer 워터마크가 다른 색인으로 이미 확정돼 있어 낡은 재색인 확정을 거부합니다"
        );
    }
    Ok(())
}

/// 정리 결과를 해석한다. 삭제 건수가 null·비정수·음수이면 0 으로 보고하지 않고
/// 오류를 내며, `kept_from_seq` 는 넘침을 검사한다. `i64::MAX` 다음 값은
/// 표현할 수 없으므로 포화시켜 거짓 값을 보고하지 않는다 (#740).
fn parse_prune_counts(
    deleted: Option<&Value>,
    up_to: Option<&Value>,
    keep_seq: Option<i64>,
) -> Result<(i64, i64)> {
    let Some(deleted) = deleted else {
        bail!("klaw_outbox_prune 결과가 없습니다");
    };
    let deleted = parse_nonnegative_i64(deleted, "klaw_outbox_prune 삭제 건수")?;
    let Some(up_to) = up_to else {
        bail!("sync_state 최소 last_seq 조회 결과가 없습니다");
    };
    let up_to = parse_nonnegative_i64(up_to, "sync_state 최소 last_seq")?;
    // keep_seq 가 min(last_seq) 보다 크면 실제 삭제 상한은 min 쪽이다.
    let up_to = keep_seq.map_or(up_to, |keep| up_to.min(keep));
    let kept_from_seq = up_to
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("kept_from_seq 가 i64 범위를 넘습니다: last_seq={up_to}"))?;
    Ok((deleted, kept_from_seq))
}

/// 처리된 outbox 행을 정리한다. 자기 consumer 만이 아니라 모든 consumer 가 지나간 지점까지만 지운다 (#695).
pub fn prune_outbox(pg: &PgClient, keep_seq: Option<i64>) -> Result<Value> {
    if let Some(v) = keep_seq {
        if v < 0 {
            bail!("--keep-seq 는 0 이상의 정수여야 함: {v}");
        }
    }
    let keep = match keep_seq {
        Some(v) => v.to_string(),
        None => "NULL::bigint".to_string(),
    };
    // 재색인을 다시 돌리지 않아도 비정상 종료로 남은 낡은 보조 행이 prune 을
    // 영구히 막지 않게, 1시간 넘게 갱신되지 않은 보조 행을 먼저 회수한다.
    pg.execute_script(
        "DELETE FROM public.sync_state WHERE consumer LIKE '%#reindex:%' \
         AND updated_at < now() - interval '1 hour';",
    )?;
    let deleted = pg.query_scalar(&format!(
        "SELECT public.klaw_outbox_prune({keep}) AS deleted"
    ))?;
    let last_seq =
        pg.query_scalar("SELECT COALESCE(min(last_seq), 0) AS up_to FROM public.sync_state")?;
    let (deleted, kept_from_seq) = parse_prune_counts(deleted.as_ref(), last_seq.as_ref(), keep_seq)?;
    Ok(json!({"deleted": deleted, "kept_from_seq": kept_from_seq}))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboxOp {
    Upsert,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutboxEvent {
    seq: i64,
    mst: String,
    op: OutboxOp,
}

/// outbox 행 하나를 검증한다. 알 수 없는 `op` 를 upsert 로, 비거나 없는 `mst` 를
/// 빈 문자열로, 없거나 비정수인 `seq` 를 0 으로 접으면 워터마크만 전진하고
/// 실제 변경은 사라지므로 모두 오류로 낸다 (#740).
fn parse_outbox_event(ev: &Value) -> Result<OutboxEvent> {
    let Some(seq_value) = ev.get("seq") else {
        bail!("es_outbox 행에 seq 가 없습니다: {ev}");
    };
    let seq = parse_nonnegative_i64(seq_value, "es_outbox.seq")?;
    let mst = match ev.get("mst").and_then(Value::as_str) {
        Some(mst) if !mst.trim().is_empty() => mst.to_string(),
        _ => bail!("es_outbox 행(seq={seq})의 mst 가 비었거나 문자열이 아닙니다: {ev}"),
    };
    let op = match ev.get("op").and_then(Value::as_str) {
        Some("upsert") => OutboxOp::Upsert,
        Some("delete") => OutboxOp::Delete,
        other => bail!("es_outbox 행(seq={seq})의 op 를 알 수 없습니다: {other:?}"),
    };
    Ok(OutboxEvent { seq, mst, op })
}

/// 배치 전체를 부수효과 전에 검증한다. 접혀 사라지는 중간 이벤트라도 손상이면
/// 오류를 내 워터마크가 그 seq 를 지나가지 못하게 하고, seq 가 워터마크보다
/// 크고 엄격히 증가하는지도 확인한다 (#740).
fn parse_outbox_batch(rows: &[Value], last_seq: i64) -> Result<Vec<OutboxEvent>> {
    let mut events = Vec::with_capacity(rows.len());
    let mut prev_seq = last_seq;
    for row in rows {
        let ev = parse_outbox_event(row)?;
        if ev.seq <= prev_seq {
            bail!(
                "es_outbox seq 가 워터마크·이전 행보다 크지 않습니다: seq={}, prev={prev_seq}",
                ev.seq
            );
        }
        prev_seq = ev.seq;
        events.push(ev);
    }
    Ok(events)
}

/// 문서 수 순변화를 누적한다. upsert 전 선삭제 건수까지 빼야 전체 재색인 뒤
/// `es_count` 와 정확히 대조할 수 있다 (#740).
fn add_doc_delta(net: &mut i64, added: usize, removed: usize) -> Result<()> {
    let added = i64::try_from(added)
        .map_err(|_| anyhow::anyhow!("문서 수가 i64 범위를 넘습니다: {added}"))?;
    let removed = i64::try_from(removed)
        .map_err(|_| anyhow::anyhow!("문서 수가 i64 범위를 넘습니다: {removed}"))?;
    *net = net
        .checked_add(added)
        .and_then(|v| v.checked_sub(removed))
        .ok_or_else(|| anyhow::anyhow!("문서 수 순변화가 i64 범위를 넘습니다"))?;
    Ok(())
}

pub fn sync_outbox(
    pg: &PgClient,
    es: &EsClient,
    target_index: &str,
    consumer: &str,
    batch_size: usize,
    bulk_chunk: usize,
) -> Result<Value> {
    Ok(sync_outbox_inner(pg, es, target_index, consumer, batch_size, bulk_chunk)?.report)
}

struct SyncOutcome {
    report: Value,
    net_docs_delta: i64,
    last_seq: i64,
}

/// 동기화 결과와 대상 색인 문서 수 순변화·최종 워터마크를 함께 돌려준다.
/// 순변화는 전체 재색인의 별칭 전환 전 건수 대조에만 쓰고 공개 출력 모양은 바꾸지 않는다.
fn sync_outbox_inner(
    pg: &PgClient,
    es: &EsClient,
    target_index: &str,
    consumer: &str,
    batch_size: usize,
    bulk_chunk: usize,
) -> Result<SyncOutcome> {
    let _lock = acquire_consumer_lock(consumer)?;
    sync_outbox_inner_unlocked(pg, es, target_index, consumer, batch_size, bulk_chunk)
}

fn sync_outbox_inner_unlocked(
    pg: &PgClient,
    es: &EsClient,
    target_index: &str,
    consumer: &str,
    batch_size: usize,
    bulk_chunk: usize,
) -> Result<SyncOutcome> {
    // 쉼표 목록·와일드카드·상위 경로 형태가 색인 이름 하나로 둔갑하지 못하게 한다 (#740).
    check_index_name("--target", target_index)?;
    check_consumer(consumer)?;
    if batch_size == 0 {
        bail!("batch_size는 1 이상이어야 함");
    }
    let state = get_sync_state(pg, consumer)?;
    let resolved_target = resolve_sync_target_index(es, target_index)?;
    // 워터마크가 다른 색인을 기준으로 기록돼 있으면, 이 색인은 그 뒤 변경을 받지
    // 못한 채 events: 0 으로 성공 보고하게 된다. 별칭이면 실제 대상 색인으로 풀어
    // 비교하고, 기존 행이 옛 별칭 이름을 담고 있던 경우에는 같은 단일 색인을 가리킬
    // 때만 구체 색인 이름으로 고정한다 (#879).
    if !state.index_name.is_empty() && state.index_name != resolved_target {
        let legacy_alias_matches = check_index_name("sync_state.index_name", &state.index_name)
            .is_ok()
            && es
                .get_alias_targets(&state.index_name)
                .map(|ts| ts.as_slice() == [resolved_target.as_str()])
                .unwrap_or(false);
        if !legacy_alias_matches {
            bail!(
                "동기화 워터마크({consumer})가 가리키는 색인({})과 대상 색인({resolved_target})이 다릅니다. 새 색인을 만들었다면 먼저 해당 색인을 동기화하거나 재색인하세요",
                state.index_name
            );
        }
        set_sync_state_allow_index_change(pg, consumer, state.last_seq, &resolved_target)?;
    }
    let target_index = resolved_target.as_str();
    let mut last_seq = state.last_seq;
    let mut events_processed = 0usize;
    let mut docs_upserted = 0usize;
    let mut docs_deleted = 0usize;
    let mut net_docs_delta = 0i64;
    // 이전 실행이나 직전 배치의 미-refresh 버퍼 문서를 _delete_by_query 가 놓치지 않도록 배치 시작 전 1회 refresh 를 보장한다 (#620).
    let mut dirty_since_refresh = true;

    loop {
        let rows = pg.query_json(&format!(
            "SELECT seq, mst, op FROM public.es_outbox WHERE seq > {last_seq} ORDER BY seq ASC LIMIT {batch_size}"
        ))?;
        if rows.is_empty() {
            break;
        }
        // 검증이 끝나기 전에는 refresh·삭제·워터마크 전진 어느 것도 하지 않는다.
        let events = parse_outbox_batch(&rows, last_seq)?;
        let batch_events = events.len();
        let batch_max_seq = events.last().map(|ev| ev.seq).unwrap_or(last_seq);

        // 같은 배치 내 동일 mst 에 대한 중간 이벤트(예: upsert 직후 delete 또는 재-upsert)는 최신 seq 최종 상태 1건으로 접는다 (#620).
        // 검증에서 seq 증가를 확인했으므로 접은 뒤에도 seq 순서는 유지된다.
        let mut latest_idx_by_mst: HashMap<&str, usize> = HashMap::with_capacity(events.len());
        for (idx, ev) in events.iter().enumerate() {
            latest_idx_by_mst.insert(ev.mst.as_str(), idx);
        }
        let coalesced: Vec<&OutboxEvent> = events
            .iter()
            .enumerate()
            .filter_map(|(idx, ev)| {
                (latest_idx_by_mst.get(ev.mst.as_str()) == Some(&idx)).then_some(ev)
            })
            .collect();

        // 다른 프로세스가 이 색인에 넣었지만 아직 refresh 하지 않은 문서는
        // _delete_by_query 가 보지 못해 유령으로 남을 수 있으므로, 배치마다
        // 삭제 전에 refresh 해 최신 문서를 조회 대상에 넣는다 (#879). 기본
        // 배치 크기는 200 이고 `--batch-size` 로 조절할 수 있어, refresh 를
        // 건너뛰어 얻는 처리량보다 삭제 가시성을 우선한다.
        if !coalesced.is_empty() {
            es.refresh(target_index)?;
            dirty_since_refresh = false;
        }

        for ev in coalesced {
            match ev.op {
                OutboxOp::Delete => {
                    // _delete_by_query 는 refresh 를 하지 않는다. 삭제만 있는
                    // 동기화도 최종 refresh 를 거쳐야 검색에서 사라진다 (#879).
                    let deleted = es.delete_by_mst(target_index, &ev.mst)?;
                    dirty_since_refresh = true;
                    docs_deleted += deleted;
                    add_doc_delta(&mut net_docs_delta, 0, deleted)?;
                }
                OutboxOp::Upsert => {
                    let replaced = es.delete_by_mst(target_index, &ev.mst)?;
                    dirty_since_refresh = true;
                    add_doc_delta(&mut net_docs_delta, 0, replaced)?;
                    let art_rows = pg.query_json(&articles_by_mst_sql(&ev.mst))?;
                    let mut docs = Vec::with_capacity(art_rows.len());
                    for r in &art_rows {
                        docs.push(article_row_to_es_doc(r, ev.seq)?);
                    }
                    for chunk in docs.chunks(bulk_chunk.max(1)) {
                        let n = es.bulk_upsert(target_index, chunk)?;
                        // 문서가 0건인 upsert 도 선삭제를 했으므로 refresh 가 필요하다.
                        dirty_since_refresh = true;
                        docs_upserted += n;
                        add_doc_delta(&mut net_docs_delta, n, 0)?;
                    }
                }
            }
        }
        last_seq = batch_max_seq;
        events_processed += batch_events;
        // refresh 가 끝난 뒤에야 워터마크를 전진시킨다. 최종 refresh 가 실패한
        // 실행을 재실행하면 남은 이벤트가 없더라도 워터마크가 아직 이 배치에
        // 머물러 있어 다시 처리·refresh 한다 (#879).
        if dirty_since_refresh {
            es.refresh(target_index)?;
            dirty_since_refresh = false;
        }
        set_sync_state(pg, consumer, last_seq, target_index)?;
    }
    Ok(SyncOutcome {
        report: json!({
            "events": events_processed,
            "upserted": docs_upserted,
            "deleted": docs_deleted,
            "last_seq": last_seq,
        }),
        net_docs_delta,
        last_seq,
    })
}

/// 색인·별칭 이름 하나인지 검사한다. Elasticsearch 이름 규칙(소문자·숫자·`.`, `_`, `-`,
/// `_`·`-`·`+` 로 시작 불가)을 강제해 `articles_v1,articles_v2` 나 `articles_v1*` 같은
/// 목록·와일드카드가 활성 색인 보호를 비껴가지 못하게 한다 (#620).
pub fn check_index_name(what: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("{what} 가 비어 있습니다");
    }
    if name.len() > 255 {
        bail!("{what} ({name}) 가 255바이트를 넘습니다");
    }
    if name == "." || name == ".." {
        bail!("{what} ({name}) 는 색인 이름으로 쓸 수 없습니다");
    }
    if name.starts_with('_') || name.starts_with('-') || name.starts_with('+') {
        bail!("{what} ({name}) 는 '_'·'-'·'+' 로 시작할 수 없습니다");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("{what} ({name}) 에는 소문자·숫자·'.'·'_'·'-' 만 쓸 수 있습니다");
    }
    Ok(())
}

/// 전체 재색인의 시작 워터마크 조회. 쓰기 잠금을 먼저 잡는 함수를 쓴다 (#695).
/// `max(seq)` 를 직접 읽으면, 그 시점에 아직 커밋되지 않은 낮은 seq 이벤트를
/// 재색인 본문도 따라잡기 동기화도 놓칠 수 있다.
fn start_seq_sql() -> &'static str {
    "SELECT public.klaw_outbox_start_seq() AS start_seq"
}

/// 전체 재색인 시작 워터마크를 해석한다. 행 없음·null·비정수·음수를 0 으로 접으면
/// 따라잡기 동기화가 이미 반영된 이벤트를 다시 처리하거나, 반대로 시작점을
/// 잃은 채 별칭을 전환할 수 있으므로 모두 오류로 낸다 (#740).
fn parse_start_seq_value(val: Option<&Value>) -> Result<i64> {
    let Some(val) = val else {
        bail!("klaw_outbox_start_seq 결과가 없습니다");
    };
    parse_nonnegative_i64(val, "klaw_outbox_start_seq")
}

/// 별칭 전환 전에 새 색인의 실제 문서 수가 재색인 건수에 따라잡기 순변화를
/// 더한 값과 같은지 대조한다. 어긋나면 기대 건수를 오류로 돌려 전환을 막는다 (#740).
fn check_reindex_count(
    reindexed_docs: usize,
    catchup_net_delta: i64,
    es_count: i64,
) -> Result<i64> {
    if es_count < 0 {
        bail!("새 색인 문서 수가 음수입니다: {es_count}");
    }
    let reindexed = i64::try_from(reindexed_docs)
        .map_err(|_| anyhow::anyhow!("재색인 문서 수가 i64 범위를 넘습니다: {reindexed_docs}"))?;
    let expected = reindexed
        .checked_add(catchup_net_delta)
        .ok_or_else(|| anyhow::anyhow!("기대 문서 수가 i64 범위를 넘습니다"))?;
    if expected < 0 || es_count != expected {
        bail!(
            "새 색인 문서 수가 재색인·따라잡기 건수와 어긋납니다: es_count={es_count}, \
             reindexed_docs={reindexed_docs}, catchup_net_delta={catchup_net_delta}, expected={expected}"
        );
    }
    Ok(expected)
}

pub fn full_reindex(
    pg: &PgClient,
    es: &EsClient,
    new_index: &str,
    alias: &str,
    consumer: &str,
    user_dictionary: Option<&str>,
    page_size: usize,
    drop_old: bool,
) -> Result<Value> {
    if page_size == 0 {
        bail!("page_size 는 1 이상이어야 합니다");
    }
    check_consumer(consumer)?;
    // 이름 하나가 아니면 아래 활성 색인 보호(문자열 동등 비교)를 비껴갈 수 있으므로 먼저 거부한다.
    check_index_name("--new-index", new_index)?;
    check_index_name("--alias", alias)?;
    if new_index == alias {
        bail!("--new-index ({new_index}) 는 --alias ({alias}) 와 같을 수 없습니다");
    }
    let _lock = acquire_consumer_lock(consumer)?;
    let active_targets = es.get_alias_targets(alias)?;
    let catchup_consumer = format!("{consumer}#reindex:{new_index}");
    if active_targets.iter().any(|idx| idx == new_index) {
        // 별칭은 전환됐지만 본 consumer 확정에 실패해 보조 행이 남은 경우,
        // 같은 재색인 재실행이 그 행으로 확정을 마치고 정리한다. 보조 행이
        // 없으면 활성 색인 선삭제 보호를 그대로 적용한다.
        let aux = get_sync_state(pg, &catchup_consumer)?;
        if aux.index_name != new_index {
            bail!(
                "--new-index ({new_index}) 가 활성 별칭 ({alias}) 대상이므로 선삭제할 수 없습니다"
            );
        }
        let current = get_sync_state(pg, consumer)?;
        if current.index_name != new_index || current.last_seq < aux.last_seq {
            overwrite_sync_state(pg, consumer, aux.last_seq, new_index)?;
        }
        delete_sync_state(pg, &catchup_consumer)?;
        return Ok(json!({
            "new_index": new_index,
            "alias": alias,
            "recovered": true,
            "last_seq": aux.last_seq,
        }));
    }
    let initial_alias_targets = active_targets.clone();
    // `es-sync prune` 으로 outbox 가 비워진 뒤에도 기존 consumer 가 이미 도달한 워터마크보다
    // 낮은 값(0)으로 되돌아가지 않게 쓰기 잠금 획득 전에 기존 상태를 먼저 읽는다 (#879).
    let prior_state = get_sync_state(pg, consumer)?;
    let mut confirm_allowed = initial_alias_targets.clone();
    if !prior_state.index_name.is_empty() {
        confirm_allowed.push(prior_state.index_name.clone());
    }
    let start_seq_value = pg.query_scalar(start_seq_sql())?;
    let start_seq = parse_start_seq_value(start_seq_value.as_ref())?.max(prior_state.last_seq);
    // 본문 적재 중에 다른 과정이 `es-sync prune` 을 돌려도 `start_seq` 이후 이벤트가
    // 지워지지 않도록 보조 consumer 를 재색인 시작 시점에 곧바로 등록한다 (#879).
    // 이전 재색인이 비정상 종료해 남은 보조 행이 prune 을 영구히 막지 않게
    // 이번 보조 행을 등록하기 전에 정리한다.
    delete_stale_reindex_consumers(pg, consumer, &catchup_consumer)?;
    overwrite_sync_state(pg, &catchup_consumer, start_seq, new_index)?;
    // 별칭은 전환됐는데 본 consumer 확정에 실패하면 보조 행을 지우지 않는다.
    // 보조 행이 prune 상한을 따라잡기 지점에 묶어 두어야 재실행 때 필요한
    // 이벤트가 남아 있다.
    let mut keep_catchup = false;
    let result = (|| -> Result<Value> {
        // 재실행 시 잔류 문서가 남지 않도록 기존 대상 색인을 비우고 새로 만든다 (#536).
        if es.index_exists(new_index)? {
            es.delete_index(new_index)?;
        }
        es.create_index(new_index, user_dictionary, "-1")?;
        let mut cur_mst = String::new();
        let mut cur_part = String::new();
        let mut cur_jo = -1i64;
        let mut cur_jo_br = -1i64;
        let mut cur_ord = -1i64;
        let mut total_docs = 0usize;

        loop {
            let rows = pg.query_json(&all_articles_page_sql(
                &cur_mst, &cur_part, cur_jo, cur_jo_br, cur_ord, page_size,
            ))?;
            if rows.is_empty() {
                break;
            }
            let mut docs = Vec::with_capacity(rows.len());
            for r in &rows {
                docs.push(article_row_to_es_doc(r, start_seq)?);
            }
            total_docs += es.bulk_upsert(new_index, &docs)?;
            // 보조 행 임대를 연장해 동시 재색인의 낡은 행 정리에 지워지지 않게 한다.
            set_sync_state(pg, &catchup_consumer, start_seq, new_index)?;
            let last = rows.last().unwrap();
            cur_mst = last
                .get("mst")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            cur_part = last
                .get("part")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            cur_jo = last.get("jo").and_then(Value::as_i64).unwrap_or(0);
            cur_jo_br = last.get("jo_br").and_then(Value::as_i64).unwrap_or(0);
            cur_ord = last.get("ord").and_then(Value::as_i64).unwrap_or(0);
            if rows.len() < page_size {
                break;
            }
        }
        // refresh_interval=-1 상태에서 벌크 색인한 문서가 sync_outbox의 _delete_by_query에 보이도록 선행 refresh (#536)
        es.refresh(new_index)?;
        // 따라잡기는 별도 consumer 로 진행하고, 별칭 전환이 확인된 뒤에만 본 consumer 의
        // 워터마크를 새 색인으로 옮긴다. 중간에 실패하면 본 consumer 는 옛 색인과 그
        // 워터마크를 그대로 유지해, 옛 색인 동기화가 따라잡기 이벤트를 건너뛰지 않는다 (#879).
        let catchup_outcome = sync_outbox_inner(pg, es, new_index, &catchup_consumer, 200, 500)?;
        let catchup_last_seq = catchup_outcome.last_seq;
        let catchup = catchup_outcome.report;
        // 별칭을 전환하기 전에 실제 문서 수를 대조한다. 어긋나면 전환도,
        // refresh 간격 복원도 하지 않은 채 오류를 내 재실행할 수 있게 둔다 (#740).
        es.refresh(new_index)?;
        let es_count = es.count(new_index)?;
        check_reindex_count(total_docs, catchup_outcome.net_docs_delta, es_count)?;
        es.set_refresh_interval(new_index, "30s")?;
        es.refresh(new_index)?;
        // 재색인 도중 다른 과정이 별칭을 바꿨으면 그 색인을 옛 색인으로 오인해
        // 제거·삭제하지 않도록 전환 직전에 확인한다 (#879).
        let current_targets = es.get_alias_targets(alias)?;
        if current_targets != initial_alias_targets {
            bail!(
                "별칭 ({alias}) 대상이 재색인 중에 바뀌었습니다: 시작={initial_alias_targets:?}, 현재={current_targets:?}. 동시 재색인을 확인하세요"
            );
        }
        let switch_result = es.switch_alias(alias, new_index, drop_old);
        match switch_result {
            Ok(switched) => {
                // 별칭 전환이 완료됐으므로 새 색인과 그 최종 워터마크로 확정한다.
                if let Err(e) =
                    confirm_reindex_watermark(pg, consumer, catchup_last_seq, new_index, &confirm_allowed)
                {
                    keep_catchup = true;
                    return Err(anyhow::anyhow!(
                        "별칭 ({alias}) 은 새 색인 ({new_index}) 으로 전환됐지만 본 consumer 워터마크 확정에 실패했습니다. 보조 consumer 행을 남겨 두었으니 재색인을 다시 실행하세요: {e}"
                    ));
                }
                Ok(json!({
                    "new_index": new_index,
                    "alias": alias,
                    "reindexed_docs": total_docs,
                    "catchup": catchup,
                    "es_count": es_count,
                    "switched": switched,
                }))
            }
            Err(e) => {
                // 별칭 전환은 됐는데 옛 색인 삭제만 실패한 경우에는 본 consumer 를
                // 새 색인으로 옮겨야 다음 동기화가 낡은 옛 색인을 갱신하지 않는다.
                // 전환 여부를 확인하지 못하면 보조 행을 남겨 prune 이 필요한
                // 이벤트를 지우지 않게 한다.
                match es.get_alias_targets(alias) {
                    Ok(targets) if targets.iter().any(|t| t == new_index) => {
                        if let Err(confirm_err) =
                            confirm_reindex_watermark(pg, consumer, catchup_last_seq, new_index, &confirm_allowed)
                        {
                            keep_catchup = true;
                            return Err(anyhow::anyhow!(
                                "별칭 ({alias}) 전환 뒤 오류가 났고 본 consumer 워터마크 확정도 실패했습니다. 보조 consumer 행을 남겨 두었으니 재색인을 다시 실행하세요: 전환 오류: {e}; 확정 오류: {confirm_err}"
                            ));
                        }
                        Err(e)
                    }
                    Ok(_) => Err(e),
                    Err(alias_err) => {
                        keep_catchup = true;
                        Err(anyhow::anyhow!(
                            "별칭 ({alias}) 전환 오류 뒤 전환 여부를 확인하지 못했습니다. 보조 consumer 행을 남겨 두었으니 재색인을 다시 실행하세요: 전환 오류: {e}; 조회 오류: {alias_err}"
                        ))
                    }
                }
            }
        }
    })();
    // 보조 consumer 행은 확정 실패로 남기기로 한 경우를 빼고 성공·실패와
    // 무관하게 남기지 않는다. 남으면 prune 의 min(last_seq) 계산에 끼어들어
    // 정리 지점을 막을 수 있으므로 정리 실패도 오류로 드러낸다. 정리하지
    // 못한 행은 다음 재색인 시작 때 옛 보조 행으로 정리된다.
    if keep_catchup {
        return result;
    }
    let cleanup = delete_sync_state(pg, &catchup_consumer);
    match (result, cleanup) {
        (Ok(val), Ok(())) => Ok(val),
        (Ok(_), Err(cleanup_err)) => Err(anyhow::anyhow!(
            "재색인은 끝났지만 보조 consumer 행 정리에 실패했습니다. 다음 재색인 시작 때 정리됩니다: {cleanup_err}"
        )),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(cleanup_err)) => Err(anyhow::anyhow!(
            "{e}; 보조 consumer 행 정리도 실패했습니다. 다음 재색인 시작 때 정리됩니다: {cleanup_err}"
        )),
    }
}

struct GlobalArgs {
    dsn: String,
    psql_cmd: String,
    es_url: String,
    consumer: String,
    rest: Vec<String>,
}

struct SyncArgs {
    target: String,
    batch_size: usize,
}

struct ReindexArgs {
    new_index: String,
    alias: String,
    userdict: Option<String>,
    drop_old: bool,
}

/// 옵션 값을 꺼낸다. 값이 없거나 다음 토큰이 다른 옵션이면, 그 옵션을 값으로
/// 흡수하지 않고 오류를 낸다 (#740).
fn option_value(args: &[String], i: usize, opt: &str) -> Result<String, String> {
    match args.get(i + 1) {
        None => Err(format!("{opt} 값이 필요합니다")),
        Some(v) if v.starts_with("--") => {
            Err(format!("{opt} 값이 다음 옵션을 흡수할 수 없습니다: {v}"))
        }
        Some(v) => Ok(v.clone()),
    }
}

/// 같은 옵션을 두 번 주면 뒤의 값이 앞의 값을 조용히 덮지 않도록 거부한다 (#740).
fn claim_option(seen: &mut Vec<&'static str>, opt: &'static str) -> Result<(), String> {
    if seen.contains(&opt) {
        return Err(format!("{opt} 옵션이 중복됐습니다"));
    }
    seen.push(opt);
    Ok(())
}

fn parse_global_args(args: &[String]) -> Result<GlobalArgs, String> {
    let mut parsed = GlobalArgs {
        dsn: String::new(),
        psql_cmd: String::new(),
        es_url: "http://127.0.0.1:9200".to_string(),
        consumer: "es-articles".to_string(),
        rest: Vec::new(),
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let opt: &'static str = match args[i].as_str() {
            "--dsn" => "--dsn",
            "--psql-cmd" => "--psql-cmd",
            "--es-url" => "--es-url",
            "--consumer" => "--consumer",
            _ => {
                parsed.rest.push(args[i].clone());
                i += 1;
                continue;
            }
        };
        claim_option(&mut seen, opt)?;
        let value = option_value(args, i, opt)?;
        match opt {
            "--dsn" => parsed.dsn = value,
            "--psql-cmd" => parsed.psql_cmd = value,
            "--es-url" => parsed.es_url = value,
            _ => parsed.consumer = value,
        }
        i += 2;
    }
    check_consumer(&parsed.consumer).map_err(|e| e.to_string())?;
    Ok(parsed)
}

fn parse_sync_args(args: &[String]) -> Result<SyncArgs, String> {
    let mut parsed = SyncArgs {
        target: "articles".to_string(),
        batch_size: 200,
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let opt: &'static str = match args[i].as_str() {
            "--target" => "--target",
            "--batch-size" => "--batch-size",
            other => return Err(format!("알 수 없는 인자: {other}")),
        };
        claim_option(&mut seen, opt)?;
        let value = option_value(args, i, opt)?;
        match opt {
            "--target" => parsed.target = value,
            _ => parsed.batch_size = super::parse_positive_usize("--batch-size", &value)?,
        }
        i += 2;
    }
    check_index_name("--target", &parsed.target).map_err(|e| e.to_string())?;
    Ok(parsed)
}

fn parse_reindex_args(args: &[String]) -> Result<ReindexArgs, String> {
    let mut new_index: Option<String> = None;
    let mut parsed = ReindexArgs {
        new_index: String::new(),
        alias: "articles".to_string(),
        userdict: None,
        drop_old: false,
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--drop-old" {
            claim_option(&mut seen, "--drop-old")?;
            parsed.drop_old = true;
            i += 1;
            continue;
        }
        let opt: &'static str = match args[i].as_str() {
            "--new-index" => "--new-index",
            "--alias" => "--alias",
            "--userdict" => "--userdict",
            other => return Err(format!("알 수 없는 인자: {other}")),
        };
        claim_option(&mut seen, opt)?;
        let value = option_value(args, i, opt)?;
        match opt {
            "--new-index" => new_index = Some(value),
            "--alias" => parsed.alias = value,
            _ => parsed.userdict = Some(value),
        }
        i += 2;
    }
    let Some(new_index) = new_index else {
        return Err("--new-index 필요".to_string());
    };
    check_index_name("--new-index", &new_index).map_err(|e| e.to_string())?;
    check_index_name("--alias", &parsed.alias).map_err(|e| e.to_string())?;
    if new_index == parsed.alias {
        return Err(format!(
            "--new-index ({new_index}) 는 --alias ({}) 와 같을 수 없습니다",
            parsed.alias
        ));
    }
    parsed.new_index = new_index;
    Ok(parsed)
}

fn parse_prune_args(args: &[String]) -> Result<Option<i64>, String> {
    let mut keep: Option<i64> = None;
    let mut seen: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] != "--keep-seq" {
            return Err(format!("알 수 없는 인자: {}", args[i]));
        }
        claim_option(&mut seen, "--keep-seq")?;
        let value = option_value(args, i, "--keep-seq")?;
        match value.trim().parse::<i64>() {
            Ok(v) if v >= 0 => keep = Some(v),
            _ => {
                return Err(format!("--keep-seq 는 0 이상의 정수여야 함: {value:?}"));
            }
        }
        i += 2;
    }
    Ok(keep)
}

enum EsSyncCommand {
    Sync(SyncArgs),
    Reindex(ReindexArgs),
    Prune(Option<i64>),
}

pub fn run(args: &[String]) -> i32 {
    let global = match parse_global_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("es-sync: {e}");
            return 2;
        }
    };
    let Some(cmd) = global.rest.first().map(String::as_str) else {
        eprintln!("usage: klaw-db es-sync [opts] <sync|reindex|prune> [args]");
        return 2;
    };
    // 인자 오류는 접속 시도 전에 2 로 끝낸다.
    let command = match cmd {
        "sync" => parse_sync_args(&global.rest[1..]).map(EsSyncCommand::Sync),
        "reindex" => parse_reindex_args(&global.rest[1..]).map(EsSyncCommand::Reindex),
        "prune" => parse_prune_args(&global.rest[1..]).map(EsSyncCommand::Prune),
        other => {
            eprintln!("es-sync: 알 수 없는 명령: {other}");
            return 2;
        }
    };
    let command = match command {
        Ok(v) => v,
        Err(e) => {
            eprintln!("es-sync {cmd}: {e}");
            return 2;
        }
    };
    let es = match EsClient::new(&global.es_url, 60) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let pg = PgClient::new(&global.dsn, &global.psql_cmd);
    let res = match command {
        EsSyncCommand::Sync(sync) => sync_outbox(
            &pg,
            &es,
            &sync.target,
            &global.consumer,
            sync.batch_size,
            500,
        ),
        EsSyncCommand::Reindex(reindex) => full_reindex(
            &pg,
            &es,
            &reindex.new_index,
            &reindex.alias,
            &global.consumer,
            reindex.userdict.as_deref(),
            1000,
            reindex.drop_old,
        ),
        EsSyncCommand::Prune(keep) => prune_outbox(&pg, keep),
    };
    match res {
        Ok(v) => {
            println!("{v}");
            0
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
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockEsState {
        // index -> (searchable_docs, pending_buffer_docs)
        indices: BTreeMap<String, (BTreeMap<String, Value>, BTreeMap<String, Value>)>,
        aliases: BTreeMap<String, Vec<String>>,
        fail_delete_index: Option<String>,
        // _delete_by_query 가 version_conflicts 를 돌려주는 mst (충돌 문서는 지워지지 않는다)
        conflict_mst: Option<String>,
        refresh_calls: usize,
        refresh_attempts: usize,
        fail_refresh_on_attempt: Option<usize>,
    }

    fn spawn_mock_es(
        state: Arc<Mutex<MockEsState>>,
    ) -> (
        String,
        Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let h = pos + 4;
                            header_end = Some(h);
                            let hdr = String::from_utf8_lossy(&buf[..h]);
                            for line in hdr.lines() {
                                if let Some(rest) =
                                    line.to_ascii_lowercase().strip_prefix("content-length:")
                                {
                                    content_len = rest.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(h) = header_end {
                        if buf.len() >= h + content_len {
                            break;
                        }
                    }
                }
                let Some(h) = header_end else { continue };
                let req_line = String::from_utf8_lossy(&buf[..h])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let (method, raw_path) = (parts[0], parts[1]);
                let path = raw_path.split('?').next().unwrap_or(raw_path);
                let body = String::from_utf8_lossy(&buf[h..h + content_len]).into_owned();

                let mut st = state.lock().unwrap();
                let (status, resp_body) = match (method, path) {
                    ("HEAD", p) => {
                        let idx = p.trim_start_matches('/');
                        if st.indices.contains_key(idx) {
                            (200, String::new())
                        } else {
                            (404, String::new())
                        }
                    }
                    ("PUT", p) if !p.ends_with("/_settings") => {
                        let idx = p.trim_start_matches('/').to_string();
                        st.indices.insert(idx, (BTreeMap::new(), BTreeMap::new()));
                        (200, "{\"acknowledged\":true}".into())
                    }
                    ("PUT", p) if p.ends_with("/_settings") => {
                        (200, "{\"acknowledged\":true}".into())
                    }
                    ("DELETE", p) => {
                        let idx = p.trim_start_matches('/');
                        if st.fail_delete_index.as_deref() == Some(idx) {
                            (500, "{\"error\":\"disk_error\"}".into())
                        } else {
                            st.indices.remove(idx);
                            for v in st.aliases.values_mut() {
                                v.retain(|x| x != idx);
                            }
                            (200, "{\"acknowledged\":true}".into())
                        }
                    }
                    ("POST", "/_bulk") => {
                        let lines: Vec<&str> =
                            body.lines().filter(|l| !l.trim().is_empty()).collect();
                        for pair in lines.chunks(2) {
                            if pair.len() == 2 {
                                let meta: Value = serde_json::from_str(pair[0]).unwrap();
                                let doc: Value = serde_json::from_str(pair[1]).unwrap();
                                let idx = meta["index"]["_index"].as_str().unwrap().to_string();
                                let id = meta["index"]["_id"].as_str().unwrap().to_string();
                                let entry = st.indices.entry(idx).or_default();
                                entry.1.insert(id, doc);
                            }
                        }
                        (200, "{\"errors\":false}".into())
                    }
                    ("POST", p) if p.ends_with("/_refresh") => {
                        let idx = p.trim_start_matches('/').trim_end_matches("/_refresh");
                        st.refresh_attempts += 1;
                        if st.fail_refresh_on_attempt == Some(st.refresh_attempts) {
                            (500, "{\"error\":\"refresh_failed\"}".into())
                        } else {
                            st.refresh_calls += 1;
                            if let Some((searchable, pending)) = st.indices.get_mut(idx) {
                                for (k, v) in std::mem::take(pending) {
                                    searchable.insert(k, v);
                                }
                            }
                            (200, "{\"_shards\":{\"failed\":0}}".into())
                        }
                    }
                    ("POST", p) if p.ends_with("/_delete_by_query") => {
                        let idx = p
                            .trim_start_matches('/')
                            .trim_end_matches("/_delete_by_query");
                        let q: Value = serde_json::from_str(&body).unwrap();
                        let mst = q["query"]["term"]["mst"].as_str().unwrap_or("");
                        if st.conflict_mst.as_deref() == Some(mst) {
                            // conflicts=proceed: 문서는 남고 version_conflicts 만 올라간다.
                            (200, json!({"deleted": 0, "failures": [], "version_conflicts": 1, "timed_out": false}).to_string())
                        } else {
                            let mut deleted = 0usize;
                            if let Some((searchable, _pending)) = st.indices.get_mut(idx) {
                                let before = searchable.len();
                                searchable.retain(|_, doc| doc["mst"].as_str() != Some(mst));
                                deleted = before - searchable.len();
                            }
                            (200, json!({"deleted": deleted, "failures": [], "version_conflicts": 0, "timed_out": false}).to_string())
                        }
                    }
                    ("GET", p) if p.ends_with("/_count") => {
                        let idx = p.trim_start_matches('/').trim_end_matches("/_count");
                        let c = st.indices.get(idx).map(|(s, _)| s.len()).unwrap_or(0);
                        (200, json!({"count": c}).to_string())
                    }
                    ("GET", p) if p.starts_with("/_alias/") => {
                        let al = p.trim_start_matches("/_alias/");
                        match st.aliases.get(al) {
                            Some(targets) if !targets.is_empty() => {
                                let mut m = serde_json::Map::new();
                                for t in targets {
                                    m.insert(t.clone(), json!({"aliases": {al: {}}}));
                                }
                                (200, Value::Object(m).to_string())
                            }
                            _ => (404, "{\"error\":\"not_found\"}".into()),
                        }
                    }
                    ("POST", "/_aliases") => {
                        let v: Value = serde_json::from_str(&body).unwrap();
                        for act in v["actions"].as_array().unwrap() {
                            if let Some(rem) = act.get("remove") {
                                let idx = rem["index"].as_str().unwrap();
                                let al = rem["alias"].as_str().unwrap();
                                if let Some(ts) = st.aliases.get_mut(al) {
                                    ts.retain(|x| x != idx);
                                }
                            }
                            if let Some(add) = act.get("add") {
                                let idx = add["index"].as_str().unwrap().to_string();
                                let al = add["alias"].as_str().unwrap().to_string();
                                let ts = st.aliases.entry(al).or_default();
                                if !ts.contains(&idx) {
                                    ts.push(idx);
                                }
                            }
                        }
                        (200, "{\"acknowledged\":true}".into())
                    }
                    _ => (404, "{}".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (addr, stop, handle)
    }

    #[test]
    fn es_sync_prevents_ghost_docs_and_protects_active_alias_and_drop_old_errors() {
        let dir = std::env::temp_dir().join(format!("klaw_es_sync_620_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("last_seq.txt");
        fs::write(&state_file, "10").unwrap();
        let script = dir.join("mock_psql.py");
        fs::write(
            &script,
            format!(
                "#!/usr/bin/env python3\nimport json, pathlib, re, sys\nsql = sys.stdin.read()\nsf = pathlib.Path({:?})\nif 'INSERT INTO public.sync_state' in sql:\n    m = re.search(r\"VALUES \\([^,]+, (\\d+),\", sql)\n    if m: sf.write_text(m.group(1))\n    sys.exit(0)\nif 'FROM public.sync_state WHERE consumer' in sql:\n    print('[]' if '#reindex:' in sql else json.dumps([{{'last_seq': int(sf.read_text()), 'index_name': 'articles_v1'}}]))\n    sys.exit(0)\nif 'FROM public.es_outbox WHERE seq >' in sql:\n    m = re.search(r'seq > (\\d+).*LIMIT (\\d+)', sql)\n    gt, lim = int(m.group(1)), int(m.group(2))\n    evs = [\n        {{'seq': 11, 'mst': 'M1', 'op': 'upsert'}},\n        {{'seq': 12, 'mst': 'M1', 'op': 'delete'}},\n        {{'seq': 13, 'mst': 'M2', 'op': 'upsert'}},\n    ]\n    print(json.dumps([e for e in evs if e['seq'] > gt][:lim]))\n    sys.exit(0)\nif \"WHERE a.mst = 'M1'\" in sql:\n    print(json.dumps([{{'mst':'M1','law_id':'L1','kind':'law','level':'법률','law_name':'시험법1','part':'본칙','jo':1,'jo_br':0,'ord':1,'promulgated':'2025-01-01','effective':'2025-01-01','valid':'[2025-01-01,)','title':'목적','body':{{}},'text':'본문1'}}]))\n    sys.exit(0)\nif \"WHERE a.mst = 'M2'\" in sql:\n    print(json.dumps([{{'mst':'M2','law_id':'L2','kind':'law','level':'법률','law_name':'시험법2','part':'본칙','jo':1,'jo_br':0,'ord':1,'promulgated':'2025-01-01','effective':'2025-01-01','valid':'[2025-01-01,)','title':'목적','body':{{}},'text':'본문2'}}]))\n    sys.exit(0)\nprint('[]')\n",
                state_file.to_string_lossy()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();

        let es_state = Arc::new(Mutex::new(MockEsState::default()));
        {
            let mut st = es_state.lock().unwrap();
            st.indices
                .insert("articles_v1".into(), (BTreeMap::new(), BTreeMap::new()));
            st.aliases
                .insert("articles".into(), vec!["articles_v1".into()]);
        }
        let (es_url, stop, handle) = spawn_mock_es(Arc::clone(&es_state));
        let es = EsClient::new(&es_url, 5).unwrap();
        let pg = PgClient::new("", &script.to_string_lossy());

        // 1) batch_size=1 (배치 경계를 넘어 미-refresh 버퍼에서 M1 upsert 후 M1 delete 실행) → 유령 문서 0건, M2 1건만 남아야 함
        let res = sync_outbox(&pg, &es, "articles_v1", "es-articles", 1, 500).unwrap();
        assert_eq!(res["events"], 3);
        assert_eq!(res["last_seq"], 13);
        assert_eq!(es.count("articles_v1").unwrap(), 1);
        {
            let st = es_state.lock().unwrap();
            let (searchable, pending) = &st.indices["articles_v1"];
            assert!(pending.is_empty());
            assert!(!searchable.keys().any(|k| k.starts_with("M1:")));
            assert!(searchable.keys().any(|k| k.starts_with("M2:")));
        }

        // 2) 활성 별칭 이름 또는 별칭이 가리키는 활성 색인을 --new-index 로 주면 선삭제 없이 거부되어야 함
        assert!(full_reindex(
            &pg,
            &es,
            "articles",
            "articles",
            "es-articles",
            None,
            100,
            false
        )
        .is_err());
        assert!(full_reindex(
            &pg,
            &es,
            "articles_v1",
            "articles",
            "es-articles",
            None,
            100,
            false
        )
        .is_err());
        assert!(es.index_exists("articles_v1").unwrap());

        // 2b) 색인 이름 하나가 아닌 --new-index(쉼표 목록·와일드카드·대문자·공백)도 선삭제 전에 거부되어야 함 (#620)
        for bad in [
            "articles_v1,articles_v2",
            "articles_v1*",
            "*",
            "_all",
            "Articles_V3",
            "articles v3",
            "-articles_v3",
        ] {
            assert!(
                full_reindex(&pg, &es, bad, "articles", "es-articles", None, 100, false).is_err(),
                "--new-index {bad:?} 를 받아들임"
            );
        }
        assert!(es.index_exists("articles_v1").unwrap());
        assert!(es
            .switch_alias("articles", "articles_v1,articles_v2", true)
            .is_err());

        // 2c) _delete_by_query 가 version_conflicts 를 돌려주면 문서가 남은 채 last_seq 만 전진하지 않도록 오류
        es_state.lock().unwrap().conflict_mst = Some("M2".into());
        assert!(
            es.delete_by_mst("articles_v1", "M2").is_err(),
            "version_conflicts 를 무시함"
        );
        es_state.lock().unwrap().conflict_mst = None;

        // 3) switch_alias --drop-old 에서 구 색인 삭제가 HTTP 500 이면 오류를 전파해야 함
        es.create_index("articles_v2", None, "30s").unwrap();
        es_state.lock().unwrap().fail_delete_index = Some("articles_v1".into());
        assert!(es.switch_alias("articles", "articles_v2", true).is_err());

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    /// psql 을 가로채 받은 SQL 을 파일에 남기고 정해진 값을 돌려주는 대역을 만든다.
    fn spawn_sql_recorder(
        dir: &std::path::Path,
        responses: &[(&str, &str)],
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let sql_log = dir.join("sql.log");
        let script = dir.join("mock_psql.py");
        let mut body =
            String::from("#!/usr/bin/env python3\nimport pathlib, sys\nsql = sys.stdin.read()\n");
        body.push_str(&format!(
            "pathlib.Path({:?}).open('a').write(sql + '\\n---\\n')\n",
            sql_log.to_string_lossy()
        ));
        for (needle, value) in responses {
            body.push_str(&format!(
                "if {needle:?} in sql:\n    print({value:?})\n    sys.exit(0)\n"
            ));
        }
        body.push_str("print('[]')\n");
        fs::write(&script, body).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        (sql_log, script)
    }

    #[test]
    fn watermark_only_moves_forward_and_reindex_start_seq_takes_writer_lock() {
        let dir = std::env::temp_dir().join(format!("klaw_es_sync_695_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (sql_log, script) = spawn_sql_recorder(
            &dir,
            &[
                ("klaw_outbox_prune", "[{\"deleted\": 4}]"),
                ("min(last_seq)", "[{\"up_to\": 13}]"),
                ("klaw_outbox_start_seq", "[{\"start_seq\": 13}]"),
            ],
        );
        let pg = PgClient::new("", &script.to_string_lossy());

        // 워터마크는 뒤로 가지 않는다 (#695).
        set_sync_state(&pg, "es-articles", 42, "articles_v1").unwrap();
        let captured = fs::read_to_string(&sql_log).unwrap();
        assert!(
            captured.contains(
                "last_seq = GREATEST(COALESCE(public.sync_state.last_seq, 0), EXCLUDED.last_seq)"
            ),
            "동기화 워터마크가 단조 증가를 지키지 않음: {captured}"
        );

        // 재색인 시작 워터마크는 max(seq) 직접 조회가 아니라 쓰기 잠금을 잡는 함수로 읽는다.
        assert_eq!(
            start_seq_sql(),
            "SELECT public.klaw_outbox_start_seq() AS start_seq"
        );
        assert!(
            !start_seq_sql().contains("max(seq)"),
            "잠금 없는 max(seq) 조회는 낮은 seq 를 놓침"
        );

        // 처리분 정리는 consumer 들이 모두 지나간 지점까지만 지운다.
        let pruned = prune_outbox(&pg, None).unwrap();
        assert_eq!(pruned["deleted"], 4);
        assert_eq!(pruned["kept_from_seq"], 14);
        let captured = fs::read_to_string(&sql_log).unwrap();
        assert!(captured.contains("SELECT public.klaw_outbox_prune(NULL::bigint) AS deleted"));

        // --keep-seq 는 0 이상 정수만 받는다.
        for bad in ["-1", "abc", "1.5"] {
            let rc = run(&[
                "--es-url".into(),
                "http://127.0.0.1:1".into(),
                "prune".into(),
                "--keep-seq".into(),
                bad.into(),
            ]);
            assert_eq!(rc, 2, "es-sync prune --keep-seq {bad} 손상값은 거부해야 함");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_reindex_consumers_are_cleaned_and_confirm_does_not_regress_884() {
        let dir = std::env::temp_dir().join(format!("klaw_es_sync_884_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (sql_log, script) = spawn_sql_recorder(
            &dir,
            &[(
                "FROM public.sync_state WHERE consumer",
                "[{\"last_seq\": 99, \"index_name\": \"articles_v2\"}]",
            )],
        );
        let pg = PgClient::new("", &script.to_string_lossy());

        // 비정상 종료로 남은 옛 보조 행은 접두사 동등 비교로 지우고 이번 행은 남긴다.
        delete_stale_reindex_consumers(
            &pg,
            "es-articles",
            "es-articles#reindex:articles_v2",
        )
        .unwrap();
        let captured = fs::read_to_string(&sql_log).unwrap();
        assert!(
            captured.contains(
                "DELETE FROM public.sync_state WHERE consumer <> 'es-articles#reindex:articles_v2' AND left(consumer, 20) = 'es-articles#reindex:' AND updated_at < now() - interval '1 hour'"
            ),
            "옛 보조 행 정리 SQL 이 다름: {captured}"
        );

        // 이미 같은 새 색인으로 더 전진한 확정값은 따라잡기 지점으로 되돌리지 않는다.
        fs::remove_file(&sql_log).ok();
        confirm_reindex_watermark(&pg, "es-articles", 10, "articles_v2", &["articles_v1".to_string()]).unwrap();
        let captured = fs::read_to_string(&sql_log).unwrap();
        assert!(
            !captured.contains("INSERT INTO public.sync_state"),
            "확정값을 되돌리는 기록이 나감: {captured}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_rejects_malformed_or_zero_batch_size() {
        for bad in ["abc", "0", "-1", "1.5"] {
            let rc = run(&[
                "--es-url".into(),
                "http://127.0.0.1:1".into(),
                "sync".into(),
                "--batch-size".into(),
                bad.into(),
            ]);
            assert_eq!(
                rc, 2,
                "es-sync sync --batch-size {bad} 손상값은 거부해야 함"
            );
        }
    }

    fn string_args(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn sync_target_name_is_validated_740() {
        for bad in [
            "articles_v1,articles_v2",
            "articles_v1*",
            "*",
            "../articles",
            "..",
            "Articles",
            "articles v2",
            "",
        ] {
            assert!(
                parse_sync_args(&string_args(&["--target", bad])).is_err(),
                "--target {bad:?} 를 받아들임"
            );
            let pg = PgClient::new("", "false");
            let es = EsClient::new("http://127.0.0.1:1", 1).unwrap();
            assert!(
                sync_outbox(&pg, &es, bad, "es-articles", 200, 500).is_err(),
                "sync_outbox 가 --target {bad:?} 를 받아들임"
            );
        }
        let ok = parse_sync_args(&string_args(&["--target", "articles_v2"])).unwrap();
        assert_eq!(ok.target, "articles_v2");
        assert_eq!(
            run(&string_args(&[
                "sync",
                "--target",
                "articles_v1,articles_v2"
            ])),
            2
        );
    }

    #[test]
    fn outbox_event_validation_740() {
        let upsert = parse_outbox_event(&json!({"seq": 11, "mst": "M1", "op": "upsert"})).unwrap();
        assert_eq!(
            upsert,
            OutboxEvent {
                seq: 11,
                mst: "M1".into(),
                op: OutboxOp::Upsert
            }
        );
        let delete = parse_outbox_event(&json!({"seq": 12, "mst": "M1", "op": "delete"})).unwrap();
        assert_eq!(delete.op, OutboxOp::Delete);

        for bad in [
            json!({"seq": 11, "mst": "M1", "op": "replace"}),
            json!({"seq": 11, "mst": "M1", "op": ""}),
            json!({"seq": 11, "mst": "M1"}),
            json!({"seq": 11, "mst": "M1", "op": null}),
            json!({"seq": 11, "mst": "", "op": "upsert"}),
            json!({"seq": 11, "mst": "  ", "op": "upsert"}),
            json!({"seq": 11, "op": "delete"}),
            json!({"seq": 11, "mst": null, "op": "delete"}),
            json!({"seq": 11, "mst": 7, "op": "delete"}),
            json!({"mst": "M1", "op": "upsert"}),
            json!({"seq": null, "mst": "M1", "op": "upsert"}),
            json!({"seq": "11", "mst": "M1", "op": "upsert"}),
            json!({"seq": 11.5, "mst": "M1", "op": "upsert"}),
            json!({"seq": -1, "mst": "M1", "op": "upsert"}),
        ] {
            assert!(
                parse_outbox_event(&bad).is_err(),
                "손상 outbox 행을 받아들임: {bad}"
            );
        }

        // 접혀 사라질 중간 이벤트의 손상도 배치 검증에서 잡아야 워터마크가 지나가지 않는다.
        let folded_bad = vec![
            json!({"seq": 11, "mst": "M1", "op": "replace"}),
            json!({"seq": 12, "mst": "M1", "op": "delete"}),
        ];
        assert!(parse_outbox_batch(&folded_bad, 10).is_err());
        // 워터마크 이하·중복·역행 seq 도 거부한다.
        for rows in [
            vec![json!({"seq": 10, "mst": "M1", "op": "upsert"})],
            vec![
                json!({"seq": 11, "mst": "M1", "op": "upsert"}),
                json!({"seq": 11, "mst": "M2", "op": "upsert"}),
            ],
            vec![
                json!({"seq": 12, "mst": "M1", "op": "upsert"}),
                json!({"seq": 11, "mst": "M2", "op": "upsert"}),
            ],
        ] {
            assert!(
                parse_outbox_batch(&rows, 10).is_err(),
                "seq 순서를 받아들임: {rows:?}"
            );
        }
        let ok = parse_outbox_batch(
            &[
                json!({"seq": 11, "mst": "M1", "op": "upsert"}),
                json!({"seq": 12, "mst": "M1", "op": "delete"}),
            ],
            10,
        )
        .unwrap();
        assert_eq!(ok.len(), 2);
    }

    #[test]
    fn last_seq_and_start_seq_parsing_740() {
        // 행 없음만 초기 상태 0 이다.
        assert_eq!(parse_last_seq_value(None).unwrap(), 0);
        assert_eq!(parse_last_seq_value(Some(&json!(0))).unwrap(), 0);
        assert_eq!(parse_last_seq_value(Some(&json!(42))).unwrap(), 42);
        for bad in [
            json!(null),
            json!("42"),
            json!(42.5),
            json!(-1),
            json!(true),
        ] {
            assert!(
                parse_last_seq_value(Some(&bad)).is_err(),
                "last_seq {bad} 를 받아들임"
            );
            assert!(
                parse_start_seq_value(Some(&bad)).is_err(),
                "start_seq {bad} 를 받아들임"
            );
        }
        // 시작 워터마크는 행 없음도 오류다.
        assert!(parse_start_seq_value(None).is_err());
        assert_eq!(parse_start_seq_value(Some(&json!(0))).unwrap(), 0);
        assert_eq!(parse_start_seq_value(Some(&json!(42))).unwrap(), 42);
    }

    #[test]
    fn set_sync_state_sql_index_name_guard_740() {
        let sql = set_sync_state_sql("es-articles", 42, "articles_v2");
        assert!(
            sql.contains(
                "last_seq = GREATEST(COALESCE(public.sync_state.last_seq, 0), EXCLUDED.last_seq)"
            ),
            "NULL last_seq 행에서 값이 남지 않게 COALESCE 가 필요함: {sql}"
        );
        assert!(
            sql.contains("EXCLUDED.last_seq >= COALESCE(public.sync_state.last_seq, 0)"),
            "index_name 갱신에 last_seq 전진·동일 조건이 없음: {sql}"
        );
        assert!(sql.contains("ELSE public.sync_state.index_name END"));
        // 일반 기록은 기존 색인과 다르면 갱신 자체를 하지 않는다(지연된 옛 동기화).
        assert!(
            sql.contains(
                "WHERE false OR public.sync_state.index_name = '' OR public.sync_state.index_name = EXCLUDED.index_name"
            ),
            "색인 불일치 기록 가드가 없음: {sql}"
        );
        let pin_sql = set_sync_state_sql_inner("es-articles", 42, "articles_v2", true);
        assert!(pin_sql.contains("WHERE true OR"), "{pin_sql}");
    }

    #[test]
    fn sync_state_row_parsing_rejects_corrupt_values_879() {
        assert_eq!(
            parse_sync_state_row(None).unwrap(),
            SyncState {
                last_seq: 0,
                index_name: String::new()
            }
        );
        assert_eq!(
            parse_sync_state_row(Some(&json!({"last_seq": 7, "index_name": "articles_v1"})))
                .unwrap(),
            SyncState {
                last_seq: 7,
                index_name: "articles_v1".into()
            }
        );
        // index_name 이 없는 기존 모양은 빈 이름으로 받는다.
        assert_eq!(
            parse_sync_state_row(Some(&json!({"last_seq": 7})))
                .unwrap()
                .index_name,
            ""
        );
        for bad in [
            json!({"last_seq": null, "index_name": "articles_v1"}),
            json!({"last_seq": -1, "index_name": "articles_v1"}),
            json!({"last_seq": "7", "index_name": "articles_v1"}),
            json!({"last_seq": 7, "index_name": 3}),
            json!({"last_seq": 7, "index_name": null}),
            json!({"index_name": "articles_v1"}),
            json!([]),
        ] {
            assert!(
                parse_sync_state_row(Some(&bad)).is_err(),
                "손상 sync_state 행을 받아들임: {bad}"
            );
        }
    }

    #[test]
    fn reindex_count_reconciliation_740() {
        // 재색인 10건에서 따라잡기가 3건 지우고 2건 넣으면 9건이어야 한다.
        let mut net = 0i64;
        add_doc_delta(&mut net, 0, 3).unwrap();
        add_doc_delta(&mut net, 2, 0).unwrap();
        assert_eq!(net, -1);
        assert_eq!(check_reindex_count(10, net, 9).unwrap(), 9);
        assert_eq!(check_reindex_count(10, 5, 15).unwrap(), 15);
        assert_eq!(check_reindex_count(0, 0, 0).unwrap(), 0);
        for (reindexed, delta, es_count) in [(10, -1, 10), (10, -1, 8), (10, 0, -1), (1, -2, 0)] {
            assert!(
                check_reindex_count(reindexed, delta, es_count).is_err(),
                "건수 어긋남을 받아들임: reindexed={reindexed} delta={delta} es_count={es_count}"
            );
        }
        assert!(check_reindex_count(1, i64::MAX, i64::MAX).is_err());
    }

    #[test]
    fn prune_counts_740() {
        assert_eq!(
            parse_prune_counts(Some(&json!(4)), Some(&json!(13)), None).unwrap(),
            (4, 14)
        );
        assert_eq!(
            parse_prune_counts(Some(&json!(0)), Some(&json!(0)), None).unwrap(),
            (0, 1)
        );
        // keep_seq 가 min(last_seq) 보다 크면 보고도 min 쪽으로 캡한다.
        assert_eq!(
            parse_prune_counts(Some(&json!(4)), Some(&json!(13)), Some(700)).unwrap(),
            (4, 14)
        );
        assert_eq!(
            parse_prune_counts(Some(&json!(4)), Some(&json!(13)), Some(5)).unwrap(),
            (4, 6)
        );
        assert_eq!(
            parse_prune_counts(Some(&json!(1)), Some(&json!(i64::MAX - 1)), None).unwrap(),
            (1, i64::MAX)
        );
        for (deleted, up_to) in [
            (None, Some(json!(13))),
            (Some(json!(null)), Some(json!(13))),
            (Some(json!("4")), Some(json!(13))),
            (Some(json!(-1)), Some(json!(13))),
            (Some(json!(4)), None),
            (Some(json!(4)), Some(json!(null))),
            (Some(json!(4)), Some(json!("13"))),
            (Some(json!(4)), Some(json!(-1))),
            // kept_from_seq 넘침은 포화시키지 않고 오류로 낸다.
            (Some(json!(4)), Some(json!(i64::MAX))),
        ] {
            assert!(
                parse_prune_counts(deleted.as_ref(), up_to.as_ref(), None).is_err(),
                "정리 결과를 받아들임: deleted={deleted:?} up_to={up_to:?}"
            );
        }
    }

    #[test]
    fn arg_parsing_rejects_empty_duplicate_and_absorbed_options_740() {
        // 빈 consumer 와 중복·흡수·값 없음 (전역 옵션).
        for bad in [
            vec!["--consumer", "", "sync"],
            vec!["--consumer", "  ", "sync"],
            vec!["--consumer", "a", "--consumer", "b", "sync"],
            vec!["--es-url", "http://a", "--es-url", "http://b", "sync"],
            vec!["--consumer", "--es-url", "http://a", "sync"],
            vec!["sync", "--consumer"],
        ] {
            assert!(
                parse_global_args(&string_args(&bad)).is_err(),
                "전역 인자를 받아들임: {bad:?}"
            );
        }
        let global = parse_global_args(&string_args(&["--consumer", "c1", "sync"])).unwrap();
        assert_eq!(global.consumer, "c1");
        assert_eq!(global.rest, string_args(&["sync"]));
        let global = parse_global_args(&string_args(&["prune"])).unwrap();
        assert_eq!(global.consumer, "es-articles");

        // sync 옵션.
        for bad in [
            vec!["--target", "a", "--target", "b"],
            vec!["--batch-size", "10", "--batch-size", "20"],
            vec!["--target", "--batch-size", "10"],
            vec!["--batch-size", "--target", "articles"],
            vec!["--target"],
        ] {
            assert!(
                parse_sync_args(&string_args(&bad)).is_err(),
                "sync 인자를 받아들임: {bad:?}"
            );
        }
        let sync = parse_sync_args(&string_args(&[
            "--target",
            "articles_v2",
            "--batch-size",
            "50",
        ]))
        .unwrap();
        assert_eq!(sync.target, "articles_v2");
        assert_eq!(sync.batch_size, 50);

        // reindex 옵션.
        for bad in [
            vec!["--new-index", "articles_v2", "--new-index", "articles_v3"],
            vec!["--new-index", "articles_v2", "--drop-old", "--drop-old"],
            vec!["--new-index", "--alias", "articles"],
            vec!["--alias", "articles"],
            vec!["--new-index", "articles", "--alias", "articles"],
        ] {
            assert!(
                parse_reindex_args(&string_args(&bad)).is_err(),
                "reindex 인자를 받아들임: {bad:?}"
            );
        }
        let reindex = parse_reindex_args(&string_args(&[
            "--new-index",
            "articles_v2",
            "--alias",
            "articles",
            "--drop-old",
        ]))
        .unwrap();
        assert_eq!(reindex.new_index, "articles_v2");
        assert!(reindex.drop_old);

        // prune 옵션.
        for bad in [
            vec!["--keep-seq", "10", "--keep-seq", "20"],
            vec!["--keep-seq", "--keep-seq", "10"],
            vec!["--keep-seq"],
        ] {
            assert!(
                parse_prune_args(&string_args(&bad)).is_err(),
                "prune 인자를 받아들임: {bad:?}"
            );
        }
        assert_eq!(
            parse_prune_args(&string_args(&["--keep-seq", "10"])).unwrap(),
            Some(10)
        );
        assert_eq!(parse_prune_args(&[]).unwrap(), None);

        // 실행 진입점에서도 접속 전에 2 로 거부한다.
        assert_eq!(run(&string_args(&["--consumer", "", "sync"])), 2);
        assert_eq!(
            run(&string_args(&[
                "--consumer",
                "a",
                "--consumer",
                "b",
                "sync"
            ])),
            2
        );
        assert_eq!(
            run(&string_args(&["sync", "--target", "--batch-size", "10"])),
            2
        );
        assert_eq!(
            run(&string_args(&[
                "sync",
                "--target",
                "articles",
                "--target",
                "articles_v2"
            ])),
            2
        );
    }

    /// 단순 outbox(이벤트 JSON 하나)를 돌려주는 psql 대역과 상태 파일을 만든다.
    fn spawn_simple_event_psql(
        dir: &std::path::Path,
        events_json: &str,
        index_name: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let state_file = dir.join("state.txt");
        fs::write(&state_file, "0").unwrap();
        let script = dir.join("mock_psql.py");
        fs::write(
            &script,
            format!(
                "#!/usr/bin/env python3\nimport json, pathlib, re, sys\nsql = sys.stdin.read()\nsf = pathlib.Path({:?})\nif 'INSERT INTO public.sync_state' in sql:\n    m = re.search(r\"VALUES \\([^,]+, (\\d+),\", sql)\n    if m: sf.write_text(m.group(1))\n    sys.exit(0)\nif 'FROM public.sync_state WHERE consumer' in sql:\n    print(json.dumps([{{'last_seq': int(sf.read_text()), 'index_name': {:?}}}]))\n    sys.exit(0)\nif 'FROM public.es_outbox WHERE seq >' in sql:\n    evs = {events_json}\n    m = re.search(r'seq > (\\d+)', sql)\n    gt = int(m.group(1))\n    print(json.dumps([e for e in evs if e['seq'] > gt]))\n    sys.exit(0)\nprint('[]')\n",
                state_file.to_string_lossy(),
                index_name
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        (state_file, script)
    }

    #[test]
    fn delete_only_sync_refreshes_and_failed_final_refresh_retries_879() {
        let dir = std::env::temp_dir().join(format!("klaw_es_sync_879_del_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let events = r#"[{"seq": 11, "mst": "M1", "op": "delete"}]"#;
        let (state_file, script) = spawn_simple_event_psql(&dir, events, "articles_v1");
        let es_state = Arc::new(Mutex::new(MockEsState::default()));
        {
            let mut st = es_state.lock().unwrap();
            let mut docs = BTreeMap::new();
            docs.insert(
                "M1:part:1:0:0".to_string(),
                json!({"mst": "M1", "text": "old"}),
            );
            st.indices
                .insert("articles_v1".into(), (docs, BTreeMap::new()));
        }
        let (es_url, stop, handle) = spawn_mock_es(Arc::clone(&es_state));
        let es = EsClient::new(&es_url, 5).unwrap();
        let pg = PgClient::new("", &script.to_string_lossy());

        // 1) 삭제만 있는 동기화도 최종 refresh 를 해야 한다: 배치 시작 1회 + 삭제 뒤 1회.
        let res = sync_outbox(&pg, &es, "articles_v1", "es-articles", 200, 500).unwrap();
        assert_eq!(res["events"], 1);
        assert_eq!(res["deleted"], 1);
        assert_eq!(
            es_state.lock().unwrap().refresh_calls,
            2,
            "삭제만 있는 동기화 뒤 최종 refresh 가 빠짐"
        );
        assert_eq!(es.count("articles_v1").unwrap(), 0);
        assert_eq!(fs::read_to_string(&state_file).unwrap().trim(), "11");

        // 2) 최종 refresh 가 실패하면 워터마크를 전진시키지 않고 오류를 낸다.
        //    재실행하면 남은 이벤트가 없더라도 같은 이벤트를 다시 받아 refresh 한다.
        fs::write(&state_file, "0").unwrap();
        {
            let mut st = es_state.lock().unwrap();
            st.indices.insert(
                "articles_v1".into(),
                (
                    BTreeMap::from([(
                        "M1:part:1:0:0".to_string(),
                        json!({"mst": "M1", "text": "old"}),
                    )]),
                    BTreeMap::new(),
                ),
            );
            // 배치 시작 refresh 는 성공하고 최종 refresh 만 실패하게 한다.
            st.refresh_attempts = 0;
            st.fail_refresh_on_attempt = Some(2);
        }
        assert!(
            sync_outbox(&pg, &es, "articles_v1", "es-articles", 200, 500).is_err(),
            "refresh 실패를 성공으로 보고함"
        );
        assert_eq!(
            fs::read_to_string(&state_file).unwrap().trim(),
            "0",
            "refresh 실패 뒤 워터마크가 전진함"
        );
        {
            let mut st = es_state.lock().unwrap();
            st.fail_refresh_on_attempt = None;
            st.refresh_attempts = 0;
        }
        let res = sync_outbox(&pg, &es, "articles_v1", "es-articles", 200, 500).unwrap();
        assert_eq!(res["events"], 1, "재실행이 이벤트를 다시 처리해야 함");
        assert_eq!(fs::read_to_string(&state_file).unwrap().trim(), "11");

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    fn spawn_reindex_psql(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let log = dir.join("sql.log");
        let evf = dir.join("events.json");
        fs::write(&evf, "[]").unwrap();
        let script = dir.join("mock_psql.py");
        let row = r#"[{"mst":"M1","law_id":"L1","kind":"law","level":"법률","law_name":"시험법","part":"본칙","jo":1,"jo_br":0,"ord":0,"promulgated":"2025-01-01","effective":"2025-01-01","valid":"[2025-01-01,)","title":"목적","body":{"paras":[]},"text":"본문"}]"#;
        fs::write(
            &script,
            format!(
                "#!/usr/bin/env python3\nimport json, pathlib, sys\nsql = sys.stdin.read()\npathlib.Path({:?}).open('a').write(sql + '\\n---\\n')\nif 'klaw_outbox_start_seq' in sql:\n    print(json.dumps([{{'start_seq': 10}}]))\n    sys.exit(0)\nif 'FROM public.sync_state WHERE consumer' in sql:\n    import re\n    m = re.search(r\"#reindex:([a-z0-9_]+)'\", sql)\n    idx = m.group(1) if m else 'articles_v1'\n    print(json.dumps([{{'last_seq': 10, 'index_name': idx}}]))\n    sys.exit(0)\nif 'FROM public.es_outbox WHERE seq >' in sql:\n    print(pathlib.Path({:?}).read_text())\n    sys.exit(0)\nif 'WHERE (a.mst, a.part, a.jo, a.jo_br, a.ord) >' in sql:\n    print({row:?})\n    sys.exit(0)\nif 'INSERT INTO public.sync_state' in sql or 'DELETE FROM public.sync_state' in sql:\n    print(10)\n    sys.exit(0)\nprint('[]')\n",
                log.to_string_lossy(),
                evf.to_string_lossy()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        (log, evf)
    }

    #[test]
    fn reindex_failure_before_alias_switch_leaves_main_watermark_on_old_index_879() {
        let dir = std::env::temp_dir().join(format!("klaw_es_reindex_879_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (log, evf) = spawn_reindex_psql(&dir);
        let es_state = Arc::new(Mutex::new(MockEsState::default()));
        {
            let mut st = es_state.lock().unwrap();
            st.indices
                .insert("articles_v1".into(), (BTreeMap::new(), BTreeMap::new()));
            st.aliases
                .insert("articles".into(), vec!["articles_v1".into()]);
        }
        let (es_url, stop, handle) = spawn_mock_es(Arc::clone(&es_state));
        let es = EsClient::new(&es_url, 5).unwrap();
        let psql = script_path(&dir).to_string_lossy().into_owned();
        let pg = PgClient::new("", &psql);

        // 1) 정상 재색인은 별칭 전환 뒤에만 본 consumer 의 워터마크를 새 색인으로 옮긴다.
        fs::remove_file(&log).ok();
        let res = full_reindex(
            &pg,
            &es,
            "articles_v2",
            "articles",
            "es-articles",
            None,
            100,
            false,
        )
        .unwrap();
        assert_eq!(res["reindexed_docs"], 1);
        assert_eq!(
            es.get_alias_targets("articles").unwrap(),
            vec!["articles_v2"]
        );
        let logged = fs::read_to_string(&log).unwrap();
        assert!(
            logged.contains("'es-articles', 10, 'articles_v2'"),
            "새 색인 전환 뒤 본 consumer 워터마크를 옮겨야 함"
        );

        // 2) 따라잡기 이벤트가 손상돼 별칭 전환 전에 실패하면 본 consumer 는 옛 색인과
        //    옛 워터마크를 유지하고, 보조 consumer 행은 정리된다.
        fs::remove_file(&log).ok();
        fs::write(&evf, r#"[{"seq": 11, "mst": "M1", "op": "bogus"}]"#).unwrap();
        let res = full_reindex(
            &pg,
            &es,
            "articles_v3",
            "articles",
            "es-articles",
            None,
            100,
            false,
        );
        assert!(res.is_err());
        assert_eq!(
            es.get_alias_targets("articles").unwrap(),
            vec!["articles_v2"],
            "실패한 재색인이 별칭을 바꾸면 안 됨"
        );
        let logged = fs::read_to_string(&log).unwrap();
        assert!(
            !logged.contains("'es-articles', 10, 'articles_v3'"),
            "중간 실패인데 본 consumer 워터마크가 새 색인으로 전진함"
        );
        assert!(
            logged.contains("DELETE FROM public.sync_state"),
            "보조 consumer 행을 정리해야 함"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    fn script_path(dir: &std::path::Path) -> std::path::PathBuf {
        dir.join("mock_psql.py")
    }

    #[test]
    fn sync_rejects_watermark_index_mismatch_879() {
        let dir =
            std::env::temp_dir().join(format!("klaw_es_sync_879_mismatch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (_sql_log, script) = spawn_sql_recorder(
            &dir,
            &[(
                "FROM public.sync_state WHERE consumer",
                "[{\"last_seq\": 5, \"index_name\": \"articles_v1\"}]",
            )],
        );
        let es_state = Arc::new(Mutex::new(MockEsState::default()));
        let (es_url, stop, handle) = spawn_mock_es(Arc::clone(&es_state));
        let es = EsClient::new(&es_url, 5).unwrap();
        let pg = PgClient::new("", &script.to_string_lossy());
        let err = sync_outbox(&pg, &es, "articles_v2", "es-articles", 200, 500)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("articles_v1") && err.contains("articles_v2"),
            "색인 불일치 오류여야 함: {err}"
        );
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reindex_then_alias_sync_and_post_prune_reindex_work_879() {
        let dir =
            std::env::temp_dir().join(format!("klaw_es_sync_879_alias_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_json = dir.join("sync_state.json");
        fs::write(
            &state_json,
            r#"{"es-articles": {"last_seq": 500, "index_name": "articles_v1"}}"#,
        )
        .unwrap();
        let outbox_json = dir.join("outbox.json");
        // prune 직후 outbox 가 비어 klaw_outbox_start_seq() 가 0 을 돌려주는 상태.
        fs::write(&outbox_json, "[]").unwrap();
        let script = dir.join("mock_psql.py");
        let row = r#"[{"mst":"M1","law_id":"L1","kind":"law","level":"법률","law_name":"시험법","part":"본칙","jo":1,"jo_br":0,"ord":0,"promulgated":"2025-01-01","effective":"2025-01-01","valid":"[2025-01-01,)","title":"목적","body":{"paras":[]},"text":"본문"}]"#;
        fs::write(
            &script,
            format!(
                "#!/usr/bin/env python3\nimport json, pathlib, re, sys\nsql = sys.stdin.read()\nsjf = pathlib.Path({:?})\nobf = pathlib.Path({:?})\nst = json.loads(sjf.read_text())\nevs = json.loads(obf.read_text())\nif 'klaw_outbox_start_seq' in sql:\n    mx = max([e['seq'] for e in evs], default=0)\n    print(json.dumps([{{'start_seq': mx}}]))\n    sys.exit(0)\nif 'INSERT INTO public.sync_state' in sql:\n    m = re.search(r\"VALUES \\('([^']+)', (\\d+), '([^']*)'\", sql)\n    if m:\n        c, seq, idx = m.group(1), int(m.group(2)), m.group(3)\n        if 'GREATEST' in sql and c in st:\n            old_seq = st[c]['last_seq']\n            new_seq = max(old_seq, seq)\n            new_idx = idx if (idx and seq >= old_seq) else st[c]['index_name']\n            st[c] = {{'last_seq': new_seq, 'index_name': new_idx}}\n        else:\n            st[c] = {{'last_seq': seq, 'index_name': idx}}\n        sjf.write_text(json.dumps(st))\n        print(seq)\n    sys.exit(0)\nif 'DELETE FROM public.sync_state' in sql:\n    m = re.search(r\"consumer = '([^']+)'\", sql)\n    if m and m.group(1) in st:\n        del st[m.group(1)]\n        sjf.write_text(json.dumps(st))\n    sys.exit(0)\nif 'FROM public.sync_state WHERE consumer' in sql:\n    m = re.search(r\"consumer = '([^']+)'\", sql)\n    c = m.group(1) if m else ''\n    print(json.dumps([st[c]] if c in st else []))\n    sys.exit(0)\nif 'FROM public.es_outbox WHERE seq >' in sql:\n    m = re.search(r'seq > (\\d+)', sql)\n    gt = int(m.group(1))\n    print(json.dumps([e for e in evs if e['seq'] > gt]))\n    sys.exit(0)\nif 'WHERE (a.mst, a.part, a.jo, a.jo_br, a.ord) >' in sql or \"WHERE a.mst = 'M1'\" in sql:\n    print({row:?})\n    sys.exit(0)\nprint('[]')\n",
                state_json.to_string_lossy(),
                outbox_json.to_string_lossy()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();

        let es_state = Arc::new(Mutex::new(MockEsState::default()));
        {
            let mut st = es_state.lock().unwrap();
            st.indices
                .insert("articles_v1".into(), (BTreeMap::new(), BTreeMap::new()));
            st.aliases
                .insert("articles".into(), vec!["articles_v1".into()]);
        }
        let (es_url, stop, handle) = spawn_mock_es(Arc::clone(&es_state));
        let es = EsClient::new(&es_url, 5).unwrap();
        let pg = PgClient::new("", &script.to_string_lossy());

        // 1) prune 직후 outbox 가 비어 있어도 재색인은 기존 워터마크(500)와 새 색인(articles_v2)을 기록한다.
        full_reindex(
            &pg,
            &es,
            "articles_v2",
            "articles",
            "es-articles",
            None,
            100,
            true,
        )
        .unwrap();
        let st_after: Value = serde_json::from_str(&fs::read_to_string(&state_json).unwrap()).unwrap();
        assert_eq!(st_after["es-articles"]["last_seq"], 500);
        assert_eq!(st_after["es-articles"]["index_name"], "articles_v2");

        // 2) 문서화된 기본 경로(`sync --target articles`)로 별칭을 넘겨도 실제 대상 색인(articles_v2)으로 풀어 동기화된다.
        fs::write(
            &outbox_json,
            r#"[{"seq": 501, "mst": "M1", "op": "upsert"}]"#,
        )
        .unwrap();
        let sync_res = sync_outbox(&pg, &es, "articles", "es-articles", 200, 500).unwrap();
        assert_eq!(sync_res["events"], 1);
        assert_eq!(sync_res["last_seq"], 501);
        let st_after: Value = serde_json::from_str(&fs::read_to_string(&state_json).unwrap()).unwrap();
        assert_eq!(st_after["es-articles"]["index_name"], "articles_v2");

        // 3) 재색인 없이 별칭만 새 빈 색인(articles_v3)으로 돌린 뒤 `sync --target articles` 를 실행하면 거부된다.
        es.create_index("articles_v3", None, "30s").unwrap();
        es.switch_alias("articles", "articles_v3", false).unwrap();
        let err = sync_outbox(&pg, &es, "articles", "es-articles", 200, 500)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("articles_v2") && err.contains("articles_v3"),
            "재색인 없는 별칭 전환을 잡아내야 함: {err}"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    /// #911: 같은 consumer 로 두 과정이 겹쳐 돌면 한쪽의 늦은 bulk 가 삭제·교체된 문서를 되살린다.
    #[test]
    fn issue_911_sync_consumer_lock_excludes_second_process() {
        let c = format!("es-lock-test-911-{}", std::process::id());
        let l1 = try_acquire_consumer_lock(&c).unwrap().expect("첫 잠금");
        assert!(
            try_acquire_consumer_lock(&c).unwrap().is_none(),
            "다른 과정이 같은 consumer 동기화에 동시에 들어갈 수 있다"
        );
        drop(l1);
        assert!(try_acquire_consumer_lock(&c).unwrap().is_some());

        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("klaw_es_lock_sym_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, b"keep").unwrap();
            let lock_p = consumer_lock_path_in(&dir, "sym-consumer");
            std::os::unix::fs::symlink(&victim, &lock_p).unwrap();
            assert!(open_lock_file_no_follow(&lock_p).is_err(), "심볼릭 링크 잠금 파일은 거부해야 함");
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
