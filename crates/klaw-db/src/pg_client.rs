//! PostgreSQL 연결 추상화 (`db/pg_client.py` Rust 포팅, #147, #366).

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

/// psql 한 번 실행의 기본 시간 상한(초). 큰 적재 스크립트도 수용하되
/// 무한 대기는 막는다. `KLAW_PSQL_TIMEOUT_SECS` 로 조정하고, `0` 이면 끈다.
const DEFAULT_PSQL_TIMEOUT_SECS: u64 = 3600;
const PSQL_TIMEOUT_ENV: &str = "KLAW_PSQL_TIMEOUT_SECS";
/// `query_scalar` 가 서브쿼리 열 별칭으로 강제하는 단일 열 이름.
const SCALAR_COLUMN: &str = "klaw_scalar";
/// 자식 종료 뒤 파이프 수집에 주는 유예. 손자 프로세스가 파이프를 붙잡고
/// 있어도 수집 단계에서 무한 대기하지 않게 한다.
const COLLECT_GRACE: Duration = Duration::from_secs(1);

/// 문자열을 SQL 리터럴로 인용한다. 작은따옴표는 두 번 써서 이스케이프한다.
///
/// 역슬래시나 제어문자(개행 포함)가 있으면 E'...' 리터럴로 내보내 백슬래시를
/// 두 번 쓰고 개행·탭 등을 이스케이프 시퀀스로 바꾼다. 그래야 값 안에 섞인
/// 실제 개행 뒤의 `\q` 같은 줄이 psql 메타명령으로 해석되지 않고(#879),
/// `standard_conforming_strings=off` 세션에서도 문자열 경계가 달라지지 않는다.
/// 특수문자가 없는 보통 문자열은 기존처럼 '...' 로 내보낸다.
pub fn sql_quote_str(s: &str) -> String {
    let needs_escape = s.chars().any(|c| c == '\\' || c.is_control());
    if !needs_escape {
        return format!("'{}'", s.replace('\'', "''"));
    }
    let mut out = String::with_capacity(s.len() + 8);
    out.push_str("E'");
    for c in s.chars() {
        match c {
            // 8진수로 적어 뒤의 글자와 붙어 `\q` 같은 메타명령 모양이 남지 않게 한다.
            '\\' => out.push_str("\\134"),
            '\'' => out.push_str("''"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if c.is_control() => {
                let code = c as u32;
                if code < 0x80 {
                    // ASCII 제어문자는 3자리 8진수로 적어 뒤의 문자가 흡수되지 않게 한다.
                    out.push_str(&format!("\\{:03o}", code));
                } else {
                    // C1 제어문자(U+0080..U+009F)는 단일 바이트 8진수(\200..)로 적으면
                    // UTF-8 인코딩 오류가 나므로 4자리 유니코드 이스케이프로 적는다.
                    out.push_str(&format!("\\u{:04x}", code));
                }
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// SQL 스크립트가 문자열·주석 밖에서 트랜잭션 제어 문장을 직접 쓰는지 본다.
/// 달러 인용 본문(함수·DO 블록) 안의 BEGIN 등은 세지 않는다.
fn script_has_transaction_control(sql: &str) -> bool {
    let b = sql.as_bytes();
    let len = b.len();
    let mut i = 0usize;
    let mut word_start: Option<usize> = None;
    let mut prev_was_start = false;
    fn flush_word(w: &[u8], prev_was_start: &mut bool) -> bool {
        let is_tx = w.eq_ignore_ascii_case(b"BEGIN")
            || w.eq_ignore_ascii_case(b"COMMIT")
            || w.eq_ignore_ascii_case(b"ROLLBACK")
            || w.eq_ignore_ascii_case(b"ABORT")
            || (*prev_was_start && w.eq_ignore_ascii_case(b"TRANSACTION"));
        *prev_was_start = w.eq_ignore_ascii_case(b"START");
        is_tx
    }
    while i < len {
        let c = b[i];
        if c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80 {
            if word_start.is_none() {
                word_start = Some(i);
            }
            i += 1;
            continue;
        }
        if let Some(s) = word_start.take() {
            if flush_word(&b[s..i], &mut prev_was_start) {
                return true;
            }
        }
        let is_comment = (c == b'-' && i + 1 < len && b[i + 1] == b'-')
            || (c == b'/' && i + 1 < len && b[i + 1] == b'*');
        if !c.is_ascii_whitespace() && !is_comment {
            prev_was_start = false;
        }
        match c {
            b'-' if i + 1 < len && b[i + 1] == b'-' => {
                i += 2;
                while i < len && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && b[i + 1] == b'*' => {
                i += 2;
                let mut depth = 1usize;
                while i < len && depth > 0 {
                    if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if i + 1 < len && b[i] == b'*' && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b'\'' => {
                let escaped_str = i > 0
                    && matches!(b[i - 1], b'e' | b'E')
                    && (i == 1 || !(b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'));
                i += 1;
                while i < len {
                    if escaped_str && b[i] == b'\\' && i + 1 < len {
                        let next_len = sql[i + 1..].chars().next().map_or(1, char::len_utf8);
                        i += 1 + next_len;
                    } else if b[i] == b'\'' {
                        i += 1;
                        if i < len && b[i] == b'\'' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < len {
                    if b[i] == b'"' {
                        i += 1;
                        if i < len && b[i] == b'"' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                }
            }
            b'$' => {
                if let Some(tag_end) = parse_dollar_quote_tag(b, i) {
                    let tag = &b[i..=tag_end];
                    i = tag_end + 1;
                    while i < len {
                        if b[i..].starts_with(tag) {
                            i += tag.len();
                            break;
                        }
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                } else {
                    i += 1;
                }
            }
            _ => {
                let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
        }
    }
    if let Some(s) = word_start {
        if flush_word(&b[s..len], &mut prev_was_start) {
            return true;
        }
    }
    false
}

pub fn sql_quote_bytes(bytes: &[u8]) -> String {
    format!("'\\x{}'::bytea", hex::encode(bytes))
}

pub fn sql_array_text(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|x| sql_quote_str(x)).collect();
    format!("ARRAY[{}]::text[]", inner.join(", "))
}

/// `--psql-cmd` 를 셸 단어 규칙으로 나눈다. 변수·글로브·명령 치환 같은
/// 셸 확장은 하지 않는다.
///
/// - 빈 따옴표 인자(`''`, `""`)도 인자로 보존한다.
/// - 닫히지 않은 따옴표와 끝에 홀로 남은 역슬래시는 오류다.
/// - 따옴표 밖 역슬래시는 다음 문자를 그대로 인자에 넣는다(공백·따옴표
///   포함). 역슬래시 뒤 개행은 줄 이음으로 사라진다.
/// - 작은따옴표 안에서는 역슬래시도 글자 그대로다.
/// - 큰따옴표 안에서는 `$`, 백틱, `"`, `\`, 개행 앞의 역슬래시만
///   이스케이프로 동작하고, 그 밖에서는 역슬래시를 그대로 남긴다.
/// - 공백뿐이거나 비어 있어 인자가 하나도 없으면 오류다. 빈 argv 를
///   만들어 뒤 단계에서야 실패하게 두지 않는다.
fn split_shell_words(cmd: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            Some(_) => match c {
                // 큰따옴표 안.
                '"' => quote = None,
                '\\' => match chars.peek() {
                    Some(&next) if matches!(next, '$' | '`' | '"' | '\\') => {
                        cur.push(next);
                        chars.next();
                    }
                    Some(&'\n') => {
                        chars.next();
                    }
                    _ => cur.push('\\'),
                },
                _ => cur.push(c),
            },
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    has_token = true;
                }
                '\\' => match chars.next() {
                    Some('\n') => {}
                    Some(next) => {
                        has_token = true;
                        cur.push(next);
                    }
                    None => bail!("psql 명령 끝의 역슬래시 뒤에 문자가 없습니다"),
                },
                c if c.is_whitespace() => {
                    if has_token {
                        out.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                }
                _ => {
                    has_token = true;
                    cur.push(c);
                }
            },
        }
    }
    if let Some(q) = quote {
        bail!("psql 명령의 따옴표({q})가 닫히지 않았습니다");
    }
    if has_token {
        out.push(cur);
    }
    if out.is_empty() {
        bail!("psql 명령이 비어 있습니다");
    }
    Ok(out)
}

/// 환경 변수 값에서 psql 시간 상한을 해석한다. 없거나 비어 있으면 기본값,
/// `0` 이면 상한 없음, 숫자가 아니면 명시 오류다.
fn parse_psql_timeout(value: Option<&str>) -> Result<Option<Duration>> {
    let Some(raw) = value else {
        return Ok(Some(Duration::from_secs(DEFAULT_PSQL_TIMEOUT_SECS)));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Some(Duration::from_secs(DEFAULT_PSQL_TIMEOUT_SECS)));
    }
    let secs: u64 = trimmed
        .parse()
        .map_err(|_| anyhow!("{PSQL_TIMEOUT_ENV} 값이 초 단위 정수가 아닙니다: {raw:?}"))?;
    if secs == 0 {
        Ok(None)
    } else {
        let dur = Duration::from_secs(secs);
        if Instant::now().checked_add(dur).is_none() {
            bail!("{PSQL_TIMEOUT_ENV} 값이 지원 범위를 벗어납니다: {raw:?}");
        }
        Ok(Some(dur))
    }
}

fn psql_timeout() -> Result<Option<Duration>> {
    match std::env::var_os(PSQL_TIMEOUT_ENV) {
        None => parse_psql_timeout(None),
        Some(value) => match value.to_str() {
            Some(s) => parse_psql_timeout(Some(s)),
            None => bail!("{PSQL_TIMEOUT_ENV} 값이 UTF-8이 아닙니다"),
        },
    }
}

pub struct PgClient {
    argv: Vec<String>,
    display_cmd: String,
    /// `--psql-cmd` 해석 실패를 첫 실행 시점의 오류로 미뤄 둔 것.
    /// `new` 가 실패를 돌려줄 수 없는 기존 호출 계약 때문이다.
    config_error: Option<String>,
}

impl PgClient {
    pub fn new(dsn: &str, psql_cmd: &str) -> Self {
        if !psql_cmd.is_empty() {
            match split_shell_words(psql_cmd) {
                Ok(argv) => Self {
                    argv,
                    display_cmd: psql_cmd.to_string(),
                    config_error: None,
                },
                Err(e) => Self {
                    argv: Vec::new(),
                    display_cmd: psql_cmd.to_string(),
                    config_error: Some(format!("--psql-cmd 해석 실패: {e}")),
                },
            }
        } else if !dsn.trim().is_empty() {
            // DSN은 셸 단어 분할을 거치지 않고 `-d` 값으로 전달해 작은따옴표/공백 손상과
            // 선행 `-` 옵션 오인을 막는다 (#536, #45).
            // 공백뿐인 DSN은 psql 기본 로컬 접속과 같으므로 빈 DSN과 동일하게 정규화한다 (#879).
            if dsn.trim_start().starts_with('-') {
                Self {
                    argv: Vec::new(),
                    display_cmd: "psql <dsn>".to_string(),
                    config_error: Some("--dsn 값은 '-' 로 시작할 수 없습니다".to_string()),
                }
            } else {
                Self {
                    argv: vec!["psql".to_string(), "-d".to_string(), dsn.to_string()],
                    display_cmd: "psql <dsn>".to_string(),
                    config_error: None,
                }
            }
        } else {
            Self {
                argv: vec!["psql".to_string()],
                display_cmd: "psql".to_string(),
                config_error: None,
            }
        }
    }

    fn run_psql(&self, sql: &str, tuples_only: bool) -> Result<String> {
        self.run_psql_with_timeout(sql, tuples_only, psql_timeout()?)
    }

    fn run_psql_with_timeout(
        &self,
        sql: &str,
        tuples_only: bool,
        timeout: Option<Duration>,
    ) -> Result<String> {
        if let Some(err) = &self.config_error {
            bail!("{err}");
        }
        if self.argv.is_empty() || self.argv[0].is_empty() {
            bail!("psql 명령이 비어 있습니다");
        }
        let mut cmd = Command::new(&self.argv[0]);
        cmd.args(&self.argv[1..])
            .args(["-v", "ON_ERROR_STOP=1", "-X", "-q"]);
        if tuples_only {
            cmd.args(["-t", "-A"]);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("psql 실행 실패: {}", self.display_cmd))?;

        // stdin 쓰기와 stdout/stderr 읽기를 각각 스레드로 분리한다. 한쪽
        // 파이프가 차서 막히는 교착을 피하고, psql 이 일찍 종료해 stdin
        // 쓰기가 실패해도 원래 종료 사유를 먼저 보고하기 위해서다.
        let (stdin_tx, stdin_rx) = mpsc::channel::<Result<(), String>>();
        match child.stdin.take() {
            Some(mut stdin) => {
                let bytes = sql.as_bytes().to_vec();
                std::thread::spawn(move || {
                    let result = stdin
                        .write_all(&bytes)
                        .and_then(|()| stdin.flush())
                        .map_err(|e| e.to_string());
                    let _ = stdin_tx.send(result);
                });
            }
            None => {
                let _ = stdin_tx.send(Ok(()));
            }
        }
        let stdout_rx = spawn_reader(child.stdout.take());
        let stderr_rx = spawn_reader(child.stderr.take());

        let deadline = match timeout {
            None => None,
            Some(limit) => Some(
                Instant::now()
                    .checked_add(limit)
                    .ok_or_else(|| anyhow!("psql 실행 시간 상한이 지원 범위를 벗어납니다 ({}초)", limit.as_secs()))?,
            ),
        };
        let status = loop {
            match child.try_wait().context("psql 종료 대기 실패")? {
                Some(status) => break status,
                None => {
                    if deadline.is_some_and(|limit| Instant::now() >= limit) {
                        #[cfg(unix)]
                        {
                            unsafe extern "C" {
                                fn kill(pid: i32, sig: i32) -> i32;
                            }
                            if let Ok(pgid) = i32::try_from(child.id()) {
                                if pgid > 0 {
                                    // 래퍼 셸이 띄운 손자 psql 까지 함께 종료해 타임아웃 뒤 지연 커밋을 막는다 (#45).
                                    unsafe {
                                        let _ = kill(-pgid, 9);
                                    }
                                }
                            }
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        // stderr 는 짧은 유예 안에 닿는 만큼만 붙인다. 수집
                        // 스레드는 손자 프로세스가 파이프를 붙잡으면 분리된
                        // 채 남을 수 있으나, 이 실행은 상한에서 끝난다.
                        let note = match stderr_rx.recv_timeout(COLLECT_GRACE) {
                            Ok(Ok(bytes)) => match String::from_utf8(bytes) {
                                Ok(text) if !text.trim().is_empty() => {
                                    format!(": {}", text.trim())
                                }
                                Ok(_) => String::new(),
                                Err(e) => format!(
                                    ": [stderr {}바이트가 UTF-8이 아님]",
                                    e.as_bytes().len()
                                ),
                            },
                            _ => String::new(),
                        };
                        bail!(
                            "psql 실행 시간 상한 초과 ({}초, {PSQL_TIMEOUT_ENV} 로 조정 가능){note}",
                            timeout.map(|limit| limit.as_secs()).unwrap_or(0)
                        );
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };

        // 자식이 종료한 시점 기준으로 짧은 수집 유예만 둔다. 손자 프로세스가
        // 파이프를 붙잡고 있어도 남은 전체 타임아웃(또는 무기한)까지 끌지 않는다.
        let collect_deadline = Instant::now().checked_add(COLLECT_GRACE);
        let mut read_errors: Vec<String> = Vec::new();
        let stdout = collect_output(&stdout_rx, collect_deadline, "stdout", &mut read_errors);
        let stderr = collect_output(&stderr_rx, collect_deadline, "stderr", &mut read_errors);
        let stdin_error = match recv_until(&stdin_rx, collect_deadline) {
            Ok(result) => result.err(),
            Err(e) => Some(format!("stdin 쓰기 결과 수집 실패: {e}")),
        };
        let read_error = if read_errors.is_empty() {
            None
        } else {
            Some(read_errors.join("; "))
        };

        let (output, warning) = interpret_psql_output(PsqlOutput {
            success: status.success(),
            code: status.code(),
            stdout,
            stderr,
            stdin_error,
            read_error,
        })?;
        if let Some(warning) = warning {
            // 성공해도 stderr 경고(NOTICE/WARNING 등)를 버리지 않는다.
            // 반환 계약이 문자열 하나뿐이라 경고는 표준 오류로 드러낸다.
            eprintln!("[psql stderr] {warning}");
        }
        Ok(output)
    }

    /// 여러 문장을 한 스크립트로 실행한다. 스크립트가 스스로 트랜잭션을
    /// 열지 않으면(BEGIN/COMMIT 등이 없으면) 전체를 한 트랜잭션으로 감싸
    /// 중간 오류 뒤 앞부분만 커밋된 채 남지 않게 한다 (#879).
    pub fn execute_script(&self, sql: &str) -> Result<()> {
        let body = if script_has_transaction_control(sql) {
            sql.to_string()
        } else {
            // 끝에 개행을 둬 말미 줄 주석이 COMMIT 을 먹지 않게 하고,
            // 세미콜론이 없는 마지막 문장도 COMMIT 앞에서 끊기게 한다.
            format!("BEGIN;\n{sql}\n;\nCOMMIT;\n")
        };
        let _ = self.run_psql(&body, false)?;
        Ok(())
    }

    /// 두 클라이언트가 같은 접속으로 접히는지 본다. 빈 DSN·빈 psql 명령은
    /// 모두 기본 로컬 접속으로 접히므로 서로 같은 접속으로 판정된다 (#879).
    pub fn same_connection(&self, other: &PgClient) -> bool {
        !self.argv.is_empty() && self.argv == other.argv
    }

    /// 단일 문장을 실행하고 그 출력(예: `INSERT … RETURNING id` 의 값)을 돌려준다.
    /// 서브쿼리로 감싸면 `INSERT` 나 데이터 수정 `WITH` 를 쓸 수 없으므로 문장을 그대로 실행한다.
    pub fn execute_returning(&self, sql: &str) -> Result<String> {
        Ok(self.run_psql(sql, true)?.trim().to_string())
    }

    pub fn query_json(&self, sql: &str) -> Result<Vec<Value>> {
        let wrapped = wrap_query_json(sql)?;
        let out = self.run_psql(&wrapped, true)?;
        parse_query_json_output(&out)
    }

    /// 스크립트를 그대로 실행해 하나의 JSON 값을 결과로 받는다.
    /// 여러 문장을 한 번의 psql 세션(예: 한 트랜잭션 스냅샷)에서 돌리고
    /// 마지막 SELECT 가 `...::text` 로 내보낸 JSON 객체 하나를 해석할 때 쓴다 (#879).
    pub fn query_json_script(&self, script: &str) -> Result<Value> {
        let out = self.run_psql(script, true)?;
        let trimmed = out.trim();
        if trimmed.is_empty() {
            bail!("psql 스크립트 출력이 비어 있습니다 (JSON 값을 기대함)");
        }
        serde_json::from_str(trimmed).context("psql 스크립트 JSON 출력 해석 실패")
    }

    /// 단일 열 질의의 첫 행 값을 돌려준다. 서브쿼리 열 별칭으로 열 이름을
    /// 고정하므로 객체 값 순서에 기대지 않으며, 열이 둘 이상이면
    /// PostgreSQL 이 별칭 개수 불일치로 명시 오류를 낸다.
    pub fn query_scalar(&self, sql: &str) -> Result<Option<Value>> {
        let wrapped = wrap_query_scalar(sql)?;
        let out = self.run_psql(&wrapped, true)?;
        parse_query_scalar_output(&out)
    }
}

/// 파이프를 끝까지 읽는 스레드를 띄우고 결과를 채널로 받는다.
fn spawn_reader<R: Read + Send + 'static>(reader: Option<R>) -> Receiver<Result<Vec<u8>, String>> {
    let (tx, rx) = mpsc::channel();
    match reader {
        Some(mut reader) => {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let result = reader
                    .read_to_end(&mut buf)
                    .map(|_| buf)
                    .map_err(|e| e.to_string());
                let _ = tx.send(result);
            });
        }
        None => {
            let _ = tx.send(Ok(Vec::new()));
        }
    }
    rx
}

fn recv_until<T>(rx: &Receiver<T>, deadline: Option<Instant>) -> Result<T, String> {
    match deadline {
        None => rx.recv().map_err(|e| e.to_string()),
        Some(limit) => {
            let remain = limit.saturating_duration_since(Instant::now());
            rx.recv_timeout(remain).map_err(|e| e.to_string())
        }
    }
}

fn collect_output(
    rx: &Receiver<Result<Vec<u8>, String>>,
    deadline: Option<Instant>,
    what: &str,
    read_errors: &mut Vec<String>,
) -> Vec<u8> {
    match recv_until(rx, deadline) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            read_errors.push(format!("{what} 읽기 실패: {e}"));
            Vec::new()
        }
        Err(e) => {
            read_errors.push(format!("{what} 수집 실패: {e}"));
            Vec::new()
        }
    }
}

struct PsqlOutput {
    success: bool,
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdin_error: Option<String>,
    read_error: Option<String>,
}

/// psql 종료 결과를 해석한다. 성공 시 `(stdout, stderr 경고)` 를 돌려준다.
///
/// - 실패 시 종료 코드와 stderr 가 본 사유이고, stdin 쓰기·읽기 오류는
///   뒤에 덧붙여 원래 사유를 가리지 않는다.
/// - 성공했는데 stdin 쓰기가 실패했으면 SQL 이 온전히 닿지 않았을 수
///   있어 오류다.
/// - stdout 의 비UTF-8 바이트는 손실 변환하지 않고 오류로 드러낸다.
/// - 성공 종료 시 stderr 에 비UTF-8 바이트가 섞여 있더라도 stdout 결과는
///   유지하고, 경고만 손실 변환해 드러낸다(실패 시에는 종료 사유에 바이트 수만 덧붙인다).
fn interpret_psql_output(out: PsqlOutput) -> Result<(String, Option<String>)> {
    let stderr_len = out.stderr.len();
    let stderr_utf8 = std::str::from_utf8(&out.stderr).ok();
    let stderr_trimmed = stderr_utf8.map(str::trim).filter(|text| !text.is_empty());

    if !out.success {
        let reason = match (stderr_trimmed, stderr_utf8) {
            (Some(text), _) => text.to_string(),
            (None, Some(_)) => "(stderr 없음)".to_string(),
            (None, None) => format!("[stderr {stderr_len}바이트가 UTF-8이 아님]"),
        };
        let mut message = format!("psql 실행 실패 (rc={:?}): {reason}", out.code);
        if let Some(err) = &out.stdin_error {
            message.push_str(&format!("; stdin 쓰기 오류: {err}"));
        }
        if let Some(err) = &out.read_error {
            message.push_str(&format!("; 출력 수집 오류: {err}"));
        }
        bail!("{message}");
    }

    if let Some(err) = &out.stdin_error {
        let mut message = format!(
            "psql은 성공으로 종료했지만 stdin 쓰기가 실패해 SQL이 온전히 전달되지 않았을 수 있습니다: {err}"
        );
        if let Some(text) = stderr_trimmed {
            message.push_str(&format!("; stderr: {text}"));
        }
        bail!("{message}");
    }
    if let Some(err) = &out.read_error {
        bail!("psql 출력 수집 실패: {err}");
    }
    let stdout = String::from_utf8(out.stdout).map_err(|e| {
        anyhow!(
            "psql stdout이 UTF-8이 아닙니다 ({}바이트)",
            e.as_bytes().len()
        )
    })?;
    let warning = match stderr_utf8 {
        Some(_) => stderr_trimmed.map(str::to_string),
        None => {
            let lossy = String::from_utf8_lossy(&out.stderr);
            let trimmed = lossy.trim();
            if trimmed.is_empty() {
                Some(format!("[stderr {stderr_len}바이트가 UTF-8이 아님]"))
            } else {
                Some(trimmed.to_string())
            }
        }
    };
    Ok((stdout, warning))
}

fn parse_dollar_quote_tag(b: &[u8], start: usize) -> Option<usize> {
    if b.get(start) != Some(&b'$') {
        return None;
    }
    let mut j = start + 1;
    while j < b.len() {
        match b[j] {
            b'$' => return Some(j),
            c if c.is_ascii_alphabetic() || c == b'_' || (j > start + 1 && c.is_ascii_digit()) => {
                j += 1;
            }
            _ => return None,
        }
    }
    None
}

/// 감싸기 전에 말미 세미콜론을 걷어낸다. 세미콜론 뒤에 공백이나
/// 줄 주석(`-- …`), 블록 주석(`/* … */`)이 붙어 있어도 세미콜론까지
/// 함께 걷어내 서브쿼리 감싸기 문법 오류를 막는다 (#740).
fn strip_trailing_semicolon(sql: &str) -> &str {
    let b = sql.as_bytes();
    let len = b.len();
    let mut i = 0;
    let mut last_non_semi_end: Option<usize> = None;
    let mut has_trailing_semi = false;

    while i < len {
        match b[i] {
            b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => {
                i += 1;
            }
            b'-' if i + 1 < len && b[i + 1] == b'-' => {
                i += 2;
                while i < len && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && b[i + 1] == b'*' => {
                i += 2;
                let mut depth = 1usize;
                while i < len && depth > 0 {
                    if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if i + 1 < len && b[i] == b'*' && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b';' => {
                has_trailing_semi = true;
                i += 1;
            }
            b'\'' => {
                let escaped_str = i > 0
                    && matches!(b[i - 1], b'e' | b'E')
                    && (i == 1 || !(b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'));
                i += 1;
                while i < len {
                    if escaped_str && b[i] == b'\\' && i + 1 < len {
                        let next_len = sql[i + 1..].chars().next().map_or(1, char::len_utf8);
                        i += 1 + next_len;
                    } else if b[i] == b'\'' {
                        i += 1;
                        if i < len && b[i] == b'\'' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                }
                last_non_semi_end = Some(i);
                has_trailing_semi = false;
            }
            b'"' => {
                i += 1;
                while i < len {
                    if b[i] == b'"' {
                        i += 1;
                        if i < len && b[i] == b'"' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                }
                last_non_semi_end = Some(i);
                has_trailing_semi = false;
            }
            b'$' => {
                if let Some(tag_end) = parse_dollar_quote_tag(b, i) {
                    let tag = &b[i..=tag_end];
                    i = tag_end + 1;
                    while i < len {
                        if b[i..].starts_with(tag) {
                            i += tag.len();
                            break;
                        }
                        let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                } else {
                    i += 1;
                }
                last_non_semi_end = Some(i);
                has_trailing_semi = false;
            }
            _ => {
                let ch_len = sql[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
                last_non_semi_end = Some(i);
                has_trailing_semi = false;
            }
        }
    }

    let Some(end) = last_non_semi_end else {
        return "";
    };
    if has_trailing_semi {
        sql[..end].trim_end()
    } else {
        sql.trim_end()
    }
}

/// 질의를 `json_agg` 서브쿼리로 감싼다. 닫는 괄호 앞 개행이 있어 말미
/// 줄 주석(`-- …`)이 감싼 SQL 의 닫는 부분을 먹지 않는다.
fn wrap_subquery(sql: &str, alias: &str) -> Result<String> {
    let inner = strip_trailing_semicolon(sql);
    if inner.is_empty() {
        bail!("빈 SQL 질의입니다");
    }
    Ok(format!(
        "SELECT COALESCE(json_agg(t), '[]'::json)::text FROM (\n{inner}\n) AS t{alias};"
    ))
}

fn wrap_query_json(sql: &str) -> Result<String> {
    wrap_subquery(sql, "")
}

fn wrap_query_scalar(sql: &str) -> Result<String> {
    wrap_subquery(sql, &format!("({SCALAR_COLUMN})"))
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// `query_json` 출력을 해석한다. 빈 출력이나 배열이 아닌 JSON 은 빈
/// 결과로 접지 않고 오류다. 빈 결과는 `[]` 로만 표현된다.
fn parse_query_json_output(out: &str) -> Result<Vec<Value>> {
    let trimmed = out.trim();
    if trimmed.is_empty() {
        bail!("psql 출력이 비어 있습니다 (JSON 배열을 기대함)");
    }
    let value: Value = serde_json::from_str(trimmed).context("psql JSON 출력 해석 실패")?;
    match value {
        Value::Array(rows) => Ok(rows),
        other => bail!("psql JSON 출력이 배열이 아닙니다: {}", json_kind(&other)),
    }
}

fn parse_query_scalar_output(out: &str) -> Result<Option<Value>> {
    let rows = parse_query_json_output(out)?;
    let Some(first) = rows.into_iter().next() else {
        return Ok(None);
    };
    let kind = json_kind(&first);
    let Value::Object(obj) = first else {
        bail!("psql 스칼라 질의 행이 객체가 아닙니다: {kind}");
    };
    if let Some(value) = obj.get(SCALAR_COLUMN) {
        return Ok(Some(value.clone()));
    }
    // 별칭을 거치지 않은 단일 열 객체(기존 시험 대역·래퍼 출력)도 받는다.
    // 열이 하나뿐이라 값 순서에 기대는 선택이 아니다.
    if obj.len() == 1 {
        return Ok(obj.values().next().cloned());
    }
    bail!(
        "psql 스칼라 질의 행에 {SCALAR_COLUMN} 열이 없습니다 (열 {}개)",
        obj.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_quoting_works() {
        assert_eq!(sql_quote_str("a'b"), "'a''b'");
        assert_eq!(sql_quote_bytes(&[0xde, 0xad]), "'\\xdead'::bytea");
        assert_eq!(
            sql_array_text(&["law".into(), "ordin".into()]),
            "ARRAY['law', 'ordin']::text[]"
        );
    }

    #[test]
    fn sql_quoting_escapes_meta_commands_and_backslashes_879() {
        assert_eq!(sql_quote_str("a'b"), "'a''b'");
        let q = sql_quote_str("line1\n\\q");
        assert!(q.starts_with("E'"), "{q}");
        assert!(
            !q.contains('\n'),
            "리터럴에 실제 개행이 남으면 psql 메타명령 줄이 될 수 있음: {q}"
        );
        assert!(!q.contains("\\q"), "메타명령 모양이 남음: {q}");
        assert!(q.contains("\\n"), "{q}");
        let q2 = sql_quote_str("\\set ON_ERROR_STOP off");
        assert!(!q2.contains("\\set"), "{q2}");
        // C1 제어문자(U+0085 등)는 잘못된 단일 바이트 8진수(\205)가 아니라 유니코드 이스케이프여야 한다.
        let q_c1 = sql_quote_str("가\u{0085}나\u{001b}다");
        assert!(q_c1.contains("\\u0085"), "{q_c1}");
        assert!(q_c1.contains("\\033"), "{q_c1}");
        assert!(!q_c1.contains("\\205"), "{q_c1}");
        assert_eq!(sql_quote_str("plain"), "'plain'");
        // 숫자·유니코드가 붙은 식별자는 트랜잭션 제어어로 오인하지 않고 START TRANSACTION 은 인식한다.
        assert!(!script_has_transaction_control(
            "SELECT commit2, a1begin, 한글begin FROM t;"
        ));
        assert!(script_has_transaction_control("START TRANSACTION; SELECT 1; COMMIT;"));
    }

    #[cfg(unix)]
    #[test]
    fn execute_script_wraps_untransacted_scripts_once_879() {
        let dir = std::env::temp_dir().join(format!("klaw_pg_script_879_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cap = dir.join("stdin.sql");
        let pg = PgClient::new("", &format!("sh -c 'cat > {}'", cap.display()));
        pg.execute_script("CREATE TABLE a (x int); INSERT INTO a VALUES (1);")
            .unwrap();
        let got = std::fs::read_to_string(&cap).unwrap();
        assert!(
            got.starts_with("BEGIN;\n"),
            "트랜잭션으로 감싸지 않음: {got}"
        );
        assert!(got.trim_end().ends_with("COMMIT;"), "COMMIT 누락: {got}");
        assert!(got.contains("CREATE TABLE a"), "{got}");

        // 이미 BEGIN/COMMIT 을 가진 스크립트는 다시 감싸지 않는다.
        pg.execute_script("BEGIN;\nSELECT 1;\nCOMMIT;\n").unwrap();
        let got = std::fs::read_to_string(&cap).unwrap();
        assert_eq!(got.matches("BEGIN;").count(), 1, "{got}");
        assert_eq!(got.matches("COMMIT;").count(), 1, "{got}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_shell_words_preserves_empty_quoted_args() {
        assert_eq!(
            split_shell_words("psql '' \"\" x").unwrap(),
            vec!["psql", "", "", "x"]
        );
        assert_eq!(split_shell_words("a''b").unwrap(), vec!["ab"]);
        assert_eq!(
            split_shell_words("psql 'host=a b' \"db name\"").unwrap(),
            vec!["psql", "host=a b", "db name"]
        );
    }

    #[test]
    fn split_shell_words_rejects_unclosed_quote_and_empty_command() {
        assert!(split_shell_words("psql 'abc").is_err());
        assert!(split_shell_words("psql \"abc").is_err());
        assert!(split_shell_words("").is_err());
        assert!(split_shell_words("  \t\n ").is_err());
        assert!(split_shell_words("psql abc\\").is_err());
    }

    #[test]
    fn split_shell_words_backslash_rules() {
        // 따옴표 밖: 다음 문자를 그대로 넣는다.
        assert_eq!(
            split_shell_words(r"psql a\ b \'x\' a\\b").unwrap(),
            vec!["psql", "a b", "'x'", r"a\b"]
        );
        // 줄 이음은 사라지고 단어를 잇는다.
        assert_eq!(
            split_shell_words("psql a\\\nb").unwrap(),
            vec!["psql", "ab"]
        );
        // 작은따옴표 안: 역슬래시도 글자 그대로다.
        assert_eq!(
            split_shell_words(r"psql 'a\b'").unwrap(),
            vec!["psql", r"a\b"]
        );
        // 큰따옴표 안: 정해진 문자 앞에서만 이스케이프다.
        assert_eq!(
            split_shell_words(r#"psql "a\"b" "a\\b" "a\$b" "a\nb""#).unwrap(),
            vec!["psql", "a\"b", r"a\b", "a$b", r"a\nb"]
        );
    }

    #[test]
    fn whitespace_only_psql_cmd_is_explicit_error() {
        let pg = PgClient::new("", "   ");
        let err = pg.execute_script("SELECT 1").unwrap_err().to_string();
        assert!(err.contains("--psql-cmd"), "{err}");
        assert!(err.contains("비어"), "{err}");
        // 빈 따옴표만인 명령도 실행 단계에서 명시 오류다.
        let pg = PgClient::new("", "''");
        assert!(pg.execute_script("SELECT 1").is_err());
    }

    #[test]
    fn wrap_keeps_trailing_line_comment_from_eating_closing() {
        let wrapped = wrap_query_json("SELECT 1 -- 말미 주석").unwrap();
        assert!(wrapped.contains("-- 말미 주석\n) AS t;"), "{wrapped}");
        let wrapped = wrap_query_json("SELECT 1;").unwrap();
        assert!(wrapped.contains("(\nSELECT 1\n) AS t;"), "{wrapped}");
        // 세미콜론 뒤에 줄 주석이나 블록 주석이 붙어 있어도 세미콜론을 걷어낸다.
        let wrapped = wrap_query_json("SELECT 1; -- 말미 주석").unwrap();
        assert!(wrapped.contains("(\nSELECT 1\n) AS t;"), "{wrapped}");
        let wrapped = wrap_query_json("SELECT 1;\n/* 블록 주석 */").unwrap();
        assert!(wrapped.contains("(\nSELECT 1\n) AS t;"), "{wrapped}");
        let wrapped = wrap_query_json("SELECT '--'; -- 주석").unwrap();
        assert!(wrapped.contains("(\nSELECT '--'\n) AS t;"), "{wrapped}");
        assert!(wrap_query_json("  ; ").is_err());
        assert!(wrap_query_json("  ; -- 주석만 있음").is_err());
        assert!(wrap_query_json("  -- 주석만 있음").is_err());
        let wrapped = wrap_query_scalar("SELECT count(*) FROM t").unwrap();
        assert!(wrapped.contains(") AS t(klaw_scalar);"), "{wrapped}");
    }

    #[test]
    fn parse_query_json_output_rejects_empty_and_non_array() {
        assert_eq!(parse_query_json_output("[]").unwrap().len(), 0);
        assert_eq!(parse_query_json_output("[{\"a\":1}]").unwrap().len(), 1);
        assert!(parse_query_json_output("").is_err());
        assert!(parse_query_json_output("  \n").is_err());
        assert!(parse_query_json_output("{}").is_err());
        assert!(parse_query_json_output("null").is_err());
        assert!(parse_query_json_output("not json").is_err());
    }

    #[test]
    fn parse_query_scalar_output_uses_column_name() {
        assert_eq!(parse_query_scalar_output("[]").unwrap(), None);
        assert_eq!(
            parse_query_scalar_output("[{\"klaw_scalar\": 7}]").unwrap(),
            Some(Value::from(7))
        );
        assert_eq!(
            parse_query_scalar_output("[{\"klaw_scalar\": null}]").unwrap(),
            Some(Value::Null)
        );
        // 단일 열 객체는 열 이름이 달라도 순서 선택이 없어 받는다.
        assert_eq!(
            parse_query_scalar_output("[{\"deleted\": 4}]").unwrap(),
            Some(Value::from(4))
        );
        // 여러 열 객체에서 첫 값을 임의로 고르지 않는다.
        assert!(parse_query_scalar_output("[{\"a\": 1, \"b\": 2}]").is_err());
        assert!(parse_query_scalar_output("[{}]").is_err());
        assert!(parse_query_scalar_output("[7]").is_err());
        assert!(parse_query_scalar_output("").is_err());
    }

    #[test]
    fn parse_psql_timeout_rules() {
        assert_eq!(
            parse_psql_timeout(None).unwrap(),
            Some(Duration::from_secs(DEFAULT_PSQL_TIMEOUT_SECS))
        );
        assert_eq!(
            parse_psql_timeout(Some("")).unwrap(),
            Some(Duration::from_secs(DEFAULT_PSQL_TIMEOUT_SECS))
        );
        assert_eq!(
            parse_psql_timeout(Some(" 30 ")).unwrap(),
            Some(Duration::from_secs(30))
        );
        assert_eq!(parse_psql_timeout(Some("0")).unwrap(), None);
        assert!(parse_psql_timeout(Some("abc")).is_err());
        assert!(parse_psql_timeout(Some("-1")).is_err());
        assert!(
            parse_psql_timeout(Some("18446744073709551615")).is_err(),
            "Instant 오버플로 타임아웃은 무제한으로 풀리지 않고 오류여야 함"
        );
    }

    #[test]
    fn leading_dash_dsn_is_rejected_and_normal_dsn_uses_explicit_dbname_flag() {
        let bad = PgClient::new("-f /etc/passwd", "");
        let err = bad.execute_script("SELECT 1").unwrap_err().to_string();
        assert!(err.contains("--dsn") && err.contains("'-'"), "{err}");

        let ok = PgClient::new("postgresql://localhost/klaw", "");
        assert_eq!(ok.argv, vec!["psql", "-d", "postgresql://localhost/klaw"]);
    }

    #[cfg(unix)]
    #[test]
    fn psql_timeout_kills_wrapper_and_grandchild_process_group() {
        let dir = std::env::temp_dir().join(format!("klaw_pg_pgrp_45_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("late_commit.txt");
        let cmd = format!(
            "sh -c '(sleep 0.4; echo committed > {}) & wait'",
            marker.display()
        );
        let pg = PgClient::new("", &cmd);
        let err = pg
            .run_psql_with_timeout("SELECT 1", true, Some(Duration::from_millis(100)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("시간 상한"), "{err}");
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            !marker.exists(),
            "타임아웃 뒤에도 손자 프로세스가 살아남아 지연 실행됨"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn output(
        success: bool,
        code: Option<i32>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        stdin_error: Option<String>,
    ) -> PsqlOutput {
        PsqlOutput {
            success,
            code,
            stdout,
            stderr,
            stdin_error,
            read_error: None,
        }
    }

    #[test]
    fn interpret_success_surfaces_stderr_warning() {
        let (stdout, warning) = interpret_psql_output(output(
            true,
            Some(0),
            b"out\n".to_vec(),
            b"WARNING: something\n".to_vec(),
            None,
        ))
        .unwrap();
        assert_eq!(stdout, "out\n");
        assert_eq!(warning.as_deref(), Some("WARNING: something"));
        let (_, warning) =
            interpret_psql_output(output(true, Some(0), b"out".to_vec(), Vec::new(), None))
                .unwrap();
        assert_eq!(warning, None);
    }

    #[test]
    fn interpret_rejects_non_utf8_stdout_and_surfaces_lossy_stderr_on_success() {
        assert!(
            interpret_psql_output(output(true, Some(0), vec![0xff], Vec::new(), None)).is_err()
        );
        let (stdout, warning) = interpret_psql_output(output(
            true,
            Some(0),
            b"out".to_vec(),
            b"WARN: \xff".to_vec(),
            None,
        ))
        .unwrap();
        assert_eq!(stdout, "out");
        let warning = warning.expect("비UTF-8 stderr 경고는 유지되어야 함");
        assert!(warning.contains("WARN:"), "{warning}");
        assert!(warning.contains('\u{fffd}'), "{warning}");

        let err = interpret_psql_output(output(false, Some(1), Vec::new(), vec![0xff], None))
            .unwrap_err()
            .to_string();
        assert!(err.contains("rc=Some(1)"), "{err}");
        assert!(err.contains("UTF-8"), "{err}");
        assert!(!err.contains('\u{fffd}'), "{err}");
    }

    #[test]
    fn interpret_failure_keeps_original_reason_before_stdin_error() {
        let err = interpret_psql_output(output(
            false,
            Some(3),
            Vec::new(),
            b"boom".to_vec(),
            Some("Broken pipe".to_string()),
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("rc=Some(3)"), "{err}");
        let reason_at = err.find("boom").unwrap();
        let stdin_at = err.find("Broken pipe").unwrap();
        assert!(reason_at < stdin_at, "{err}");
        // 성공 종료 뒤 stdin 실패도 조용히 넘기지 않는다.
        assert!(interpret_psql_output(output(
            true,
            Some(0),
            b"out".to_vec(),
            Vec::new(),
            Some("Broken pipe".to_string()),
        ))
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn early_exit_stdin_error_does_not_mask_exit_reason() {
        let pg = PgClient::new("", "sh -c 'echo boom >&2; exit 3'");
        let big_sql = "x".repeat(1_000_000);
        let err = pg.execute_script(&big_sql).unwrap_err().to_string();
        assert!(err.contains("rc=Some(3)"), "{err}");
        assert!(err.contains("boom"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn psql_timeout_kills_long_running_command() {
        let pg = PgClient::new("", "sh -c 'sleep 5'");
        let started = Instant::now();
        let err = pg
            .run_psql_with_timeout("SELECT 1", true, Some(Duration::from_millis(100)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("시간 상한"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[cfg(unix)]
    #[test]
    fn child_exit_caps_pipe_collect_grace_when_grandchild_holds_pipe() {
        // 자식은 stdin을 소비한 뒤 곧장 끝나고 손자가 stdout/stderr 파이프를 4초 붙잡는 경우:
        // 남은 전체 타임아웃(30초)이나 무기한까지 기다리지 않고 COLLECT_GRACE 안에 끝나야 한다.
        let pg = PgClient::new("", "sh -c 'cat >/dev/null; sleep 4 & echo ok'");
        let started = Instant::now();
        let err = pg
            .run_psql_with_timeout("SELECT 1", true, Some(Duration::from_secs(30)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("출력 수집 실패"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "자식 종료 뒤 유예 상한을 넘김: {:?}",
            started.elapsed()
        );

        let started_no_timeout = Instant::now();
        let err = pg
            .run_psql_with_timeout("SELECT 1", true, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("출력 수집 실패"), "{err}");
        assert!(
            started_no_timeout.elapsed() < Duration::from_secs(3),
            "타임아웃 끔 상태에서도 무기한 대기하면 안 됨: {:?}",
            started_no_timeout.elapsed()
        );
    }
}
