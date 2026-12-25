//! klaw-db: PostgreSQL·Elasticsearch 적재·동기화·사전·백업 검증 CLI (`db/*.py` Rust 포팅, #147, #366).

mod backup_verify;
#[cfg(test)]
mod db_contract;
mod es_index;
mod es_sync;
mod es_userdict;
mod loader;
mod pg_client;

use std::process::ExitCode;

/// Elasticsearch keyword 필드(mst·law_id·kind·level·part·jo_label·items)의 UTF-8 바이트 상한.
/// 한 값이 세 곳에서 같아야 한다 (#695):
///   - `db/schema.sql` 의 길이 CHECK (저장 자체를 막는다)
///   - `db/es_index_template.json` 의 `ignore_above` (넘으면 색인되지 않는다)
///   - 이 상수로 하는 적재기·색인기 검증 (넘는 값을 먼저 거부한다)
/// 맵핑 상한을 넘긴 값은 색인되지 않아 `delete_by_mst` 의 term 질의가 그 문서를 찾지 못하고,
/// 잘라서 색인하면 같은 이유로 유령 문서가 된다. 그래서 색인 전에 거부한다.
pub const ES_KEYWORD_MAX_BYTES: usize = 512;

/// 숫자 CLI 인자를 엄격히 해석한다. 손상값은 기본값으로 대체하지 않고 사용 오류로 거부한다 (#637).
pub fn parse_positive_usize(flag: &str, raw: &str) -> Result<usize, String> {
    let trimmed = raw.trim();
    let v: usize = trimmed
        .parse()
        .map_err(|_| format!("{flag}: 양의 정수가 아님: {raw:?}"))?;
    if v == 0 {
        return Err(format!("{flag}: 1 이상의 정수 필요"));
    }
    Ok(v)
}

fn usage() {
    eprintln!(
        "usage: klaw-db <command> [args...]\n\
         \n\
         commands:\n\
           load          법령 XML 스냅샷 → PostgreSQL 적재\n\
           es-index      Elasticsearch 색인 생성·별칭 전환\n\
           es-sync       PostgreSQL es_outbox → Elasticsearch 동기화·재색인\n\
           es-userdict   nori 사용자 사전 결정적 생성\n\
           backup-verify PostgreSQL 백업 복원 무결성 검증"
    );
}

fn main() -> ExitCode {
    // `std::env::args()` 는 비UTF-8 인자에서 패닉한다. 명시 오류(종료 코드 2)로 바꾼다 (#904).
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| match a.into_string() {
            Ok(s) => s,
            Err(os) => {
                eprintln!("klaw-db: 인자가 UTF-8 이 아닙니다: {}", os.to_string_lossy());
                usage();
                std::process::exit(2);
            }
        })
        .collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    let code = match cmd {
        "load" => loader::run(rest),
        "es-index" => es_index::run(rest),
        "es-sync" => es_sync::run(rest),
        "es-userdict" => es_userdict::run(rest),
        "backup-verify" => backup_verify::run(rest),
        "-h" | "--help" if rest.is_empty() => {
            usage();
            0
        }
        "-h" | "--help" => {
            eprintln!(
                "klaw-db: 도움말 옵션 뒤에 여분 인자가 있습니다: {}",
                rest.join(" ")
            );
            usage();
            2
        }
        other => {
            eprintln!("알 수 없는 명령: {other}");
            usage();
            2
        }
    };
    exit_code_from_i32(code)
}

pub(crate) fn exit_code_from_i32(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        let byte = u8::try_from(code).ok().filter(|&v| v != 0).unwrap_or(1);
        ExitCode::from(byte)
    }
}

#[cfg(test)]
mod main_tests {
    use super::*;

    #[test]
    fn exit_code_never_truncates_nonzero_multiples_of_256_to_zero() {
        assert_eq!(exit_code_from_i32(0), ExitCode::SUCCESS);
        assert_eq!(exit_code_from_i32(2), ExitCode::from(2));
        assert_ne!(exit_code_from_i32(256), ExitCode::SUCCESS);
        assert_ne!(exit_code_from_i32(-256), ExitCode::SUCCESS);
    }
}
