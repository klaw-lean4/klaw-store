# pgBackRest 백업·복원 절차 (#44)

PostgreSQL 원본(`db/schema.sql`)의 백업·복원 절차다. 설정 템플릿은
`db/pgbackrest.conf.tmpl`, 실행 스크립트는 `scripts/pgbackrest.sh` 다.
이 문서는 절차와 검증 기준을 정하고, 실제 운영 적용(stanza 생성·백업
스케줄 등록·복원)은 운영 스토어 세대 확정 후 승인된 환경에서 수행한다.

## 전제

- 클러스터는 `initdb --data-checksums` 로 초기화한다. 체크섬이 없으면
  pgBackRest의 페이지 검증이 성립하지 않는다.
- `postgresql.conf` 권장 항목은 템플릿 머리말을 따른다
  (`archive_mode=on`, `archive_command`, `wal_level=replica`,
  `archive_timeout=300`).
- 비밀값(저장소 자격증명 등)은 설정 파일에 평문으로 커밋하지 않는다.
  환경변수·파일 주입만 쓰고, 렌더링된 설정은 저장소에 넣지 않는다.

## 저장소 분리 원칙

- 백업 저장소(`KLAW_BACKUP_REPO`)는 운영 디스크와 분리된 보관 위치에 둔다.
  같은 장치에 두면 디스크 장애로 원본과 백업을 함께 잃는다.
- 스크립트는 저장소가 PGDATA 안에 있거나 그 반대인 경우, 그리고 두 경로가
  같은 장치인 경우 실행을 거부한다. 같은 장치 허용은 시험 환경에서만
  `KLAW_BACKUP_ALLOW_SAME_DEVICE=1` 로 명시한다.
- 경로 비교는 `realpath -m` 으로 정규화한 뒤 수행한다. 후행 `/`, `..`,
  심볼릭 링크 별칭으로 분리 검사를 우회할 수 없다. 저장소 리프가 아직 없어도
  가장 가까운 기존 조상 디렉터리로 같은 장치인지 판정한다.
- 보존 정책은 템플릿 기준 전체 백업 2벌, 차등 백업 7벌이다. 보존을 줄일
  때는 복원 가능 시점 범위가 함께 줄어드는지 먼저 확인한다.

## RPO 정의와 측정

- RPO(복구 시점 목표) 상한은 **1시간(3600초)** 이다. WAL 아카이빙
  (`archive_timeout=300`)이 정상 동작하면 실제 손실 구간은 그보다 짧지만,
  상한 판정은 측정 가능한 최신 백업 완료 시각 기준으로 보수적으로 잡는다.
- 측정은 `scripts/pgbackrest.sh rpo` 로 한다. `pgbackrest info` JSON에서
  최신 백업의 종료 시각을 읽어 현재 시각과의 차이를 초 단위로 출력하고,
  상한(`KLAW_RPO_MAX_SECONDS`, 기본 3600)을 넘으면 비정상 종료한다.
- 백업이 0건이거나 `info` 자체가 실패하면 RPO 충족으로 세지 않고
  실패로 처리한다(INV-03: 공허 통과 금지). stanza `status.code` 가 0이
  아니거나 응답에 `status` 가 없어도 실패한다. 계산된 RPO가 음수이면
  (백업 종료 시각이 현재 시각보다 미래 — 시계 오차) 충족으로 세지 않는다.
- 백업 주기 권장: 전체(full) 주 1회, 차등(diff) 일 1회, 증분(incr)과
  WAL 아카이빙 상시. 주기를 바꾸면 RPO 상한을 함께 재검토한다.

## 절차

모든 명령은 필수 환경변수 `KLAW_PGDATA`, `KLAW_BACKUP_REPO` 가 필요하다.
실행 전에 `KLAW_PGBACKREST_DRY_RUN=1` 로 명령을 먼저 확인한다.
`DRY_RUN=1` 에서 `render-config` 는 설정 파일을 쓰지 않고 렌더링 결과만
표준출력으로 보여 준다. `KLAW_PGBACKREST_STANZA`(기본 `klaw`, `[A-Za-z0-9_-]+`)는
템플릿의 `[<STANZA>]` 섹션 헤더로 렌더링된다.

```bash
export KLAW_PGDATA=<PGDATA>
export KLAW_BACKUP_REPO=<BACKUP_REPO>
export KLAW_PGBACKREST_CONFIG=<CONFIG_PATH>

# 1. 설정 렌더링 (플레이스홀더가 남으면 실패, 같은 디렉터리 임시 파일로 원자적 교체)
scripts/pgbackrest.sh render-config

# 2. stanza 생성 + 아카이브 경로 점검 (최초 1회)
scripts/pgbackrest.sh stanza-create

# 3. 백업 (full | diff | incr)
scripts/pgbackrest.sh backup full

# 4. 상태 점검과 RPO 측정 (스케줄러·감시에 연결)
scripts/pgbackrest.sh check
scripts/pgbackrest.sh rpo
```

## 복원 절차

복원은 운영 PGDATA를 직접 덮지 않는다. 빈 디렉터리에 복원해 검증한 뒤
전환 여부를 사람이 결정한다.

```bash
# 1. 빈 복원 대상 준비 (비어 있지 않으면 스크립트가 거부한다)
mkdir -p <RESTORE_TARGET>

# 2. 복원 실행 (확인 환경변수 없이는 거부된다)
KLAW_BACKUP_CONFIRM_RESTORE=1 \
  scripts/pgbackrest.sh restore --target <RESTORE_TARGET>

# 3. 복원본을 별도 포트로 기동한 뒤 무결성 검증
cargo run --release -p klaw-db -- \
  backup-verify --live-dsn <LIVE_DSN> --restored-dsn <RESTORED_DSN>
```

- 복원 대상(`--target`)과 테이블스페이스 매핑 대상(`--tablespace-map-all`,
  생략 시 `<RESTORE_TARGET>.tablespaces`)은 정규화 기준으로 운영 PGDATA·백업
  저장소와 상·하위로 겹치거나 서로 겹치면 거부한다. 이로써 사용자 테이블스페이스가
  백업에 포함된 경우에도 원본 경로로 되돌아가지 않고 격리된 매핑 경로로만 복원된다.
- 복원 대상 또는 테이블스페이스 매핑 디렉터리가 이미 존재할 때는 소유자 `rwx`(`0700`)
  권한과 디렉터리 항목 존재 여부(목록 문자열화가 아닌 `find` 직접 검사)를 fail-closed로
  먼저 검증하며, 읽을 수 없거나(예: `0300`) 디렉터리가 아니거나 비어 있지 않으면
  pgBackRest 호출 전에 즉시 거부한다. LF-only 파일명처럼 `ls` 출력 문자열화로는 빈
  디렉터리와 구별되지 않는 항목도 빈 경로로 오판하지 않는다.
- `backup-verify` 는 표별 행 수, `raw_doc` sha256 표본, 시점 질의 결과
  해시를 비교한다. 검증이 실패하면 복원본을 운영으로 전환하지 않는다.
- 복원·검증이 실패하면 종료 코드가 그대로 전파된다. 실패를 성공으로
  기록하거나 검증 단계를 건너뛰지 않는다(INV-03).
- 왕복 검증(백업→복원→`backup-verify`)은 주 1회 자동 실행을 권장하고,
  그때 측정한 RPO 수치를 함께 기록한다.

## 완료 기준 (#44)

- 백업→복원 왕복이 실측으로 검증되고 RPO가 수치로 기록된다.
  (운영 적용 시점의 실측이 필요하며, 이 저장소의 스크립트·테스트는
  가짜 바이너리 기반 dry-run 검증까지를 담당한다.)
- 복원 실패가 침묵 통과하지 않는다. 스크립트 실패 전파와
  `backup-verify` 게이트가 이를 강제한다.
