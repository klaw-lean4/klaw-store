#!/usr/bin/env bash
# pgBackRest 백업·복원 운영 스크립트 (#44)
#
# 절차·RPO 정의·저장소 분리 원칙은 db/BACKUP.md 를 본다.
# 이 스크립트는 운영 적용을 대신하지 않는다: 실제 stanza 생성·백업·복원은
# 운영 스토어 세대 확정 후 승인된 환경에서만 실행한다.
#
# 필수 환경변수:
#   KLAW_PGDATA        PostgreSQL 데이터 디렉터리 (initdb --data-checksums 전제)
#   KLAW_BACKUP_REPO   백업 저장소 경로 (운영 디스크와 분리된 보관 위치)
# 선택 환경변수:
#   KLAW_PGBACKREST_STANZA    stanza 이름 (기본 klaw)
#   KLAW_PGBACKREST_CONFIG    렌더링된 설정 파일 경로 (기본 ./pgbackrest.conf)
#   KLAW_PGBACKREST_DRY_RUN=1 명령을 실행하지 않고 출력만 한다
#   KLAW_BACKUP_ALLOW_SAME_DEVICE=1  저장소와 PGDATA가 같은 장치여도 허용
#   KLAW_BACKUP_CONFIRM_RESTORE=1    복원 실행 확인 (없으면 거부)
#   KLAW_RPO_MAX_SECONDS      RPO 상한 초 (기본 3600)
#   PGBACKREST_BIN            pgbackrest 바이너리 (기본 pgbackrest)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMPLATE="$ROOT/db/pgbackrest.conf.tmpl"
STANZA="${KLAW_PGBACKREST_STANZA:-klaw}"
CONFIG="${KLAW_PGBACKREST_CONFIG:-./pgbackrest.conf}"
BIN="${PGBACKREST_BIN:-pgbackrest}"
DRY_RUN="${KLAW_PGBACKREST_DRY_RUN:-0}"

die() { echo "pgbackrest.sh: $*" >&2; exit 1; }

require_env() {
  [ -n "${KLAW_PGDATA:-}" ] || die "KLAW_PGDATA is required"
  [ -n "${KLAW_BACKUP_REPO:-}" ] || die "KLAW_BACKUP_REPO is required"
  case "$KLAW_PGDATA" in /*) ;; *) die "KLAW_PGDATA must be an absolute path" ;; esac
  case "$KLAW_BACKUP_REPO" in /*) ;; *) die "KLAW_BACKUP_REPO must be an absolute path" ;; esac
  # 저장소 분리: 어느 쪽도 다른 쪽 안에 있으면 같은 장애로 함께 잃는다.
  case "$KLAW_BACKUP_REPO/" in "$KLAW_PGDATA"/*) die "backup repo must not be inside PGDATA" ;; esac
  case "$KLAW_PGDATA/" in "$KLAW_BACKUP_REPO"/*) die "PGDATA must not be inside backup repo" ;; esac
  if [ "${KLAW_BACKUP_ALLOW_SAME_DEVICE:-0}" != 1 ] \
     && [ -d "$KLAW_PGDATA" ] && [ -d "$KLAW_BACKUP_REPO" ]; then
    local dev_pg dev_repo
    dev_pg="$(stat -c %d "$KLAW_PGDATA")"
    dev_repo="$(stat -c %d "$KLAW_BACKUP_REPO")"
    [ "$dev_pg" != "$dev_repo" ] \
      || die "backup repo is on the same device as PGDATA; separate storage required (override: KLAW_BACKUP_ALLOW_SAME_DEVICE=1)"
  fi
}

run() {
  if [ "$DRY_RUN" = 1 ]; then
    printf 'dry-run: %s' "$BIN"
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  # 실패를 삼키지 않는다 (INV-03): 종료 코드를 그대로 전파한다.
  "$BIN" "$@"
}

cmd_render_config() {
  require_env
  [ -f "$TEMPLATE" ] || die "template not found: $TEMPLATE"
  local tmp
  tmp="$(mktemp)"
  # 경로에 sed 구분자·앰퍼샌드가 있어도 안전하게 치환한다.
  PGDATA_VAL="$KLAW_PGDATA" REPO_VAL="$KLAW_BACKUP_REPO" python3 - "$TEMPLATE" "$tmp" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
text = text.replace("<PGDATA>", os.environ["PGDATA_VAL"])
text = text.replace("<BACKUP_REPO>", os.environ["REPO_VAL"])
if "<PGDATA>" in text or "<BACKUP_REPO>" in text:
    sys.exit("placeholder left unrendered")
open(dst, "w", encoding="utf-8").write(text)
PY
  # 원자적 교체 (INV-07): 부분 기록된 설정이 남지 않게 한다.
  mv "$tmp" "$CONFIG"
  echo "rendered $CONFIG (stanza=$STANZA)"
}

cmd_stanza_create() {
  require_env
  run --stanza="$STANZA" --config="$CONFIG" stanza-create
  run --stanza="$STANZA" --config="$CONFIG" check
}

cmd_backup() {
  require_env
  local type="${1:-}"
  case "$type" in
    full|diff|incr) ;;
    *) die "usage: pgbackrest.sh backup <full|diff|incr>" ;;
  esac
  run --stanza="$STANZA" --config="$CONFIG" --type="$type" backup
}

cmd_check() {
  require_env
  run --stanza="$STANZA" --config="$CONFIG" check
}

cmd_info() {
  require_env
  run --stanza="$STANZA" --config="$CONFIG" --output=json info
}

cmd_restore() {
  require_env
  local target=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --target) target="${2:-}"; shift 2 ;;
      *) die "unknown restore argument: $1" ;;
    esac
  done
  [ -n "$target" ] || die "usage: pgbackrest.sh restore --target <empty-dir>"
  case "$target" in /*) ;; *) die "restore target must be an absolute path" ;; esac
  [ "${KLAW_BACKUP_CONFIRM_RESTORE:-0}" = 1 ] \
    || die "restore refused: set KLAW_BACKUP_CONFIRM_RESTORE=1 after confirming the target"
  [ "$target" != "$KLAW_PGDATA" ] \
    || die "restore target must not be the live PGDATA"
  if [ -d "$target" ] && [ -n "$(ls -A "$target")" ]; then
    die "restore target is not empty: $target"
  fi
  run --stanza="$STANZA" --config="$CONFIG" --pg1-path="$target" restore
  echo "restore finished into $target; verify with: klaw-db backup-verify --live-dsn <LIVE_DSN> --restored-dsn <RESTORED_DSN>"
}

cmd_rpo() {
  require_env
  local max="${KLAW_RPO_MAX_SECONDS:-3600}"
  local info_json
  if [ "$DRY_RUN" = 1 ]; then
    run --stanza="$STANZA" --config="$CONFIG" --output=json info
    echo "dry-run: RPO not measured"
    return 0
  fi
  info_json="$("$BIN" --stanza="$STANZA" --config="$CONFIG" --output=json info)" \
    || die "pgbackrest info failed; RPO unknown (treated as breach)"
  INFO_JSON="$info_json" RPO_MAX="$max" python3 - <<'PY'
import json, os, sys, time
info = json.loads(os.environ["INFO_JSON"])
backups = []
for stanza in info:
    backups.extend(stanza.get("backup") or [])
if not backups:
    # 백업 0건을 RPO 충족으로 세지 않는다 (INV-03).
    print("rpo: no backup found", file=sys.stderr)
    sys.exit(1)
latest_stop = max(b["timestamp"]["stop"] for b in backups)
rpo = int(time.time()) - int(latest_stop)
limit = int(os.environ["RPO_MAX"])
print(f"rpo_seconds={rpo} rpo_max_seconds={limit} backups={len(backups)}")
if rpo > limit:
    print(f"rpo breach: {rpo}s > {limit}s", file=sys.stderr)
    sys.exit(1)
PY
}

usage() {
  cat >&2 <<'EOF'
usage: pgbackrest.sh <command>
  render-config          db/pgbackrest.conf.tmpl 을 환경변수로 렌더링
  stanza-create          stanza 생성 후 check
  backup <full|diff|incr>
  check                  stanza·아카이브 상태 점검
  info                   pgbackrest info (JSON)
  restore --target <dir> 빈 디렉터리로 복원 (KLAW_BACKUP_CONFIRM_RESTORE=1 필요)
  rpo                    최신 백업 기준 RPO 측정, 상한 초과 시 실패
EOF
  exit 2
}

case "${1:-}" in
  render-config) shift; cmd_render_config "$@" ;;
  stanza-create) shift; cmd_stanza_create "$@" ;;
  backup)        shift; cmd_backup "$@" ;;
  check)         shift; cmd_check "$@" ;;
  info)          shift; cmd_info "$@" ;;
  restore)       shift; cmd_restore "$@" ;;
  rpo)           shift; cmd_rpo "$@" ;;
  *) usage ;;
esac
