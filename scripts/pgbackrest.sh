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
#   KLAW_PGBACKREST_STANZA    stanza 이름 (기본 klaw, [A-Za-z0-9_-]+)
#   KLAW_PGBACKREST_CONFIG    렌더링된 설정 파일 경로 (기본 ./pgbackrest.conf)
#   KLAW_PGBACKREST_DRY_RUN=1 명령을 실행하지 않고 출력만 한다 (render-config 포함)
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

PGDATA_REAL=""
REPO_REAL=""
STAGED_TMP=""

cleanup() {
  if [ -n "${STAGED_TMP:-}" ]; then
    rm -f -- "$STAGED_TMP"
  fi
}
trap cleanup EXIT

die() { echo "pgbackrest.sh: $*" >&2; exit 1; }

# 경로를 정규화한다: 후행 '/', '..', 심볼릭 링크 별칭을 모두 해소한다.
# 아직 존재하지 않는 꼬리 부분은 그대로 두고 존재하는 접두부만 해소한다.
canonical_path() {
  realpath -m -- "$1"
}

# 아직 없는 경로면 가장 가까운 기존 조상 디렉터리를 돌려준다.
nearest_existing() {
  local p="$1"
  while [ ! -e "$p" ] && [ "$p" != "/" ]; do
    p="$(dirname -- "$p")"
  done
  printf '%s\n' "$p"
}

# 정규화된 절대 경로 기준: $1 이 $2 와 같거나 그 안에 있으면 0.
path_is_within() {
  local child="$1" parent="$2"
  [ "$child" = "$parent" ] && return 0
  case "$child/" in "${parent%/}"/*) return 0 ;; esac
  return 1
}

# 두 정규화 절대 경로가 같거나 어느 한쪽이 다른 쪽을 포함하면 0.
paths_overlap() {
  path_is_within "$1" "$2" || path_is_within "$2" "$1"
}

# 복원 대상(데이터·테이블스페이스) 디렉터리가 비어 있고 rwx 가능한지 fail-closed 검증한다.
require_empty_restore_dir() {
  local raw="$1" real="$2" label="$3"
  [ "$real" != "/" ] || die "$label must not be /: $raw"
  if [ -e "$real" ] || [ -L "$real" ]; then
    [ -d "$real" ] || die "$label exists and is not a directory: $raw"
    local mode_oct
    mode_oct="$(stat -c '%a' -- "$real")" || die "cannot stat $label: $raw"
    [ $(( 0$mode_oct & 0700 )) -eq $(( 0700 )) ] \
      || die "$label lacks owner rwx (0700) permissions (mode=$mode_oct): $raw"
    [ -r "$real" ] && [ -w "$real" ] && [ -x "$real" ] \
      || die "$label must be readable, writable, and searchable (rwx): $raw"
    # 디렉터리 항목을 문자열로 만들지 않는다: command substitution 이 끝의 개행을
    # 모두 제거하므로 `ls -A` 출력 문자열화는 LF-only 파일명만 있는 비어 있지 않은
    # 디렉터리를 빈 것으로 오판한다. find 로 첫 항목 존재를 직접 검사하고(출력에는
    # 항상 정규화된 디렉터리 경로 접두부가 붙으므로 항목이 있으면 비어 있지 않다),
    # 열람 실패는 0이 아닌 종료코드로 전파해 fail-closed 로 거부한다.
    local first_entry
    first_entry="$(find "$real" -mindepth 1 -maxdepth 1 -print -quit)" \
      || die "cannot list $label directory: $raw"
    [ -z "$first_entry" ] || die "$label is not empty: $raw"
  else
    local anc anc_mode
    anc="$(nearest_existing "$real")"
    [ -d "$anc" ] || die "$label ancestor is not a directory: $anc"
    anc_mode="$(stat -c '%a' -- "$anc")" || die "cannot stat $label ancestor: $anc"
    if [ "$(stat -c '%u' -- "$anc")" = "$(id -u)" ] && [ $(( 0$anc_mode & 0300 )) -ne $(( 0300 )) ]; then
      die "$label parent directory is not writable and searchable (mode=$anc_mode): $anc"
    fi
    [ -w "$anc" ] && [ -x "$anc" ] \
      || die "$label parent directory is not writable and searchable: $anc"
  fi
}

require_env() {
  [ -n "${KLAW_PGDATA:-}" ] || die "KLAW_PGDATA is required"
  [ -n "${KLAW_BACKUP_REPO:-}" ] || die "KLAW_BACKUP_REPO is required"
  case "$KLAW_PGDATA" in /*) ;; *) die "KLAW_PGDATA must be an absolute path" ;; esac
  case "$KLAW_BACKUP_REPO" in /*) ;; *) die "KLAW_BACKUP_REPO must be an absolute path" ;; esac
  # stanza 이름은 렌더링되는 설정의 섹션 헤더가 되므로 안전한 문자만 허용한다.
  case "$STANZA" in
    ''|*[!A-Za-z0-9_-]*) die "KLAW_PGBACKREST_STANZA must match [A-Za-z0-9_-]+: $STANZA" ;;
  esac
  PGDATA_REAL="$(canonical_path "$KLAW_PGDATA")" || die "cannot resolve KLAW_PGDATA: $KLAW_PGDATA"
  REPO_REAL="$(canonical_path "$KLAW_BACKUP_REPO")" || die "cannot resolve KLAW_BACKUP_REPO: $KLAW_BACKUP_REPO"
  # 저장소 분리: 정규화한 경로가 같거나 어느 쪽이 다른 쪽 안에 있으면 같은
  # 장애로 함께 잃는다. 후행 '/', '..', 심볼릭 링크 별칭도 여기서 걸린다.
  [ "$PGDATA_REAL" != "$REPO_REAL" ] \
    || die "backup repo must not equal PGDATA"
  if path_is_within "$REPO_REAL" "$PGDATA_REAL"; then
    die "backup repo must not be inside PGDATA"
  fi
  if path_is_within "$PGDATA_REAL" "$REPO_REAL"; then
    die "PGDATA must not be inside backup repo"
  fi
  # 저장소 리프가 아직 없어도 가장 가까운 기존 조상으로 같은 장치인지 판정한다.
  if [ "${KLAW_BACKUP_ALLOW_SAME_DEVICE:-0}" != 1 ]; then
    local anc_pg anc_repo dev_pg dev_repo
    anc_pg="$(nearest_existing "$PGDATA_REAL")"
    anc_repo="$(nearest_existing "$REPO_REAL")"
    dev_pg="$(stat -c %d -- "$anc_pg")" || die "cannot stat $anc_pg"
    dev_repo="$(stat -c %d -- "$anc_repo")" || die "cannot stat $anc_repo"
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

render_template() {
  # $1 = 출력 파일 또는 "-" (표준출력). 경로에 sed 구분자·앰퍼샌드가 있어도
  # 안전하게 치환하고, 플레이스홀더가 남으면 실패한다.
  PGDATA_VAL="$KLAW_PGDATA" REPO_VAL="$KLAW_BACKUP_REPO" STANZA_VAL="$STANZA" \
    python3 - "$TEMPLATE" "$1" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
text = text.replace("<PGDATA>", os.environ["PGDATA_VAL"])
text = text.replace("<BACKUP_REPO>", os.environ["REPO_VAL"])
text = text.replace("<STANZA>", os.environ["STANZA_VAL"])
for ph in ("<PGDATA>", "<BACKUP_REPO>", "<STANZA>"):
    if ph in text:
        sys.exit("placeholder left unrendered: " + ph)
if dst == "-":
    sys.stdout.write(text)
else:
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write(text)
PY
}

cmd_render_config() {
  require_env
  [ -f "$TEMPLATE" ] || die "template not found: $TEMPLATE"
  if [ "$DRY_RUN" = 1 ]; then
    # dry-run 은 설정 파일을 쓰지 않는다: 렌더 결과만 표준출력으로 보여 준다.
    render_template "-"
    echo "dry-run: would render $CONFIG (stanza=$STANZA)" >&2
    return 0
  fi
  local cfg_dir tmp
  cfg_dir="$(dirname -- "$CONFIG")"
  [ -d "$cfg_dir" ] || die "config directory not found: $cfg_dir"
  # 같은 디렉터리에 임시 파일을 만들어 원자적 교체(INV-07)한다: 다른 마운트로
  # 건너가는 mv 실패와 /tmp 임시 파일 누수를 막는다.
  tmp="$(mktemp "$cfg_dir/.pgbackrest.conf.XXXXXX")" \
    || die "cannot create temp file in $cfg_dir"
  STAGED_TMP="$tmp"
  if ! render_template "$tmp"; then
    rm -f -- "$tmp"
    STAGED_TMP=""
    die "render-config failed; $CONFIG left untouched"
  fi
  # 원자적 교체 (INV-07): 부분 기록된 설정이 남지 않게 한다.
  if ! mv -f -- "$tmp" "$CONFIG"; then
    rm -f -- "$tmp"
    STAGED_TMP=""
    die "failed to install $CONFIG"
  fi
  STAGED_TMP=""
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
  local target="" tablespace_target=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --target)
        [ $# -ge 2 ] || die "missing value for --target"
        target="${2:-}"
        shift 2
        ;;
      --tablespace-map-all)
        [ $# -ge 2 ] || die "missing value for --tablespace-map-all"
        tablespace_target="${2:-}"
        shift 2
        ;;
      *) die "unknown restore argument: $1" ;;
    esac
  done
  [ -n "$target" ] || die "usage: pgbackrest.sh restore --target <empty-dir> [--tablespace-map-all <empty-dir>]"
  case "$target" in /*) ;; *) die "restore target must be an absolute path" ;; esac
  if [ -n "$tablespace_target" ]; then
    case "$tablespace_target" in /*) ;; *) die "restore tablespace target must be an absolute path" ;; esac
  fi
  [ "${KLAW_BACKUP_CONFIRM_RESTORE:-0}" = 1 ] \
    || die "restore refused: set KLAW_BACKUP_CONFIRM_RESTORE=1 after confirming the target"
  # 복원 대상과 테이블스페이스 매핑 경로는 정규화한 뒤 운영 PGDATA·백업 저장소와
  # 겹치거나(상·하위 포함) 서로 겹치면 거부하고, 읽기 불가능·비어 있지 않은 경로도 fail-closed 거부한다.
  local target_real tblspc_raw tblspc_real
  target_real="$(canonical_path "$target")" || die "cannot resolve restore target: $target"
  [ "$target_real" != "/" ] || die "restore target must not be /: $target"
  if [ -n "$tablespace_target" ]; then
    tblspc_raw="$tablespace_target"
  else
    tblspc_raw="${target_real}.tablespaces"
  fi
  tblspc_real="$(canonical_path "$tblspc_raw")" || die "cannot resolve restore tablespace target: $tblspc_raw"
  if paths_overlap "$target_real" "$PGDATA_REAL"; then
    die "restore target must not overlap live PGDATA: $target"
  fi
  if paths_overlap "$target_real" "$REPO_REAL"; then
    die "restore target must not overlap backup repo: $target"
  fi
  if paths_overlap "$tblspc_real" "$PGDATA_REAL"; then
    die "restore tablespace target must not overlap live PGDATA: $tblspc_raw"
  fi
  if paths_overlap "$tblspc_real" "$REPO_REAL"; then
    die "restore tablespace target must not overlap backup repo: $tblspc_raw"
  fi
  if paths_overlap "$tblspc_real" "$target_real"; then
    die "restore tablespace target must not overlap restore target: $tblspc_raw"
  fi
  require_empty_restore_dir "$target" "$target_real" "restore target"
  require_empty_restore_dir "$tblspc_raw" "$tblspc_real" "restore tablespace target"
  run --stanza="$STANZA" --config="$CONFIG" \
    --pg1-path="$target_real" \
    --tablespace-map-all="$tblspc_real" \
    restore
  echo "restore finished into $target_real (tablespaces -> $tblspc_real); verify with: klaw-db backup-verify --live-dsn <LIVE_DSN> --restored-dsn <RESTORED_DSN>"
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
    status = stanza.get("status")
    code = status.get("code") if isinstance(status, dict) else None
    if isinstance(code, bool) or not isinstance(code, int) or code != 0:
        message = status.get("message") if isinstance(status, dict) else None
        print(
            f"rpo: stanza {stanza.get('name', '?')} status code={code!r} message={message!r}; "
            "RPO unknown (treated as breach)",
            file=sys.stderr,
        )
        sys.exit(1)
    backups.extend(stanza.get("backup") or [])
if not backups:
    # 백업 0건을 RPO 충족으로 세지 않는다 (INV-03).
    print("rpo: no backup found", file=sys.stderr)
    sys.exit(1)
latest_stop = max(b["timestamp"]["stop"] for b in backups)
rpo = int(time.time()) - int(latest_stop)
limit = int(os.environ["RPO_MAX"])
print(f"rpo_seconds={rpo} rpo_max_seconds={limit} backups={len(backups)}")
if rpo < 0:
    # 음수 RPO 는 백업 시각이 미래라는 뜻(시계 오차·위조)이므로 충족으로 세지 않는다.
    print(f"rpo breach: negative rpo ({rpo}s) — backup timestamp is in the future (clock skew?)", file=sys.stderr)
    sys.exit(1)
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
  restore --target <dir> [--tablespace-map-all <dir>] 빈 디렉터리로 복원 (KLAW_BACKUP_CONFIRM_RESTORE=1 필요)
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
