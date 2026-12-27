#!/usr/bin/env bash
# ES 색인·사전 운영 절차 스크립트 (#43, legacy klaw-lean4#827 분리).
# 절차 본문은 db/ES.md. 이 스크립트는 klaw-db 하위 명령을 감싸 가드만 더한다:
#   - 사전이 비거나 깨졌으면 배포 단계로 넘어가지 않는다 (INV-03)
#   - 재색인 전에 롤백 대상(이전 색인)을 명시하게 하고, 끝나면 롤백 명령을 출력한다
#   - 롤백은 별칭 전환만 하고 옛 색인을 지우지 않는다 (--drop-old 없음)
#   - DSN 은 환경변수로만 받고 dry-run 출력에서 마스킹한다
set -euo pipefail

DB_BIN="${KLAW_DB_BIN:-klaw-db}"
CURL_BIN="${KLAW_CURL_BIN:-curl}"
ES_URL="${KLAW_ES_URL:-http://127.0.0.1:9200}"
DRY_RUN="${KLAW_ES_DRY_RUN:-0}"

die() { echo "es-ops: $*" >&2; exit 1; }
usage() {
  cat >&2 <<'EOF'
usage: es-ops.sh <command> [options]
  userdict --raw DIR --out FILE [--kinds K] [--levels L]
  userdict-check --file FILE
  reindex --new-index IDX (--prev-index IDX | --no-prev) [--alias A] [--userdict PATH]
  sync [--target A]
  prune                      (KLAW_ES_CONFIRM_PRUNE=1 필요)
  rollback --alias A --index IDX   (KLAW_ES_CONFIRM_ROLLBACK=1 필요)
  verify --alias A --index IDX --min-docs N
env: KLAW_PG_DSN (sync/reindex/prune 필수), KLAW_ES_URL, KLAW_DB_BIN,
     KLAW_CURL_BIN, KLAW_ES_DRY_RUN=1
EOF
  exit 2
}

# URL 안의 user:pass@ 인증정보를 마스킹한다 (dry-run 출력용).
mask_url() {
  printf '%s' "$1" | sed -E 's#(://)[^/@[:space:]]+@#\1***@#'
}

# 명령 실행. dry-run 이면 DSN·URL 인증정보를 마스킹해 출력만 한다.
run_cmd() {
  if [ "$DRY_RUN" = "1" ]; then
    local shown=() a
    for a in "$@"; do
      if [ -n "${KLAW_PG_DSN:-}" ] && [ "$a" = "$KLAW_PG_DSN" ]; then shown+=("***"); else shown+=("$(mask_url "$a")"); fi
    done
    printf 'dry-run: %s\n' "${shown[*]}"
    return 0
  fi
  "$@"
}

require_dsn() {
  [ -n "${KLAW_PG_DSN:-}" ] || die "KLAW_PG_DSN 환경변수가 필요합니다 (DSN 을 인자로 넘기지 마세요)"
}

# 사전 파일 검사: 비어 있음·공백전용 줄·CR·중복은 침묵 통과 금지 (INV-03).
# 단일 패스로 실제 줄 수를 세어 말미 개행 없는 1건도 세고, 대량 중복에서도
# 파이프 조기 종료(SIGPIPE)로 조용히 죽지 않는다.
check_userdict_file() {
  local file="$1"
  [ -f "$file" ] || die "사전 파일이 없습니다: $file"
  [ -s "$file" ] || die "사전 파일이 비어 있습니다: $file (빈 사전 배포 금지)"
  local lines
  lines="$(python3 - "$file" <<'PYEOF'
import sys
path = sys.argv[1]
try:
    text = open(path, encoding="utf-8", newline="").read()
except (OSError, UnicodeDecodeError) as e:
    print(f"es-ops: 사전 파일을 읽지 못했습니다: {path}: {e}", file=sys.stderr)
    sys.exit(1)
if "\r" in text:
    print(f"es-ops: 사전 파일에 CR 문자가 있습니다: {path}", file=sys.stderr)
    sys.exit(1)
lines = text.splitlines()
seen = set()
for line in lines:
    if line.strip() == "":
        print(f"es-ops: 사전 파일에 빈 줄/공백전용 줄이 있습니다: {path}", file=sys.stderr)
        sys.exit(1)
    if line in seen:
        print(f"es-ops: 사전 파일에 중복 항목이 있습니다: {line}", file=sys.stderr)
        sys.exit(1)
    seen.add(line)
if not lines:
    print(f"es-ops: 사전 항목이 0건입니다: {path}", file=sys.stderr)
    sys.exit(1)
print(len(lines))
PYEOF
)" || exit 1
  echo "userdict ok: $file entries=$lines"
  if command -v sha256sum >/dev/null 2>&1; then echo "sha256: $(sha256sum "$file" | cut -d" " -f1)"; fi
}

cmd_userdict() {
  local raw="" out="" kinds="" levels=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --raw) raw="${2:?--raw 값 필요}"; shift 2 ;;
      --out) out="${2:?--out 값 필요}"; shift 2 ;;
      --kinds) kinds="${2:?--kinds 값 필요}"; shift 2 ;;
      --levels) levels="${2:?--levels 값 필요}"; shift 2 ;;
      *) die "userdict: 알 수 없는 인자: $1" ;;
    esac
  done
  [ -n "$raw" ] || die "userdict: --raw 필요"
  [ -n "$out" ] || die "userdict: --out 필요"
  [ -d "$raw" ] || die "userdict: --raw 디렉터리가 없습니다: $raw"
  local tmp="${out}.tmp.$$"
  trap 'rm -f "$tmp"' RETURN
  local args=(es-userdict --raw "$raw" --out "$tmp")
  [ -n "$kinds" ] && args+=(--kinds "$kinds")
  [ -n "$levels" ] && args+=(--levels "$levels")
  if [ "$DRY_RUN" = "1" ]; then
    run_cmd "$DB_BIN" "${args[@]}"
    echo "dry-run: 검사 후 $out 으로 원자 교체"
    return 0
  fi
  "$DB_BIN" "${args[@]}"
  # 생성 결과가 비었거나 깨졌으면 기존 사전을 건드리지 않고 실패한다 (INV-03/07).
  check_userdict_file "$tmp" >/dev/null
  mv "$tmp" "$out"
  trap - RETURN
  check_userdict_file "$out"
}

cmd_userdict_check() {
  local file=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --file) file="${2:?--file 값 필요}"; shift 2 ;;
      *) die "userdict-check: 알 수 없는 인자: $1" ;;
    esac
  done
  [ -n "$file" ] || die "userdict-check: --file 필요"
  check_userdict_file "$file"
}

cmd_reindex() {
  local new_index="" prev_index="" no_prev=0 alias="articles" userdict="" userdict_set=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --new-index) new_index="${2:?--new-index 값 필요}"; shift 2 ;;
      --prev-index) prev_index="${2:?--prev-index 값 필요}"; shift 2 ;;
      --no-prev) no_prev=1; shift ;;
      --alias) alias="${2:?--alias 값 필요}"; shift 2 ;;
      --userdict) [ $# -ge 2 ] || die "reindex: --userdict 값 필요 (명시적 제외는 --userdict \"\")"; userdict="$2"; userdict_set=1; shift 2 ;;
      *) die "reindex: 알 수 없는 인자: $1" ;;
    esac
  done
  [ -n "$new_index" ] || die "reindex: --new-index 필요"
  [ "$new_index" != "$alias" ] || die "reindex: --new-index ($new_index) 는 --alias ($alias) 와 같을 수 없습니다"
  if [ -z "$prev_index" ] && [ "$no_prev" != "1" ]; then
    die "reindex: 롤백 대상 기록이 필요합니다. 현재 별칭 대상을 --prev-index 로 넘기거나, 최초 색인이면 --no-prev 를 명시하세요"
  fi
  if [ -n "$prev_index" ] && [ "$no_prev" = "1" ]; then
    die "reindex: --prev-index 와 --no-prev 를 함께 쓸 수 없습니다"
  fi
  if [ -n "$prev_index" ] && [ "$prev_index" = "$new_index" ]; then
    die "reindex: --prev-index 와 --new-index 가 같습니다: $new_index"
  fi
  if [ -n "$prev_index" ] && [ "$prev_index" = "$alias" ]; then
    die "reindex: --prev-index ($prev_index) 는 --alias ($alias) 와 같을 수 없습니다 (롤백 명령이 실행 불가해집니다)"
  fi
  require_dsn
  local args=(es-sync --dsn "$KLAW_PG_DSN" --es-url "$ES_URL" reindex --new-index "$new_index" --alias "$alias")
  [ "$userdict_set" = "1" ] && args+=(--userdict "$userdict")
  run_cmd "$DB_BIN" "${args[@]}"
  if [ -n "$prev_index" ]; then
    echo "rollback: KLAW_ES_CONFIRM_ROLLBACK=1 scripts/es-ops.sh rollback --alias $alias --index $prev_index"
  else
    echo "rollback: 최초 색인이라 이전 대상이 없습니다. 실패 시 별칭을 제거하고 재색인하세요."
  fi
}

cmd_sync() {
  local target="articles"
  while [ $# -gt 0 ]; do
    case "$1" in
      --target) target="${2:?--target 값 필요}"; shift 2 ;;
      *) die "sync: 알 수 없는 인자: $1" ;;
    esac
  done
  require_dsn
  run_cmd "$DB_BIN" es-sync --dsn "$KLAW_PG_DSN" --es-url "$ES_URL" sync --target "$target"
}

cmd_prune() {
  [ $# -eq 0 ] || die "prune: 알 수 없는 인자: $1"
  [ "${KLAW_ES_CONFIRM_PRUNE:-0}" = "1" ] || die "prune: KLAW_ES_CONFIRM_PRUNE=1 확인이 필요합니다"
  require_dsn
  run_cmd "$DB_BIN" es-sync --dsn "$KLAW_PG_DSN" --es-url "$ES_URL" prune
}

cmd_rollback() {
  local alias="articles" index=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --alias) alias="${2:?--alias 값 필요}"; shift 2 ;;
      --index) index="${2:?--index 값 필요}"; shift 2 ;;
      *) die "rollback: 알 수 없는 인자: $1" ;;
    esac
  done
  [ -n "$index" ] || die "rollback: --index 필요"
  [ "$index" != "$alias" ] || die "rollback: --index ($index) 는 --alias ($alias) 와 같을 수 없습니다"
  [ "${KLAW_ES_CONFIRM_ROLLBACK:-0}" = "1" ] || die "rollback: KLAW_ES_CONFIRM_ROLLBACK=1 확인이 필요합니다"
  # 별칭만 되돌리고 색인은 지우지 않는다. 삭제는 별도 승인 절차다.
  run_cmd "$DB_BIN" es-index --es-url "$ES_URL" switch-alias --alias "$alias" --index "$index"
}

# /<target>/_count 를 구조로 읽어 count 만 출력한다. 실패 시 비0 종료.
fetch_count() {
  local target="$1" json
  json="$("$CURL_BIN" -fsS "$ES_URL/$target/_count")" || return 1
  printf '%s' "$json" | python3 -c '
import json, sys
try:
    count = json.load(sys.stdin)["count"]
except (ValueError, KeyError, TypeError):
    sys.exit(1)
if not isinstance(count, int) or count < 0:
    sys.exit(1)
print(count)
'
}

cmd_verify() {
  local alias="articles" index="" min_docs=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --alias) alias="${2:?--alias 값 필요}"; shift 2 ;;
      --index) index="${2:?--index 값 필요}"; shift 2 ;;
      --min-docs) min_docs="${2:?--min-docs 값 필요}"; shift 2 ;;
      *) die "verify: 알 수 없는 인자: $1" ;;
    esac
  done
  [ -n "$index" ] || die "verify: --index 필요"
  case "$min_docs" in
    ''|*[!0-9]*) die "verify: --min-docs 는 양의 정수여야 합니다: ${min_docs:-<없음>}" ;;
  esac
  [ "$min_docs" -gt 0 ] || die "verify: --min-docs 는 1 이상이어야 합니다 (0건 통과 금지, INV-03)"
  [ "$index" != "$alias" ] || die "verify: --index ($index) 는 --alias ($alias) 와 같을 수 없습니다"
  if [ "$DRY_RUN" = "1" ]; then
    echo "dry-run: GET $(mask_url "$ES_URL")/_alias/$alias, GET $(mask_url "$ES_URL")/$index/_count, GET $(mask_url "$ES_URL")/$alias/_count (min-docs=$min_docs)"
    return 0
  fi
  local alias_json
  alias_json="$("$CURL_BIN" -fsS "$ES_URL/_alias/$alias")" || die "verify: 별칭 조회 실패: $alias"
  # 부분문자열이 아니라 구조로 판정한다: 별칭 소유 색인이 정확히 $index 하나여야
  # 한다 (이중 별칭 split-brain·별칭 키 충돌의 공허 통과 금지, INV-03).
  if ! printf '%s' "$alias_json" | python3 -c '
import json, sys
alias, index = sys.argv[1], sys.argv[2]
try:
    data = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
owners = [k for k, v in data.items()
          if isinstance(v, dict) and alias in (v.get("aliases") or {})]
sys.exit(0 if owners == [index] else 1)
' "$alias" "$index"; then
    die "verify: 별칭 $alias 의 유일한 소유 색인이 $index 가 아닙니다: $alias_json"
  fi
  local count alias_count
  count="$(fetch_count "$index")" || die "verify: 문서 수 조회 실패: $index"
  alias_count="$(fetch_count "$alias")" || die "verify: 문서 수 조회 실패: $alias"
  [ "$count" = "$alias_count" ] || die "verify: 색인/별칭 문서 수 불일치: index=$count alias=$alias_count"
  [ "$count" -ge "$min_docs" ] || die "verify: 문서 수 부족: count=$count min-docs=$min_docs"
  echo "verify ok: alias=$alias index=$index count=$count min-docs=$min_docs"
}

[ $# -ge 1 ] || usage
cmd="$1"; shift
case "$cmd" in
  userdict) cmd_userdict "$@" ;;
  userdict-check) cmd_userdict_check "$@" ;;
  reindex) cmd_reindex "$@" ;;
  sync) cmd_sync "$@" ;;
  prune) cmd_prune "$@" ;;
  rollback) cmd_rollback "$@" ;;
  verify) cmd_verify "$@" ;;
  -h|--help) usage ;;
  *) echo "es-ops: 알 수 없는 명령: $cmd" >&2; usage ;;
esac
