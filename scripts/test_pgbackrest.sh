#!/usr/bin/env bash
# pgbackrest.sh 대조 테스트 (#44, INV-10 양성·음성 쌍, INV-03 공허 통과 금지)
# 실제 pgBackRest·운영 DB 없이 가짜 바이너리로 argv와 실패 전파를 검증한다.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/pgbackrest.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok()   { PASS=$((PASS+1)); echo "ok - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL - $1"; }
# expect_rc <이름> <기대:0|nz> <명령...>
expect_rc() {
  local name="$1" want="$2"; shift 2
  "$@" >"$TMP/out" 2>"$TMP/err"
  local rc=$?
  if [ "$want" = 0 ] && [ $rc -eq 0 ]; then ok "$name"
  elif [ "$want" = nz ] && [ $rc -ne 0 ]; then ok "$name"
  else bad "$name (rc=$rc want=$want)"; sed 's/^/    /' "$TMP/out" "$TMP/err" | head -5; fi
}
expect_grep() { # <이름> <패턴> <파일>
  if grep -q -- "$2" "$3"; then ok "$1"; else bad "$1 (pattern not found: $2)"; fi
}

# 가짜 pgbackrest: argv를 기록하고, FAKE_FAIL=1이면 실패한다.
mkdir -p "$TMP/bin" "$TMP/pgdata" "$TMP/repo" "$TMP/restore-target"
cat > "$TMP/bin/pgbackrest" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
if [ "${FAKE_FAIL:-0}" = 1 ]; then echo "fake pgbackrest failure" >&2; exit 42; fi
case " $* " in
  *" info "*) cat "$FAKE_INFO_JSON" ;;
esac
exit 0
EOF
chmod +x "$TMP/bin/pgbackrest"

export FAKE_LOG="$TMP/argv.log"
export PGBACKREST_BIN="$TMP/bin/pgbackrest"
export KLAW_PGDATA="$TMP/pgdata"
export KLAW_BACKUP_REPO="$TMP/repo"
export KLAW_BACKUP_ALLOW_SAME_DEVICE=1
: > "$FAKE_LOG"

# --- 양성: 설정 렌더링 (플레이스홀더가 모두 치환돼야 한다) ---
expect_rc "render-config succeeds" 0 \
  env KLAW_PGBACKREST_CONFIG="$TMP/pgbackrest.conf" bash "$SCRIPT" render-config
expect_grep "rendered repo path" "repo1-path=$TMP/repo" "$TMP/pgbackrest.conf"
expect_grep "rendered pgdata path" "pg1-path=$TMP/pgdata" "$TMP/pgbackrest.conf"
if grep -q '<PGDATA>\|<BACKUP_REPO>' "$TMP/pgbackrest.conf"; then
  bad "no placeholder left in rendered config"
else ok "no placeholder left in rendered config"; fi

# --- 음성: 필수 환경변수 누락은 침묵 통과 금지 ---
expect_rc "render-config without PGDATA fails" nz \
  env -u KLAW_PGDATA bash "$SCRIPT" render-config
expect_rc "backup without repo fails" nz \
  env -u KLAW_BACKUP_REPO bash "$SCRIPT" backup diff

# --- 음성: 백업 저장소가 PGDATA 안이면 분리 원칙 위반으로 거부 ---
expect_rc "repo inside pgdata rejected" nz \
  env KLAW_BACKUP_REPO="$TMP/pgdata/backup" bash "$SCRIPT" render-config
expect_rc "pgdata inside repo rejected" nz \
  env KLAW_PGDATA="$TMP/repo/pgdata" bash "$SCRIPT" render-config

# --- 양성: stanza-create / backup / check argv ---
: > "$FAKE_LOG"
expect_rc "stanza-create" 0 bash "$SCRIPT" stanza-create
expect_grep "stanza-create argv" "stanza-create" "$FAKE_LOG"
expect_rc "backup diff" 0 bash "$SCRIPT" backup diff
expect_grep "backup argv type" "--type=diff" "$FAKE_LOG"
expect_rc "check" 0 bash "$SCRIPT" check
expect_rc "backup bogus type rejected" nz bash "$SCRIPT" backup bogus

# --- 음성: pgbackrest 실패는 그대로 전파 (INV-03) ---
expect_rc "pgbackrest failure propagates" nz \
  env FAKE_FAIL=1 bash "$SCRIPT" backup full

# --- 복원 가드 ---
expect_rc "restore without confirm rejected" nz \
  bash "$SCRIPT" restore --target "$TMP/restore-target"
expect_rc "restore with confirm to empty target" 0 \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-target"
expect_grep "restore argv target" "--pg1-path=$TMP/restore-target" "$FAKE_LOG"
touch "$TMP/restore-target/PG_VERSION"
expect_rc "restore into non-empty target rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-target"
expect_rc "restore onto live pgdata rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/pgdata"

# --- dry-run: 실제 바이너리를 부르지 않는다 ---
: > "$FAKE_LOG"
expect_rc "dry-run backup" 0 \
  env KLAW_PGBACKREST_DRY_RUN=1 bash "$SCRIPT" backup incr
if [ -s "$FAKE_LOG" ]; then bad "dry-run must not invoke pgbackrest"
else ok "dry-run must not invoke pgbackrest"; fi
expect_grep "dry-run prints command" "backup" "$TMP/out"

# --- RPO 측정 ---
NOW="$(date +%s)"
cat > "$TMP/info.json" <<EOF
[{"name":"klaw","backup":[{"label":"20261228-000000F","type":"full",
  "timestamp":{"start":$((NOW-3600)),"stop":$((NOW-1800))}}]}]
EOF
export FAKE_INFO_JSON="$TMP/info.json"
expect_rc "rpo within limit" 0 \
  env KLAW_RPO_MAX_SECONDS=7200 bash "$SCRIPT" rpo
expect_grep "rpo prints seconds" "rpo_seconds=" "$TMP/out"
expect_rc "rpo over limit fails" nz \
  env KLAW_RPO_MAX_SECONDS=60 bash "$SCRIPT" rpo
echo '[{"name":"klaw","backup":[]}]' > "$TMP/info.json"
expect_rc "rpo with no backup fails (no vacuous pass)" nz \
  bash "$SCRIPT" rpo

echo "pgbackrest tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
