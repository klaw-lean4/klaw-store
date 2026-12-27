#!/usr/bin/env bash
# es-ops.sh 양성/음성 대조 테스트 (INV-10). 가짜 klaw-db/curl 로만 검증한다.
set -uo pipefail
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export FAKE_LOG="$TMP/calls.log"
: > "$FAKE_LOG"

cat > "$TMP/klaw-db" <<'FAKE'
#!/usr/bin/env bash
echo "klaw-db $*" >> "$FAKE_LOG"
if [ "${FAKE_DB_RC:-0}" != "0" ]; then exit "$FAKE_DB_RC"; fi
# es-userdict: --out 경로에 사전 내용을 쓴다
prev=""
for a in "$@"; do
  if [ "$prev" = "--out" ]; then printf '%s' "${FAKE_DICT-민법
형법
}" > "$a"; fi
  prev="$a"
done
exit 0
FAKE
cat > "$TMP/curl" <<'FAKE'
#!/usr/bin/env bash
echo "curl $*" >> "$FAKE_LOG"
url="${!#}"
case "$url" in
  */_alias/*) printf '{"%s":{"aliases":{"articles":{}}}}' "${FAKE_ALIAS_TARGET:-articles_v2}" ;;
  */_count) printf '{"count":%s}' "${FAKE_COUNT:-42}" ;;
  *) echo "unexpected url: $url" >&2; exit 22 ;;
esac
FAKE
chmod +x "$TMP/klaw-db" "$TMP/curl"
export KLAW_DB_BIN="$TMP/klaw-db" KLAW_CURL_BIN="$TMP/curl"
export KLAW_PG_DSN='postgres://u:secretpw@localhost/db'
unset KLAW_ES_DRY_RUN KLAW_ES_CONFIRM_ROLLBACK KLAW_ES_CONFIRM_PRUNE FAKE_DB_RC FAKE_DICT FAKE_COUNT FAKE_ALIAS_TARGET

pass=0; fail=0
ok()   { pass=$((pass+1)); }
bad()  { fail=$((fail+1)); echo "FAIL: $1" >&2; }
expect_ok()   { local name="$1"; shift; if "$@" >"$TMP/out" 2>&1; then ok; else bad "$name (expected ok): $(cat "$TMP/out")"; fi; }
expect_fail() { local name="$1"; shift; if "$@" >"$TMP/out" 2>&1; then bad "$name (expected fail)"; else ok; fi; }
expect_grep() { local name="$1" pat="$2" file="$3"; if grep -q -- "$pat" "$file"; then ok; else bad "$name: '$pat' not in $file"; fi; }
expect_no_grep() { local name="$1" pat="$2" file="$3"; if grep -q -- "$pat" "$file"; then bad "$name: '$pat' unexpectedly in $file"; else ok; fi; }

S="bash scripts/es-ops.sh"

# userdict: 성공 + 원자 교체 + 해시 출력
mkdir -p "$TMP/raw"
expect_ok "userdict ok" $S userdict --raw "$TMP/raw" --out "$TMP/userdict.txt"
expect_grep "userdict content" '민법' "$TMP/userdict.txt"
expect_grep "userdict sha printed" 'sha256' "$TMP/out"
# userdict: 빈 사전은 침묵 통과 금지, 기존 파일 보존 (INV-03/07)
printf '기존사전\n' > "$TMP/userdict.txt"
FAKE_DICT='' expect_fail "userdict empty refused" env FAKE_DICT= $S userdict --raw "$TMP/raw" --out "$TMP/userdict.txt"
expect_grep "userdict preserved on failure" '기존사전' "$TMP/userdict.txt"
expect_fail "userdict missing raw" $S userdict --out "$TMP/x.txt"
expect_fail "userdict raw not dir" $S userdict --raw "$TMP/nope" --out "$TMP/x.txt"

# userdict-check
printf '민법\n형법\n' > "$TMP/d.txt"
expect_ok "userdict-check ok" $S userdict-check --file "$TMP/d.txt"
: > "$TMP/empty.txt"
expect_fail "userdict-check empty" $S userdict-check --file "$TMP/empty.txt"
printf '민법\n\n형법\n' > "$TMP/blank.txt"
expect_fail "userdict-check blank line" $S userdict-check --file "$TMP/blank.txt"
printf '민법\n민법\n' > "$TMP/dup.txt"
expect_fail "userdict-check duplicate" $S userdict-check --file "$TMP/dup.txt"
expect_fail "userdict-check missing file" $S userdict-check --file "$TMP/nope.txt"

# reindex 가드
expect_fail "reindex no dsn" env -u KLAW_PG_DSN $S reindex --new-index articles_v2 --prev-index articles_v1
expect_fail "reindex new==alias" $S reindex --new-index articles --alias articles --prev-index articles_v1
expect_fail "reindex no prev recorded" $S reindex --new-index articles_v2
expect_ok "reindex ok" $S reindex --new-index articles_v2 --prev-index articles_v1
expect_grep "reindex rollback hint" 'rollback.*articles_v1' "$TMP/out"
expect_ok "reindex first ok" $S reindex --new-index articles_v1 --no-prev
FAKE_DB_RC=7 expect_fail "reindex rc propagates" env FAKE_DB_RC=7 $S reindex --new-index articles_v3 --prev-index articles_v2

# sync / prune
expect_ok "sync ok" $S sync --target articles
expect_fail "sync no dsn" env -u KLAW_PG_DSN $S sync
expect_fail "prune needs confirm" $S prune
expect_ok "prune confirmed" env KLAW_ES_CONFIRM_PRUNE=1 $S prune

# rollback: 확인 없으면 거부, --drop-old 절대 없음
expect_fail "rollback needs confirm" $S rollback --alias articles --index articles_v1
: > "$FAKE_LOG"
expect_ok "rollback confirmed" env KLAW_ES_CONFIRM_ROLLBACK=1 $S rollback --alias articles --index articles_v1
expect_grep "rollback switch-alias" 'switch-alias' "$FAKE_LOG"
expect_no_grep "rollback never drop-old" 'drop-old' "$FAKE_LOG"

# verify: 0건·별칭 불일치는 실패 (INV-03)
expect_ok "verify ok" $S verify --alias articles --index articles_v2 --min-docs 1
expect_fail "verify zero docs" env FAKE_COUNT=0 $S verify --alias articles --index articles_v2 --min-docs 1
expect_fail "verify below min" env FAKE_COUNT=5 $S verify --alias articles --index articles_v2 --min-docs 10
expect_fail "verify alias mismatch" env FAKE_ALIAS_TARGET=articles_v9 $S verify --alias articles --index articles_v2 --min-docs 1
expect_fail "verify bad min" $S verify --alias articles --index articles_v2 --min-docs 0

# dry-run: 실행 없이 명령만, DSN 비밀 마스킹
: > "$FAKE_LOG"
expect_ok "dry-run reindex" env KLAW_ES_DRY_RUN=1 $S reindex --new-index articles_v2 --prev-index articles_v1
expect_no_grep "dry-run no execution" 'klaw-db' "$FAKE_LOG"
expect_no_grep "dry-run dsn masked" 'secretpw' "$TMP/out"
expect_grep "dry-run prints command" 'es-sync' "$TMP/out"

expect_fail "unknown command" $S frobnicate
expect_fail "no command" $S

echo "es-ops tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
