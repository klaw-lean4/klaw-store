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
expect_err_grep() { # <이름> <패턴> — 직전 expect_rc 의 stderr 에서 확인
  if grep -q -- "$2" "$TMP/err"; then ok "$1"; else bad "$1 (stderr pattern not found: $2)"; sed 's/^/    /' "$TMP/err" | head -3; fi
}

# 가짜 pgbackrest: argv를 기록하고, FAKE_FAIL=1이면 실패한다.
mkdir -p "$TMP/bin" "$TMP/pgdata" "$TMP/repo" "$TMP/restore-target" "$TMP/cfg" "$TMP/ro-tmp"
ln -s "$TMP/pgdata" "$TMP/pgdata-link"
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
export KLAW_PGBACKREST_CONFIG="$TMP/pgbackrest.conf"
export KLAW_BACKUP_ALLOW_SAME_DEVICE=1
: > "$FAKE_LOG"

# --- 양성: 설정 렌더링 (플레이스홀더가 모두 치환돼야 한다) ---
expect_rc "render-config succeeds" 0 \
  env KLAW_PGBACKREST_CONFIG="$TMP/pgbackrest.conf" bash "$SCRIPT" render-config
expect_grep "rendered repo path" "repo1-path=$TMP/repo" "$TMP/pgbackrest.conf"
expect_grep "rendered pgdata path" "pg1-path=$TMP/pgdata" "$TMP/pgbackrest.conf"
expect_grep "default stanza section rendered" "^\[klaw\]$" "$TMP/pgbackrest.conf"
if grep -q '<PGDATA>\|<BACKUP_REPO>\|<STANZA>' "$TMP/pgbackrest.conf"; then
  bad "no placeholder left in rendered config"
else ok "no placeholder left in rendered config"; fi
if [ -z "$(find "$TMP" -maxdepth 1 -name '.pgbackrest.conf.*' -print -quit)" ]; then
  ok "render-config leaves no staged temp beside config"
else bad "render-config leaves no staged temp beside config"; fi

# 임시 파일은 TMPDIR(/tmp)가 아니라 설정 파일과 같은 디렉터리에 만든다 (INV-07).
chmod 0500 "$TMP/ro-tmp"
expect_rc "render-config stages beside config (unwritable TMPDIR ignored)" 0 \
  env TMPDIR="$TMP/ro-tmp" KLAW_PGBACKREST_CONFIG="$TMP/cfg/pgbackrest.conf" bash "$SCRIPT" render-config
chmod 0700 "$TMP/ro-tmp"
if [ -s "$TMP/cfg/pgbackrest.conf" ] \
   && [ -z "$(find "$TMP/cfg" -maxdepth 1 -name '.pgbackrest.conf.*' -print -quit)" ]; then
  ok "render-config wrote config in cfg dir without leftover temp"
else bad "render-config wrote config in cfg dir without leftover temp"; fi

# --- 양성/음성: render-config 는 DRY_RUN=1 에서 설정 파일을 쓰지 않는다 ---
expect_rc "render-config dry-run succeeds without config" 0 \
  env KLAW_PGBACKREST_DRY_RUN=1 KLAW_PGBACKREST_CONFIG="$TMP/cfg/dry.conf" bash "$SCRIPT" render-config
if [ ! -e "$TMP/cfg/dry.conf" ]; then ok "render-config dry-run leaves config absent"
else bad "render-config dry-run leaves config absent"; fi
expect_grep "render-config dry-run prints rendered config" "repo1-path=$TMP/repo" "$TMP/out"
printf 'sentinel-config\n' > "$TMP/cfg/keep.conf"
expect_rc "render-config dry-run with existing config" 0 \
  env KLAW_PGBACKREST_DRY_RUN=1 KLAW_PGBACKREST_CONFIG="$TMP/cfg/keep.conf" bash "$SCRIPT" render-config
if [ "$(cat "$TMP/cfg/keep.conf")" = "sentinel-config" ]; then
  ok "render-config dry-run leaves existing config unchanged"
else bad "render-config dry-run leaves existing config unchanged"; fi

# 렌더링 실패(플레이스홀더 잔존) 시 기존 설정을 보존하고 임시 파일을 남기지 않는다.
printf 'old-config\n' > "$TMP/cfg/fail.conf"
expect_rc "render-config with leftover placeholder fails" nz \
  env KLAW_BACKUP_REPO="$TMP/repo/<PGDATA>" KLAW_PGBACKREST_CONFIG="$TMP/cfg/fail.conf" bash "$SCRIPT" render-config
expect_err_grep "leftover placeholder failure message" "placeholder left unrendered"
if [ "$(cat "$TMP/cfg/fail.conf")" = "old-config" ]; then
  ok "failed render-config leaves existing config intact"
else bad "failed render-config leaves existing config intact"; fi
if [ -z "$(find "$TMP/cfg" -maxdepth 1 -name '.pgbackrest.conf.*' -print -quit)" ]; then
  ok "failed render-config cleans staged temp"
else bad "failed render-config cleans staged temp"; fi

# --- 음성: 필수 환경변수 누락은 침묵 통과 금지 ---
expect_rc "render-config without PGDATA fails" nz \
  env -u KLAW_PGDATA bash "$SCRIPT" render-config
expect_rc "backup without repo fails" nz \
  env -u KLAW_BACKUP_REPO bash "$SCRIPT" backup diff

# --- 음성: 백업 저장소가 PGDATA 안이면 분리 원칙 위반으로 거부 ---
expect_rc "repo inside pgdata rejected" nz \
  env KLAW_BACKUP_REPO="$TMP/pgdata/backup" bash "$SCRIPT" render-config
expect_err_grep "repo inside pgdata message" "inside PGDATA"
expect_rc "pgdata inside repo rejected" nz \
  env KLAW_PGDATA="$TMP/repo/pgdata" bash "$SCRIPT" render-config
expect_err_grep "pgdata inside repo message" "inside backup repo"

# 경로 정규화(realpath -m): 후행 '/', '..', 심볼릭 링크 별칭 우회를 차단한다.
expect_rc "repo inside pgdata with trailing slash on pgdata rejected" nz \
  env KLAW_PGDATA="$TMP/pgdata/" KLAW_BACKUP_REPO="$TMP/pgdata/backup" bash "$SCRIPT" render-config
expect_err_grep "trailing slash containment message" "inside PGDATA"
expect_rc "repo inside pgdata via dotdot alias rejected" nz \
  env KLAW_PGDATA="$TMP/pgdata" KLAW_BACKUP_REPO="$TMP/other/../pgdata/backup" bash "$SCRIPT" render-config
expect_err_grep "dotdot repo containment message" "inside PGDATA"
expect_rc "repo inside pgdata via symlink alias rejected" nz \
  env KLAW_PGDATA="$TMP/pgdata" KLAW_BACKUP_REPO="$TMP/pgdata-link/backup" bash "$SCRIPT" render-config
expect_err_grep "symlink repo containment message" "inside PGDATA"
expect_rc "pgdata inside repo via dotdot alias rejected" nz \
  env KLAW_PGDATA="$TMP/repo/../repo/pgdata" KLAW_BACKUP_REPO="$TMP/repo" bash "$SCRIPT" render-config
expect_err_grep "dotdot pgdata containment message" "inside backup repo"
expect_rc "backup repo equal to pgdata via trailing slash rejected" nz \
  env KLAW_PGDATA="$TMP/pgdata" KLAW_BACKUP_REPO="$TMP/pgdata/" bash "$SCRIPT" render-config
expect_err_grep "equal paths message" "must not equal PGDATA"

# --- 저장소 분리: 같은 장치 거부 (긍정 통제는 ALLOW_SAME_DEVICE=1 또는 별도 장치) ---
expect_rc "same-device existing dirs rejected without override" nz \
  env -u KLAW_BACKUP_ALLOW_SAME_DEVICE bash "$SCRIPT" render-config
expect_err_grep "same-device existing dirs message" "same device"
expect_rc "same-device explicit 0 rejected" nz \
  env KLAW_BACKUP_ALLOW_SAME_DEVICE=0 bash "$SCRIPT" render-config
expect_err_grep "same-device explicit 0 message" "same device"
expect_rc "same-device non-existent leaf repo rejected (nearest ancestor stat)" nz \
  env -u KLAW_BACKUP_ALLOW_SAME_DEVICE KLAW_BACKUP_REPO="$TMP/new_repo_same_disk" bash "$SCRIPT" render-config
expect_err_grep "non-existent leaf repo same-device message" "same device"
expect_rc "same-device non-existent nested leaf repo rejected" nz \
  env -u KLAW_BACKUP_ALLOW_SAME_DEVICE KLAW_BACKUP_REPO="$TMP/a/b/new_repo" bash "$SCRIPT" render-config
expect_err_grep "nested leaf repo same-device message" "same device"
expect_rc "non-existent leaf repo accepted with override" 0 \
  env KLAW_BACKUP_ALLOW_SAME_DEVICE=1 KLAW_BACKUP_REPO="$TMP/new_repo_same_disk" bash "$SCRIPT" render-config

# 별도 장치가 있는 환경이면 override 없이도 통과해야 한다 (양성 대조).
OTHER_DEV=""
for cand in /dev/shm /run/shm; do
  if [ -d "$cand" ] && [ -w "$cand" ] \
     && [ "$(stat -c %d -- "$cand" 2>/dev/null || echo x)" != "$(stat -c %d -- "$TMP")" ]; then
    OTHER_DEV="$cand"; break
  fi
done
if [ -n "$OTHER_DEV" ]; then
  DEV_REPO="$(mktemp -d "$OTHER_DEV/pgbr-repo.XXXXXX")"
  expect_rc "different-device repo accepted without override" 0 \
    env -u KLAW_BACKUP_ALLOW_SAME_DEVICE KLAW_BACKUP_REPO="$DEV_REPO" bash "$SCRIPT" render-config
  rm -rf "$DEV_REPO"
else
  echo "skip - no separate-device writable directory available for positive same-device control"
fi

# --- stanza override: 렌더링 섹션 헤더가 STANZA 와 일치해야 한다 ---
expect_rc "render-config with custom stanza succeeds" 0 \
  env KLAW_PGBACKREST_STANZA=klaw_custom KLAW_PGBACKREST_CONFIG="$TMP/custom.conf" bash "$SCRIPT" render-config
expect_grep "custom stanza section rendered" "^\[klaw_custom\]$" "$TMP/custom.conf"
if grep -q '^\[klaw\]$' "$TMP/custom.conf"; then
  bad "hardcoded [klaw] section absent from custom stanza config"
else ok "hardcoded [klaw] section absent from custom stanza config"; fi
: > "$FAKE_LOG"
expect_rc "stanza-create with custom stanza" 0 \
  env KLAW_PGBACKREST_STANZA=klaw_custom bash "$SCRIPT" stanza-create
expect_grep "stanza-create custom stanza argv" "--stanza=klaw_custom" "$FAKE_LOG"
expect_rc "stanza name with bracket rejected" nz \
  env KLAW_PGBACKREST_STANZA='klaw]evil' bash "$SCRIPT" render-config
expect_err_grep "invalid stanza bracket message" "KLAW_PGBACKREST_STANZA"
expect_rc "stanza name with newline rejected" nz \
  env KLAW_PGBACKREST_STANZA=$'klaw\n[injected]' bash "$SCRIPT" render-config
expect_err_grep "invalid stanza newline message" "KLAW_PGBACKREST_STANZA"

# --- 양성: stanza-create / backup / check argv ---
: > "$FAKE_LOG"
expect_rc "stanza-create" 0 bash "$SCRIPT" stanza-create
expect_grep "stanza-create argv" "stanza-create" "$FAKE_LOG"
expect_grep "stanza-create default stanza argv" "--stanza=klaw" "$FAKE_LOG"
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
expect_grep "restore argv default tablespace-map-all" "--tablespace-map-all=$TMP/restore-target.tablespaces" "$FAKE_LOG"

# --- 양성/음성: 명시적 --tablespace-map-all 및 격리·권한 fail-closed 검증 ---
mkdir -p "$TMP/restore-ts-ok" "$TMP/tblspc-ok"
: > "$FAKE_LOG"
expect_rc "restore with explicit --tablespace-map-all succeeds" 0 \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-ts-ok" --tablespace-map-all "$TMP/tblspc-ok"
expect_grep "restore argv explicit tablespace-map-all" "--tablespace-map-all=$TMP/tblspc-ok" "$FAKE_LOG"

# validNB-1: 읽을 수 없는(mode 0300/0000) 또는 쓰기 불가(0500) 비어 있지 않은/빈 복원 대상은 fail-closed 거부
mkdir -p "$TMP/restore-0300" "$TMP/restore-0000" "$TMP/restore-0500"
touch "$TMP/restore-0300/nonempty_item"
chmod 0300 "$TMP/restore-0300"
chmod 0000 "$TMP/restore-0000"
chmod 0500 "$TMP/restore-0500"
: > "$FAKE_LOG"
expect_rc "restore into unreadable mode-0300 non-empty target rejected fail-closed" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-0300"
expect_err_grep "restore mode-0300 error message" "rwx"
expect_rc "restore into mode-0000 empty target rejected fail-closed" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-0000"
expect_rc "restore into unwritable mode-0500 empty target rejected fail-closed" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-0500"
if [ -s "$FAKE_LOG" ]; then
  bad "unreadable/unwritable restore targets must not invoke pgbackrest"
else
  ok "unreadable/unwritable restore targets must not invoke pgbackrest"
fi
chmod 0700 "$TMP/restore-0300" "$TMP/restore-0000" "$TMP/restore-0500"

touch "$TMP/restore-regular-file"
expect_rc "restore onto regular file target rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-regular-file"
expect_err_grep "restore regular file message" "not a directory"

# BLK 회귀: LF-only 파일명만 있는 비어 있지 않은 복원 대상·테이블스페이스 매핑 대상을
# 빈 디렉터리로 오판하지 않는다. `ls -A` 출력을 command substitution 으로 문자열화하면
# 끝의 개행이 모두 제거되어 빈 문자열이 되므로, 항목 존재를 직접 검사해야 한다.
mkdir -p "$TMP/restore-lf-only" "$TMP/restore-lf-ts" "$TMP/tblspc-lf-only"
touch -- "$TMP/restore-lf-only/"$'\n'
touch -- "$TMP/tblspc-lf-only/"$'\n'
: > "$FAKE_LOG"
expect_rc "restore into target with LF-only filename rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-lf-only"
expect_err_grep "restore LF-only target not empty message" "not empty"
expect_rc "restore with LF-only tablespace-map-all rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-lf-ts" --tablespace-map-all "$TMP/tblspc-lf-only"
expect_err_grep "restore LF-only tablespace not empty message" "not empty"
if [ -s "$FAKE_LOG" ]; then
  bad "LF-only non-empty restore targets must not invoke pgbackrest"
else
  ok "LF-only non-empty restore targets must not invoke pgbackrest"
fi
# 양성 대조(INV-10): 같은 경로에서 LF-only 항목만 치우면 통과해야 한다.
rm -f -- "$TMP/restore-lf-only/"$'\n' "$TMP/tblspc-lf-only/"$'\n'
: > "$FAKE_LOG"
expect_rc "restore into emptied LF-only target succeeds (positive control)" 0 \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-lf-only"
expect_rc "restore with emptied LF-only tablespace-map-all succeeds (positive control)" 0 \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-lf-ts" --tablespace-map-all "$TMP/tblspc-lf-only"

# 점파일(숨김)만 있거나 공백 파일명만 있는 대상도 비어 있지 않음으로 거부한다.
mkdir -p "$TMP/restore-dot-only" "$TMP/restore-space-only" "$TMP/restore-def-lf.tablespaces"
touch -- "$TMP/restore-dot-only/.PG_VERSION"
touch -- "$TMP/restore-space-only/ "
touch -- "$TMP/restore-def-lf.tablespaces/"$'\n'
: > "$FAKE_LOG"
expect_rc "restore into target with hidden dotfile only rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-dot-only"
expect_err_grep "restore dotfile-only target not empty message" "not empty"
expect_rc "restore into target with whitespace-only filename rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-space-only"
expect_err_grep "restore whitespace-only target not empty message" "not empty"
expect_rc "restore rejected when default .tablespaces has LF-only filename" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-def-lf"
expect_err_grep "default .tablespaces LF-only not empty message" "not empty"
if [ -s "$FAKE_LOG" ]; then
  bad "hidden/whitespace/LF-only default targets must not invoke pgbackrest"
else
  ok "hidden/whitespace/LF-only default targets must not invoke pgbackrest"
fi

# validNB-2: 테이블스페이스 매핑 경로 겹침·상대경로·비어 있지 않음·mode-0300·심볼릭 링크 우회 거부
mkdir -p "$TMP/restore-clean" "$TMP/restore-nest/target"
expect_rc "restore with relative --tablespace-map-all rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-clean" --tablespace-map-all "rel/tblspc"
expect_rc "restore with --tablespace-map-all inside live PGDATA rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-clean" --tablespace-map-all "$TMP/pgdata/tblspc"
expect_err_grep "tablespace inside PGDATA message" "PGDATA"
expect_rc "restore with --tablespace-map-all inside backup repo rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-clean" --tablespace-map-all "$TMP/repo/tblspc"
expect_err_grep "tablespace inside backup repo message" "backup repo"
expect_rc "restore with --tablespace-map-all inside restore target rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-clean" --tablespace-map-all "$TMP/restore-clean/tblspc"
expect_err_grep "tablespace inside restore target message" "overlap restore target"
expect_rc "restore with --tablespace-map-all containing restore target rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore \
    --target "$TMP/restore-nest/target" --tablespace-map-all "$TMP/restore-nest"
expect_err_grep "tablespace containing restore target message" "overlap restore target"

# 기본 <target>.tablespaces 가 심볼릭 링크로 PGDATA를 가리키거나 비어 있지 않거나 0300이면 거부
mkdir -p "$TMP/restore-def-guard"
ln -s "$TMP/pgdata" "$TMP/restore-def-guard.tablespaces"
expect_rc "restore rejected when default .tablespaces symlinks to live PGDATA" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-def-guard"
expect_err_grep "default .tablespaces symlink PGDATA message" "PGDATA"
rm -f "$TMP/restore-def-guard.tablespaces"
mkdir -p "$TMP/restore-def-guard.tablespaces"
touch "$TMP/restore-def-guard.tablespaces/existing"
chmod 0300 "$TMP/restore-def-guard.tablespaces"
expect_rc "restore rejected when default .tablespaces is mode-0300 non-empty" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-def-guard"
chmod 0700 "$TMP/restore-def-guard.tablespaces"
touch "$TMP/restore-target/PG_VERSION"
expect_rc "restore into non-empty target rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/restore-target"
expect_rc "restore onto live pgdata rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/pgdata"
expect_err_grep "restore onto live pgdata message" "PGDATA"
expect_rc "restore target equal to live pgdata via trailing slash rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/pgdata/"
expect_err_grep "restore trailing slash pgdata message" "PGDATA"
expect_rc "restore target equal to live pgdata via symlink alias rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/pgdata-link"
expect_err_grep "restore symlink pgdata message" "PGDATA"
expect_rc "restore target via dotdot alias of live pgdata rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/cfg/../pgdata"
expect_err_grep "restore dotdot pgdata message" "PGDATA"
expect_rc "restore target nested inside live pgdata rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/pgdata/sub"
expect_err_grep "restore nested pgdata message" "PGDATA"
expect_rc "restore target equal to backup repo rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/repo"
expect_err_grep "restore equal repo message" "backup repo"
expect_rc "restore target nested inside backup repo rejected" nz \
  env KLAW_BACKUP_CONFIRM_RESTORE=1 bash "$SCRIPT" restore --target "$TMP/repo/restore"
expect_err_grep "restore nested repo message" "backup repo"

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
[{"name":"klaw","status":{"code":0,"message":"ok"},"backup":[{"label":"20261228-000000F","type":"full",
  "timestamp":{"start":$((NOW-3600)),"stop":$((NOW-1800))}}]}]
EOF
export FAKE_INFO_JSON="$TMP/info.json"
expect_rc "rpo within limit" 0 \
  env KLAW_RPO_MAX_SECONDS=7200 bash "$SCRIPT" rpo
expect_grep "rpo prints seconds" "rpo_seconds=" "$TMP/out"
expect_rc "rpo over limit fails" nz \
  env KLAW_RPO_MAX_SECONDS=60 bash "$SCRIPT" rpo
cat > "$TMP/info.json" <<'EOF'
[{"name":"klaw","status":{"code":0,"message":"ok"},"backup":[]}]
EOF
expect_rc "rpo with no backup fails (no vacuous pass)" nz \
  bash "$SCRIPT" rpo
expect_err_grep "rpo no backup message" "no backup found"

# info 자체의 실패는 RPO 충족으로 세지 않는다 (INV-03).
expect_rc "rpo with pgbackrest info failure fails" nz \
  env FAKE_FAIL=1 bash "$SCRIPT" rpo
expect_err_grep "rpo info failure message" "RPO unknown"

# stanza 상태 코드가 0이 아니면 RPO 를 충족으로 세지 않는다.
cat > "$TMP/info.json" <<EOF
[{"name":"klaw","status":{"code":1,"message":"repo error"},"backup":[{"label":"20261228-000000F","type":"full",
  "timestamp":{"start":$((NOW-3600)),"stop":$((NOW-1800))}}]}]
EOF
expect_rc "rpo with non-zero stanza status code fails" nz \
  bash "$SCRIPT" rpo
expect_err_grep "rpo non-zero status code message" "status code=1"

# status 필드가 없는 응답(info 형식 위반)도 통과시키지 않는다.
cat > "$TMP/info.json" <<EOF
[{"name":"klaw","backup":[{"label":"20261228-000000F","type":"full",
  "timestamp":{"start":$((NOW-3600)),"stop":$((NOW-1800))}}]}]
EOF
expect_rc "rpo with missing stanza status fails" nz \
  bash "$SCRIPT" rpo
expect_err_grep "rpo missing status message" "status code=None"

# 여러 stanza 중 하나라도 비정상이면 실패한다.
cat > "$TMP/info.json" <<EOF
[{"name":"klaw","status":{"code":0,"message":"ok"},"backup":[{"label":"20261228-000000F","type":"full",
  "timestamp":{"start":$((NOW-3600)),"stop":$((NOW-1800))}}]},
 {"name":"klaw2","status":{"code":7,"message":"archive error"},"backup":[]}]
EOF
expect_rc "rpo with one failed stanza among many fails" nz \
  bash "$SCRIPT" rpo
expect_err_grep "rpo multi-stanza failed name message" "klaw2"

# 음수 RPO(백업 시각이 미래 = 시계 오차)는 충족으로 세지 않는다.
cat > "$TMP/info.json" <<EOF
[{"name":"klaw","status":{"code":0,"message":"ok"},"backup":[{"label":"20261228-000000F","type":"full",
  "timestamp":{"start":$((NOW+3600)),"stop":$((NOW+3600))}}]}]
EOF
expect_rc "rpo with negative rpo (future timestamp) fails" nz \
  env KLAW_RPO_MAX_SECONDS=7200 bash "$SCRIPT" rpo
expect_err_grep "rpo negative message" "negative rpo"

echo "pgbackrest tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
