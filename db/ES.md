# ES 색인·사전 운영 절차 (#43)

Elasticsearch 색인은 PostgreSQL 원본에서 언제든 다시 만드는 사본이다(`db/README.md`).
이 문서는 전체 재색인·증분 동기화·사용자 사전 동기화·롤백의 재현 가능한 절차와
완료 기준을 정한다. 실행 가드는 `scripts/es-ops.sh`가 맡고, 실제 색인·동기화
로직은 `klaw-db` 하위 명령(`es-index`·`es-sync`·`es-userdict`)에 있다.

운영 ES·스토어에 대한 실제 실행은 스토어 세대 확정(코퍼스 빌드 완료 후 CURRENT
기준) 이후 승인된 환경에서만 한다. 이 절차와 스크립트는 dry-run·가짜 바이너리
대조 테스트로 검증되며, 문서만으로 운영 실행이 승인되지는 않는다.

## 원칙

- **별칭이 유일한 진입점이다.** 읽기는 항상 별칭(기본 `articles`)으로 하고,
  색인은 버전 이름(`articles_v<N>`)으로 새로 만들어 별칭을 원자적으로 갈아탄다.
- **옛 색인은 롤백 자산이다.** 재색인·롤백 어느 경로에서도 옛 색인을 자동
  삭제하지 않는다. 삭제는 별칭 전환과 검증이 끝난 뒤 별도 승인으로 한다.
- **빈 결과는 실패다(INV-03).** 빈 사전, 문서 0건 색인, 별칭 대상 불일치는
  종료 코드 0으로 통과하지 않는다.
- **비밀은 환경변수로만.** DSN은 `KLAW_PG_DSN`으로만 받고 인자·로그에 남기지
  않는다. dry-run 출력에서는 DSN과 `KLAW_ES_URL`의 `user:pass@` 인증정보를
  모두 마스킹한다.

## 사전 준비

```bash
export KLAW_PG_DSN='<PG DSN>'          # 인자로 넘기지 않는다
export KLAW_ES_URL='http://127.0.0.1:9200'
# 먼저 dry-run 으로 실행될 명령을 확인한다
KLAW_ES_DRY_RUN=1 scripts/es-ops.sh reindex --new-index articles_v2 --prev-index articles_v1
```

재색인 전 게이트:

- 색인 대상 범위(종류·건수)와 예상 소요·디스크 여유를 실측해 기록한다.
  디스크 여유가 새 색인 예상 크기의 2배 미만이면 시작하지 않는다.
- 현재 별칭 대상을 확인해 `--prev-index`로 기록한다. 롤백 대상을 모르면
  재색인을 시작하지 않는다(최초 색인만 `--no-prev` 명시). `--prev-index`는
  별칭 이름 자체나 새 색인 이름과 같을 수 없고, `--no-prev`와 함께 쓰지
  않는다(실행 불가한 롤백 명령이 출력되는 경로 차단).
- 사전이 바뀌었으면 아래 사전 동기화를 먼저 끝낸다. 기존 색인은 분석기
  정의를 유지하므로 사전 변경은 새 색인에서만 반영된다.

## 사용자 사전 동기화

```bash
# 1. 결정적 생성 + 검사(빈 사전·빈/공백전용 줄·CR·중복 거부) + 원자 교체 + sha256 출력
scripts/es-ops.sh userdict --raw <SNAP_DIR> --kinds law --out userdict_ko.txt

# 2. 배포 전 재검사 (생성 경로와 무관하게 파일만으로 판정)
scripts/es-ops.sh userdict-check --file userdict_ko.txt

# 3. ES 노드 설정 디렉터리에 설치 (템플릿 기본 경로)
mkdir -p "$ES_CONFIG/klaw"
install -m 0644 userdict_ko.txt "$ES_CONFIG/klaw/userdict_ko.txt"
```

- 생성 결과가 비었거나 깨졌으면 기존 사전 파일을 건드리지 않고 실패한다.
  일부만 읽은 사전이 정상 사전처럼 배포되는 경로는 없다.
- 출력된 sha256을 작업 기록에 남긴다. 노드에 설치된 파일의 해시와 다르면
  동기화 누락으로 보고 재색인을 시작하지 않는다.
- 노드 사전을 쓰지 않으려면 색인 생성 시 `--userdict <경로>`로 넘기거나
  `--userdict ""`로 명시적으로 뺀다. 생략과 명시적 제외를 혼동하지 않는다.

## 전체 재색인

```bash
scripts/es-ops.sh reindex --new-index articles_v2 --prev-index articles_v1 --alias articles
```

`klaw-db es-sync reindex`가 새 색인 생성, 본문 색인, outbox 따라잡기, 문서 수
대조(`es_count`와 재색인·따라잡기 건수 일치), 별칭 원자 전환까지 수행한다.
시작 워터마크는 `klaw_outbox_start_seq()`로 읽어 재색인 중 커밋된 이벤트도
본문이나 따라잡기에 반드시 들어간다(`db/README.md` outbox 계약).

- 새 색인 이름이 활성 별칭 대상이면 선삭제하지 않고 거부한다.
- 재색인 중 별칭 대상이 바뀌면(동시 재색인) 전환 전에 실패한다.
- 성공하면 스크립트가 롤백 명령을 출력한다. 작업 기록에 그대로 남긴다.

전환 직후 검증:

```bash
scripts/es-ops.sh verify --alias articles --index articles_v2 --min-docs <기대 하한>
```

별칭의 유일한 소유 색인이 새 색인이고(부분문자열·이중 별칭 공허 통과 금지),
색인과 별칭의 문서 수가 서로 일치하며 하한 이상일 때만 성공이다. 하한은
재색인 전 실측 건수에서 정하며 0은 허용하지 않는다.

## 증분 동기화와 정리

```bash
scripts/es-ops.sh sync --target articles     # es_outbox 증분 동기화
KLAW_ES_CONFIRM_PRUNE=1 scripts/es-ops.sh prune
```

- `sync_state.last_seq`는 `GREATEST`로만 올라가 늦게 끝난 동기화가
  워터마크를 되돌리지 않는다.
- `prune`은 모든 consumer가 지나간 지점(`min(last_seq)`)까지만 지운다.
  새 consumer는 그 이전 이벤트를 따라잡을 수 없으므로 재색인으로 시작한다.
- 증분 동기화가 반복 실패하면 워터마크를 손으로 올리지 말고, 원인 확인 후
  전체 재색인으로 복구한다.

## 롤백

재색인 후 검증 실패·검색 품질 회귀가 확인되면 별칭만 이전 색인으로 되돌린다.

```bash
KLAW_ES_CONFIRM_ROLLBACK=1 scripts/es-ops.sh rollback --alias articles --index articles_v1
scripts/es-ops.sh verify --alias articles --index articles_v1 --min-docs <기대 하한>
```

- 롤백은 `--drop-old`를 절대 쓰지 않는다. 문제 색인은 원인 분석이 끝날
  때까지 남기고, 삭제는 별도 승인으로 한다.
- 롤백 후 증분 동기화 대상이 별칭(`articles`)인지 확인한다. 색인 이름을
  직접 가리키는 consumer가 있으면 함께 되돌린다.

## 실패 시 행동

| 상황 | 행동 |
|---|---|
| 사전 생성·검사 실패 | 기존 사전 유지, 재색인 중단. 입력 스냅샷 무결성부터 확인 |
| 재색인 중 실패 | 별칭은 이전 색인 그대로다. 새 색인은 남기고 원인 기록 후 새 이름으로 재시도 |
| 문서 수 대조 불일치 | 별칭 전환 전 실패로 취급. outbox 워터마크와 따라잡기 건수 대조 |
| 전환 후 verify 실패 | 위 롤백 절차 실행, 문제 색인 보존 |
| sync 반복 실패 | 워터마크 수동 조작 금지. 전체 재색인으로 복구 |

## 완료 기준 (#43)

- 재색인·증분 동기화·롤백 절차가 이 문서와 `scripts/es-ops.sh`로 재현
  가능하고, 가짜 바이너리 대조 테스트(`scripts/test_es_ops.sh`)가
  `scripts/check.sh`에서 돈다.
- 사전 동기화 누락(빈 사전·해시 불일치)이 침묵 통과하지 않는다(INV-03).
- 남은 운영 단계: 스토어 세대 확정 후 승인 환경에서 실제 재색인 1회와
  롤백 왕복 실측, 색인 소요·디스크 게이트 수치 기록. 이는 이 문서의
  범위 밖이며 별도 승인으로 수행한다.
