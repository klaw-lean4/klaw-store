# db — 법령 데이터베이스(PostgreSQL 원본 + Elasticsearch 검색)

이슈 #147(Discussions #127)의 설계 확정안과 `#388` Part 5(`#366` 트랙 4 연계)의 Plane 2 시점 이력·웹 서빙 계층입니다.
원본 XML과 개정 이력은 PostgreSQL이 유일한 원본이고, Elasticsearch 색인은 이 DB에서 언제든 다시 만드는 사본입니다.
검증 파이프라인(`scripts/check.sh`, Lean 4 커널 감사)은 외부 DB 서버 없이 오프라인으로 동작하며, Plane 2는 시점 범위 질의(`valid daterange`)·의존성 피보팅·전문 검색 서빙을 담당합니다.
Rust 검증 파이프라인(`crates/`)은 지금처럼 원문 파일을 직접 읽으며, 이 DB는 조회·검색·개정 이력 보관 전용입니다.

## 구성

이 디렉터리에는 **데이터가 아니라 계약 파일**만 있습니다. 표를 만들고 적재·동기화하는 실행 코드는
Rust 워크스페이스의 `crates/klaw-db`(`klaw-db` 바이너리의 하위 명령)와 독립 크레이트 `crates/klaw-db-load`·`crates/klaw-serve` 에 있습니다.

| 파일 | 역할 |
|---|---|
| `db/schema.sql` | PostgreSQL 17+ 스키마 (`raw_doc`, `law`, `law_version`, `article`, `load_log`, `es_outbox`, `sync_state`, `schema_meta`, `btree_gist` + `EXCLUDE`, 계약 함수·트리거) |
| `db/migrations/001_core.sql` | 코어 스키마 (`raw_doc` LZ4, `law`, `law_version`, `article` 중복 조문 `ord`, `load_log`, `es_outbox`, `sync_state`, `btree_gist` + `EXCLUDE`) |
| `db/migrations/002_deps.sql` | 의존성 간선(`law_dep_edge`), 지수 경로 폭발을 막는 1-컬럼 `UNION` 재귀 CTE(`impact_law_closure`), 최단 역영향 경로 전용 PL/pgSQL BFS(`shortest_impact_path`) |
| `db/migrations/003_ir_verify.sql` | 13-축 정규 키 기반 IR 레코드(`norm_ir`) 및 Lean 4 검증 발견(`verify_finding`, 등급 A/B/C/M) |
| `db/migrations/005_verify_finding_kind_domain.sql` | `verify_finding.finding_kind` CHECK 도메인을 레거시 8종 + 구조 결함·M2 교차 검증 kind 28종(총 36종)으로 확장(`003_ir_verify.sql` 뒤에 멱등 적용) |
| `db/openapi.yaml` | Plane 1(최신 CSR) / Plane 2(과거 시점 PG `daterange`) 라우팅 읽기 전용 쿼리 API OpenAPI 3.1 명세 |
| `db/es_index_template.json` | Elasticsearch 8.x + nori 색인 설정·매핑 (`dynamic: strict`, `dot_fold`, `decompound_mode: mixed`, `date_range`, keyword `ignore_above: 512`) |
| `db/ES.md` | ES 색인·사전 운영 절차: 재색인·증분 동기화·사전 동기화·별칭 롤백과 완료 기준 (#43) |
| `db/pgbackrest.conf.tmpl` | pgBackRest 백업 설정 템플릿 (`--data-checksums`, `lz4`, 전체 백업 2벌 보존) |
| `db/BACKUP.md` | pgBackRest 백업·복원 절차, RPO 상한(1시간)과 측정, 저장소 분리 원칙 (#44) |
| `scripts/pgbackrest.sh` | stanza 생성·백업·복원·RPO 측정 운영 스크립트 (dry-run, 실패 전파) |

| `klaw-db` 하위 명령 | 역할 |
|---|---|
| `load` | XML 스냅샷 → PostgreSQL 적재 (시행 구간 `daterange` 계산, 중복 조문 `ord` 순번, `load_log`·`es_outbox` 기록) |
| `es-index` | ES 색인 생성, 별칭(`articles`) 원자적 갈아타기 |
| `es-sync` | `es_outbox` 증분 동기화, 무중단 전체 재색인, 처리분 정리(`prune`) |
| `es-userdict` | 법령명·약칭·정의어에서 nori 사용자 사전을 결정적으로 생성 |
| `backup-verify` | 주 1회 자동 복원 검증(표별 행 수, `raw_doc` sha256 표본, 시점 질의 결과 해시 비교) |

| Plane 2 크레이트 | 역할 |
|---|---|
| `crates/klaw-db-load/` | 독립 Rust 크레이트(`klaw-xml` 직결): PostgreSQL `COPY BINARY` 스트리밍 인코더·멱등 SQL 적재기·`REPEATABLE READ` ES 동기화 스냅샷 생성, 002_deps(3종)·003_ir_verify(2종) `.pgbin` 동시 생성 |
| `crates/klaw-serve/` | 읽기 전용 서빙(`/laws`, `/impact`, `/laws` 검색·종류 목록, SSE 진행) |

## 사용 예

```bash
# 0. 스키마 적용 (여러 번 적용해도 되지만, 구조가 버전과 다르면 오류로 끝난다)
psql "$PG_DSN" -v ON_ERROR_STOP=1 -f db/schema.sql

# 1. 스냅샷 적재 (법령·행정규칙·자치법규)
cargo run --release -p klaw-db -- \
  load --raw <SNAP_DIR> --kinds law,admrul,ordin --dsn "$PG_DSN"

# 1'. 모듈형 마이그레이션 순서 적용 (Plane 2: 의존성 간선·IR 검증 표까지)
for f in \
  db/migrations/001_core.sql \
  db/migrations/002_deps.sql \
  db/migrations/003_ir_verify.sql \
  db/migrations/004_snapshot_ext.sql \
  db/migrations/005_verify_finding_kind_domain.sql
do
  psql "$PG_DSN" -v ON_ERROR_STOP=1 -f "$f"
done

# 1''. Rust klaw-db-load 로 COPY BINARY 스트림 디렉터리 또는 멱등 트랜잭션 SQL 생성
cargo run --manifest-path crates/klaw-db-load/Cargo.toml --release -- \
  --raw tests/samples/sample --kinds law --date 2026-12-14 --copy-dir /tmp/klaw_pg_copy

cargo run --manifest-path crates/klaw-db-load/Cargo.toml --release -- \
  --raw <SNAP_DIR> --kinds law,admrul,ordin --psql-cmd "psql $PG_DSN -v ON_ERROR_STOP=1"

# 2. nori 사용자 사전 생성 (법률·대통령령만 필터링 가능)
cargo run --release -p klaw-db -- \
  es-userdict --raw <SNAP_DIR> --kinds law --levels 법률,대통령령 --out userdict_ko.txt

# 3. 사전을 ES 노드의 설정 디렉터리에 설치 (템플릿 기본 경로: <ES_CONFIG>/klaw/userdict_ko.txt)
mkdir -p "$ES_CONFIG/klaw"
install -m 0644 userdict_ko.txt "$ES_CONFIG/klaw/userdict_ko.txt"
#    사전을 바꾼 뒤에는 색인을 새로 만들어야 반영된다(기존 색인은 분석기 정의를 유지한다).
#    노드 사전을 쓰지 않으려면 색인 생성 시 --userdict 로 경로를 넘기거나 --userdict "" 로 뺀다.

# 4. PG -> ES 무중단 전체 재색인 + 별칭 갈아타기
cargo run --release -p klaw-db -- \
  es-sync --dsn "$PG_DSN" --es-url http://127.0.0.1:9200 \
  reindex --new-index articles_v1 --alias articles

# 5. 이후 증분 동기화
cargo run --release -p klaw-db -- \
  es-sync --dsn "$PG_DSN" --es-url http://127.0.0.1:9200 sync --target articles

# 6. 처리된 outbox 정리 (모든 consumer 가 지나간 지점까지만 지운다)
cargo run --release -p klaw-db -- \
  es-sync --dsn "$PG_DSN" prune

# 7. 백업 복원 무결성 검증
cargo run --release -p klaw-db -- \
  backup-verify --live-dsn "$LIVE_DSN" --restored-dsn "$RESTORED_DSN"
```

## 스키마 재적용과 버전

`schema.sql`은 `schema_meta`에 스키마 버전(현재 `2`)을 적고, 적용 전후로 구조를 대조합니다.

- 같은 버전이면 아무것도 바꾸지 않고 끝납니다(`IF NOT EXISTS`).
- 구조가 버전 2와 다르면(열·제약·함수·트리거가 빠졌으면) `RAISE EXCEPTION`으로 실패합니다. 종료 코드 0으로
  옛 구조가 남는 경로는 없습니다. `ON_ERROR_STOP=1`로 적용하세요.
- 더 새 버전의 DB이거나, 버전 표가 없는 옛 DB이면 적용을 거부합니다. 옛 DB는 아래 마이그레이션을 먼저 적용합니다.

버전 2(#695)로 옮길 때 필요한 변경:

1. `raw_doc`의 기본 키를 `(hash)`에서 `(hash, kind)`로 바꾸고, `law_version`에 `raw_kind` 열을 더한다
   (`raw_doc(hash, kind)`·`law(law_id, kind)` 복합 외래 키의 대상).
2. 빈 구간·하한 없는 구간·`effective`와 어긋난 `valid` 행을 먼저 정리한다. 스키마가 `CHECK`로 거부하므로,
   위반 행이 남아 있으면 `ALTER TABLE … ADD CONSTRAINT` 단계에서 실패한다.
3. 같은 `mst`가 다른 `law_id`로 들어온 행을 정리한다(`law_version_mst_guard` 트리거가 이후 변경을 막는다).
4. `schema_meta`를 만들어 버전 2를 적는다.
5. `es_outbox`를 모두 비우고 전체 재색인으로 진행 상태를 다시 만든다(정리 규칙이 바뀌었다).

## outbox와 동기화 워터마크 계약 (#695)

`es_outbox.seq`는 `bigserial`이라 값이 삽입 시점에 배정되고 행은 커밋 시점에 보입니다. 그대로 두면
늦게 커밋한 낮은 `seq`가 워터마크 뒤로 밀려 영원히 동기화되지 않습니다. 그래서:

- **쓰는 쪽**(`load`)은 적재 트랜잭션의 첫 문장에서 `public.klaw_outbox_write_lock()`을 호출합니다.
  잠금은 트랜잭션이 끝날 때 풀리므로 동시 적재가 직렬화되고, `seq` 순서와 커밋 순서가 같아집니다.
  다른 경로에서 `es_outbox`에 직접 쓰는 코드를 추가한다면 같은 잠금을 먼저 잡아야 합니다.
- **전체 재색인**의 시작 워터마크는 `public.klaw_outbox_start_seq()`로 읽습니다. 잠금을 먼저 잡고 새 스냅샷으로
  `max(seq)`를 읽으므로, 기다리는 동안 커밋된 이벤트도 재색인 본문이나 따라잡기에 반드시 들어갑니다.
- `sync_state.last_seq`는 `GREATEST`로만 올라갑니다. 늦게 끝난 동기화가 워터마크를 되돌리지 않습니다.
- 처리된 행은 `es-sync prune`이 `sync_state`의 `min(last_seq)`, 곧 **모든 consumer 가 지나간 지점**까지만 지웁니다.
  새 consumer를 추가할 때는 그 지점 이전 이벤트를 따라잡을 수 없으므로 `es-sync reindex`로 시작하세요.

## 적재기가 지키는 계약 (#695)

- `valid`는 비어 있지 않고 하한이 있습니다. `law_version.valid`의 하한은 `effective`와 같고, `article.valid`의
  하한은 소속 판의 시행일 이상입니다. 적재기는 DB `CHECK`에 닿기 전에 어느 판본·조문이 어긋났는지 보고합니다.
- `jo`·`jo_br`·`ord`·`last_seq`, `load_log`의 개수 열은 음수를 쓰지 않습니다. `load_log`는 `running`이면
  `finished_at`이 없고, `ok`·`failed`면 반드시 있습니다.
- `load_log`의 시작 행은 적재 본문과 **다른 트랜잭션**에서 먼저 기록합니다. 본문이 실패하면 `failed`로 닫고,
  프로세스가 죽어 남은 `running` 행은 다음 적재가 시작할 때(1시간 경과분) `failed`로 정리합니다.
- 원문 정체성은 `(sha256, kind)`입니다. 같은 바이트가 `law`·`ordin` 양쪽에 적재되면 두 행이 모두 남습니다.
  같은 `mst`가 다른 `law_id`로 오면 `law_version_mst_guard` 트리거가 적재를 실패시킵니다.
- `mst`·`law_id`·`kind`·`level`·`part`는 512바이트 이하입니다. 이 상한은 `db/schema.sql`의 `CHECK`,
  `db/es_index_template.json`의 `ignore_above`, 색인기의 검증이 함께 씁니다. 상한을 넘긴 값을 잘라 색인하면
  `delete_by_mst`의 term 질의가 그 문서를 찾지 못해 유령 문서가 남으므로, 색인 전에 거부합니다.
