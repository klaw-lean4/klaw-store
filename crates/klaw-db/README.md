# klaw-db

PostgreSQL·Elasticsearch 계약 검증, 스냅샷 적재, 증분 동기화, nori 사용자 사전 생성 및 백업 복원 무결성 검증 CLI입니다.

## 실행 방법

```bash
cargo run --release -p klaw-db -- <command> [args...]
```

## 하위 명령

| 명령 | 역할 |
| --- | --- |
| `load` | 법령 XML 스냅샷 → PostgreSQL 적재 |
| `es-index` | Elasticsearch 색인 생성·별칭 전환 |
| `es-sync` | PostgreSQL `es_outbox` → Elasticsearch 증분 동기화·무중단 재색인 |
| `es-userdict` | nori 사용자 사전 결정적 생성 |
| `backup-verify` | PostgreSQL 백업 복원 무결성 검증 |

## 소스 구성

- `src/main.rs`: CLI 진입점 및 `ES_KEYWORD_MAX_BYTES`(512 바이트) 계약 상수
- `src/loader.rs`: XML 스냅샷 파싱 및 PostgreSQL 적재
- `src/es_index.rs`: Elasticsearch 색인 생성·별칭 전환 및 본문 추출
- `src/es_sync.rs`: `es_outbox` 동기화·재색인·정리
- `src/es_userdict.rs`: nori 사용자 사전 생성
- `src/backup_verify.rs`: 백업 복원 무결성 검증
- `src/pg_client.rs`: PostgreSQL 클라이언트 래퍼
- `src/db_contract.rs`: 단위 테스트용 DB 계약 검증

## 검증

```bash
cargo test -p klaw-db
bash scripts/check.sh
```

## 관련 문서

- DB 스키마·마이그레이션·운영 상세: [`../../db/README.md`](../../db/README.md)
- 워크스페이스 개요: [`../../README.md`](../../README.md)
