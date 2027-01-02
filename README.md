# klaw-store

Klaw 2-Plane 스토어·질의·DB 적재·서빙 API 저장소입니다.

## 구성

### Rust Workspace (`crates/*`)

| 크레이트 | 바이너리 | 역할 | 기본 실행 |
| --- | --- | --- | --- |
| `crates/klaw-store` | `klaw-store` | Plane 1 정본 스토어 (13축 키, 12B 프로비넌스, Unit IR 팩파일, 2-res CSR/CSC 그래프, 원자적 매니페스트) | `cargo run -p klaw-store -- <verify\|ingest\|merge\|export-report\|export-lean> ...` |
| `crates/klaw-query` | `kq` | Plane 1 질의 CLI — 그래프 질의, 0-FN 영향 분석, 한국어 dot_fold/2-gram 검색 | `cargo run -p klaw-query -- <subcommand> --store <DIR> [--verify] [--json]` |
| `crates/klaw-serve` | `klaw-serve` | Plane 1/2 읽기 전용 HTTP 질의 서버 (`db/openapi.yaml` 구현) | `cargo run -p klaw-serve -- --store <DIR> [options]` |
| [`crates/klaw-db`](crates/klaw-db/README.md) | `klaw-db` | PostgreSQL/Elasticsearch 계약 검증, 적재, 동기화, 사전 생성, 백업 검증 | `cargo run -p klaw-db -- <load\|es-index\|es-sync\|es-userdict\|backup-verify> ...` |
| `crates/klaw-db-load` | `klaw-db-load` | Plane 2 PostgreSQL 17+ 스트리밍 `COPY BINARY` 적재기 및 `REPEATABLE READ` ES 동기화 | `cargo run -p klaw-db-load -- --raw <SNAP_DIR> [options]` |
| `crates/klaw-bench` | `klaw-bench` | M0 4-way A/B 저장소·CSR 그래프·2-mode 중복제거·0-FN 프로비넌스 벤치마크 | `cargo run -p klaw-bench -- <all\|dedup\|storage\|graph\|prov> [options]` |

### 데이터베이스 계약 (`db/`)
- `db/schema.sql`, `db/migrations/`: PostgreSQL 스키마 및 마이그레이션
- `db/es_index_template.json`: Elasticsearch 인덱스 템플릿
- `db/openapi.yaml`: `klaw-lean4/klaw-spec@v2.0.0` `openapi/v1/openapi.yaml` 기준 OpenAPI 3.1 계약 (로컬 확장: StoreDeferred 503, POST updatePipeline·updateMetricsSummary — 정본 동기화 후속 이슈 참조)
- `db/pgbackrest.conf.tmpl`: pgBackRest 설정 템플릿
- `db/README.md`: DB 아키텍처 및 운영 안내

## 빠른 시작

```bash
bash scripts/check.sh
```

## 관련 문서
- [SPEC.md](SPEC.md)
- [MIGRATION.md](MIGRATION.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [AGENTS.md](AGENTS.md)
