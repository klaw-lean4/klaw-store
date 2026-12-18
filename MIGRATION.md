# MIGRATION.md — klaw-store

Imported from `klaw-lean4/klaw-lean4@607125d8552e86190ad545dce7369da3eb3c2ee7`.

## 이관 요약
- 6개 크레이트(`klaw-bench`, `klaw-db`, `klaw-db-load`, `klaw-query`, `klaw-serve`, `klaw-store`)를 단일 루트 Cargo 워크스페이스(`crates/*`, `resolver = "2"`)로 통합했습니다.
  - 각 크레이트 `Cargo.toml`의 단독 `[workspace]` 헤더를 제거했습니다.
  - 내부 의존성(`klaw-store`, `klaw-query`)은 `{ path = "../<crate>" }`로 정규화했습니다.
  - 교차 저장소 의존성(`klaw-xml`, `ksem-front`)은 각각 `klaw-lean4/klaw-ingest@v0.1.0`, `klaw-lean4/klaw-parser@v0.1.0` 태그 참조로 고정했습니다.
- `db/` 계약 자산(`schema.sql`, `migrations/`, `es_index_template.json`, `pgbackrest.conf.tmpl`, `README.md`, `openapi.yaml`)을 이관했습니다.
- `db/openapi.yaml`을 `klaw-lean4/klaw-spec@v0.1.0`의 `openapi/v1/openapi.yaml`과 일치시켰습니다(`x-klaw-undocumented-legacy-routes` 확장 블록 동기화).
- Rust 툴체인을 `1.100.1` (`rust-toolchain.toml`)로 고정하고 `Cargo.lock`을 추적합니다.
- CI(`check`, `governance`) 및 `main` 배포 워크플로(`.github/workflows/deploy.yml`)를 구성했습니다.

## 테스트 조정 내역
- `db/README.md`의 크레이트 경로를 monorepo 기준(`rust/klaw-db`, `db/klaw-db-load`, `db/klaw-serve`)에서 분할 저장소 기준(`crates/klaw-db`, `crates/klaw-db-load`, `crates/klaw-serve`)으로 갱신했습니다.
- `crates/klaw-db/src/db_contract.rs`의 `readme_paths()`가 `db/`, `rust/`뿐 아니라 `crates/` 경로도 함께 검증하도록 확장했습니다(`readme_only_points_at_files_that_exist` 유지).
