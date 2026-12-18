# SPEC.md — klaw-store

## 범위
`klaw-store`는 Klaw의 2-Plane 저장·질의·서빙 계층을 구현합니다.

- **Plane 1 (로컬 정본 스토어 및 질의)**: `crates/klaw-store`, `crates/klaw-query`
- **Plane 2 (PostgreSQL / Elasticsearch 적재 및 HTTP 서빙)**: `crates/klaw-db`, `crates/klaw-db-load`, `crates/klaw-serve`, `db/`
- **벤치마크**: `crates/klaw-bench`

## 외부 명세 및 의존성
- OpenAPI 계약 정본: `klaw-lean4/klaw-spec@v0.1.0` (`openapi/v1/openapi.yaml` ↔ `db/openapi.yaml`)
- XML 파서: `klaw-xml` (`klaw-lean4/klaw-ingest@v0.1.0`)
- 한국어 프론트엔드: `ksem-front` (`klaw-lean4/klaw-parser@v0.1.0`)
- Rust 툴체인 고정: `1.100.1` (`rust-toolchain.toml`)

## 검증 기준
- `bash scripts/check.sh` (`bash -n`, `cargo build --locked --workspace`, `cargo test --locked --workspace`)
- CI `check` 및 `governance` (`klaw-gov` from `klaw-lean4/klaw-spec@v0.1.0`) 통과
