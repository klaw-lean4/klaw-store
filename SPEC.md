# SPEC.md — klaw-store

## 범위
`klaw-store`는 Klaw의 2-Plane 저장·질의·서빙 계층을 구현합니다.

- **Plane 1 (로컬 정본 스토어 및 질의)**: `crates/klaw-store`, `crates/klaw-query`
- **Plane 2 (PostgreSQL / Elasticsearch 적재 및 HTTP 서빙)**: `crates/klaw-db`, `crates/klaw-db-load`, `crates/klaw-serve`, `db/`
- **벤치마크**: `crates/klaw-bench`

## 외부 명세 및 의존성
- OpenAPI 계약 정본: `klaw-lean4/klaw-spec@v2.0.0` (rev `279ada60fc04653824f82a2191eab00d3f2f5e2d`, `openapi/v1/openapi.yaml` ↔ `db/openapi.yaml`)
- XML 파서: `klaw-xml` (`klaw-lean4/klaw-ingest@v0.1.0`)
- 한국어 프론트엔드: `ksem-front` (`klaw-lean4/klaw-parser@v0.1.0`)
- Rust 툴체인 고정: `1.100.1` (`rust-toolchain.toml`)

## 검증 기준
- `bash scripts/check.sh` (`bash -n`, `cargo build --locked --workspace`, `cargo test --locked --workspace`)
- CI `check` 및 `governance` (`klaw-gov` from `klaw-lean4/klaw-spec@v2.0.0`, rev `279ada60fc04653824f82a2191eab00d3f2f5e2d`) 통과

## 지원 OS 범위 및 파일 무결성 신뢰 경계 (#27)
- **Tier-1 운영 및 CI 타깃 (`unix`: Linux / macOS)**:
  - 커널이 `write()` 및 `utimensat()` 시 단조 갱신하는 `(dev, ino, mtime_ns, ctime_ns)` 메타데이터를 사용자 공간 비가역 변경 증인으로 사용한다(Linux 입력 열기는 `O_NOATIME` 적용).
  - `sem/_manifest.jsonl` · `shards/_manifest.jsonl` 머클 빠른 경로(무변경 재실행 시 개별 `.jsonl` 열람 0회)와 `VerifySeal`(`verify.v{N}.json`) 4KiB 창 표본 검사가 활성화된다.
- **Tier-2 이식성·로컬 개발 타깃 (`not(unix)`: Windows 등)**:
  - 워크스페이스 결정적 빌드·CLI 검증·로컬 개발 환경으로 공식 지원한다.
  - 사용자 공간 API(`File::set_modified` / `SetFileTime` 등)로 타임스탬프 복원이 가능하고 이식 가능한 커널 `ctime` 증인이 없으므로, `not(unix)` 에서는 `stat` 메타데이터만으로 `_manifest.jsonl` 선언 해시나 `VerifySeal` 표본 해시를 신뢰하지 않는다(`INV-04`, `INV-05`).
  - 대신 입력 디렉터리는 `rayon` 병렬 스트리밍 SHA-256 으로 실제 파일 바이트를 검증해 과소 무효화를 원천 차단하면서, 실바이트 해시가 일치하는 미변경 법령은 `LawSliceIndex`(`KLWSLIC1`) 스트리밍 슬라이스 승계를 그대로 유지해 변경 법령(`ΔL`)만 JSON 재파싱한다(`VerifySeal` 빠른 검증도 아티팩트 전체 SHA-256 을 추가 대조한다).
