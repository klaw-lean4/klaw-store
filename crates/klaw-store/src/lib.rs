//! Klaw Plane 1 정규 저장소 코어 (`#388` Part 2).
//!
//! - 13-축 정규 주소 키 및 128-bit `NormKey` (`key`)
//! - 12B 프로비넌스 레코드 (`key::Provenance12`)
//! - 2-모드 내용주소 Unit IR 압축 Packfile 및 12B 프로비넌스 바이너리 (`pack`)
//! - 2-해상도 `klaw.graph` CSR/CSC 바이너리 + Tarjan SCC + Dominators (`graph`)
//! - 불변 세대 `manifest.v{N}.json` → `fsync` → `CURRENT` 원자 교체 및 `verify` (`manifest`)
//! - `klaw-build` 산출물 → Plane 1 세대 적재기 (`ingest`)
//! - 규범 세대 파일 지연 적재기와 LRU 캐시 (`norms`), `law_id -> offset` 색인 아티팩트 (`norms_idx`)

pub mod export;
pub mod graph;
pub mod ingest;
pub mod key;
pub mod law_slices;
pub mod manifest;
pub mod norms;
pub mod norms_idx;
pub mod pack;
pub mod search_idx;
pub mod seal;

#[cfg(test)]
mod bench;
