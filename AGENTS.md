# AGENTS.md — klaw-store

이 저장소는 Klaw 2-Plane 스토어·질의·DB 적재·서빙 API (`klaw-store`, `klaw-query`, `klaw-serve`, `klaw-db`, `klaw-db-load`, `klaw-bench`) 및 DB 스키마(`db/`)를 관리합니다.

## 기본 규칙
- 모든 변경은 `develop` 브랜치 기준 PR로 제안합니다.
- 커밋 메시지는 Conventional Commits(`type(scope): 요약`) 형식을 따르며, `klaw-gov` 거버넌스 게이트를 통과해야 합니다.
- 공개 저장소에 사설 IP, 내부 호스트명, 내부 절대 경로, 운영 포트 등 민감 정보를 포함하지 마세요.
- 테스트를 임의로 비활성화하거나 `#[ignore]`로 숨기지 마세요.

## 검증 명령
```bash
bash scripts/check.sh
```
