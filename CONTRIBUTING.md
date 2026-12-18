# Contributing to `klaw-ingest`

## Branch & Commit Workflow
- Default branch: `develop` (releases promoted to `main`).
- Use Conventional Commits (e.g. `feat(fetch): ...`, `fix(xml): ...`, `docs(design): ...`).
- Keep PRs focused and include verification output from `bash scripts/check.sh`.

## Local Verification
```bash
bash scripts/check.sh
```

## Security & Privacy
- Never commit API keys (`KLAW_OC`, `KLAW_ASSEMBLY_KEY`), internal IP addresses, or host-specific paths.
- Use local fixtures for all unit and integration tests; do not make live network calls in tests.
