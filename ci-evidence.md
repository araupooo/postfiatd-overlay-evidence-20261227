# CI evidence

Two workflows ship in `.github/workflows/`:

- `ci.yml` — runs the synthetic harness, asserts `passed 58/58` and
  digest `sha256:95a318c7dadc03d9a2b11c8810a8399c6e201cdef5c4cc796c3089ab67c53b5e` in its output, and verifies
  `MANIFEST.sha256` (7 entries). The harness is stdlib-only, so no
  dependency installation is needed.
- `tamper-abort.yml` — copies the evidence directory, appends one byte
  to `REPORT.md` in the copy, and asserts `sha256sum -c` then fails
  with exit code 1. This proves the manifest check actually aborts on
  tampering rather than passing vacuously.

Local equivalents were run before packaging: harness 58/58, manifest
7 OK, tampered copy exit 1, upstream pin script pass against the
pinned tree, and a clean-copy rerun producing byte-identical
`harness.json`/`harness.log` (see `clean-clone-transcript.txt`).

No CI run on a hosted runner is claimed here; the workflows are the
reproducible definition, and the local transcript is the evidence.
