# postfiatd peer overlay: handshake, discovery, routing, resource manager

Static source analysis of the peer overlay at pinned commit
`0085a1ff885d6a446369cf73a4430f75af22be55`, plus a synthetic Python
standard-library model of its decision rules.

The harness does **not** execute postfiatd. It re-implements miniature
versions of rules read from source and checks 58 hand-derived cases.

## Run

```sh
python3 evidence/2026-12-27-overlay/harness/model.py
# passed 58/58
# digest sha256:95a318c7dadc03d9a2b11c8810a8399c6e201cdef5c4cc796c3089ab67c53b5e
```

Verify the pinned source tree (read-only, hashes only):

```sh
sh evidence/2026-12-27-overlay/scripts/verify-upstream-pin.sh /path/to/upstream
```

Verify pack integrity:

```sh
cd evidence/2026-12-27-overlay && sha256sum -c MANIFEST.sha256
```

Layout: `evidence/2026-12-27-overlay/REPORT.md` (findings with
file:line citations), `INDEX.md` (file map), `harness/model.py`,
`logs/` (unedited harness output), `scripts/verify-upstream-pin.sh`,
`clean-clone-transcript.txt`, `MANIFEST.sha256`.
