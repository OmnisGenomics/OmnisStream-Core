# Source record

This corrective preview candidate includes source, build recipes, schemas
and test fixtures. Each Git tree below identifies the distributed directory
after packaging. To compare an extracted archive with these IDs, use
`git init`, `git add -f .` and `git ls-tree "$(git write-tree)"` in a clean
copy before building. Preserve file modes and LF line endings.

| Directory | Distributed Git tree |
| --- | --- |
| `spec/` | `a89d0796442167c2da6ef46f9ed3c39317a55a65` |
| `core/` | `3c41084a14be3be8cb3025b3859b309502b2726d` |
| `adapters/` | `26c979a31588367a2e7539a3dd55776b80aba318` |
| `service/` | `63f9d6467044bae8722957633f7988386d7a09fb` |
| `performance/` | `78f13d60a20a664e9f708a5a2d7db93c277a917e` |

Run `sha256sum --strict -c SHA256SUMS` from the archive root. This verifies
every file except the checksum list itself. Compare the ZIP digest with a
trusted copy separately. Checksums alone cannot authenticate the publisher.

## Source selection

- [Spec](https://github.com/OmnisGenomics/OmnisStream-Spec/tree/fc88ca08f42c2064eb76ceebddd3730762ce30b9) includes the Python reference validator.
- [Core](https://github.com/OmnisGenomics/OmnisStream-Core/tree/6bf5b2892de695b54462b588824da9aa8c46bfea) includes the schemas, test vectors and notices from
  [its Spec pin](https://github.com/OmnisGenomics/OmnisStream-Spec/tree/84985e19f142d9d2e3ca07a9ff092a48730a3871) as regular files. The preview guide replaces separate checkout
  instructions. Core's notice helper uses the same Git dependency identifier
  as the other workspaces.
- Adapters, Service and Performance are attributed source snapshots.
  All three lock both Core crates to `6bf5b2892de695b54462b588824da9aa8c46bfea`.
  The workspace versions remain at 0.1.0. Use the lockfiles and identify
  builds by revision and checksums. Rust sources, tests, examples and lockfiles
  match the selected revisions byte for byte.
- Packaging redirects repository links to OmnisStream Core and removes
  historical download instructions. Performance retains the Enterprise
  crate and binary names for compatibility.
- The archive excludes Git history, historical downloads, build logs,
  repository automation, generated indexes and planning files. Small
  `.pb` and `.bin` files under `test-vectors` are deterministic fixtures.

## Distribution

Each component contains LICENSE and NOTICE files. The Rust workspaces
also include `tools/RELEASE_NOTICES.md` for reviewing locked dependencies.
Review runtime libraries, linked components and image layers separately
before distributing compiled packages.
