# Source record

This snapshot for `preview-2026-12-12` includes the application source, build
recipes, manifest schemas and example fixtures. The tree IDs below identify
the exact published directories in the preview commit. To compare a checkout
to the table, use `git ls-tree HEAD`. For an extracted archive, use
`sha256sum --strict -c SHA256SUMS`. The file list covers every file except
the checksum list itself. Checksums detect changes and do not authenticate
the publisher.

| Directory | Git tree ID |
| --- | --- |
| `spec/` | `a89d0796442167c2da6ef46f9ed3c39317a55a65` |
| `core/` | `b95c0ad867456c0b48cf981caa13cbbe07e09771` |
| `adapters/` | `0b05fe15b240dd7268206d5f536757323e7896c3` |
| `service/` | `4e7ebe2e106228a3dd80cb2d869d33e89af66c5b` |
| `performance/` | `81e314ae2019a9c6d6995d60e92cc36bab76d7aa` |

## Source selection

- [Spec](https://github.com/OmnisGenomics/OmnisStream-Spec/tree/fc88ca08f42c2064eb76ceebddd3730762ce30b9) includes the updated validator packaging.
- [Core](https://github.com/OmnisGenomics/OmnisStream-Core/tree/bb0cac8c111ceba3c98edeed6e6b12a4d5e48e4f) includes the schemas, vectors and notices from its [pinned Spec](https://github.com/OmnisGenomics/OmnisStream-Spec/tree/84985e19f142d9d2e3ca07a9ff092a48730a3871) as regular files. The preview guide replaces the separate checkout instructions.
- Adapters, Service and Performance are attributed source snapshots. Repository
  links lead to this preview and obsolete download instructions are removed.
  Performance retains the Enterprise crate and binary names for existing users.
  The FASTQ example starts the temporary server without inherited
  `OMNISSTREAMD_*` configuration.
- The three extension workspaces use the existing [Core v0.1.0 source](https://github.com/OmnisGenomics/OmnisStream-Core/tree/8dd68aa8f9b62fc28a9c55fdd495d67f62f4a1c9)
  as a locked Git dependency. That source uses [Spec d9f9bedc](https://github.com/OmnisGenomics/OmnisStream-Spec/tree/d9f9bedcc12b65e23101300bc5a9d86c1dafa268).
  The combined example uses the preview Core CLI alongside those extensions.
  The Cargo package versions remain unchanged.
- Historical downloads, build logs, repository automation, generated project
  indexes and planning files are excluded. The small `.pb` and `.bin` files
  under `test-vectors` are deterministic manifest fixtures.

## Distribution

The component directories contain their own LICENSE and NOTICE files.
The Rust workspaces also include `tools/RELEASE_NOTICES.md` for reviewing
locked dependencies. Compiled packages need a separate review of runtime
libraries, linked components and any image layers.
