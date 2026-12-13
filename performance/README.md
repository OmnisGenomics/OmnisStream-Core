# OmnisStream Performance

Measure Linux file ingest with the Core positional reader and the optional
`io_uring` backend. Both write the same OmnisStream format. This backend uses
Core's experimental ingest API.

## Try the command line

```sh
nix build .#omnisstream-performance
./result/bin/omnisstream-performance --help
./result/bin/omnisstream-performance recommend ./Cargo.lock
```

The Nix package and ZIP include `omnisstream-performance` and
`omnisstream-performance-bench`. Existing Enterprise command names, Cargo
packages and the `omnisstream_uring` crate remain available for compatibility.

## Test and measure

```sh
nix flake check
nix develop
cargo test --locked --workspace
```

The parity test needs Linux with permission to use `io_uring` and register
buffers. See the [benchmark runbook](BENCH_RUNBOOK.md) for comparable inputs
and failure handling. Only publish measurements when both backends complete
all three stages.

## License and distribution

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and the
[dependency notice process](tools/RELEASE_NOTICES.md).
Build the ZIP with `nix build .#release-archive`.
