# Try verified FASTQ reads with OmnisStream

Use the [Apache 2.0 corrective source preview](https://github.com/OmnisGenomics/OmnisStream-Core/releases/tag/preview-2026-12-12-fix.1) to check a byte range, reconstruct a file and see how a reader responds to corruption. This trial runs locally on generated data. No account or dataset download is needed.

Use a fresh directory and keep original data outside the trial. If you have data from Core v0.1.0 or the original preview, [follow the integrity advisory](https://github.com/OmnisGenomics/OmnisStream-Core/issues/9) before using it. Upgrading cannot repair old data.

## Run the packaged checks

On Linux x86-64, install current stable Rust and Cargo, Git, a C/C++ build toolchain, Python 3.11+, GNU coreutils, curl, unzip and cmp. Allow space for a Rust debug build and network access to fetch dependencies. Start a timer before setup. Run both blocks in the same disposable shell. A failed check stops the shell.

```sh
set -eu
work=$(mktemp -d)
cd "$work"
base=https://github.com/OmnisGenomics/OmnisStream-Core/releases/download/preview-2026-12-12-fix.1
zip=OmnisStream-Corrective-Preview-Source.zip
curl -fsSL --retry 2 "$base/$zip" -o "$zip"
echo "52b446ce3e62ef21b27306f1046a9fa80a7b9aa3f4530eab8e51da5d544c1420  $zip" | sha256sum --strict -c -
unzip -q "$zip"
cd OmnisStream-Corrective-Preview
sh try-preview.sh
printf 'Working directory: %s\n' "$PWD"
```

The packaged script verifies internal checksums, builds the tools, checks two specification vectors and exercises the POSIX service over loopback. Look for `Verified 1,320,000 bytes, a cross-part range and corruption rejection.` Stop on any checksum mismatch. Use the named ZIP above, since GitHub's automatic source archives have a different hash.

## Check a range yourself

The sequence ACGT begins at byte offset 5. The final argument to `range` is the length in bytes. The two comparisons below check the slice and the whole restored file byte for byte.

```sh
set -eu
sample=$(mktemp -d)
printf '@one\nACGT\n+\nIIII\n@two\nTGCA\n+\nIIII\n' > "$sample/reads.fastq"
repo="$sample/store"
manifest=$(target/debug/omnisstream-adapters fastq-ingest \
  --input "$sample/reads.fastq" --repo "$repo" --compression none --part-size-mib 1)
target/debug/omnisstream --repo "$repo" verify "$manifest"
target/debug/omnisstream --repo "$repo" range "$manifest" 5 4 > "$sample/slice"
printf ACGT | cmp - "$sample/slice"
target/debug/omnisstream --repo "$repo" get-object reads.fastq "$sample/restored.fastq"
cmp "$sample/reads.fastq" "$sample/restored.fastq"
printf 'Verified slice and restored file in %s\n' "$sample"
```

Both comparisons should be silent. Record the elapsed time when the final confirmation appears. For a second trial, change the input to a disposable copy of a public single-end FASTQ. Use its basename in `get-object` and compare your chosen range against the original at the same offset.

## Measured trade-offs

[Read the public FASTQ comparison](adoption-003.md) before choosing a storage layout. The preview preserved existing restore destinations under interruption. Sparse reads were slower than server-side SHA-256, and four indexed gzip copies used less space.

## Operating limits

- Keep a trusted original and trusted manifest. A valid read checks the parts touched. Audit the complete object separately.
- Check free space before a restore. A killed restore can leave a temporary file as large as the destination. Give each job a private directory. Confirm the worker has exited and check the destination before discarding that job's temporary files. Never sweep shared directories by filename.
- HTTP responses larger than 256 KiB require disk staging. Budget for concurrent responses and check the complete response before accepting a transfer.
- Use one writer. Local completion does not promise replication. Check peer acknowledgements separately. Paired FASTQ publication can update the mates separately. Distributed multi-writer ordering remains unqualified.

## Report the integration cost

[Open a prefilled public feedback form](https://github.com/OmnisGenomics/OmnisStream-Core/issues/new?title=%5Bfix.1+trial%5D+&body=Public+feedback+only.+Remove+any+private+information.+No+reads%2C+paths%2C+identifiers%2C+credentials+or+raw+logs.%0A%0A-+Linux+distribution%2C+CPU+architecture+and+rustc+version%0A-+Archive+and+internal+checksums+passed%3F%0A-+First+failed+step+or+last+successful+check%0A-+Minutes+to+first+verified+range%2C+including+setup%0A-+Steps+and+glue+code+needed+in+your+workflow%0A-+Approximate+data+size%2C+storage+and+temporary+space%0A-+Current+tool+and+what+would+make+you+switch%0A-+Would+you+use+this+again%3F+Why%3F%0A). Include failed attempts. Record setup time, any wrapper code, temporary space and what you use today. Review the text before submitting. Omit private paths, reads, identifiers, credentials and logs. For security concerns use the repository's private reporting process if available. Do not post sensitive details publicly.
