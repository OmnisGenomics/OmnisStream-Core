# Verified FASTQ retrieval and recovery on Linux

**OMNISSTREAM-ADOPTION-003 · PASS_LOCAL_POSIX · Frozen December 13, 2026**

[Try the preview](try-fix-1.md) · [Exact source release](https://github.com/OmnisGenomics/OmnisStream-Core/releases/tag/preview-2026-12-12-fix.1) · [Integrity advisory](https://github.com/OmnisGenomics/OmnisStream-Core/issues/9)

The corrective preview recovered four versions and returned the expected bytes in every tested range. It was slower than a flat file with server-side checksums for sparse reads. Four compressed copies used less space than the uncompressed OmnisStream store. Use these results to decide whether to trial the recovery and verification behavior in your workflow.

## Read cost

Random 4 KiB requests, one client, warm local HTTP, 768 observations per method in the five-way comparison. Lower latency is better. Body amplification is the number of response bytes per requested byte.

| Method | Median ms | p95 ms | CPU ms/request | Body amplification |
|---|---:|---:|---:|---:|
| Plain HTTP without integrity checks | 0.163 | 0.301 | 0.189 | 1.00× |
| Indexed gzip | 0.486 | 0.749 | 0.521 | 5.60× |
| BGZF | 0.534 | 0.813 | 0.562 | 5.58× |
| Server SHA-256 | 0.969 | 1.434 | 1.091 | 1.00× |
| OmnisStream fix.1 | 5.393 | 6.710 | 5.441 | 1.00× |

OmnisStream took 5.57 times as long at the median as the server SHA-256 control. Both sent only the requested body. OmnisStream verified entire touched parts before responding. The Python control checked touched 1 MiB chunks against a SHA-256 sidecar. Both require trust in the server. The compressed controls verified fetched members on the client with a trusted index. This is a comparison of specific implementations, chunk sizes and trust models. Setup, index transfer, headers, TLS and real network costs are excluded.

## Storage and recovery

Four raw copies used 6.371 GiB. The uncompressed OmnisStream store used 3.188 GiB including catalog and manifests. Four BGZF copies used 2.133 GiB and four indexed gzip copies used 2.132 GiB including indexes. OmnisStream saved 49.96% against raw copies and used about 49.5% more space than indexed gzip. A single substitution and an append each added one part. Inserting a record near the beginning added 1,632 new parts. All four versions reconstructed to the expected SHA-256.

- All 55,296 range comparisons matched, including 12,288 Service responses. Two passes reused the same 1,536 trace positions across methods and concurrency levels.
- Flipping, shortening or removing one part caused nine affected reads per interface to fail. Three unrelated reads per interface remained available.
- Three interrupted transfers released staging space and succeeded on retry. Three attempts to stage 1 MiB with only 512 KiB free returned HTTP 500 and OS error 28. Retrying with enough space succeeded.
- Killing three restores preserved existing destinations. After successful retries, temporary files still occupied 0.16, 0.80 and 1.27 GiB. Use private output directories and inspect ownership before cleanup. The published preview has no automatic orphan recovery.

## Reproduction scope

Concatenate the full decompressed [SRR031708](https://www.ebi.ac.uk/ena/browser/view/SRR031708) and [SRR031710](https://www.ebi.ac.uk/ena/browser/view/SRR031710) FASTQ files in that order. The result is 1,710,271,755 bytes with SHA-256 `821a463905c03a135d7dca0fc21a029e0a6b886239627cd790a325d1dc61486b`. Ingest with compression disabled and a 1 MiB record-aligned part limit. The fixture produced 1,632 parts.

The test used optimized Linux x86-64 binaries, nine logical CPUs, ext4, the POSIX backend, persistent connections and 1, 8, 32 and 64 clients. Three repetitions per configuration each used 256 random and 256 adjacent queries. Timers included client verification and decompression where applicable. Results were compared with source bytes outside the timer. The first pass compared four approaches. The second added server SHA-256. The p95 uses nearest rank.

These results apply only to fix.1 on this host. They supersede synthetic extrapolations for this workload. Independent reproduction, production migration and power-loss testing remain open. The host denied io_uring initialization. The local result cannot qualify that backend, RC1 or v1.0.

Frozen evidence ZIP SHA-256 `7dfb936a5193ac737aec7b0e78d30ad50998f6986bfdea5988cdcf2da98375eb`.
