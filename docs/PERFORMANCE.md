# Performance at Scale

How the service behaves with a configuration holding thousands to hundreds of thousands of repositories and roles, and which costs grow with config size.

## How these numbers were measured

Lambda gives a function CPU in proportion to its memory setting: one full vCPU at 1,769 MB, about 0.29 vCPU at 512 MB, and about 0.07 vCPU at 128 MB. A laptop core says little about that, so every figure on this page comes from the Linux ARM64 test binary running under a CPU quota equal to the Lambda share:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o config.test ./internal/config/
docker run --rm --platform linux/arm64 --cpus=1.0   -v "$PWD":/b:ro alpine:3 /b/config.test -test.run '^$' -test.bench . -test.benchmem   # 1,769 MB
docker run --rm --platform linux/arm64 --cpus=0.578 -v "$PWD":/b:ro alpine:3 /b/config.test -test.run '^$' -test.bench . -test.benchmem   # 1,024 MB
docker run --rm --platform linux/arm64 --cpus=0.289 -v "$PWD":/b:ro alpine:3 /b/config.test -test.run '^$' -test.bench . -test.benchmem   # 512 MB
```

Go 1.27, medians of 6 runs for request benchmarks and 3 runs for load benchmarks, with the container memory limit set to the tier. Source: [`scale_bench_test.go`](https://github.com/boogy/aws-oidc-warden/blob/main/internal/config/scale_bench_test.go), [`role_pattern_index_test.go`](https://github.com/boogy/aws-oidc-warden/blob/main/internal/config/role_pattern_index_test.go), [`role_pattern_test.go`](https://github.com/boogy/aws-oidc-warden/blob/main/internal/config/role_pattern_test.go), [`decode_test.go`](https://github.com/boogy/aws-oidc-warden/blob/main/internal/config/decode_test.go).

**These are estimates, not a Lambda SLA.** The quota reproduces Lambda's CPU _share_, not its cores: the host was an Apple M4 Max under Docker's Linux VM, which already runs about 1.5× slower than the same binary on the bare host. Graviton cores differ again. Confirm anything close to a limit (the 10-second init budget below) on a real deployment. What carries across hardware unchanged is the _shape_ of each cost (flat or linear in config size) and the allocation counts.

**Per-request figures are reported at 1 vCPU only.** A sub-microsecond decision does not use up a 0.29 or 0.07 vCPU quota; it runs at full core speed unless init or GC has already spent the quota for the current scheduler period. Microbenchmarks at small quotas measure that throttling, not the code: at the 128 MB share the same benchmark swung between 20 µs and 130 µs depending only on the throttle period. Load cost, which runs for hundreds of milliseconds, is reported per memory tier.

The benchmarks measure this service's own work only. They exclude every network round trip (JWKS fetch, STS `AssumeRole`, S3 policy read), which in production dominate everything on this page. See [Perspective](#perspective).

**Two config shapes are measured, and the difference is large.** Both use single-organization subjects (`acme/repo0…repoN`) with a session policy and five condition predicates per mapping, including a nested `any_of`. They differ in whether those predicates are _shared_:

- **Shared conditions:** every mapping gates on the same patterns (`ref: refs/heads/main`). The common shape, and what `role_groups` produces.
- **Distinct conditions:** every mapping gates on its own regexes (`ref: refs/heads/(main|release-<N>/.*)`, `actor: release-bot-<N>-.*`). The worst case for load cost and memory. Distinct _literal_ values (`refs/heads/main<N>`) are compared as strings and never compiled, so they cost about the same as the shared shape.

A third family measures [`role_pattern`](#role_pattern-grants) at up to 100,000 literal roles and 2,500 patterns.

## Per-request authorization

The full decision (subject match, condition evaluation, role union, session-policy and session-name resolution) at 1 vCPU:

| Repositories | Time   | Memory | Allocations |
| -----------: | ------ | ------ | ----------- |
|          100 | 402 ns | 64 B   | 1           |
|        1,000 | 427 ns | 64 B   | 1           |
|        5,000 | 438 ns | 64 B   | 1           |
|       10,000 | 459 ns | 64 B   | 1           |

**Flat.** A 100× larger configuration costs about 14% more per request, and the allocation profile does not move. Literal `owner/repo` subjects are bucketed into an exact-match map at load time ([`index.go`](https://github.com/boogy/aws-oidc-warden/blob/main/internal/config/index.go)), so a decision hashes straight to its candidates instead of scanning the config. Only matching mappings have their conditions evaluated, so the shared/distinct split does not reach this path.

## Wildcard subjects

Wildcard patterns cannot be hashed, so every wildcard sharing the requested owner is scanned and re-matched. Against a fixed 2,000 literal mappings, at 1 vCPU:

| Wildcard mappings under the same owner | Time    | Memory |
| -------------------------------------: | ------- | ------ |
|                                     10 | 612 ns  | 64 B   |
|                                    100 | 2.26 µs | 64 B   |
|                                    500 | 10.7 µs | 64 B   |

**Linear in the wildcard count, not in the config size.** This is the one request-path shape that grows, so prefer literal `owner/repo` subjects and keep wildcards for genuine patterns. Even 500 wildcards under one owner stay far below a single AWS API call; keep them few for specificity and reviewability first, speed second.

## `role_pattern` grants

Checking a requested role against a mapping that grants it by literal ARN, by `role_pattern`, or not at all (1 vCPU):

| Requested role                | Time   | Allocations |
| ----------------------------- | ------ | ----------- |
| Literal grant                 | 244 ns | 3           |
| `role_pattern` grant          | 348 ns | 2           |
| No grant (`allowed_accounts`) | 211 ns | 2           |

**Tag-auth exclusion is constant-time.** Every tag-authorized request must prove that no `role_pattern` covers the role. Patterns are indexed by account and by the case-folded literal prefix or suffix of their name, so the check probes a few map keys instead of matching every pattern:

| `role_pattern` mappings | Tag-auth exclusion check |
| ----------------------: | ------------------------ |
|                     100 | 243 ns                   |
|                   1,000 | 283 ns                   |
|                  10,000 | 287 ns                   |

## Configuration load and hot reload

Load cost is paid at cold start and again on each remote-config refresh, never on a request that does not trigger a reload. Lambda allows 10 seconds for init. Full load from YAML bytes (parse, decode, validate) under each tier's CPU share and memory limit:

| Config                               | 1,769 MB | 1,024 MB | 512 MB | 128 MB                 |
| ------------------------------------ | -------- | -------- | ------ | ---------------------- |
| 10,000 mappings, shared conditions   | 0.21 s   | 0.39 s   | 1.3 s  | 9.0 s (near the limit) |
| 10,000 mappings, distinct conditions | 0.40 s   | 0.71 s   | 2.5 s  | out of memory          |
| 10,000 roles, 250 `role_pattern`     | 0.11 s   | not run  | 0.61 s | 3.6 s                  |
| 40,000 roles, 1,000 `role_pattern`   | 0.42 s   | 0.72 s   | 2.7 s  | out of memory          |
| 100,000 roles, 2,500 `role_pattern`  | 1.09 s   | 2.0 s    | 6.6 s  | not run                |

### The role decoder

`role_mappings` and `role_groups` are decoded by a direct type switch over the parsed YAML instead of reflection-based `mapstructure` ([`decode.go`](https://github.com/boogy/aws-oidc-warden/blob/main/internal/config/decode.go)). Any value outside its canonical type (a quoted bool, a numeric pattern, a null, an unknown key) sends the whole section back through `mapstructure`, so accepted configs and error messages are unchanged; `FuzzDecodeParity` holds both paths to the same result. The same full load, before and after, measured in the same session:

| Config                               | 1,769 MB before → after | 512 MB before → after | Allocated per load |
| ------------------------------------ | ----------------------- | --------------------- | ------------------ |
| 10,000 mappings, shared conditions   | 0.65 s → 0.21 s         | 4.5 s → 1.3 s         | 673 MB → 164 MB    |
| 10,000 mappings, distinct conditions | 0.86 s → 0.40 s         | 6.4 s → 2.5 s         | 907 MB → 398 MB    |
| 10,000 roles, 250 `role_pattern`     | 0.28 s → 0.11 s         | 2.1 s → 0.61 s        | 333 MB → 92 MB     |
| 40,000 roles, 1,000 `role_pattern`   | 1.14 s → 0.42 s         | 7.7 s → 2.7 s         | 1,358 MB → 374 MB  |
| 100,000 roles, 2,500 `role_pattern`  | 2.90 s → 1.09 s         | out of memory → 6.6 s | 3,390 MB → 935 MB  |

**Load is 2.2–3.1× faster at 1 vCPU and 2.5–3.5× faster at 512 MB, allocating a quarter to a half as much.** The smaller tiers gain the most because less garbage leaves the collector less to steal from the CPU quota. 100,000 roles now load at 512 MB, and 10,000 shared mappings load at 128 MB, where both previously ran out of memory.

**Validation now dominates.** `Validate()` alone (regex compilation, role resolution, indexes) is about 60 ms of the 0.21 s for 10,000 shared mappings and 0.72 s of the 1.09 s at 100,000 roles; the rest is YAML parsing and decoding. Full load allocates about 9 KiB per literal role, down from 33 KiB. Validation is linear in every shape, and load-time `role_pattern` warnings (a literal grant shadowed by a pattern, a pattern covering a path variant) use sorted indexes rather than a pattern × role scan.

Below 1 vCPU, load slows by more than the CPU share: 512 MB is about 6× slower than 1,769 MB for 3.5× less CPU, because the garbage collector competes for the same quota. The out-of-memory rows were killed by the container memory limit during load; resident size after load is far smaller (below). 128 MB rows were each measured in a fresh container: the 10,000-shared load took 7.6–9.4 s across runs, too close to the 10-second init limit to rely on.

A refresh runs inside the request that triggers it, so that request pays the load time above.

## Memory footprint

Resident heap after loading, measured with `runtime.MemStats` around a forced GC (`BenchmarkLoadFootprint`). Heap size does not depend on CPU share.

| Config                              | Resident heap |
| ----------------------------------- | ------------- |
| 5,000 mappings, shared              | 21.3 MiB      |
| 10,000 mappings, shared             | 42.6 MiB      |
| 5,000 mappings, distinct            | 68.4 MiB      |
| 10,000 mappings, distinct           | 137.1 MiB     |
| 10,000 roles, 250 `role_pattern`    | 13.1 MiB      |
| 40,000 roles, 1,000 `role_pattern`  | 52.6 MiB      |
| 100,000 roles, 2,500 `role_pattern` | 129.4 MiB     |

About 4.4 KiB per mapping with shared conditions, 14 KiB with distinct regexes, and 1.3 KiB per literal role. The role decoder does not change these figures; it lowers allocation, and so the peak, during load. That peak is still several times the resident figure, which is why 128 MB cannot load 40,000 roles that retain only 53 MiB.

## Sizing Lambda memory

Memory buys CPU on Lambda, so size for load time, not only heap: init must finish well inside 10 seconds, and a refresh briefly holds the old and new config at once.

| Config                              | Smallest measured tier that loads | Recommended | Load at recommended |
| ----------------------------------- | --------------------------------- | ----------- | ------------------- |
| Up to ~5,000 mappings               | 128 MB (about 6 s, shared)        | 512 MB      | 0.6–1.1 s           |
| 10,000 mappings                     | 512 MB (1.3–2.5 s)                | 1,024 MB    | 0.4–0.7 s           |
| 40,000 roles, 1,000 `role_pattern`  | 512 MB (2.7 s)                    | 1,024 MB    | 0.7 s               |
| 100,000 roles, 2,500 `role_pattern` | 512 MB (6.6 s)                    | 1,769 MB    | 1.1 s               |

Avoid 128 MB beyond a few thousand mappings: it loads, but slowly and with no headroom for the second config a refresh holds.

## Concurrency

The read path takes no locks: a request evaluates against an immutable config snapshot, and hot reload swaps a new one in atomically. A Lambda environment handles one request at a time, so this only matters for the local server mode. On the reference host (Apple M4 Max, 16 threads, no quota), the 2,000-literal / 100-wildcard decision went from 2.00 µs serial to 228 ns per decision 16-way parallel: about 9× throughput across 16 threads.

## Perspective

A decision against a 10,000-repository config costs about 460 ns at 1 vCPU and one 64-byte allocation. The work around it is network-bound and milliseconds-scale: the STS `AssumeRole` call, the JWKS fetch on a cache miss, and the S3 read for a policy file or the audit record. All are three or more orders of magnitude larger than the authorization step.

**Configuration size is not a request-latency concern for this service.** The costs worth managing at scale are cold-start load time and peak memory during load. Both are linear in config size and both are set by the Lambda memory setting.

## Reproducing

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o config.test ./internal/config/

# Per-request benchmarks at 1 vCPU
docker run --rm --platform linux/arm64 --cpus=1.0 -v "$PWD":/b:ro alpine:3 /b/config.test -test.run '^$' -test.benchmem -test.count 6 \
  -test.bench 'BenchmarkDecideLiteral|BenchmarkDecideMixed|BenchmarkAuthorizeRolePattern|BenchmarkTagAuthMayGrantPatterns'

# Full load per tier: repeat with --cpus=0.578 --memory=1024m, --cpus=0.289 --memory=512m and --cpus=0.0724 --memory=128m (one load per container at 128 MB)
docker run --rm --platform linux/arm64 --cpus=1.0 --memory=1769m --memory-swap=1769m -v "$PWD":/b:ro alpine:3 \
  /b/config.test -test.run '^$' -test.benchmem -test.count 3 -test.benchtime 1x -test.bench 'BenchmarkLoad/'

# Role decoder alone, reflection vs direct (CPU-independent shape, runs natively)
go test ./internal/config/ -run '^$' -bench BenchmarkDecodeMappings -benchmem -count 6

# Validate() only, without decoding
docker run --rm --platform linux/arm64 --cpus=1.0 -v "$PWD":/b:ro alpine:3 /b/config.test -test.run '^$' -test.benchmem -test.count 4 -test.benchtime 2x \
  -test.bench 'BenchmarkValidateLarge|BenchmarkValidateRolePatterns'

# Resident heap (CPU-independent, runs natively)
go test ./internal/config/ -run '^$' -bench BenchmarkLoadFootprint -count 3

# Compare a change against a baseline
benchstat old.txt new.txt
```

Report results with the `goos`/`goarch`/`cpu` header the Go tool prints and the `--cpus` value used. A number without its hardware is not a measurement.
