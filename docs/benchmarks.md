# Benchmarks

Numbers for the engine in Rust and through the JavaScript binding, with the machine, the versions and the commands to
reproduce them. They are a reference for the order of magnitude and for catching regressions, not a promise: run them
on your hardware before you size anything.

## Machine and versions

| | |
|---|---|
| CPU | AMD Ryzen 7 7435HS (8 cores, 16 threads), laptop, frequency scaling on |
| Memory | 15 GiB |
| OS | Linux 7.3.3 (CachyOS) |
| Rust | 1.99.0, `--release` bench profile (`opt-level 3`, default) |
| criterion | 0.5.1 |
| Node | 22.23.4 |
| Bun | 1.4.4 |
| Strig | 0.6.1 plus the unreleased changes of the day (`tz` feature on, as by default) |

A laptop under normal desktop load: expect 10% to 20% of noise between runs on the slower cases (two runs of the Rust suite gave 12.8 and 14.7 µs for the same case), and treat smaller differences as noise.

## What is measured

All cases share one catalog (`document.view`, `document.edit` on `document` and `project`, broad target `org`).

| Case | What it does |
|---|---|
| `decide/simple` | One `decide` against one role grant on the org. |
| `decide/conditions_and_relations` | One `decide` of `document.edit` against about 1,000 grants: one guarded by an `eq` and a `time_between` condition, one through the `editor` relation (50 tuples), 1,000 unrelated grants that the engine has to skip, and, in Rust only, 10 deny locks (1,013 grants in Rust, 1,003 in JS). |
| `list/plan` | `list` of what the subject can edit among `document`s: the plan of the filter, with the same grants and 50 tuples. |
| `list/resolve_10k_rows` | `list` plus resolving the filter over 10,000 resources in memory (in JS: one call with `resources`). |
| `apply/governance` | One `Add` of a grant through `Governance` with `CatalogConformance` and `NoSelfManagement`, no audit. |
| `apply/governance_with_audit` | The same, audited at the `standard` level (in Rust to a `JsonLinesAudit` over `io::sink()`; in JS the record is built and returned, with no sink). |
| `apply/governance_with_audit_sink` | JS only: the same, with an `auditSink` that does nothing, to price the call into JavaScript. |

The JS numbers include what crosses the boundary: the request and the result are serialized as JSON, and a `decide`
takes the `Context` that already holds the grants. That cost, not the decision, is most of the difference between a
Rust call and a JS call on the small cases.

## Results: Rust (criterion)

Median of the criterion estimate.

| Case | Time |
|---|---|
| `decide/simple` | 479 ns |
| `decide/conditions_and_relations` | 14.7 µs |
| `list/plan` | 41.1 µs |
| `list/resolve_10k_rows` | 4.02 ms (about 400 ns per row) |
| `apply/governance` | 410 ns |
| `apply/governance_with_audit` | 1.01 µs |

The cost of a decision grows with the grants that name the same permission and kind, not with the size of the
catalog: the 1,000 unrelated grants are most of what separates the two decide cases. The audit adds about 0.6 µs per
change at `standard`; the `forensic` level also hashes (SHA-256), so it costs more.
Listing filters 10,000 rows in memory in the time of about 8,000 single `decide` calls of the simple case; `strig-postgres`
turns the same plan into SQL instead of resolving rows in memory.

## Results: JavaScript

Median of seven samples of 500 ms each (after 300 ms of warm-up); minimum and maximum are in the script output.

| Case | Node, native | Node, wasm | Bun, native | Bun, wasm |
|---|---|---|---|---|
| `decide/simple` | 16.1 µs | 19.6 µs | 12.6 µs | 22.0 µs |
| `decide/conditions_and_relations` | 30.9 µs | 42.4 µs | 31.6 µs | 41.0 µs |
| `list/plan` | 248 µs | 300 µs | 232 µs | 303 µs |
| `list/resolve_10k_rows` | 87.1 ms | 92.7 ms | 77.2 ms | 103 ms |
| `apply/governance` | 28.9 µs | 34.1 µs | 24.0 µs | 39.1 µs |
| `apply/governance_with_audit` | 40.3 µs | 48.4 µs | 36.4 µs | 53.0 µs |
| `apply/governance_with_audit_sink` | 45.3 µs | 57.3 µs | 38.4 µs | 82.0 µs |

Reading them:

- The native module costs 15 µs or less for a simple decision, most of it the boundary, against 0.5 µs in Rust.
- The wasm backend is about 1.2 to 1.4 times slower than native on Node. Bun's wasm shows the widest spread, so treat
  its figures as rough.
- `list/resolve_10k_rows` includes sending 10,000 resources into the engine; it is the cost of an exact in-memory
  filter from JS.
- An `auditSink` adds one JavaScript call per record, about 5 µs on Node native.

## JavaScript: the boundary, before and after

Where a `check` spent its time on Node native (before the change, `decide/simple` 16.1 µs against 0.48 µs in Rust): the
floor of an empty N-API call is 0.25 µs; reading the request object property by property through N-API cost about
0.7 µs per leaf value, around 12 µs for the request of `decide/simple`; the engine, 0.5 µs. `JSON.stringify` of the
same request takes 0.77 µs and parsing it in Rust 0.73 µs. The `Context` already held the grants on the Rust side, so
the grants were never the cost; the request and the response were. The wasm glue (`serde-wasm-bindgen`) showed the same
shape (`check` 15.6 µs).

The binding now crosses with one string (`JSON.stringify` in, `JSON.parse` out for `decide`/`explain`), and `checkMany`
amortises the call over a batch. After, with 100 requests per batch (median):

| Case | Node, native | Node, wasm | Bun, native | Bun, wasm |
|---|---|---|---|---|
| `decide/simple` | 6.5 µs | 9.3 µs | 5.1 µs | 8.6 µs |
| `check/simple` | 3.5 µs | 4.5 µs | 2.6 µs | 3.3 µs |
| `checkMany/simple`, per decision | 2.5 µs | 3.7 µs | 2.5 µs | 3.2 µs |

The goal of `decide/simple` below 2 µs on Node native is **not reached**. A `check` costs at least `JSON.stringify`
0.77 µs + the Rust parse 0.73 µs + the engine 0.49 µs + the call 0.25 µs, about 2.3 µs, and a `decide` adds building,
serialising (about 1.6 µs) and `JSON.parse`-ing the `Decision`. Below that needs the request to stop being text, for
example handles to a subject and a resource prepared once, which is a different API. `checkMany` per decision
(2.5 µs) is the closest, and `check` is the cheapest answer for a single request.

## Reproduce

Rust, from the repository root:

```sh
export CARGO_TARGET_DIR=/path/with/space   # optional: the release build and criterion need a few GB
cargo bench -p strig --bench engine
```

criterion prints the estimate per case and keeps its reports under `target/criterion`. The older `listing` bench
(`cargo bench -p strig --bench listing`) prints a table of listing against a per-row `check`, for growing tables, and
of the cost of each kind of condition.

JavaScript, from `crates/strig-node/js`:

```sh
sh ../scripts/build.sh all        # the native module and the wasm
npm ci
npm run build:ts
node bench/bench.mjs              # both backends; --backend native|wasm picks one
bun bench/bench.mjs
```

The `Benchmarks` workflow (Actions, run by hand) does the same on a GitHub runner. It is not part of CI, and runner
numbers are noisier than a dedicated machine, so compare only runs from the same kind of machine.

## Scale: memory, load and changes of `PgStore`

`PgStore` keeps every grant and every tuple of the tables in memory, so the first question before putting it in
production is how much memory a given number of rows takes, how long a start takes and what a change costs. The
`scale` example answers it against a real Postgres.

| | |
|---|---|
| Machine | the one above (8 cores, 15 GiB), Postgres 16 in a local container with `fsync=off`, the client over loopback |
| Build | `--release`, no debug info |
| Data | `N` grants and `N` tuples generated inside the database from the row number (same `N`, same rows) |
| Grants | `allow` on one of 8 permissions for one of 1,000 roles on target kind `project`; every 50th is a `deny` |
| Tuples | 5 per object (`doc:dK#r0..r4`), 90% to `user:` subjects out of 100,000, 10% usersets of 5,000 groups |
| Sizes run | 10^5 and 10^6 rows of each. 10^7 was **not run**: its tables alone are about 4.5 GB, and a full reload holds the old and the new snapshot at once, which does not fit 15 GiB. Extrapolate from the table below |

### Results

| Per `N` grants and `N` tuples | N = 10^5 | N = 10^6 |
|---|---:|---:|
| Table size on disk, grants / tuples (with indexes) | 30 / 15 MB | 303 / 146 MB |
| Memory held, grants | 58 MB (about 610 B per grant) | 538 MB (about 565 B per grant) |
| Memory held, tuples | 59 MB (about 620 B per tuple) | 617 MB (about 650 B per tuple) |
| Peak memory while the grants load | 88 MB | 836 MB |
| `PgStore::load`, grants / tuples / both | 0.19 / 0.13 / 0.29 s | 1.9 / 1.4 / 3.1 s |
| Full reload (`PgStore::reload`) | 0.33 s | 3.4 s |
| Process peak after reloading three times | 315 MB | 2.9 GB |
| `check` (`decide`, scans the grants) p50 / p99 | 2.8 / 3.3 ms | 28.6 / 30.1 ms |
| `list` p50 / p99 | 0.85 / 1.05 ms | 10.2 / 10.9 ms |
| `visit_by_permission` p50 | 0.65 ms | 9.4 ms |
| `TupleStore::visit` of one object and relation | under 1 µs | under 1 µs |
| `visit_objects` of a kind, p50 | 2.0 ms | 36.5 ms |
| **Apply one grant change** (`apply_change`) p50 / p99 | 0.17 / 0.33 ms | 0.21 / 0.30 ms |
| **Apply one tuple change** p50 / p99 | 0.30 / 0.44 ms | 0.87 / 1.23 ms |

The memory figures are the growth of the resident set of the process, so they include the allocator's overhead and
are good to about 10%. The two sizes agree on the order of magnitude.

### Before and after applying changes incrementally

Before, a notice made every receiver read the whole table again: 0.33 s at 10^5 rows and 3.4 s at 10^6, with the old
and the new snapshot in memory at the same time (the peak after reloads in the table), once per notice and again for
every notice that arrived while it ran. Now a notice that names a grant or a tuple reads that one row and updates the
snapshot with it:

| | Reload everything | Apply the notice | Faster by |
|---|---:|---:|---:|
| 10^5 rows, one grant | 328 ms | 0.17 ms | about 1,900× |
| 10^5 rows, one tuple | 328 ms | 0.30 ms | about 1,100× |
| 10^6 rows, one grant | 3,397 ms | 0.21 ms | about 16,000× |
| 10^6 rows, one tuple | 3,397 ms | 0.87 ms | about 3,900× |

The cost of a change no longer grows with the table. For a grant it is the read of one row by primary key plus the
copy of one chunk of 512 to 1,024 grants; for a tuple, the copy of one of 1,024 shards, which does grow with the
number of tuples (0.30 ms at 10^5, 0.87 ms at 10^6, about 8 ms expected at 10^7). The full reload stays for the
recovery paths: a receiver that lagged behind the hub, a `Resync`, and a notice that does not say which row changed.

### Sizing guide

- **Memory.** About 600 bytes per grant and about 650 bytes per tuple, in steady state. A million of each is about
  1.2 GB; ten million of each, about 12 GB. Leave room for the process peak when a full reload runs: plan for
  **2.5× the steady figure** (the old snapshot, the new one and the rows being decoded).
- **Start.** About 3 s per million grants plus million tuples, linear. Start-up reads the whole table before the
  instance answers, so a rollout of instances with ten million rows each takes half a minute of load per instance.
- **`check` over `PgGrants` scans every grant**: 2.8 ms at 10^5 and 29 ms at 10^6. That is the cost of the
  `GrantSource` over the whole snapshot, and it is why a large deployment should not decide through it for every
  request. Put `EngineProvider` with a `CapabilityCache` in front (it asks the loader for the grants of one subject
  and scope), or keep the grants that one instance serves to a scope it owns. Up to about 10^4 grants a scan is
  under 0.5 ms.
- **`TupleStore::visit` does not depend on the size**: it is a hash lookup. `list`, `who_can` and `visit_objects`
  walk the snapshot and grow linearly (36 ms for a kind with 200,000 objects).
- **Past what one instance can hold**, the data does not have to be loaded whole: see
  [the `TupleStore` contract](#a-store-that-loads-on-demand).

### A store that loads on demand

`TupleStore` asks one `(object, relation)` at a time and the engine drains each answer before asking the next, never
from inside a visitor. A backend that queries Postgres by object and relation and keeps the answers in a cache can
implement it after 1.0 without changing the trait. It needs one thing the trait lacked, an answer for "I could not
read": an empty answer would be read as "no tuples", and under an exclusion (`viewer but not blocked`) that opens
access. `TupleStore::try_visit` is that: a method with a default that calls `visit`, so existing stores do not change,
and an `Err` ends the check with `RebacError::Unavailable`, which denies. The engine's relation checks call
`try_visit`. The backend itself is not part of this release.

## Reproduce the scale numbers

Start a throwaway Postgres, run the example with the number of rows of each kind, and drop the container:

```sh
docker run -d --name strig-scale-pg -e POSTGRES_PASSWORD=pw -p 127.0.0.1:55433:5432 postgres:16-alpine \
  -c fsync=off -c synchronous_commit=off -c max_wal_size=2GB
export STRIG_PG_URL=postgres://postgres:pw@127.0.0.1:55433/postgres
cargo run --release -p strig-postgres --example scale -- 1000000    # one JSON report on standard output
docker rm -f strig-scale-pg
```

The example creates the schema `strig_scale`, fills it with `generate_series`, measures, and drops the schema. Check
the free disk first: the tables of `N = 10^6` take about 450 MB, plus the write-ahead log. The report lists the same
fields as the table above.
