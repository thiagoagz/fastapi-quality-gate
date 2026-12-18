# Benchmarks

Measured, not estimated. Reproduce with:

```powershell
python benchmarks/bench.py --repeat 5 --yaml --json results.json
```

## Method

* Synthetic OpenAPI 3.1 document generated deterministically by `benchmarks/bench.py`: three
  operations per resource (`GET`, `PUT`, `DELETE`), a path parameter, a request body and typed
  responses that reference shared component schemas, and a security requirement on each.
* `compare` runs the base against a mutated copy (some endpoints removed, a required query parameter
  added, a `maxLength` tightened) - about 5 % of the operations differ.
* Times are the **median of 5 runs** of the whole public API call, including reading and
  parsing the file (`check` = `QualityGate().analyze_openapi(path)` with all document rules enabled
  and the default configuration; `compare` reads and parses both files). `gc.collect()` runs before each
  sample.
* Peak memory is Python's `tracemalloc` peak during one separate run (tracemalloc slows execution,
  so it is never combined with the timing runs). It counts Python allocations, not process RSS.
* No app-mode (`--app`) numbers: that mode is dominated by the time to import the user's application.

## Environment

| | |
|---|---|
| FQG | 0.1.0 |
| Python | CPython 3.14.7 |
| Platform | Windows-11-10.0.26300-SP0 |
| Processor | Intel64 Family 6 Model 183 Stepping 1, GenuineIntel |

A single desktop machine, not isolated from other work: treat absolute numbers as indicative and
compare *ratios*. Re-run on your hardware before relying on them.

## Results

| Operations | Document | Load (JSON) | `check` | `compare` | `check` peak memory | `compare` peak memory | YAML `check` |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 99 | 0.05 MiB | 3 ms | 0.02 s | 0.04 s | 10 MiB | 11 MiB | 0.16 s (0.06 MiB) |
| 498 | 0.26 MiB | 10 ms | 0.09 s | 0.18 s | 10 MiB | 12 MiB | 0.78 s (0.29 MiB) |
| 999 | 0.53 MiB | 19 ms | 0.19 s | 0.36 s | 11 MiB | 23 MiB | 1.56 s (0.57 MiB) |
| 4,998 | 2.65 MiB | 94 ms | 1.00 s | 1.91 s | 56 MiB | 116 MiB | 8.45 s (2.87 MiB) |
| 9,999 | 5.32 MiB | 194 ms | 2.04 s | 3.92 s | 112 MiB | 232 MiB | 17.40 s (5.75 MiB) |

## What the numbers say

* **Linear scaling.** Going from 99 to 9,999 operations
  (about 101x), `check` time grows
  98x and `compare` time
  99x; no quadratic behaviour was observed
  in this range. Memory per operation is roughly constant above ~1,000 operations (the smaller
  runs are dominated by the interpreter's baseline).
* **A 10,000-operation API (a ~5 MiB document) is analysed in about
  2 s and compared in about 4 s** on this machine.
  That is slow enough to notice, fast enough for CI.
* **YAML is about 8x slower than JSON** for the same document, because the pure-Python PyYAML loader
  is used (see [limitations.md](limitations.md)), and YAML files are ~1.1x larger. Export JSON for large
  contracts.
* The default `max-input-bytes` (10 MiB) corresponds to roughly 19,000 operations of this shape. Larger
  documents are rejected with a clear message unless you raise the limit; this was **not** benchmarked
  beyond 10,000 operations.

## What was not measured

Documents with very deep or very wide schemas, heavily recursive component graphs (these are covered by
correctness tests, not timing), other Python versions or operating systems, and cold-start/import time.
