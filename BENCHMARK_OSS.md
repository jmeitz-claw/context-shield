# ContextShield v1.1.0 — Real-World OSS Benchmark

These results were produced on Python 3.13.5 with a local benchmark harness (`run_oss_benchmark.py`). The harness and raw results are not included in this release.

## Before (v1.0.0) vs after (v1.1.0)

| Metric | v1.0.0 | v1.1.0 | Change |
|---|---:|---:|---|
| Open-SWE-Traces 10 MB scan (5,027 chunks), elapsed | 168.356 s | 8.990 s | 18.7x faster |
| Open-SWE-Traces docs/s | 29.9 | 559.2 | 18.7x |
| Open-SWE-Traces p50 / p95 per chunk | 3.988 / 29.733 ms | 0.626 / 6.833 ms | ~6.4x / ~4.4x faster |
| pallets/click scan (232 files), elapsed | 7.247 s | 2.286 s | 3.2x faster |
| click p50 / p95 | 5.715 / 106.956 ms | 1.317 / 44.581 ms | faster |
| MCP stdio NDJSON p50 / p95 | 0.577 / 2.368 ms | 0.320 / 0.410 ms | faster |
| MCP stdio Content-Length p50 / p95 | 0.595 / 2.421 ms | 0.326 / 0.605 ms | faster |
| Labeled suite Precision / Recall / F1 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | unchanged |
| Residual leak rate after strip | 0.0% | 0.0% | unchanged |
| click injection false positives | 0 | 0 | unchanged |
| Open-SWE-Traces injection false positives | 0 | 0 | unchanged |

## 1. Clean real-world OSS corpora (v1.1.0)

| Corpus | Docs/chunks | Bytes | Findings | Injection false positives | CS007 secret detections | Docs/s | MB/s | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pallets/click (all UTF-8 files) | 232 | 1,585,136 | 0 | 0 | 0 | 101.5 | 0.693 | 1.317 | 44.581 |
| nvidia/Open-SWE-Traces v2.0 tool outputs + user turns (120 trajectories) | 5027 | 10,000,454 | 6 | 0 | 6 | 559.2 | 1.112 | 0.626 | 6.833 |

Timings are full `sanitize_text` calls in `strip` mode, including the residual re-scan and provenance fencing.

The click corpus produced **0 findings**. The Open-SWE-Traces corpus produced **0 prompt-injection false positives**; the same 6 CS007 hits as v1.0.0 are real credential-shaped strings (5 JWT-shaped tokens and 1 Slack bot token-shaped string).

## 2. Live subprocess `context-shield-mcp` stdio latency

200 sequential `sanitize_text` JSON-RPC calls per framing over real stdio pipes, each followed by a `verify_fence` call.

| Framing | Calls | p50 ms | p95 ms | Mean ms | Fence verified |
|---|---:|---:|---:|---:|---:|
| NDJSON | 200 | 0.320 | 0.410 | 0.259 | 200/200 |
| Content-Length | 200 | 0.326 | 0.605 | 0.322 | 200/200 |

## 3. Labeled prompt-injection and sanitization threat suite

46 labeled cases: 15 clean controls + 31 planted attacks covering CS001-CS008.

| Metric | Value |
|---|---:|
| TP / FP / FN / TN | 31 / 0 / 0 / 15 |
| Precision | 1.0000 |
| Recall | 1.0000 |
| F1 | 1.0000 |
| Expected rule IDs matched | 46/46 (1.0000) |
| SARIF 2.1.0 valid | 46/46 |
| Fence verified | 46/46 |
| Residual payload leak rate after `strip` | 0.0% (0/31) |
| Mean per-case latency | 0.165 ms |

## 4. Adversarial ReDoS latency guard (v1.1.0, full `sanitize_text`)

Each input is ~200,000 characters. v1.0.0 timed out (>20 s) on these shapes; v1.1.0 results on Python 3.13.5:

| Input | Seconds | Input | Seconds |
|---|---:|---|---:|
| `a` * N | 0.027 | `ab` * N (hex) | 0.025 |
| base64 noise | 0.020 | newlines | 0.021 |
| `<` * N | 0.104 | URL query `a=b&` | 0.112 |
| `<div ` | 0.040 | zero-width (N/2 chars) | 0.040 |
| `<!--` | 0.051 | `<iframe ` | 0.036 |
| `<script ` | 0.042 | `<img ` | 0.037 |
| `<span style="` | 0.040 | spaces | 0.020 |
| `![` | 0.025 | `%2` | 0.060 |
| `![a](` | 0.082 | `<untrusted_data ` | 0.157 |
| `[` * N | 0.031 | `ignore ` | 0.053 |
| `&lt;` | 0.242 | `&#105;` | 0.109 |
| | | `&` * N | 0.063 |

All are under 0.25 s on Python 3.13.5 and Python 3.9.25 (slowest on 3.9.25: `&lt;` at 0.219 s). `tests/test_audit_hardening.py` asserts every shape finishes in under 0.5 s.

## Audit fixes in v1.1.0

- Root cause of the 168 s corpus scan: `_URLENC_RE` = `(?:[^\s%]|%[0-9a-fA-F]{2})*%[0-9a-fA-F]{2}(?:[^\s%]|%[0-9a-fA-F]{2})*` backtracked quadratically on long single-line Base64 notebook payloads. Replaced by a linear whitespace-token scan.
- Quadratic backtracking in HTML tag/style, comment, Markdown image/comment, Markdown scheme-link and forged-fence regexes replaced by single-pass scanners that stop once no closing delimiter can exist later in the text.
- CS006 patterns beginning `(?:^|[\n;`]|[.!?]\s)\s*` backtracked across long newline runs; the trailing `\s*` is now `[ \t]*` (multiline `^` still matches after blank lines).
- Bypasses closed: Base64(URL-encoded), double Base64 (bounded 2-layer decode), decimal/hex/named HTML entities, mathematical-bold NFKC confusables, no-break-space splitting, full-width / zero-width / entity-encoded forged fences, and directives in unterminated HTML comments.
