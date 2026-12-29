# Changelog

## 1.1.1 - 2026-12-28

- Published to PyPI as `context-shield-cli`.
- `init` and the CI template now generate `pip install context-shield-cli`, replacing the incorrect install command in the previous tagged release.

## 1.1.0 - 2026-12-28

Skeptical-developer audit: performance, ReDoS resistance, and bypass closures.

- Linear-time scanning: replaced the quadratic URL-encoding regex (`_URLENC_RE`, >93% of bulk runtime) and the backtracking HTML tag, comment, Markdown image/comment, Markdown scheme-link and forged-fence regexes with single-pass scanners. The 10 MB Open-SWE-Traces corpus scan dropped from 168 s to single-digit seconds, and 200 KB pathological inputs finish well under 0.25 s.
- Keyword/prefix prefilters for CS001, CS006 and CS007, ASCII fast path for CS002, lazy identity index map for unchanged ASCII text, and no duplicate residual re-scan when the input was clean and unchanged.
- CS005 now performs bounded multi-layer decoding (up to 2 layers across Base64, URL, hex, hex-escape, HTML entities, plus nested ROT13), catching Base64(URL-encoded) and double-Base64 payloads. Encoded runs over 1 MiB are skipped as a decode guard.
- Normalization now applies NFKC (mathematical bold/italic letters, ligatures, no-break spaces) and decodes decimal, hex and common named HTML character references, with spans mapped back to the original text.
- CS008 now also inspects the normalized view, catching full-width, zero-width and entity-encoded forged `<untrusted_data>` fences.
- CS003 treats an unterminated trailing HTML/Markdown comment as a comment, catching directives hidden in unclosed comments.
- New optional `max_bytes` input guard: `SanitizeOptions.max_bytes`, `inspect_payload(..., max_bytes=)`, CLI `--max-bytes` (exit 2, structured JSON error on stderr with `--json`), and MCP `max_bytes` argument on `sanitize_text`, `sanitize_batch` and `inspect_payload` (structured `input_too_large` error result).

## 1.0.0 - 2026-12-28

- Initial release of ContextShield (`context-shield`).
- Eight deterministic rule families CS001-CS008: instruction override / role hijack, hidden Unicode smuggling, hidden HTML/Markdown text, exfiltration vectors, encoded payload smuggling (Base64, hex, URL, ROT13), tool-abuse coercion, secret and optional PII scrubbing, and forged provenance-boundary detection.
- Three modes: `strip` (default), `quarantine`, `block`.
- Per-call random nonce provenance fence with SHA-256 digest and `verify_fence`.
- Stdio MCP server `context-shield-mcp` with 5 tools and Content-Length + NDJSON framing.
- CLI: `sanitize`, `scan`, `verify-fence`, `verify-log`, `mcp`, `init`, `demo`.
- SARIF 2.1.0 and injection-safe PR comment output; GitHub Actions template; Cursor and Claude Code MCP configs.
- Optional SHA-256 hash-chained receipt log.
