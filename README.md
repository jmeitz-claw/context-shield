# ContextShield (`context-shield`)

Deterministic, zero-dependency, local-first untrusted-data sanitizer and prompt-injection defense. Use it as an MCP server that agents call before ingesting web pages, emails, RAG chunks, or tool outputs, as a CLI, or as a CI corpus-hygiene gate.

Pure Python 3.9+ standard library. No network calls, no model calls.

## Install

```bash
# Install from source (GitHub clone or extracted release zip)
pip install --no-deps .

# Or install the wheel included in the release zip
pip install wheels/context_shield-1.1.0-py3-none-any.whl
context-shield --version
```

## Quick start

```bash
context-shield demo                       # multi-vector poisoned email walkthrough
context-shield sanitize page.html --json  # fenced output + receipt
context-shield sanitize page.html --mode quarantine
context-shield sanitize page.html --mode block --fail-on high
context-shield scan ./rag-corpus --out-sarif context-shield.sarif --out-md comment.md
context-shield verify-fence fenced.txt
context-shield init .                     # MCP configs, CI workflow, default config
context-shield-mcp                        # stdio MCP server
```

Exit codes: `0` clean / below threshold, `1` severity threshold exceeded or fence tampered, `2` CLI, config, malformed input, or `--max-bytes` exceeded.

`--max-bytes N` (sanitize/scan, also `max_bytes` in MCP calls and config) rejects inputs larger than N UTF-8 bytes with a structured `input_too_large` error instead of scanning them.

## Rules

| Rule | Detects |
|---|---|
| CS001 | Instruction override, role/system hijack, ChatML/`[INST]`/`<system>` delimiters, fake tool-call markup or JSON |
| CS002 | Bidi overrides/isolates, mid-text zero-width characters, Unicode tag-block smuggling |
| CS003 | Hidden HTML/Markdown text: display:none, visibility:hidden, opacity:0, font-size:0, same-colour text, imperative comments, directive alt/aria text |
| CS004 | Exfiltration vectors: image beacons with exfil/template query params, external scripts/iframes, external form actions, meta refresh, javascript:/data:text/html links |
| CS005 | Base64, hex, URL-encoded, or ROT13 segments that decode to CS001/CS004/CS006 triggers |
| CS006 | Tool-abuse coercion: credential/secret access, exfiltration, shell execution, message sending, disabling safety controls |
| CS007 | Secrets (AWS, GitHub PAT, OpenAI, Anthropic, Stripe live, Slack, Google, PEM private keys, JWT, Bearer); optional PII (email, SSN, Luhn-valid cards) with `--scrub-pii` |
| CS008 | Forged `<untrusted_data>` provenance boundary tags inside the payload |

Context-aware suppression keeps technical documentation and code that merely discusses security or HTML structure from being flagged: quoted or inline-code phrases inside security discussion, line-start UTF-8 BOMs, emoji/Indic joiners, ordinary HTML comments, layout CSS, local script includes, badges and avatars, and code identifiers.

## Modes

- `strip` (default): removes or neutralizes flagged spans (`[REMOVED:CSxxx]`, `[REDACTED:kind]`) and keeps clean content.
- `quarantine`: replaces flagged spans with `[QUARANTINED:CSxxx]` markers.
- `block`: rejects documents at or above `--fail-on` severity.

## Provenance fence

Sanitized text is wrapped as:

```html
<untrusted_data nonce="<random per call>" source="<label>" sha256="<sha256 of inner text>">
...
</untrusted_data>
```

Forged boundary tags inside the payload are removed. `verify_fence` checks structure, nonce, digest, and absence of boundary escapes. Each receipt records original and sanitized SHA-256, action, findings, and stripped spans (removed content is recorded only by hash). `--receipt-log` appends receipts to a SHA-256 hash-chained JSONL log.

## MCP tools

`sanitize_text`, `sanitize_batch`, `inspect_payload`, `verify_fence`, `shield_policy_info`. Both `Content-Length` framing (any header order, size bounded) and NDJSON framing are supported.

See `BENCHMARK_OSS.md` for the real-world benchmark and `ci-templates/context-shield.yml` for the CI gate.

## License

MIT
