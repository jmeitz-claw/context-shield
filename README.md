# ContextShield (context-shield)

**ContextShield cleans web pages, emails, and files on your computer before an AI agent reads them, removing hidden instructions and secrets.**

The full source is available in this repository under the MIT License. A packaged release ZIP is also **[available on Gumroad](https://meitzcraft7.gumroad.com/l/ykcrdj)** for $39, one-time.

Also available as the **[Agent Safety Bundle](https://meitzcraft7.gumroad.com/l/cqzwpx)**: ContextShield, ToolGate, and MCPLock together for $69, one-time ($127 if bought separately).

Python 3.9 or newer. Uses only the Python standard library.

## Quick start

Run these commands in any folder. Requires Python 3.9 or newer and Git.

```bash
# Planned switch after our PyPI release: pip install context-shield-cli
pip install "git+https://github.com/jmeitz-claw/context-shield@v1.1.0"
context-shield demo
```

Scans a built-in sample email and shows which content was removed or redacted.

The PyPI package named `context-shield` belongs to a different project. This release installs directly from GitHub.

**Note for v1.1.0:** After running `context-shield init` from this tagged release, use the install step from the current [CI template](https://github.com/jmeitz-claw/context-shield/blob/main/ci-templates/context-shield.yml). The v1.1.0 initializer still generates the old install command.

To install from a local copy instead, run `pip install --no-deps .` in a [clone of this repository](https://github.com/jmeitz-claw/context-shield) or in the extracted Gumroad download.

![ContextShield terminal demo](assets/context-shield-terminal-demo.gif)

## Benchmark at a glance

Scanned 232 files from pallets/click in 2.29 seconds with 0 findings. On a separate labeled suite of 46 cases, removed all 31 planted payloads with 0 false positives on 15 clean controls. Pattern-based detection cannot guarantee that every prompt injection is found. See [BENCHMARK_OSS.md](BENCHMARK_OSS.md).

## Ways to use ContextShield

Deterministic, zero-dependency, local-first untrusted-data sanitizer and prompt-injection defense. Use it as an MCP server that agents call before ingesting web pages, emails, RAG chunks, or tool outputs, as a CLI, or as a CI corpus-hygiene gate.

Pure Python 3.9+ standard library. No network calls, no model calls.

## Sanitize your own files

Replace `page.html`, `./rag-corpus`, and `fenced.txt` with your own files.

```bash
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


To install from the Gumroad download instead of a clone, run `pip install wheels/context_shield-1.1.0-py3-none-any.whl` in the extracted folder.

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

See [BENCHMARK_OSS.md](BENCHMARK_OSS.md) for the real-world benchmark and [ci-templates/context-shield.yml](ci-templates/context-shield.yml) for the CI gate.

## Related tools

| Tool | What it does |
| --- | --- |
| [ToolGate](https://github.com/jmeitz-claw/tool-gate) | Enforce permissions, spending limits, and secret redaction during tool calls. [Store page](https://meitzcraft7.gumroad.com/l/dgshdi). |
| [MCPLock](https://github.com/jmeitz-claw/mcp-lock) | Detect changed or suspicious tools used by AI agents. [Store page](https://meitzcraft7.gumroad.com/l/mjtrsw). |
| [Agent CI Suite v2](https://github.com/jmeitz-claw/agent-ci) | Run MCP tool, replay, and loop checks together on each pull request. [Store page](https://meitzcraft7.gumroad.com/l/fbftpk). |

<details>
<summary>More tools from the same developer</summary>

- [Local-First Hypothesis Swarm](https://github.com/jmeitz-claw/hypothesis-swarm-obsidian): Research ideas locally and save ranked evidence for Obsidian. [Store page](https://meitzcraft7.gumroad.com/l/zsbrgn).
- [EvalDiff](https://github.com/jmeitz-claw/eval-diff): Compare agent behavior before and after a model or prompt change. [Store page](https://meitzcraft7.gumroad.com/l/sazloi).
- [PerfBisect](https://github.com/jmeitz-claw/perf-bisect): Find the commit that made code slower. [Store page](https://meitzcraft7.gumroad.com/l/twbzdv).
- [LoopLedger](https://github.com/jmeitz-claw/loop-ledger): Find repeated work and wasted tokens in agent runs. [Store page](https://meitzcraft7.gumroad.com/l/kjlksu).
- [TraceReplay](https://github.com/jmeitz-claw/trace-replay): Replay recorded agent runs offline and compare behavior. [Store page](https://meitzcraft7.gumroad.com/l/pqxldu).
- [MergeLease](https://github.com/jmeitz-claw/merge-lease): Coordinate parallel coding agents across Git worktrees. [Store page](https://meitzcraft7.gumroad.com/l/kzzui).
- [SpliceLab](https://github.com/jmeitz-claw/splice-lab): Merge model weights, layers, and LoRA adapters offline. [Store page](https://meitzcraft7.gumroad.com/l/sxjmqq).

</details>

## License

MIT License. You may use, modify, and redistribute ContextShield under the MIT terms in [LICENSE](LICENSE).
