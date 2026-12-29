"""context-shield command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .demo import demo_main
from .reports import build_sarif, render_pr_comment, validate_sarif
from .rules import SEVERITIES
from .sanitizer import MODES, InputTooLargeError, ReceiptChain, SanitizeOptions, inspect_payload, sanitize_text, verify_fence

TEXT_EXTS = {".txt", ".md", ".markdown", ".rst", ".html", ".htm", ".json", ".jsonl", ".eml", ".xml", ".csv", ".yaml", ".yml"}
MAX_FILE_BYTES = 32 * 1024 * 1024

CURSOR_MCP = {"mcpServers": {"context-shield": {"command": "context-shield-mcp", "args": []}}}
CLAUDE_MCP = {"mcpServers": {"context-shield": {"command": "context-shield-mcp", "args": []}}}
DEFAULT_CONFIG = {
    "mode": "strip",
    "fail_on": "high",
    "scrub_pii": False,
    "fence": True,
    "include_extensions": sorted(TEXT_EXTS),
}


class CliError(Exception):
    pass


def _too_large(exc: InputTooLargeError, as_json: bool) -> None:
    if as_json:
        sys.stderr.write(json.dumps(exc.to_dict(), sort_keys=True) + "\n")
    else:
        sys.stderr.write("context-shield: error: %s\n" % exc)


def _read_text(path: str) -> str:
    if path == "-":
        data = sys.stdin.buffer.read()
    else:
        if not os.path.isfile(path):
            raise CliError("file not found: %s" % path)
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise CliError("file too large (> %d bytes): %s" % (MAX_FILE_BYTES, path))
        with open(path, "rb") as fh:
            data = fh.read()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CliError("input is not valid UTF-8: %s" % exc) from exc


def _write(path: Optional[str], content: str) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)


def _load_config(path: Optional[str]) -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if path:
        if not os.path.isfile(path):
            raise CliError("config not found: %s" % path)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                user = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise CliError("malformed config: %s" % exc) from exc
        if not isinstance(user, dict):
            raise CliError("config must be a JSON object")
        cfg.update(user)
    if cfg.get("mode") not in MODES:
        raise CliError("config mode must be one of %s" % (MODES,))
    if cfg.get("fail_on") not in SEVERITIES:
        raise CliError("config fail_on must be one of %s" % (SEVERITIES,))
    return cfg


def _collect_files(paths: Sequence[str], exts: Sequence[str]) -> List[str]:
    files: List[str] = []
    for p in paths:
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules", "__pycache__", ".venv", "venv"))
                for n in sorted(names):
                    if os.path.splitext(n)[1].lower() in exts:
                        files.append(os.path.join(root, n))
        else:
            raise CliError("path not found: %s" % p)
    return files


def scan_paths(paths: Sequence[str], fail_on: str = "high", scrub_pii: bool = False,
               exts: Optional[Sequence[str]] = None, max_bytes: Optional[int] = None) -> Dict[str, Any]:
    files = _collect_files(paths, set(e.lower() for e in (exts or TEXT_EXTS)))
    docs: List[Dict[str, Any]] = []
    summary = {"total": 0, "clean": 0, "with_findings": 0, "threshold_exceeded": 0, "findings": 0,
               "bytes": 0, "rule_counts": {}, "skipped_non_utf8": 0, "skipped_too_large": 0}
    for f in files:
        try:
            text = _read_text(f)
        except CliError as exc:
            if "UTF-8" in str(exc):
                summary["skipped_non_utf8"] += 1
                continue
            raise
        try:
            info = inspect_payload(text, scrub_pii=scrub_pii, fail_on=fail_on, max_bytes=max_bytes)
        except InputTooLargeError as exc:
            summary["skipped_too_large"] = summary.get("skipped_too_large", 0) + 1
            docs.append({"path": f, "skipped": "input_too_large", "error": exc.to_dict(), "findings": [],
                         "risk_score": 0, "threshold_exceeded": False, "sha256": None})
            continue
        summary["total"] += 1
        summary["bytes"] += len(text.encode("utf-8"))
        if info["finding_count"]:
            summary["with_findings"] += 1
        else:
            summary["clean"] += 1
        if info["threshold_exceeded"]:
            summary["threshold_exceeded"] += 1
        summary["findings"] += info["finding_count"]
        for k, v in info["rule_counts"].items():
            summary["rule_counts"][k] = summary["rule_counts"].get(k, 0) + v
        docs.append({"path": f, "findings": info["findings"], "risk_score": info["risk_score"],
                     "max_severity": info["max_severity"], "threshold_exceeded": info["threshold_exceeded"],
                     "sha256": info["sha256"]})
    summary["rule_counts"] = dict(sorted(summary["rule_counts"].items()))
    return {"tool": "context-shield", "version": __version__, "fail_on": fail_on, "summary": summary, "documents": docs}


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--mode", choices=MODES, default=None)
    p.add_argument("--fail-on", choices=SEVERITIES, default=None)
    p.add_argument("--scrub-pii", action="store_true", default=None)
    p.add_argument("--config", default=None, help="JSON config file (e.g. .context-shield.json)")
    p.add_argument("--max-bytes", type=int, default=None,
                   help="Reject inputs larger than this many UTF-8 bytes (exit 2, structured JSON error with --json)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="context-shield", description="Deterministic untrusted-data sanitizer and prompt-injection defense.")
    parser.add_argument("--version", action="version", version="context-shield %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    s = sub.add_parser("sanitize", help="Sanitize a file (or '-' for stdin)")
    s.add_argument("path")
    _add_common(s)
    s.add_argument("--source", default=None)
    s.add_argument("--no-fence", action="store_true")
    s.add_argument("--json", action="store_true", help="Emit sanitized text, fenced text and receipt as JSON")
    s.add_argument("--out", default=None)
    s.add_argument("--receipt-out", default=None)
    s.add_argument("--receipt-log", default=None, help="Append receipt to a hash-chained JSONL log")

    c = sub.add_parser("scan", help="Scan files/directories (corpus hygiene gate)")
    c.add_argument("paths", nargs="+")
    _add_common(c)
    c.add_argument("--json", action="store_true")
    c.add_argument("--out-json", default=None)
    c.add_argument("--out-md", default=None)
    c.add_argument("--out-sarif", default=None)
    c.add_argument("--write-step-summary", action="store_true")

    v = sub.add_parser("verify-fence", help="Verify a fenced payload")
    v.add_argument("path")
    v.add_argument("--nonce", default=None)
    v.add_argument("--json", action="store_true")

    sub.add_parser("mcp", help="Run the stdio MCP server")

    i = sub.add_parser("init", help="Write MCP configs, CI template and default config")
    i.add_argument("directory", nargs="?", default=".")
    i.add_argument("--force", action="store_true")

    d = sub.add_parser("demo", help="Run the self-contained multi-vector demo")
    d.add_argument("--json", action="store_true")

    rl = sub.add_parser("verify-log", help="Verify a hash-chained receipt log")
    rl.add_argument("path")
    return parser


def _init(directory: str, force: bool) -> int:
    targets = {
        os.path.join(directory, ".cursor", "mcp.json"): json.dumps(CURSOR_MCP, indent=2) + "\n",
        os.path.join(directory, ".mcp.json"): json.dumps(CLAUDE_MCP, indent=2) + "\n",
        os.path.join(directory, ".context-shield.json"): json.dumps(DEFAULT_CONFIG, indent=2) + "\n",
        os.path.join(directory, ".github", "workflows", "context-shield.yml"): _ci_template(),
    }
    written = []
    for path, content in targets.items():
        if os.path.exists(path) and not force:
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        written.append(path)
    print(json.dumps({"written": written, "skipped_existing": [p for p in targets if p not in written]}, indent=2))
    return 0


def _ci_template() -> str:
    here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ci-templates", "context-shield.yml")
    if os.path.isfile(here):
        with open(here, "r", encoding="utf-8") as fh:
            return fh.read()
    return CI_TEMPLATE_FALLBACK


CI_TEMPLATE_FALLBACK = """name: ContextShield Corpus Hygiene Gate

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  context-shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      # Install directly from GitHub. The PyPI package named context-shield is a different project.
      # Planned switch after our PyPI release: pip install context-shield-cli
      - run: pip install "git+https://github.com/jmeitz-claw/context-shield@v1.1.0"
      - name: Scan corpus
        run: |
          context-shield scan . --fail-on high \\
            --out-json context-shield-report.json \\
            --out-md context-shield-comment.md \\
            --out-sarif context-shield.sarif \\
            --write-step-summary
      - if: always() && hashFiles('context-shield.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: context-shield.sarif
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: context-shield-report
          path: |
            context-shield-report.json
            context-shield-comment.md
            context-shield.sarif
"""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    try:
        if args.command == "sanitize":
            cfg = _load_config(args.config)
            opts = SanitizeOptions(
                mode=args.mode or cfg["mode"],
                fail_on=args.fail_on or cfg["fail_on"],
                scrub_pii=bool(args.scrub_pii) or bool(cfg.get("scrub_pii", False)),
                fence=not args.no_fence and bool(cfg.get("fence", True)),
                source=args.source or ("stdin" if args.path == "-" else args.path),
                max_bytes=args.max_bytes if args.max_bytes is not None else cfg.get("max_bytes"),
            )
            text = _read_text(args.path)
            try:
                res = sanitize_text(text, opts)
            except InputTooLargeError as exc:
                _too_large(exc, bool(args.json))
                return 2
            if args.receipt_log:
                try:
                    ReceiptChain(args.receipt_log).append(res["receipt"])
                except ValueError as exc:
                    raise CliError(str(exc)) from exc
            if args.json:
                payload = json.dumps({"sanitized_text": res["sanitized_text"], "fenced_text": res["fenced_text"],
                                      "receipt": res["receipt"]}, indent=2, ensure_ascii=True) + "\n"
            else:
                payload = res["fenced_text"] if res["fenced_text"] is not None else res["sanitized_text"]
                if not payload.endswith("\n"):
                    payload += "\n"
            if args.out:
                _write(args.out, payload)
            else:
                sys.stdout.write(payload)
            if args.receipt_out:
                _write(args.receipt_out, json.dumps(res["receipt"], indent=2, ensure_ascii=True) + "\n")
            return 1 if res["threshold_exceeded"] else 0

        if args.command == "scan":
            cfg = _load_config(args.config)
            fail_on = args.fail_on or cfg["fail_on"]
            report = scan_paths(args.paths, fail_on=fail_on,
                                scrub_pii=bool(args.scrub_pii) or bool(cfg.get("scrub_pii", False)),
                                exts=cfg.get("include_extensions"),
                                max_bytes=args.max_bytes if args.max_bytes is not None else cfg.get("max_bytes"))
            sarif = build_sarif(report)
            problems = validate_sarif(sarif)
            if problems:
                raise CliError("internal SARIF validation failed: %s" % "; ".join(problems))
            md = render_pr_comment(report)
            _write(args.out_json, json.dumps(report, indent=2, ensure_ascii=True) + "\n")
            _write(args.out_md, md)
            _write(args.out_sarif, json.dumps(sarif, indent=2, ensure_ascii=True) + "\n")
            if args.write_step_summary and os.environ.get("GITHUB_STEP_SUMMARY"):
                with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
                    fh.write(md)
            if args.json:
                sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=True) + "\n")
            else:
                sys.stdout.write(md)
            if report["summary"].get("skipped_too_large"):
                sys.stderr.write("context-shield: error: %d input(s) exceeded max_bytes and were not scanned\n" % report["summary"]["skipped_too_large"])
                return 2
            return 1 if report["summary"]["threshold_exceeded"] else 0

        if args.command == "verify-fence":
            text = _read_text(args.path)
            if text.endswith("\n") and not text.endswith("</untrusted_data>\n"):
                pass
            candidate = text[:-1] if text.endswith("\n") and text.rstrip("\n").endswith("</untrusted_data>") else text
            res = verify_fence(candidate, args.nonce)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print("fence %s%s" % ("VALID" if res["valid"] else "INVALID",
                                     "" if res["valid"] else ": " + "; ".join(res["reasons"])))
            return 0 if res["valid"] else 1

        if args.command == "mcp":
            from .mcp_server import run_stdio_server
            return run_stdio_server()

        if args.command == "init":
            if not os.path.isdir(args.directory):
                raise CliError("directory not found: %s" % args.directory)
            return _init(args.directory, args.force)

        if args.command == "demo":
            return demo_main(args.json)

        if args.command == "verify-log":
            if not os.path.isfile(args.path):
                raise CliError("log not found: %s" % args.path)
            ok, info = ReceiptChain.verify(args.path)
            print(json.dumps(dict(info, valid=ok), indent=2))
            return 0 if ok else 1
    except CliError as exc:
        sys.stderr.write("context-shield: error: %s\n" % exc)
        return 2
    except BrokenPipeError:
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
