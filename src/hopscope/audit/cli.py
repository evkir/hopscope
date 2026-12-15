"""``hopscope audit``: gate recorded A2A delegation traffic in CI.

Exit codes: 0 pass, 1 the gate failed (``--fail-on``, ``--require-complete``), 2 usage,
4 input error (unreadable records or config, or records the adapter could not read; the
outputs are still written so the failure can be inspected).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from hopscope import __version__
from hopscope.audit.adapters import ADAPTERS, AdapterError, get_adapter, load_config
from hopscope.audit.engine import PairingError, audit, check_pair_mode
from hopscope.audit.report import FAIL_ON, failed, format_text, to_dict, to_junit, token_sarif_results
from hopscope.audit.tokens import FORMATS, TokenReader
from hopscope.audit.wire import MAX_FILE_BYTES, WireError, read_records

DEFAULTS: dict[str, Any] = {
    "adapter": "hopscope",
    "pair_by": "auto",
    "fail_on": "HSC004",
    "target": "records",
    "require_complete": False,
}


def add_parser(sub: Any) -> None:
    p = sub.add_parser("audit", help="audit recorded A2A delegation traffic; exit 1 when the gate fails",
                       description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    _arguments(p)


def main(argv: list[str] | None = None) -> int:
    """``hopscope-audit``: the audit alone, for ``uvx --from git+https://github.com/evkir/hopscope hopscope-audit`` and pre-commit."""
    p = argparse.ArgumentParser(prog="hopscope-audit", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"hopscope {__version__}")
    _arguments(p)
    return run(p.parse_args(argv))


def _arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("records", nargs="+", help="recorded JSONL files or directories of *.jsonl")
    p.add_argument("--config", metavar="FILE", help="hopscope.toml: [audit] defaults and [audit.map] for --adapter map")
    p.add_argument("--adapter", choices=ADAPTERS, default=None, help="where authority travels (default hopscope)")
    p.add_argument("--pair-by", default=None,
                   help="correlation key: auto, trace, task, context or meta:<dotted.path> (default auto)")
    p.add_argument("--target", default=None, help="system name used in reports (default records)")
    p.add_argument("--fail-on", choices=FAIL_ON, default=None,
                   help="HSC004: escalation, claim or token (HSC004, HSC006; default); "
                        "HSC005: also tampering and claims beyond their token (HSC005, HSC007); none: report only")
    p.add_argument("--require-complete", action="store_true", default=None,
                   help="fail when an egress record could not be paired with its ingress")
    p.add_argument("--token", choices=("none", *FORMATS), default=None,
                   help="also judge the signed token on each side: aat, dt or hopscope (default none)")
    p.add_argument("--token-keys", metavar="JWKS", default=None,
                   help="Ed25519 trust anchors; with it every aat/dt token must verify")
    p.add_argument("--json", metavar="FILE", help="write hopscope.audit/v1")
    p.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0 (HSC004/HSC005)")
    p.add_argument("--junit", metavar="FILE", help="write JUnit XML")
    p.add_argument("--format", choices=("text", "json"), default="text", help="stdout format")
    p.add_argument("--max-bytes", type=int, default=MAX_FILE_BYTES, help="per-file size cap")
    p.add_argument("-v", "--verbose", action="store_true", help="text: show clean edges too")


def _token_reader(args: argparse.Namespace, cfg: Mapping[str, Any], adapter: Any) -> TokenReader | None:
    base = Path(args.config).parent if args.config else None
    section = cfg.get("audit", {})
    tcfg = section.get("token", {}) if isinstance(section, dict) else {}
    if not isinstance(tcfg, dict):
        raise AdapterError("[audit.token] must be a table")
    return TokenReader.from_config(tcfg, map_labels=getattr(adapter, "labels", None),
                                   fmt=args.token, keys=args.token_keys, base=base)


def _settings(args: argparse.Namespace, cfg: Mapping[str, Any]) -> dict[str, Any]:
    section = cfg.get("audit", {})
    if not isinstance(section, dict):
        raise AdapterError("[audit] must be a table")
    out: dict[str, Any] = {}
    for key, default in DEFAULTS.items():
        cli = getattr(args, key)
        value = cli if cli is not None else section.get(key, default)
        if not isinstance(value, type(default)):
            raise AdapterError(f"[audit] {key} must be a {type(default).__name__}")
        out[key] = value
    if out["adapter"] not in ADAPTERS:
        raise AdapterError(f"[audit] adapter must be one of {', '.join(ADAPTERS)}")
    if out["fail_on"] not in FAIL_ON:
        raise AdapterError(f"[audit] fail_on must be one of {', '.join(FAIL_ON)}")
    check_pair_mode(out["pair_by"])
    return out


def _write(path: str, data: bytes) -> None:
    """Atomic write: a gate never reads a half-written report."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def run(args: argparse.Namespace) -> int:
    from hopscope.report.sarif import edges_to_sarif

    if args.max_bytes < 1:
        print("error: --max-bytes must be >= 1", file=sys.stderr)
        return 2
    try:
        cfg = load_config(Path(args.config)) if args.config else {}
        s = _settings(args, cfg)
        adapter = get_adapter(s["adapter"], cfg)
        tokens = _token_reader(args, cfg, adapter)
        observations = read_records([Path(p) for p in args.records], max_bytes=args.max_bytes)
    except (AdapterError, PairingError, WireError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    result = audit(observations, adapter, pair_by=s["pair_by"], tokens=tokens)
    doc = to_dict(result, version=__version__, adapter=adapter.name, pair_by=s["pair_by"], target=s["target"])
    try:
        if args.json:
            _write(args.json, (json.dumps(doc, indent=2) + "\n").encode())
        if args.sarif:
            sarif = edges_to_sarif(result.edges, version=__version__, target=s["target"])
            sarif["runs"][0]["results"] += token_sarif_results(result, target=s["target"])
            _write(args.sarif, (json.dumps(sarif, indent=2) + "\n").encode())
        if args.junit:
            _write(args.junit, to_junit(result, target=s["target"]))
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    print(json.dumps(doc, indent=2) if args.format == "json" else format_text(doc, verbose=args.verbose))
    if result.errors:
        return 4
    return 1 if failed(result, fail_on=s["fail_on"], require_complete=s["require_complete"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
