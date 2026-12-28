"""Portable CI check. Run with the trusted checkout as the working directory."""
import argparse
import json
import sys
from pathlib import Path

from .engine import DEFAULT_POLICY, collect, compare


def check(root, manifest):
    root = root.absolute()
    files, errors, alerts = collect([root], DEFAULT_POLICY)
    approved = json.loads(manifest.read_text(encoding="utf-8"))
    if not approved or not files:
        return [{"kind": "Unavailable", "path": str(root), "recommendation": "Check empty configuration."}]
    expected = {(root / path).as_posix(): {"sha256": value} for path, value in approved.items()}
    hashes = {k: {"sha256": v["sha256"]} for k, v in files.items()}
    return compare(expected, hashes, errors, alerts)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("directory", type=Path, nargs="?", default=Path("examples/config"))
    cli.add_argument("--manifest", type=Path, default=Path("approved.json"))
    options = cli.parse_args()
    findings = check(options.directory, options.manifest)
    print(json.dumps({"findings": findings, "result": "block" if findings else "pass"}, indent=2))
    sys.exit(int(bool(findings)))
