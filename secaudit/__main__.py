"""SecAudit command line and loopback web server."""
import argparse
import json
import os
import secrets
import sqlite3
import sys
import threading
import webbrowser
from pathlib import Path

from .store import BASE, Audit, AuditError


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command", nargs="?", choices=["serve", "preview", "approve", "scan", "report"], default="serve")
    cli.add_argument("--config", type=Path, help="JSON settings. Omit to use the isolated demo.")
    cli.add_argument("--state", type=Path, default=BASE / ".state", help="Directory for private data")
    cli.add_argument("--digest", help="Exact preview digest to approve")
    cli.add_argument("--id", type=int, help="Scan ID for report")
    cli.add_argument("--port", type=int, default=8765)
    cli.add_argument("--open", action="store_true", help="Open the dashboard in your browser")
    opts = cli.parse_args()
    audit = Audit(opts.state / ("local" if opts.config else "demo"), opts.config)
    if opts.command == "serve":
        import uvicorn
        from .api import create_app
        token = os.getenv("SECAUDIT_TOKEN") or secrets.token_urlsafe(32)
        if len(token) < 32 or not token.isascii() or not all(ch.isalnum() or ch in "-_" for ch in token):
            raise AuditError("Use a random token of at least 32 URL-safe characters.")
        url = f"http://127.0.0.1:{opts.port}/"
        in_container = os.getenv("SECAUDIT_CONTAINER") == "1"
        if in_container and not os.getenv("SECAUDIT_TOKEN"):
            raise AuditError("Set SECAUDIT_TOKEN for the container.")
        print(f"SecAudit · {url}", flush=True)
        if not os.getenv("SECAUDIT_TOKEN"):
            print(f"Private access token: {token}", flush=True)
        if opts.open and not in_container:
            # Wait for our own server to start before passing the token in a URL fragment.
            server = uvicorn.Server(uvicorn.Config(create_app(audit, token), host="127.0.0.1", port=opts.port))
            def launch():
                import time
                for _ in range(100):
                    if server.started:
                        webbrowser.open(url + "#" + token)
                        return
                    time.sleep(0.1)
            threading.Thread(target=launch, daemon=True).start()
            server.run()
        else:
            uvicorn.run(create_app(audit, token), host="0.0.0.0" if in_container else "127.0.0.1", port=opts.port)
        return 0
    if opts.command == "preview":
        result = audit.preview()
    elif opts.command == "approve":
        if not opts.digest or audit.demo:
            cli.error("approve needs --config and --digest from preview")
        result = {"version": audit.approve(opts.digest, "CLI")}
    elif opts.command == "scan":
        result = audit.scan("CLI")
    else:
        result = audit.report(opts.id) if opts.id else audit.summary()["latest"]
        if not result:
            raise AuditError("No scans yet.")
    print(json.dumps(result, indent=2))
    return int(opts.command == "scan" and bool(result["findings"]))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AuditError, OSError, ValueError, sqlite3.Error) as exc:
        print(f"SecAudit: {exc}", file=sys.stderr)
        sys.exit(2)
