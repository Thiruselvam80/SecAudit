"""Launch the local demo on Docker Desktop without requiring registry credentials."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.error
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
URL = "http://127.0.0.1:8765/"


def offline_image():
    for folder in (ROOT / ".state", ROOT):
        image = folder / "secaudit-linux-amd64.tar.gz"
        if image.is_file():
            expected = image.with_suffix(".gz.sha256").read_text(encoding="ascii").split()[0]
            with image.open("rb") as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if not hmac.compare_digest(actual, expected):
                raise ValueError("Offline image checksum mismatch. Download a fresh copy.")
            print("Verified offline image", actual, flush=True)
            return image
    return None


def deploy():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Validate Compose without deploying")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    os.chdir(ROOT)
    docker = ["docker"]
    if os.name == "nt":
        docker += ["--context", "desktop-linux"]
    env = os.environ.copy()
    env["SECAUDIT_TOKEN"] = secrets.token_urlsafe(32)
    compose = docker + ["compose", "-p", "secaudit"]
    subprocess.run([*compose, "config", "--quiet"], env=env, check=True)
    image = offline_image()
    if args.check:
        print("Compose configuration validated.")
        return
    subprocess.run([*docker, "info", "--format", "{{.ServerVersion}}"], check=True)
    directory = ROOT / ".state"
    directory.mkdir(mode=0o700, exist_ok=True)
    key = directory / "docker-token"
    if not key.exists():
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            stream.write(env["SECAUDIT_TOKEN"])
    token = key.read_text(encoding="ascii").strip()
    if len(token) < 32 or not all(c.isalnum() or c in "-_" for c in token):
        raise ValueError("The existing Docker token is invalid.")
    env["SECAUDIT_TOKEN"] = token
    if image:
        print("Loading the tested image without Docker Hub...", flush=True)
        subprocess.run([*docker, "image", "load", "--input", str(image)], check=True)
        options = ["--no-build", "--pull", "never"]
    else:
        options = ["--build"]
    subprocess.run([*compose, "up", *options, "-d", "--wait", "--wait-timeout", "120"],
                   env=env, check=True)
    req = urllib.request.Request(URL + "api/overview", headers={"Authorization": "Bearer " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=10) as response:
        data = json.load(response)
    if not data["demo"] or not data["latest"]:
        raise RuntimeError("Unexpected dashboard. Check port 8765.")
    print("SecAudit is healthy at", URL)
    print("Latest scan:", data["latest"]["total"], "files,", data["latest"]["count"], "findings")
    if not args.no_browser:
        webbrowser.open(URL + "#" + token)
    print("For manual sign-in, the private token is in", key)


if __name__ == "__main__":
    try:
        deploy()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print("Could not deploy SecAudit.", exc, file=sys.stderr)
        print("If the build cannot reach Docker Hub, use the offline bundle described in README.md.", file=sys.stderr)
        sys.exit(1)
