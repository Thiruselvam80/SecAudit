"""CI smoke check for an isolated SecAudit demo deployment."""
import json
import os
import subprocess
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8765/api/"


def request(route, method="GET", auth=True):
    headers = {"Authorization": "Bearer " + os.environ["SECAUDIT_TOKEN"]} if auth else {}
    req = urllib.request.Request(BASE + route, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.load(response)


def verify():
    try:
        request("overview", auth=False)
    except urllib.error.HTTPError as exc:
        assert exc.code == 401
    else:
        raise RuntimeError("Anonymous access should be denied")
    assert request("overview")["demo"]
    restored = request("demo/restore", "POST")
    assert restored["count"] == 0 and restored["total"] == 8
    changed = request("demo/change", "POST")
    assert {f["kind"] for f in changed["findings"]} == {"Policy", "Modified"}
    assert request("demo/restore", "POST")["status"] == "Clean"
    subprocess.run(["docker", "compose", "up", "-d", "--force-recreate",
                    "--wait", "--wait-timeout", "120"], check=True)
    assert request("overview")["latest"]["status"] == "Clean"
    assert request("scans/" + str(changed["id"])) == changed
    print("Authenticated API, sample policy, recovery and volume persistence passed.")


if __name__ == "__main__":
    verify()
