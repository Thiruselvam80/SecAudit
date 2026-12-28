# Verification guide

## Local results

Tested with Windows, Python 3.11.15 and the project virtual environment. All 17 unittest cases passed. The eight-file integrity gate passed. A separate changed fixture produced a nonzero exit code. The live Uvicorn process answered an authenticated loopback overview request with HTTP 200. The API tests checked all static assets, blocked requests without credentials and exercised scan, report, review, approval and demo endpoints.

Node syntax checking passed. A JavaScript smoke test rendered the five sections and a finding detail using actual scan data with a simulated document. The embedded browser timed out reaching the local server, so visual layout, browser sign-in and browser downloads remain unverified. Docker Compose configuration validated on Windows. The local Windows Docker engine was inaccessible to the test session. [GitHub Actions run 2](https://github.com/Thiruselvam80/SecAudit/actions/runs/52272240317) passed the integrity gate, both operating system test jobs and the Compose deployment checks. The workflow published the tested Linux AMD64 image to GHCR and verified the registry digest. This hosted run used a temporary volume and does not establish that a container is running on the Windows desktop.

## Repeat automated checks

Run in the repository root with the virtual environment active.

```sh
python -m pip check
python -m unittest discover -s tests -v
python -m secaudit.gate
node --check secaudit/web/app.js
```

Node is only required for the optional JavaScript syntax check. The tests use temporary directories, never modify the Windows hosts file and do not require privileged access. If Windows denies symbolic-link creation, the reparse-point test uses simulated file attributes.

| Check | Expected result |
| --- | --- |
| Unchanged approved set | Eight files, clean result |
| One addition, deletion and changed SSH file | Three affected paths and four findings |
| Failed reads | Incomplete scan, no false deletion of unreadable files |
| Altered baseline document | Verification rejects the baseline |
| Different snapshot after preview | Approval fails until the updated preview is reviewed |
| Wrong host header or missing bearer token | HTTP 400 or 401 |
| Scheduled scan | New scan with Scheduled as its source |
| Demo change and restore | Two findings followed by zero, historical report still available |

## Manual desktop check

Start the launcher. Confirm the displayed host matches your computer, the workspace says Demo and the latest scan has two findings on first use. Open Details, review one finding and verify the audit log entry. Restore the sample, download a clean report and check that its findings array is empty. Compare the earlier report in History. Search Files for sshd_config, inspect its metadata and compare the hash to Baseline. Wait five minutes with the server open and confirm a Scheduled row appears. Lock the dashboard and sign in again with the terminal token.
