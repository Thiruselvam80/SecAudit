# Verification guide

## Deployment verification

On 28 December 2026, the project owner confirmed that SecAudit ran on Windows with Docker Desktop and that the dashboard opened. The offline image checksum matched the image exported by [GitHub Actions run 4](https://github.com/Thiruselvam80/SecAudit/actions/runs/52273546755). The Windows browser check was manual.

| Environment | Verified behavior |
| --- | --- |
| Windows and Ubuntu runners | All 17 Python tests passed on each platform. The JavaScript syntax check passed. |
| Integrity gate | All eight approved sample files passed. A changed SSH fixture triggered a failing exit code in the test suite. |
| Docker Compose on Linux | The API rejected anonymous requests. The demo detected the modified SSH file and policy violation, then reported a clean scan after restoration. Scan history survived container recreation. |
| Offline deployment | The launcher verified the archive, loaded the Linux AMD64 image and reached the authenticated API with builds and registry pulls disabled. |
| Image publication | The workflow published the tested image to GitHub Container Registry and verified the commit tag's digest. |

The hosted Docker checks use an isolated demo volume. Browser interactions such as filtering findings and downloading reports are covered by the manual checklist below.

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
