# SecAudit

[![SecAudit CI](https://github.com/Thiruselvam80/SecAudit/actions/workflows/audit.yml/badge.svg?branch=main)](https://github.com/Thiruselvam80/SecAudit/actions/workflows/audit.yml)

A single-host configuration integrity monitor built with Python 3.11, SQLite, FastAPI and browser JavaScript. The default profile is an isolated demo. No administrator access is needed.

## Start on Windows

Double-click **Start-SecAudit.cmd** in this folder. Keep the terminal open while using the dashboard. On a fresh copy, the launcher uses Python and pip to set up a virtual environment. Stop with Ctrl+C.

If the browser does not open, visit http://127.0.0.1:8765/ and paste the session token printed in the terminal. Keep it private. The launcher requests automatic sign-in in your default browser. Run without `--open` to avoid passing the token to a browser process.

### Try a two-minute audit

1. On first launch, SecAudit checks the bundled fixtures against `approved.json`, copies them into `.state/demo/samples`, approves v1 and records a clean scan. It changes one line in the SSH copy and scans again.
2. Open **Details** for the two findings. **Modified** compares the SHA-256 values. **Policy** identifies the explicit root-login directive. Both refer to the same sample file.
3. Choose **Mark reviewed**. The review is recorded for this finding. The underlying file remains unchanged.
4. Choose **Restore sample**. Expect 8 scanned, 8 passed and 0 findings. Open **History** to compare both reports or **Export JSON** to save one.
5. Choose **Simulate change** to repeat. While the server runs it scans every 300 seconds. The demo persists across restarts. Only the demo can write to its own SSH copy.

## Set up from source

Use Python 3.11 with pip. Run these commands in the folder containing this README.

Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m secaudit serve --open
```

Linux

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m secaudit serve
```

The command examples below use `python` from this environment. In PowerShell, use `.\.venv\Scripts\python.exe` directly. No activation or execution-policy change is required.

## Monitor your own files

For a practice approval, start `Start-SecAudit.cmd --config config.example.json` from a terminal. For Windows hosts-file monitoring, run `.\Start-SecAudit.cmd --config windows.example.json` in PowerShell. On Linux, inspect the paths in `linux.example.json` first. To customize, copy the closest example to `local.json` and edit the paths. Use forward slashes in JSON. Relative paths start at the configuration file's directory.

- Choose specific readable files or small directories. Directory scans are recursive. Keep state outside the selected tree. Run with minimum privileges.
- Set `interval_seconds` to 0 to disable scheduled scans or at least 10 to enable them. The timer waits after each scan. Changing configuration requires a restart.
- Check **Baseline → Review new version**. Compare paths, contents and hashes against an independent trusted copy before approving. Empty snapshots, read errors and enabled policy violations block approval.
- Approval records a version and scans the files. A new version changes the reference for later scans. Investigate findings before approving any changed state.
- The demo and configured monitor have separate data. Each configured profile shares `.state/local` unless you pass its own `--state` directory. Run one process per state directory. Use different ports for concurrent profiles.

### Command line

```sh
python -m secaudit preview --config local.json
python -m secaudit approve --config local.json --digest DIGEST_FROM_REVIEWED_PREVIEW
python -m secaudit scan --config local.json
python -m secaudit report --config local.json --id 1
python -m secaudit serve --config local.json --port 8766
```

The scan command exits with 0 for clean, 1 for findings and 2 for setup or operational errors. Reports include absolute paths, host, timestamps, metadata, findings and recommendations. Keep them private. Only file fingerprints and metadata are stored. The separate demo fixture directory contains working copies.

## How it fits together

| File | Responsibility |
| --- | --- |
| `secaudit/engine.py` | Walk configured roots, stream SHA-256, check metadata and explicit policy rules, classify differences |
| `secaudit/store.py` | Verify HMAC-protected snapshots, manage SQLite versions, scans, reviews and events |
| `secaudit/api.py` | Validate bearer tokens, serve static files, expose audit operations and start the scheduler |
| `secaudit/web/` | Read scan data, filter findings, show details and export JSON |
| `secaudit/__main__.py` | Parse CLI arguments, start the local server and create session tokens |
| `secaudit/gate.py` | Compare portable content fingerprints against an independently supplied manifest |

SQLite keeps versions in `baselines`, snapshot data in `scans`, individual findings in `findings` and operator events in `events`. Findings belong to one scan. The dashboard lists the latest 100 scans and events. Older scan IDs remain available through the report API.

### Local REST API

Send `Authorization: Bearer YOUR_TOKEN` with every API request. All endpoints are under `/api`.

| Method and path | Action |
| --- | --- |
| GET /overview | Read latest scan, scope, authenticated baseline, history and events |
| POST /scans | Run a manual audit |
| GET /scans/{id} | Download the selected JSON report |
| POST /findings/{id}/review | Acknowledge a finding in that scan |
| GET /baselines/preview | Inspect a candidate version and its digest |
| POST /baselines | Submit a JSON object with the reviewed `digest` field |
| POST /demo/change or /demo/restore | Change or restore the isolated SSH fixture and scan |

## Docker

On Windows, start Docker Desktop with Linux containers and double-click **Deploy-Docker.cmd**. The launcher builds the local source, checks the authenticated API and opens the dashboard. It keeps its private access token in `.state/docker-token`. Keep this directory private. Stop the container with Docker Desktop or use `docker compose -p secaudit stop` after setting the token as shown below. For this launcher, reuse the existing token with `$env:SECAUDIT_TOKEN = Get-Content .state/docker-token`.

### Offline installation for Docker Hub DNS failures

Open [SecAudit Actions](https://github.com/Thiruselvam80/SecAudit/actions/workflows/audit.yml), choose a successful run on `main` and download **SecAudit-offline** under **Artifacts**. Sign in to GitHub if prompted. Extract it into a fresh folder and double-click **Deploy-Docker.cmd** with Docker Desktop running. The included Python 3.11 launcher needs no pip packages. It verifies the archive, loads the Linux AMD64 image, and starts Compose with builds and registry pulls disabled. The checksum checks for transfer damage. Use a trusted run from this repository. Bundles expire after 14 days.

For an existing checkout, place the archive and its .sha256 file in the .state directory. Those files take precedence over a source build. Move both out when you want to build local changes. This solution leaves your host DNS and proxy settings unchanged.

The Docker deployment and dashboard were confirmed working on Windows with Docker Desktop. See the [verification guide](TESTING.md) for automated checks and the manual demo walkthrough.

### Manual Compose setup

The included Compose profile runs the demo as a non-root user with a dedicated volume and a loopback port. Run with Docker Desktop in Linux container mode or a Linux Docker engine. Stop the native app first if it uses the same port.

```powershell
$env:SECAUDIT_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
docker compose up --build -d
$env:SECAUDIT_TOKEN
```

Use the displayed token locally. In a POSIX shell, use `export SECAUDIT_TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")`. Stop with `docker compose down`. The volume persists. Do not expose the container network to untrusted clients. To monitor host files in a container, mount only the intended paths and a matching configuration read-only, then add `--config /path/to/config.json` as command arguments.

## Integrity gate and GitHub Actions

Run `python -m secaudit.gate`. This checks the eight sample files and explicit policy rules against `approved.json`. It exits nonzero for drift. The portable gate ignores ownership and mode differences between platforms except for the POSIX world-write policy.

For pull requests, the workflow runs the base revision's checker and manifest against the candidate files. It rejects manifest edits in the same comparison. The push check is a consistency test within a single revision. Protect the base branch, workflow and manifest independently. Require the integrity job and an authorized baseline release process for intentional changes. Avoid automatically generating a new manifest from a candidate. The included workflow runs tests on Windows and Ubuntu. On pushes to main, the pipeline deploys the demo on an isolated runner and tests authentication, simulated drift, recovery and history persistence across container recreation. It publishes the tested Linux AMD64 image to `ghcr.io/thiruselvam80/secaudit` with both the commit ID and `latest` as tags. The workflow checks the remote image and removes the temporary deployment. The persistent local Windows deployment is managed separately. [View workflow runs](https://github.com/Thiruselvam80/SecAudit/actions/workflows/audit.yml).

## Troubleshooting

- For a port conflict, run `.\Start-SecAudit.cmd --port 8766` and open the address printed in the terminal.
- For a stale sign-in, use the new token after restarting. Keep the terminal open. Run the launcher from the local Windows folder if a remote preview cannot reach loopback.
- If the interpreter was moved, recreate the virtual environment from the commands above. Keep the original private state intact.
- For baseline authentication errors, preserve the database and key, investigate the change and recover a verified backup. To practice on new data use a fresh `--state` path.
- See [Testing](TESTING.md) and [Security assessment](SECURITY.md) for coverage and limitations.
