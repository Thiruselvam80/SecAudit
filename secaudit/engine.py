"""Read-only collection and comparison. API clients never choose paths."""
import hashlib
import json
import os
import shlex
import stat
from pathlib import Path

LIMIT = 1024 * 1024
DEFAULT_POLICY = {"key_only": True, "inbound_tcp": [22, 443]}


def ssh_policy(text, key_only):
    """Conservative checks of explicit directives, including conditional blocks."""
    alerts = set()
    for line in text.splitlines():
        try:
            args = shlex.split(line.replace("=", " ", 1), comments=True)
        except ValueError:
            alerts.add("Check malformed SSH quoting.")
            continue
        if not args:
            continue
        name, value = args[0].lower(), " ".join(args[1:]).lower()
        if name == "permitrootlogin" and value != "no":
            alerts.add("Set PermitRootLogin to no after verifying administrator access.")
        if key_only and name == "passwordauthentication" and value != "no":
            alerts.add("Verify key access before setting PasswordAuthentication to no.")
        if name == "protocol" and value != "2":
            alerts.add("Remove legacy SSH protocol settings and review server support.")
    return sorted(alerts)


def policy_checks(path, data, policy):
    name = path.name.lower()
    if name not in {"sshd_config", "firewall.json"}:
        return []
    if len(data) > LIMIT:
        return ["Policy input exceeds 1 MiB. Split it for review."]
    try:
        text = data.decode("utf-8-sig")
        if name == "sshd_config":
            return ssh_policy(text, policy["key_only"])
        rules = json.loads(text)["inbound"]
        if not isinstance(rules, list):
            raise ValueError
        for rule in rules:
            if (not isinstance(rule, dict) or set(rule) != {"protocol", "port"}
                    or rule["protocol"] != "tcp" or type(rule["port"]) is not int
                    or rule["port"] not in policy["inbound_tcp"]):
                return ["Restrict inbound rules to the approved TCP ports."]
    except (KeyError, TypeError, ValueError, RecursionError):
        return ["Check configuration encoding or syntax before approval."]
    return []


def safe_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise OSError("Link or reparse point excluded")
    return info


def identity(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode


def fingerprint(path, policy, before):
    if not stat.S_ISREG(before.st_mode):
        raise OSError("Expected regular file")
    h, data = hashlib.sha256(), bytearray()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_NONBLOCK", 0)), "rb") as stream:
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise OSError("File replaced")
        while chunk := stream.read(65536):
            h.update(chunk)
            if len(data) <= LIMIT and path.name.lower() in ("sshd_config", "firewall.json"):
                data.extend(chunk)
        if (identity(os.fstat(stream.fileno())) != identity(before)
                or identity(safe_stat(path)) != identity(before)):
            raise OSError("File changed while reading")
    meta = {"sha256": h.hexdigest(), "size": before.st_size,
            "mtime_ns": before.st_mtime_ns, "mode": oct(stat.S_IMODE(before.st_mode))}
    alerts = policy_checks(path, data, policy)
    if os.name == "posix":
        meta.update(uid=before.st_uid, gid=before.st_gid)
        if before.st_mode & stat.S_IWOTH:
            alerts.append("Remove world write access after checking the file owner.")
    return meta, alerts


def collect(roots, policy):
    files, errors, alerts = {}, {}, {}

    def visit(path):
        key = path.as_posix()
        try:
            before = safe_stat(path)
            if stat.S_ISDIR(before.st_mode):
                children = sorted(path.iterdir())
                for child in children:
                    visit(child)
                if identity(safe_stat(path)) != identity(before):
                    errors[key] = "Directory changed during collection. Retry the scan."
            else:
                meta, issues = fingerprint(path, policy, before)
                files[key] = meta
                if issues:
                    alerts[key] = issues
        except FileNotFoundError:
            errors[key] = "Missing"
        except OSError:
            errors[key] = "Cannot read safely. Check permissions, links or concurrent changes."

    for root in roots:
        try:
            for parent in reversed(root.parents):
                safe_stat(parent)
        except FileNotFoundError:
            errors[root.as_posix()] = "Missing"
        except OSError:
            errors[root.as_posix()] = "Check parent directory access or links."
        else:
            visit(root)
    return files, errors, alerts


def compare(expected, current, errors, alerts):
    rows = []
    def record(path, kind, severity, advice):
        rows.append(dict(path=path, kind=kind, severity=severity, recommendation=advice,
                         expected_hash=expected.get(path, {}).get("sha256"),
                         current_hash=current.get(path, {}).get("sha256")))

    for path, error in errors.items():
        if error != "Missing" or path not in expected:
            record(path, "Unavailable", "High", error if error != "Missing" else "Check the configured root.")
    for path in sorted(expected.keys() | current.keys()):
        old, new = expected.get(path), current.get(path)
        if not new:
            if any(str(Path(path)).startswith(str(Path(root)) + os.sep) or path == root
                   for root, msg in errors.items() if msg != "Missing"):
                continue
            record(path, "Deleted", "High", "Verify removal or restore the approved file.")
        elif not old:
            record(path, "Added", "Medium", "Verify the new file and its owner.")
        else:
            if old["sha256"] != new["sha256"]:
                record(path, "Modified", "High", "Compare with the approved copy and review the change.")
            if any(old.get(k) != new.get(k) for k in ("mode", "uid", "gid")):
                record(path, "Permissions", "High", "Review access rights and ownership.")
        for issue in alerts.get(path, []):
            record(path, "Policy", "High", issue)
    return rows
