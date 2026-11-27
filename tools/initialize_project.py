"""Project layout and environment inspection."""
import os
import platform
import shutil
import subprocess
import sys

from tools.common import dump, now, write

EMPTY_DIRS = ("data/attack", "data/cache", "detection/sigma", "detection/yara")
DIRECTORIES = ("config", "sources/metadata", "sources/excerpts", "data/processed", "intelligence",
               "mitre", "evidence", "analysis/public_reports", "analysis/behavioral_evidence",
               "tools", "tests", "reports", "submission", "state", "scripts", *EMPTY_DIRS)


def initialize(root):
    for directory in DIRECTORIES:
        (root / directory).mkdir(parents=True, exist_ok=True)
    for directory in EMPTY_DIRS:
        marker = root / directory / ".gitkeep"
        if not marker.exists():
            write(marker, "")


def command(*args, root):
    return subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=30, check=False)


def version(executable, *args, root):
    if not shutil.which(executable):
        return None
    process = command(executable, *args, root=root)
    return process.stdout.strip().splitlines()[0] if process.returncode == 0 and process.stdout.strip() else None


def environment(root):
    probe = root / "reports/.permission-check.tmp"
    write(probe, "ok")
    writable = probe.read_text(encoding="utf-8") == "ok"
    probe.unlink()
    result = {
        "checked_at": now(), "platform": platform.platform(),
        "python": platform.python_version(), "python_supported": sys.version_info >= (3, 11),
        "git": version("git", "--version", root=root),
        "github_cli": version("gh", "--version", root=root),
        "powershell": version("powershell", "-NoProfile", "-Command",
                              "$PSVersionTable.PSVersion.ToString()", root=root),
        "disk_free_bytes": shutil.disk_usage(root).free,
        "workspace_name": root.name, "workspace_writable": writable,
        "git_repository": (root / ".git").exists(),
        "virtual_environment_active": sys.prefix != sys.base_prefix,
        "virtual_environments": sorted(p.name for p in root.iterdir() if (p / "pyvenv.cfg").is_file()),
        "dependencies": [],
    }
    dump(root / "reports/environment_audit.json", result)
    return result
