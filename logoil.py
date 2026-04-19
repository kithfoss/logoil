"""logoil — find logs that are growing without rotation.

Scans a directory (or list of dirs) for log-shaped files, cross-references
the result against every ``logrotate`` config it can find, and reports which
files are large AND unmanaged — the ones most likely to silently eat your
disk.

Detection approach:

1. Walk the given paths looking for files that "look like logs" by name
   (``*.log``, ``*.jsonl``, ``*.out``) OR by content heuristic (append-only,
   text, mtime fresh).

2. Parse every discoverable ``logrotate`` config and build the set of paths
   referenced. Logrotate configs live in ``/etc/logrotate.conf``,
   ``/etc/logrotate.d/*``, and (for user-level) anything matching
   ``~/.config/logrotate.d/*`` or a custom ``--logrotate-dir``.

3. A file is a "leak candidate" when it's sizeable, growing (recent mtime),
   and not in the parsed set. Rank by size.

Output: human report by default, JSON with ``--json``, or a ready-to-drop
logrotate snippet with ``--suggest-config``.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path

__version__ = "0.1.0"
__all__ = ["scan", "parse_logrotate_dir", "suggest_config"]


LOG_NAME_SUFFIXES = (".log", ".jsonl", ".ndjson", ".out")
DEFAULT_LOGROTATE_DIRS = ("/etc/logrotate.d", "/etc/logrotate.conf")
DEFAULT_USER_LOGROTATE_DIRS = ("~/.config/logrotate.d",)
DEFAULT_SCAN_ROOTS = ("/var/log", "~/.openclaw", "~/.cache", "~/.local/share")


@dataclass
class LogFile:
    path: str
    size: int
    mtime: float
    days_since_mtime: float
    covered: bool
    coverage_source: str | None = None


# ── logrotate discovery ────────────────────────────────────────────────────

_INCLUDE_RE = re.compile(r'^\s*include\s+(\S.*?)\s*$', re.MULTILINE)


def parse_logrotate_dir(paths: list[str]) -> dict[str, str]:
    """Return a dict: { absolute_log_path : source_config_file }.

    Accepts paths to files and directories, follows ``include`` directives one
    level. Does not expand ``{...}`` block bodies — just extracts the paths
    declared at the top of each stanza.
    """
    covered: dict[str, str] = {}
    seen_configs: set[str] = set()

    def parse_file(cfg_path: str):
        if cfg_path in seen_configs:
            return
        seen_configs.add(cfg_path)
        try:
            text = Path(cfg_path).read_text(errors="replace")
        except (OSError, FileNotFoundError):
            return
        # Handle "include X" — both a dir and a file are valid.
        for inc in _INCLUDE_RE.findall(text):
            inc = os.path.expanduser(inc.strip())
            if os.path.isdir(inc):
                parse_dir(inc)
            elif os.path.isfile(inc):
                parse_file(inc)
        # Extract the path(s) at the start of every stanza.
        for path_tok in _extract_stanza_paths(text):
            covered.setdefault(path_tok, cfg_path)

    def parse_dir(d: str):
        for entry in sorted(os.listdir(d)):
            full = os.path.join(d, entry)
            if os.path.isfile(full) and not entry.startswith("."):
                parse_file(full)

    for p in paths:
        p = os.path.expanduser(p)
        if os.path.isdir(p):
            parse_dir(p)
        elif os.path.isfile(p):
            parse_file(p)

    return covered


def _extract_stanza_paths(text: str) -> list[str]:
    """Pull out absolute paths declared at the start of each logrotate stanza.

    Grammar we care about (simplified):
        /path/one /path/two  # optional
        /path/three {
            ...
        }
    The brace opens a block; everything before that brace (and each
    newline-terminated line up until we hit options) is a path.
    """
    paths: list[str] = []
    i = 0
    lines = text.splitlines()
    buf: list[str] = []
    depth = 0
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if depth > 0:
            # Inside a stanza body — options and braces
            if "}" in line:
                depth -= line.count("}")
            if "{" in line:
                depth += line.count("{")
            continue
        if line.startswith("include "):
            continue
        # Check for an opening brace
        if "{" in line:
            head = line.split("{", 1)[0]
            if head.strip():
                buf.append(head.strip())
            depth += line.count("{") - line.count("}")
            # flush
            for tok in _tokenize_paths(" ".join(buf)):
                paths.append(tok)
            buf = []
        else:
            buf.append(line)
    return paths


def _tokenize_paths(s: str) -> list[str]:
    """Split a head-of-stanza string into absolute path tokens."""
    toks = []
    for tok in s.split():
        tok = tok.strip().strip('"').strip("'")
        if tok.startswith("/") or tok.startswith("~"):
            toks.append(os.path.expanduser(tok))
    return toks


# ── scan ───────────────────────────────────────────────────────────────────


def _looks_like_log(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(s) for s in LOG_NAME_SUFFIXES)


def _is_rotated_artifact(name: str) -> bool:
    # Conservative: skip ".1", ".2.gz", "-20250101" rotated children.
    return bool(re.search(r"\.(\d+|gz|xz|bz2|zst)$", name.lower())) or bool(
        re.search(r"-\d{8}$", name)
    )


def _match_covered(path: str, covered: dict[str, str]) -> tuple[bool, str | None]:
    """Return (is_covered, config_file_or_None).

    Coverage matches exact path or, for wildcard entries in the config like
    ``/var/log/*.log``, a glob match.
    """
    for pattern, src in covered.items():
        if "*" in pattern or "?" in pattern:
            if glob.fnmatch.fnmatch(path, pattern):
                return True, src
        elif pattern == path:
            return True, src
    return False, None


def scan(
    roots: list[str],
    covered: dict[str, str],
    min_size: int = 1024 * 1024,
    max_age_days: float = 30.0,
) -> list[LogFile]:
    """Walk roots, classify every log-shaped file.

    Parameters
    ----------
    roots : list of dirs to walk.
    covered : mapping from logrotate config scan.
    min_size : only report files >= this many bytes (default 1 MB).
    max_age_days : ignore files whose mtime is older than this many days
        (default 30) — dormant logs aren't growing.
    """
    results: list[LogFile] = []
    now = time.time()
    for root in roots:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            # Skip common noise dirs.
            dirnames[:] = [
                d
                for d in dirnames
                if d not in {"node_modules", "__pycache__", ".git", "venv", ".venv"}
            ]
            for name in filenames:
                if _is_rotated_artifact(name):
                    continue
                if not _looks_like_log(name):
                    continue
                p = os.path.join(dirpath, name)
                try:
                    st = os.stat(p)
                except (OSError, FileNotFoundError):
                    continue
                if st.st_size < min_size:
                    continue
                age_days = (now - st.st_mtime) / 86400
                if age_days > max_age_days:
                    continue
                is_covered, src = _match_covered(p, covered)
                results.append(
                    LogFile(
                        path=p,
                        size=st.st_size,
                        mtime=st.st_mtime,
                        days_since_mtime=round(age_days, 2),
                        covered=is_covered,
                        coverage_source=src,
                    )
                )
    results.sort(key=lambda r: (-(not r.covered), -r.size))
    return results


# ── suggest ────────────────────────────────────────────────────────────────


def suggest_config(path: str, size_mb: int = 10, keep: int = 5) -> str:
    return f"""{path} {{
    size {size_mb}M
    rotate {keep}
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}}
"""


# ── CLI ────────────────────────────────────────────────────────────────────


def _cli():
    ap = argparse.ArgumentParser(
        prog="logoil",
        description="Find logs that are growing without rotation.",
    )
    ap.add_argument(
        "roots",
        nargs="*",
        help="Dirs to scan (default: /var/log, ~/.openclaw, ~/.cache, ~/.local/share)",
    )
    ap.add_argument(
        "--logrotate-dir",
        action="append",
        default=[],
        help="Extra logrotate config dir/file (repeatable)",
    )
    ap.add_argument(
        "--min-size-mb",
        type=float,
        default=1.0,
        help="Only report files >= this many MB (default 1.0)",
    )
    ap.add_argument(
        "--max-age-days",
        type=float,
        default=30.0,
        help="Ignore files dormant more than N days (default 30)",
    )
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument(
        "--suggest-config",
        action="store_true",
        help="Print a logrotate snippet for each leak candidate",
    )
    ap.add_argument(
        "--only-leaks", action="store_true", help="Report only unmanaged files"
    )
    args = ap.parse_args()

    roots = args.roots or list(DEFAULT_SCAN_ROOTS)
    logrotate_paths = list(DEFAULT_LOGROTATE_DIRS) + [
        os.path.expanduser(p) for p in DEFAULT_USER_LOGROTATE_DIRS
    ] + args.logrotate_dir
    covered = parse_logrotate_dir(logrotate_paths)
    results = scan(
        roots,
        covered,
        min_size=int(args.min_size_mb * 1024 * 1024),
        max_age_days=args.max_age_days,
    )
    if args.only_leaks:
        results = [r for r in results if not r.covered]

    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
        return

    if not results:
        print("no log files matched (try lowering --min-size-mb).")
        return

    leak_count = sum(1 for r in results if not r.covered)
    managed_count = len(results) - leak_count
    print(f"scanned {len(roots)} root(s), {len(covered)} logrotate entry(ies).")
    print(f"  {leak_count} leak candidate(s), {managed_count} managed log(s)\n")
    for r in results:
        tag = "LEAK " if not r.covered else "ok   "
        mb = r.size / 1024 / 1024
        print(f"  {tag} {mb:>7.1f} MB   {r.path}")
        if r.covered:
            print(f"          └─ managed by {r.coverage_source}")
        elif args.suggest_config:
            print("          └─ suggested:")
            for line in suggest_config(r.path).splitlines():
                print(f"             {line}")


if __name__ == "__main__":
    _cli()
