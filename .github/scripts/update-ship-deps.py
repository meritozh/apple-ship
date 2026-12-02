#!/usr/bin/env python3
"""Check and upgrade GitHub Actions major versions in .github/workflows/reusable-ship.yml."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

TARGET_FILE = Path(".github/workflows/reusable-ship.yml")
USES_RE = re.compile(r"uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@v(\d+)\b")
MAJOR_RE = re.compile(r"^v?(\d+)(?:\.\d+)*$")


def github_get(url: str, token: str | None) -> object | None:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "apple-ship-workflow-updater",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def latest_major_version(repo: str, token: str | None) -> tuple[int, str] | None:
    release = github_get(f"https://api.github.com/repos/{repo}/releases/latest", token)
    if isinstance(release, dict):
        tag = release.get("tag_name")
        if isinstance(tag, str):
            m = MAJOR_RE.match(tag.strip())
            if m:
                return int(m.group(1)), tag.strip()

    tags = github_get(f"https://api.github.com/repos/{repo}/tags?per_page=50", token)
    if isinstance(tags, list):
        best: tuple[int, str] | None = None
        for item in tags:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if not isinstance(name, str):
                continue
            m = MAJOR_RE.match(name.strip())
            if not m:
                continue
            major = int(m.group(1))
            if best is None or major > best[0]:
                best = (major, name.strip())
        return best
    return None


def write_output(key: str, value: str) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as fh:
        if "\n" in value:
            fh.write(f"{key}<<EOF\n{value}\nEOF\n")
        else:
            fh.write(f"{key}={value}\n")


def main() -> int:
    if not TARGET_FILE.is_file():
        print(f"error: {TARGET_FILE} not found", file=sys.stderr)
        return 1

    token = os.environ.get("GITHUB_TOKEN")
    original = TARGET_FILE.read_text(encoding="utf-8")
    updated = original

    found: dict[str, set[int]] = {}
    for repo, major_str in USES_RE.findall(original):
        found.setdefault(repo, set()).add(int(major_str))

    changes: list[str] = []
    for repo in sorted(found):
        latest = latest_major_version(repo, token)
        if latest is None:
            print(f"skip      {repo}: could not determine latest version")
            continue
        latest_major, latest_tag = latest
        for current_major in sorted(found[repo]):
            if latest_major > current_major:
                pattern = re.compile(rf"{re.escape(repo)}@v{current_major}\b")
                updated = pattern.sub(f"{repo}@v{latest_major}", updated)
                line = f"- `{repo}`: `v{current_major}` -> `v{latest_major}` (latest: `{latest_tag}`)"
                changes.append(line)
                print(f"upgrade   {repo}: v{current_major} -> v{latest_major} ({latest_tag})")
            else:
                print(f"ok        {repo}@v{current_major} (latest: {latest_tag})")

    changed = updated != original
    if changed:
        TARGET_FILE.write_text(updated, encoding="utf-8")

    summary = "\n".join(changes)
    write_output("changed", "true" if changed else "false")
    write_output("summary", summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
