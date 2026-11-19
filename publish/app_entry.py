"""Adds a release to an app's entry in apps.yaml (the publish workflow's common step).

    python publish/app_entry.py --apps apps.yaml --app desktop --entry WORK/entry.json

The entry is the release as the app's step laid it out (version, channel, date, severity, summary, notes_url, files).
It goes first among the app's releases. A version the app has already is refused, in any spelling core's builder
reads as the same version: a published release is never replaced, only followed by a newer one. The app itself must be
in apps.yaml already (its name, page and reports_as are reviewed there, not written by a run). The comment lines at the
top of the file stay; core's builder (release/update_feed.py apps-build) then checks the whole list.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml
from packaging.version import InvalidVersion, Version

_FIELDS = {"version", "channel", "date", "severity", "summary", "notes_url", "files"}


class EntryProblem(Exception):
    """An entry that cannot go into apps.yaml."""


def _same_version(a: str, b: str) -> bool:
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return a == b


def add(source: dict, app_id: str, entry: dict) -> dict:
    """*source* (apps.yaml as read) with *entry* first among *app_id*'s releases."""
    if not isinstance(entry, dict) or not set(entry) <= _FIELDS or "version" not in entry or "files" not in entry:
        raise EntryProblem(f"an entry has only {', '.join(sorted(_FIELDS))}, with version and files")
    apps = source.get("apps") or []
    app = next((a for a in apps if isinstance(a, dict) and a.get("id") == app_id), None)
    if app is None:
        raise EntryProblem(f"{app_id} is not in apps.yaml: add the app (name, page, reports_as) first, by review")
    releases = app.get("releases") or []
    version = str(entry["version"])
    if any(_same_version(str(r.get("version", "")), version) for r in releases):
        raise EntryProblem(f"{app_id} {version} is listed already: a published release is never replaced")
    app["releases"] = [entry, *releases]
    return source


def _header(text: str) -> str:
    """The comment lines (and blank lines) at the top of apps.yaml."""
    lines = []
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            lines.append(line)
        else:
            break
    return "\n".join(lines).rstrip("\n") + "\n\n" if lines else ""


def _main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apps", type=Path, required=True)
    parser.add_argument("--app", required=True)
    parser.add_argument("--entry", type=Path, required=True)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", args.app):
        print(f"error: {args.app!r} is not an app id", file=sys.stderr)
        return 2
    try:
        text = args.apps.read_text(encoding="utf-8")
        source = yaml.safe_load(text) or {}
        entry = json.loads(args.entry.read_text(encoding="utf-8"))
        updated = add(source, args.app, entry)
    except (EntryProblem, OSError, ValueError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    body = yaml.safe_dump(updated, sort_keys=False, allow_unicode=True, width=120)
    args.apps.write_text(_header(text) + body, encoding="utf-8", newline="\n")
    print(f"apps.yaml: {args.app} {entry['version']} added ({len(entry['files'])} files)")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
