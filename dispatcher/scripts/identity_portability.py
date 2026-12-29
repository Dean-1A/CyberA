"""Read-only portability statistics for published project identity snapshots.

Browser service snapshots live in each project's browser state volume under
``<state root>/<sha256(project)>/identities/``: ``head-<digest>.json`` points to
the current ``<version>.json`` for one (site, account). Snapshot files also hold
cookies, storage and Authorization values; this script reads only the metadata
fields below and never prints or copies anything else.

Usage (stdlib only; run with ``python3 -I``)::

    python3 -I scripts/identity_portability.py [--json] ROOT [ROOT ...]

Each ROOT is searched recursively for ``identities`` directories, so it may be a
state root, one project home, or a directory holding several mounted volumes.
On a Docker host, mount every browser state volume read-only into one disposable
container without network, for example::

    args=; i=0
    for v in $(docker volume ls -q \\
        --filter label=io.cyberagent.agent-dispatcher.browser-state-volume=true); do
      args="$args -v $v:/state/$i:ro"; i=$((i+1))
    done
    docker run --rm --pull=never --network none --read-only --user 0 \\
      --cap-drop ALL --cap-add DAC_READ_SEARCH $args \\
      -v "$PWD/scripts/identity_portability.py:/tmp/identity_portability.py:ro" \\
      --entrypoint python3 <existing worker image> -I /tmp/identity_portability.py /state
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict

VERSION = re.compile(r"^[a-f0-9-]{36}\.json$")
HEAD = re.compile(r"^head-[a-f0-9]{64}\.json$")
FIELDS = ("project_id", "site", "account", "version", "created_at",
          "http_portable", "browser_portable")


def _load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _metadata(path):
    data = _load(path)
    if not isinstance(data, dict):
        return None
    return {field: data.get(field) for field in FIELDS}


def identity_directories(roots):
    for root in roots:
        for current, dirs, _ in os.walk(root):
            dirs[:] = [name for name in dirs if name != "grants"]
            if os.path.basename(current) == "identities":
                dirs[:] = []
                yield current


def scan(roots):
    """Return {project: {"current": [...], "all": [...], "unreadable": n}}."""
    projects = defaultdict(lambda: {"current": [], "all": [], "unreadable": 0})
    for directory in identity_directories(roots):
        names = sorted(os.listdir(directory))
        versions = {}
        unreadable = 0
        for name in names:
            if VERSION.match(name):
                meta = _metadata(os.path.join(directory, name))
                if meta is None:
                    unreadable += 1
                else:
                    versions[name[:-5]] = meta
        current = []
        for name in names:
            if HEAD.match(name):
                head = _load(os.path.join(directory, name))
                meta = versions.get(head.get("version")) if isinstance(head, dict) else None
                if meta is None:
                    unreadable += 1
                else:
                    current.append(meta)
        for meta in versions.values():
            projects[meta["project_id"] or directory]["all"].append(meta)
        for meta in current:
            projects[meta["project_id"] or directory]["current"].append(meta)
        if unreadable:
            projects[directory]["unreadable"] += unreadable
    return dict(projects)


def ratios(snapshots):
    total = len(snapshots)
    http = sum(1 for item in snapshots if item.get("http_portable") is True)
    browser = sum(1 for item in snapshots if item.get("browser_portable") is True)
    return {
        "snapshots": total,
        "http_portable": http,
        "browser_portable": browser,
        "http_portable_ratio": round(http / total, 4) if total else None,
        "browser_portable_ratio": round(browser / total, 4) if total else None,
    }


def report(projects):
    rows = []
    for project, entry in sorted(projects.items()):
        rows.append({
            "project_id": project,
            "current": ratios(entry["current"]),
            "all_versions": ratios(entry["all"]),
            "current_by_account": {
                f'{item["site"]} {item["account"]}': {
                    "http_portable": item["http_portable"],
                    "browser_portable": item["browser_portable"],
                    "created_at": item["created_at"],
                }
                for item in sorted(entry["current"], key=lambda m: (str(m["site"]), str(m["account"])))
            },
            "unreadable_files": entry["unreadable"],
        })
    return {
        "projects": rows,
        "total_current": ratios([m for e in projects.values() for m in e["current"]]),
        "total_all_versions": ratios([m for e in projects.values() for m in e["all"]]),
    }


def _percent(value):
    return "-" if value is None else f"{value * 100:.1f}%"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("roots", nargs="+")
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    args = parser.parse_args(argv)
    result = report(scan(args.roots))
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0
    print("project\tcurrent\thttp_portable\tbrowser_portable\tall_versions\thttp_all\tbrowser_all")
    for row in result["projects"]:
        cur, every = row["current"], row["all_versions"]
        print("\t".join([
            row["project_id"], str(cur["snapshots"]), _percent(cur["http_portable_ratio"]),
            _percent(cur["browser_portable_ratio"]), str(every["snapshots"]),
            _percent(every["http_portable_ratio"]), _percent(every["browser_portable_ratio"]),
        ]))
    cur, every = result["total_current"], result["total_all_versions"]
    print("\t".join(["TOTAL", str(cur["snapshots"]), _percent(cur["http_portable_ratio"]),
                     _percent(cur["browser_portable_ratio"]), str(every["snapshots"]),
                     _percent(every["http_portable_ratio"]), _percent(every["browser_portable_ratio"])]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
