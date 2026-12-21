"""Mirror canonical plugin folders into the .cursor/ workspace shim (ADR-0014).

The canonical agent surface lives at the harness root (skills/, rules/,
agents/, commands/, hooks/). This script refreshes the generated ``.cursor/``
mirrors so workspace mode keeps working while the plugin manifests point at
the canonical folders. It never touches files outside the mapped component
directories. Local-only ``.cursor/`` entries that must survive a sync are
listed in ``.suzu/pluginsync.json`` under ``preserve`` as glob patterns
relative to the repository root.

Usage (stdlib only, no SDK import required):

    python scripts/sync-cursor.py            # refresh mirrors
    python scripts/sync-cursor.py --check    # exit 1 when mirrors are stale
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MAPPINGS: tuple[tuple[str, str], ...] = (
    ("skills", ".cursor/skills"),
    ("rules", ".cursor/rules"),
    ("agents", ".cursor/agents"),
    ("commands", ".cursor/commands"),
    ("hooks/gates", ".cursor/hooks"),
)


def load_preserve(root: Path) -> list[str]:
    config = root / ".suzu" / "pluginsync.json"
    if not config.exists():
        return []
    value = json.loads(config.read_text(encoding="utf-8")).get("preserve", [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise SystemExit(f"{config}: preserve must be a list of glob patterns")
    return value


def is_preserved(relative: str, patterns: list[str]) -> bool:
    return any(Path(relative).match(pattern) for pattern in patterns)


def iter_files(base: Path):
    for path in sorted(base.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
            yield path


def sync(root: Path, check_only: bool) -> int:
    preserve = load_preserve(root)
    copied = 0
    stale: list[str] = []
    for source_relative, mirror_relative in MAPPINGS:
        source = root / source_relative
        if not source.exists():
            continue  # component absent from this harness; nothing to mirror
        for path in iter_files(source):
            target = root / mirror_relative / path.relative_to(source)
            if not target.exists() or target.read_bytes().replace(b"\r\n", b"\n") != path.read_bytes().replace(b"\r\n", b"\n"):
                stale.append(str(target.relative_to(root)))
                if not check_only:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())
                    copied += 1
        mirror = root / mirror_relative
        if mirror.exists() and not check_only:
            for path in iter_files(mirror):
                counterpart = source / path.relative_to(mirror)
                if not counterpart.exists() and not is_preserved(path.relative_to(root).as_posix(), preserve):
                    path.unlink()
    if check_only:
        if stale:
            print(json.dumps({"stale": stale, "count": len(stale)}, indent=2))
            return 1
        print(json.dumps({"stale": 0}, indent=2))
        return 0
    print(json.dumps({"refreshed": copied}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Refresh .cursor/ mirrors from canonical plugin folders")
    parser.add_argument("--root", default=".", help="Harness repository root (default: current directory)")
    parser.add_argument("--check", action="store_true", help="Report drift without writing")
    args = parser.parse_args(argv)
    return sync(Path(args.root).resolve(), args.check)


if __name__ == "__main__":
    raise SystemExit(main())
