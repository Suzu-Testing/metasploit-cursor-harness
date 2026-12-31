#!/usr/bin/env python3
"""Build a clean, deterministic, Git-free Metasploit harness release package.

Usage:
    python scripts/build-release.py [--output-dir dist/releases]

The builder refuses dirty source trees. It packages committed files only
(via git archive), removes development-layer artifacts, verifies that no
engagement/runtime data is present beyond the shipped lab templates, and
writes:

- suzu-metasploit-v<version>-<revision>.zip
- the matching .zip.sha256 checksum
- .suzu-release.json inside the ZIP

The release manifest carries the source revision and the SHA-256 hash and
size of every packaged file. ZIP entry order, timestamps, and permissions
are deterministic, so the same commit always produces a byte-identical
package. The same builder shape as the other Suzu harness release
packages (suzu-harness-release/v1).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_NAME = ".suzu-release.json"
RELEASE_FORMAT = "suzu-harness-release/v1"
VERSION_RE = re.compile(r'^version = "([^"]+)"', re.MULTILINE)

# Development-layer artifacts that never ship in a release package.
EXTRA_STRIP = {
    "scripts/build-release.py",
    "tests",
}

# Engagement subdirectories that are shipped product templates. Anything
# else under engagements/ is runtime engagement state and fails the build.
ALLOWED_ENGAGEMENT_DIRS = {"_template", "lab-default", "catalogs"}

# Files allowed under evidence/: the shipped placeholder and its README.
ALLOWED_EVIDENCE_FILES = {
    "evidence/msf/.gitkeep",
    "evidence/msf/README.md",
}

# Lab scope templates that ship with the harness (the lab ROE defaults the
# hooks and server-side policy read). Anything else under scope/ fails.
ALLOWED_SCOPE_FILES = {
    "scope/README.md",
    "scope/in-scope-domains.txt",
    "scope/scope-details.yaml",
    "scope/scope-master.txt",
}

# Runtime-state filenames that must never ship, anywhere in the tree.
FORBIDDEN_FILENAMES = {
    ".env",
    "lhost.yaml",
    "world-state.json",
    "world-state.md",
    "world-state-index.json",
}


def run_git(*args: str) -> str:
    result = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True)
    return result.stdout.strip()


def source_revision() -> str:
    dirty = run_git("status", "--porcelain", "--untracked-files=all")
    if dirty:
        raise RuntimeError("release source is dirty; commit or remove all changes before building")
    return run_git("rev-parse", "HEAD")


def project_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = VERSION_RE.search(text)
    if not match:
        raise RuntimeError("pyproject.toml does not contain a project version")
    return match.group(1)


def safe_extract_tar(archive: tarfile.TarFile, target: Path) -> None:
    for member in archive.getmembers():
        name = PurePosixPath(member.name)
        if name.is_absolute() or ".." in name.parts:
            raise RuntimeError(f"unsafe path in source archive: {member.name}")
        if member.issym() or member.islnk():
            raise RuntimeError(f"links are not allowed in release source: {member.name}")
    archive.extractall(target, filter="data")


def strip_development_layer(staging: Path) -> None:
    for rel in sorted(EXTRA_STRIP):
        path = staging / rel
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        elif path.is_file():
            path.unlink()
    for git_dir in list(staging.rglob(".git")):
        if git_dir.is_dir():
            shutil.rmtree(git_dir, ignore_errors=True)
        else:
            git_dir.unlink()


def check_release_contents(staging: Path) -> None:
    offenders: list[str] = []
    for path in staging.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(staging).as_posix()
        parts = PurePosixPath(rel).parts
        if path.name in FORBIDDEN_FILENAMES:
            offenders.append(rel)
        elif parts[0] == "engagements" and len(parts) > 1 and parts[1] not in ALLOWED_ENGAGEMENT_DIRS:
            offenders.append(rel)
        elif parts[0] == "evidence" and rel not in ALLOWED_EVIDENCE_FILES:
            offenders.append(rel)
        elif parts[0] == "scope" and rel not in ALLOWED_SCOPE_FILES:
            offenders.append(rel)
    if offenders:
        raise RuntimeError(
            "engagement/runtime data is not allowed in release: " + ", ".join(sorted(offenders)[:10])
        )


def iter_files(staging: Path):
    for path in sorted(staging.rglob("*")):
        if path.is_file():
            yield path


def build_manifest(staging: Path, version: str, revision: str) -> dict:
    files = []
    for path in iter_files(staging):
        rel = path.relative_to(staging).as_posix()
        data = path.read_bytes()
        files.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
    files.sort(key=lambda item: item["path"])
    return {
        "format": RELEASE_FORMAT,
        "release_version": version,
        "source_revision": revision,
        "harness_id": "suzu-metasploit",
        "manifest": MANIFEST_NAME,
        "files": files,
    }


def write_deterministic_zip(staging: Path, output_dir: Path, name: str) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    zip_path = output_dir / name
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in iter_files(staging):
            rel = path.relative_to(staging).as_posix()
            info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    return zip_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default="dist/releases")
    args = parser.parse_args()

    revision = source_revision()
    version = project_version()
    name = f"suzu-metasploit-v{version}-{revision[:12]}.zip"
    output_dir = ROOT / args.output_dir

    with tempfile.TemporaryDirectory(prefix="suzu-metasploit-release-") as tmp:
        staging = Path(tmp) / "staging"
        staging.mkdir()
        archive_bytes = subprocess.run(
            ["git", "archive", "--format=tar", revision],
            cwd=ROOT, capture_output=True, check=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(archive_bytes)) as tar:
            safe_extract_tar(tar, staging)
        strip_development_layer(staging)
        check_release_contents(staging)

        manifest = build_manifest(staging, version, revision)
        (staging / MANIFEST_NAME).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        zip_path = write_deterministic_zip(staging, output_dir, name)

    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    checksum_path = zip_path.with_suffix(zip_path.suffix + ".sha256")
    checksum_path.write_text(f"{digest}  {zip_path.name}\n", encoding="ascii", newline="\n")

    print(f"release: {zip_path.name}")
    print(f"sha256:  {digest}")
    print(f"files:   {len(manifest['files'])} packaged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
