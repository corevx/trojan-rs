#!/usr/bin/env python3
"""Compute semantic version bump from Conventional Commits, update Cargo.toml/Cargo.lock,
and generate grouped Markdown release notes.

Usage:
  python3 scripts/auto-bump-release.py --dry-run
  python3 scripts/auto-bump-release.py --apply --notes-file /tmp/release-notes.md
  python3 scripts/auto-bump-release.py --apply --level minor
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

CARGO_TOML = Path("Cargo.toml")
CARGO_LOCK = Path("Cargo.lock")


def load_workspace_members(cargo_toml: Path) -> tuple[str, ...]:
    """Parse package names from root Cargo.toml [workspace].members."""
    text = cargo_toml.read_text(encoding="utf-8")
    in_workspace = False
    in_members = False
    member_paths: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_workspace = line == "[workspace]"
            in_members = False
            continue
        if not in_workspace:
            continue
        if not in_members and re.match(r"^members\s*=\s*\[", line):
            in_members = True
            rest = line.split("[", 1)[1]
            if "]" in rest:
                rest, _ = rest.split("]", 1)
                in_members = False
            member_paths.extend(re.findall(r'"([^"]+)"', rest))
            continue
        if in_members:
            if "]" in line:
                before, _ = line.split("]", 1)
                member_paths.extend(re.findall(r'"([^"]+)"', before))
                in_members = False
            else:
                member_paths.extend(re.findall(r'"([^"]+)"', line))

    names: list[str] = []
    root = cargo_toml.parent
    for rel in member_paths:
        pkg_toml = root / rel / "Cargo.toml"
        if not pkg_toml.is_file():
            raise RuntimeError(f"Workspace member Cargo.toml not found: {pkg_toml}")
        in_pkg = False
        pkg_name: str | None = None
        for raw_line in pkg_toml.read_text(encoding="utf-8").splitlines():
            s = raw_line.strip()
            if s.startswith("[") and s.endswith("]"):
                in_pkg = s == "[package]"
                continue
            if in_pkg:
                m = re.match(r'^name\s*=\s*"([^"]+)"\s*$', s)
                if m:
                    pkg_name = m.group(1)
                    break
        if not pkg_name:
            raise RuntimeError(f"Could not read [package].name from {pkg_toml}")
        names.append(pkg_name)
    if not names:
        raise RuntimeError("No workspace members found in Cargo.toml")
    return tuple(names)

COMMIT_DELIM = "---TROJAN_RS_COMMIT_END---"
FIELD_DELIM = "---TROJAN_RS_FIELD---"

HEADER_RE = re.compile(
    r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]+)\))?(?P<bang>!)?:\s*(?P<desc>.+)$"
)
SEMVER_RE = re.compile(r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)$")

SECTIONS = (
    ("breaking", "Breaking Changes"),
    ("feat", "Features"),
    ("security", "Security"),
    ("refactor", "Architecture & Refactor"),
    ("fix", "Fixes"),
    ("perf", "Performance"),
    ("other", "Maintenance & Other"),
)

BUMP_ORDER = {"none": 0, "patch": 1, "minor": 2, "major": 3}


def run_git(*args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout


def read_workspace_version(cargo_toml: Path) -> str:
    text = cargo_toml.read_text(encoding="utf-8")
    in_section = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_section = stripped == "[workspace.package]"
            continue
        if in_section:
            m = re.match(r'^version\s*=\s*"([^"]+)"\s*$', stripped)
            if m:
                return m.group(1)
    raise RuntimeError("Could not find version under [workspace.package] in Cargo.toml")


def update_workspace_version(cargo_toml: Path, new_version: str) -> None:
    text = cargo_toml.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    in_section = False
    updated = False
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_section = stripped == "[workspace.package]"
            out.append(line)
            continue
        if in_section and not updated and re.match(r'^version\s*=\s*"[^"]+"', stripped):
            newline = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
            out.append(f'version = "{new_version}"{newline}')
            updated = True
        else:
            out.append(line)
    if not updated:
        raise RuntimeError("Failed to update version in [workspace.package] of Cargo.toml")
    cargo_toml.write_text("".join(out), encoding="utf-8")


def update_cargo_lock_versions(
    cargo_lock: Path, new_version: str, workspace_members: tuple[str, ...]
) -> int:
    member_set = set(workspace_members)
    text = cargo_lock.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_pkg = False
    pkg_name: str | None = None
    pkg_buf: list[str] = []
    updated_count = 0

    def flush_pkg() -> None:
        nonlocal pkg_buf, pkg_name, updated_count
        if pkg_name in member_set:
            new_buf: list[str] = []
            replaced = False
            for bline in pkg_buf:
                if not replaced and re.match(r'^version\s*=\s*"[^"]+"\s*$', bline.strip()):
                    nl = "\r\n" if bline.endswith("\r\n") else ("\n" if bline.endswith("\n") else "")
                    new_buf.append(f'version = "{new_version}"{nl}')
                    replaced = True
                    updated_count += 1
                else:
                    new_buf.append(bline)
            out.extend(new_buf)
        else:
            out.extend(pkg_buf)
        pkg_buf = []
        pkg_name = None

    for line in lines:
        if line.strip() == "[[package]]":
            if in_pkg:
                flush_pkg()
            in_pkg = True
            pkg_buf = [line]
            continue
        if in_pkg:
            pkg_buf.append(line)
            m = re.match(r'^name\s*=\s*"([^"]+)"\s*$', line.strip())
            if m:
                pkg_name = m.group(1)
        else:
            out.append(line)

    if in_pkg:
        flush_pkg()

    if updated_count != len(member_set):
        raise RuntimeError(
            f"Expected to update {len(member_set)} workspace packages in Cargo.lock, "
            f"but updated {updated_count}"
        )

    cargo_lock.write_text("".join(out), encoding="utf-8")
    return updated_count


def latest_version_tag() -> str | None:
    res = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*.[0-9]*.[0-9]*"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    tag = res.stdout.strip()
    return tag or None


def collect_commits(since_tag: str | None) -> list[dict[str, str]]:
    rev_range = f"{since_tag}..HEAD" if since_tag else "HEAD"
    fmt = f"%h{FIELD_DELIM}%s{FIELD_DELIM}%b{COMMIT_DELIM}"
    raw = run_git("log", rev_range, f"--format={fmt}")
    commits: list[dict[str, str]] = []
    for chunk in raw.split(COMMIT_DELIM):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split(FIELD_DELIM, 2)
        if len(parts) < 2:
            continue
        short_hash = parts[0].strip()
        subject = parts[1].strip()
        body = parts[2].strip() if len(parts) > 2 else ""
        if subject.startswith("chore(release):"):
            continue
        commits.append({"hash": short_hash, "subject": subject, "body": body})
    return commits


def classify_commit(commit: dict[str, str]) -> tuple[str, str]:
    subject = commit["subject"]
    body = commit["body"]
    m = HEADER_RE.match(subject)
    has_breaking_footer = "BREAKING CHANGE:" in body or "BREAKING-CHANGE:" in body

    if m:
        ctype = m.group("type").lower()
        bang = bool(m.group("bang"))
        if bang or has_breaking_footer:
            return "major", "breaking"
        if ctype == "feat":
            return "minor", "feat"
        if ctype == "security":
            return "minor", "security"
        if ctype == "refactor":
            return "patch", "refactor"
        if ctype == "fix":
            return "patch", "fix"
        if ctype == "perf":
            return "patch", "perf"
        if ctype in ("docs", "ci", "test", "chore"):
            return "none", "other"
        return "patch", "other"

    if has_breaking_footer:
        return "major", "breaking"
    return "patch", "other"


def bump_semver(current: str, level: str) -> str:
    m = SEMVER_RE.match(current)
    if not m:
        raise RuntimeError(f"Current version '{current}' is not valid SemVer (X.Y.Z)")
    major = int(m.group("major"))
    minor = int(m.group("minor"))
    patch = int(m.group("patch"))
    if level == "major":
        return f"{major + 1}.0.0"
    if level == "minor":
        return f"{major}.{minor + 1}.0"
    if level == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise RuntimeError(f"Invalid bump level: {level}")


def build_release_notes(
    new_tag: str,
    prev_tag: str | None,
    commits: list[dict[str, str]],
    grouped: dict[str, list[dict[str, str]]],
) -> str:
    lines = [f"## trojan-rs {new_tag}", ""]
    if prev_tag:
        lines.append(f"Changes since `{prev_tag}` ({len(commits)} commits):")
    else:
        lines.append(f"Initial release changes ({len(commits)} commits):")
    lines.append("")

    for key, title in SECTIONS:
        items = grouped.get(key)
        if not items:
            continue
        lines.append(f"### {title}")
        for item in items:
            lines.append(f"- {item['subject']} (`{item['hash']}`)")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_gh_outputs(values: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        for k, v in values.items():
            fh.write(f"{k}={v}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Auto semver bump for trojan-rs")
    parser.add_argument("--apply", action="store_true", help="Write Cargo.toml and Cargo.lock")
    parser.add_argument("--dry-run", action="store_true", help="Print plan without modifying files")
    parser.add_argument(
        "--level",
        choices=("major", "minor", "patch"),
        help="Override auto-detected bump level",
    )
    parser.add_argument("--notes-file", type=Path, help="Write Markdown release notes to this path")
    args = parser.parse_args()

    current = read_workspace_version(CARGO_TOML)
    prev_tag = latest_version_tag()
    commits = collect_commits(prev_tag)

    if not commits:
        print(f"No releasable commits since {prev_tag or 'initial commit'}.")
        write_gh_outputs({"should_release": "false", "current_version": current})
        return 0

    best_bump = "none"
    grouped: dict[str, list[dict[str, str]]] = {}
    for c in commits:
        bump, section = classify_commit(c)
        if BUMP_ORDER[bump] > BUMP_ORDER[best_bump]:
            best_bump = bump
        grouped.setdefault(section, []).append(c)

    effective_bump = args.level or best_bump
    if effective_bump == "none":
        print(
            f"Only non-releasable commits (docs/ci/test/chore) since "
            f"{prev_tag or 'initial commit'}; skipping release."
        )
        write_gh_outputs({"should_release": "false", "current_version": current})
        return 0

    new_version = bump_semver(current, effective_bump)
    new_tag = f"v{new_version}"
    notes = build_release_notes(new_tag, prev_tag, commits, grouped)

    print(f"prev_tag={prev_tag or 'none'}")
    print(f"current_version={current}")
    print(f"bump={effective_bump}")
    print(f"new_version={new_version}")
    print(f"new_tag={new_tag}")
    print(f"commit_count={len(commits)}")

    if args.notes_file:
        args.notes_file.write_text(notes, encoding="utf-8")

    if args.apply and not args.dry_run:
        workspace_members = load_workspace_members(CARGO_TOML)
        update_workspace_version(CARGO_TOML, new_version)
        count = update_cargo_lock_versions(CARGO_LOCK, new_version, workspace_members)
        print(f"Updated Cargo.toml and {count} workspace packages in Cargo.lock -> {new_version}")
    else:
        print("\n--- Release Notes Preview ---")
        print(notes, end="")

    write_gh_outputs(
        {
            "should_release": "true",
            "current_version": current,
            "version": new_version,
            "tag": new_tag,
            "bump": effective_bump,
            "notes_file": str(args.notes_file) if args.notes_file else "",
        }
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
