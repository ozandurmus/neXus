#!/usr/bin/env python3
"""Give every V_NEXT__<module>_<name>.sql migration its real Flyway number at ship merge time.

Design: docs/design/MIGRATION_NUMBER_AT_MERGE_2026_12_02.md (module independence review step 4).

A lane that needs a migration commits ``V_NEXT__<module>_<name>.sql`` and never picks a number. The ship's merge step
runs this tool on the merged tree *before any test*: each placeholder is renamed to ``V<n>__<module>_<name>.sql``
where ``n`` is one above the highest numbered migration in the tree and in ``--base-ref`` (main), in the order the
placeholders were added to the branch (batch order when the ship calls the tool after every lane merge). The numbers
are consecutive, so a batch leaves no gap, and Flyway ``outOfOrder`` stays off. References to the placeholder stem in
the files the branch changed are rewritten to the numbered stem.

Flyway itself ignores a ``V_NEXT__`` file (it is not a recognised migration name), so a lane's own database tests only
see its migration after this tool ran; that is why the ship runs it before the tests.

  renumber_vnext.py --repo DIR [--dir REL] [--base-ref REF] [--apply] [--json]
  renumber_vnext.py --repo DIR --check-none     exit 1 when any V_NEXT file exists (the main-branch gate)

Without --apply nothing is changed (dry run: prints the plan). Exit 0 ok / nothing to do, 1 refused, 2 usage.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_DIR = "ui2/service/src/main/resources/db/migration"
PLACEHOLDER = re.compile(r"^V_NEXT__([a-z][a-z0-9]*)_([a-z0-9][a-z0-9_]*)\.sql$")
NUMBERED = re.compile(r"^V(\d+)__.+\.sql$")
LOOSE_PLACEHOLDER = re.compile(r"^V_NEXT")


class Refused(Exception):
    """The tree cannot be renumbered safely; nothing was changed."""


def git(repo: Path, *args: str, check: bool = True) -> str:
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if check and done.returncode != 0:
        raise Refused("git %s failed: %s" % (" ".join(args[:2]), done.stderr.strip()[:200]))
    return done.stdout if done.returncode == 0 else ""


def highest(names) -> int:
    return max((int(m.group(1)) for m in map(NUMBERED.match, names) if m), default=0)


def add_order(repo: Path, rel_dir: str, base_ref: str | None) -> list[str]:
    """File names added under rel_dir on this branch, oldest addition first (empty when unknown)."""
    if not base_ref:
        return []
    out = git(repo, "log", "--reverse", "--diff-filter=A", "--name-only", "--format=", "%s..HEAD" % base_ref,
              "--", rel_dir, check=False)
    seen: list[str] = []
    for line in out.splitlines():
        name = Path(line).name
        if line.strip() and name not in seen:
            seen.append(name)
    return seen


def plan(repo: Path, rel_dir: str, base_ref: str | None) -> dict:
    """{'renames': [(old, new)], 'base_max': int, 'tree_max': int}; raises Refused on a malformed placeholder."""
    directory = repo / rel_dir
    if not directory.is_dir():
        raise Refused("migration directory %s does not exist" % rel_dir)
    names = sorted(p.name for p in directory.iterdir() if p.is_file())
    loose = [n for n in names if LOOSE_PLACEHOLDER.match(n)]
    bad = [n for n in loose if not PLACEHOLDER.match(n)]
    if bad:
        raise Refused("placeholder name must be V_NEXT__<module>_<name>.sql (lower case): " + ", ".join(bad[:5]))
    tree_max = highest(names)
    base_max = 0
    if base_ref:
        listing = git(repo, "ls-tree", "--name-only", base_ref, rel_dir.rstrip("/") + "/", check=False)
        base_max = highest(Path(line).name for line in listing.splitlines())
    order = {n: i for i, n in enumerate(add_order(repo, rel_dir, base_ref))}
    ordered = sorted(loose, key=lambda n: (order.get(n, len(order)), n))
    number = max(tree_max, base_max)
    renames = []
    for name in ordered:
        number += 1
        renames.append((name, "V%d__%s" % (number, name[len("V_NEXT__"):])))
    taken = set(names)
    clash = [new for _, new in renames if new in taken]
    if clash or len({new for _, new in renames}) != len(renames):
        raise Refused("target migration name already exists: " + ", ".join(clash[:5]))
    return {"renames": renames, "base_max": base_max, "tree_max": tree_max}


def changed_files(repo: Path, base_ref: str | None) -> list[str]:
    files: set[str] = set()
    if base_ref:
        files.update(git(repo, "diff", "--name-only", "--diff-filter=AMR", "%s...HEAD" % base_ref, check=False).splitlines())
    files.update(git(repo, "diff", "--name-only", "--diff-filter=AMR", "HEAD", check=False).splitlines())
    files.update(git(repo, "ls-files", "--others", "--exclude-standard", check=False).splitlines())
    return sorted(f for f in files if f)


def apply(repo: Path, rel_dir: str, renames: list[tuple[str, str]], base_ref: str | None) -> list[str]:
    """Rename with git mv, then rewrite the old stem to the new stem in the changed text files. Returns rewritten paths."""
    stems = {old[:-4]: new[:-4] for old, new in renames}
    for old, new in renames:
        git(repo, "mv", "%s/%s" % (rel_dir, old), "%s/%s" % (rel_dir, new))
    rewritten = []
    for rel in changed_files(repo, base_ref):
        path = repo / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        updated = text
        for old, new in stems.items():
            updated = re.sub(re.escape(old) + r"(?![A-Za-z0-9_])", new, updated)
        if updated != text:
            path.write_text(updated, encoding="utf-8")
            rewritten.append(rel)
    return rewritten


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--repo", default=".")
    parser.add_argument("--dir", default=DEFAULT_DIR, help="migration directory relative to --repo")
    parser.add_argument("--base-ref", default="origin/main", help="ref whose highest number bounds the new ones")
    parser.add_argument("--apply", action="store_true", help="rename (default: print the plan only)")
    parser.add_argument("--check-none", action="store_true", help="exit 1 when any V_NEXT file exists")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        if args.check_none:
            found = sorted(p.name for p in (repo / args.dir).glob("V_NEXT*"))
            print(json.dumps({"v_next": found}) if args.json else "\n".join(found) or "no V_NEXT migration")
            return 1 if found else 0
        has_base = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "-q", args.base_ref + "^{commit}"],
                                  capture_output=True).returncode == 0
        base_ref = args.base_ref if has_base else None
        result = plan(repo, args.dir, base_ref)
        rewritten = apply(repo, args.dir, result["renames"], base_ref) if args.apply and result["renames"] else []
    except Refused as error:
        print("REFUSED: %s" % error, file=sys.stderr)
        return 1
    report = {"applied": bool(args.apply and result["renames"]), "base_ref": base_ref, "base_max": result["base_max"],
              "tree_max": result["tree_max"], "renames": [{"from": o, "to": n} for o, n in result["renames"]],
              "rewritten_files": rewritten}
    if args.json:
        print(json.dumps(report, indent=2))
    elif not result["renames"]:
        print("no V_NEXT migration")
    else:
        for old, new in result["renames"]:
            print("%s %s -> %s" % ("renamed" if args.apply else "would rename", old, new))
        for rel in rewritten:
            print("rewrote reference in %s" % rel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
