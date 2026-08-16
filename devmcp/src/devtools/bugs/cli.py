"""Bug tracker CLI.

    DevMCP-bugs add "title" [--desc ...] [--severity ...] [--area ...]
    DevMCP-bugs list [--status ...] [--severity ...] [--area ...]
    DevMCP-bugs show BUG-001
    DevMCP-bugs fix BUG-001 --note "what fixed it"

`fix` enforces the rule at fix-time: it runs the tests marked
@pytest.mark.bug("BUG-NNN") and refuses unless at least one exists and all pass.
The pytest plugin re-checks the same invariant at suite-time (regression guard).
"""

from __future__ import annotations

import argparse
import subprocess
import sys

from devtools.bugs.store import BugStore


def _marked_tests_pass(bug_id: str) -> tuple[bool, str]:
    """Run pytest selecting only tests for this bug. Returns (ok, detail)."""
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-m", "bug", "-k", bug_id],
        capture_output=True,
        text=True,
    )
    out = proc.stdout + proc.stderr
    if proc.returncode == 5:
        return False, f"no test marked @pytest.mark.bug('{bug_id}') was found"
    if proc.returncode != 0:
        return False, f"marked test(s) did not pass:\n{out}"
    return True, "marked test(s) passed"


def cmd_add(store: BugStore, args) -> int:
    bug = store.add(
        title=args.title,
        description=args.desc or "",
        severity=args.severity,
        area=args.area,
    )
    print(f"Added {bug.id}: {bug.title} [{bug.severity}/{bug.area}]")
    return 0


def cmd_list(store: BugStore, args) -> int:
    bugs = store.filter(status=args.status, severity=args.severity, area=args.area)
    if not bugs:
        print("No bugs match.")
        return 0
    for b in bugs:
        print(f"  {b.id}  [{b.severity:8}] [{b.area:12}] ({b.status:9}) {b.title}")
    return 0


def cmd_show(store: BugStore, args) -> int:
    bug = store.get(args.bug_id)
    if bug is None:
        print(f"No such bug: {args.bug_id}")
        return 1
    print(f"{bug.id}: {bug.title}")
    print(f"  severity : {bug.severity}")
    print(f"  area     : {bug.area}")
    print(f"  status   : {bug.status}")
    print(f"  created  : {bug.created_at}")
    if bug.description:
        print(f"  description:\n    {bug.description}")
    if bug.status == "fixed":
        print(f"  fixed_at : {bug.fixed_at}")
        print(f"  fixed_note: {bug.fixed_note}")
    return 0


def cmd_fix(store: BugStore, args) -> int:
    bug = store.get(args.bug_id)
    if bug is None:
        print(f"No such bug: {args.bug_id}")
        return 1
    if bug.status == "fixed":
        print(f"{bug.id} is already fixed.")
        return 0
    print(f"Verifying {bug.id} via its marked test(s)...")
    ok, detail = _marked_tests_pass(bug.id)
    if not ok:
        print(f"REFUSED: cannot mark {bug.id} fixed -- {detail}")
        return 1
    store.mark_fixed(bug.id, note=args.note)
    print(f"{bug.id} marked fixed ({detail}).")
    return 0


def cmd_mark_fixed(store: BugStore, args) -> int:
    try:
        bug = store.mark_fixed(args.bug_id, note=args.note)
    except KeyError:
        print(f"No such bug: {args.bug_id}")
        return 1
    print(f"{bug.id} marked fixed (unconditional -- no test-marker check).")
    return 0


def cmd_reopen(store: BugStore, args) -> int:
    try:
        bug = store.reopen(args.bug_id, status=args.status, note=args.note or "")
    except KeyError:
        print(f"No such bug: {args.bug_id}")
        return 1
    print(f"{bug.id} status set to '{bug.status}'.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="DevMCP-bugs", description="DevMCP bug tracker")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("add", help="add a bug")
    a.add_argument("title")
    a.add_argument("--desc", default="")
    a.add_argument("--severity", default="MEDIUM", choices=["CRITICAL", "MEDIUM", "LOW"])
    a.add_argument("--area", default="general")
    a.set_defaults(func=cmd_add)

    l = sub.add_parser("list", help="list bugs")
    l.add_argument("--status", default=None, choices=["open", "fixed", "deferred", "needs_verification"])
    l.add_argument("--severity", default=None, choices=["CRITICAL", "MEDIUM", "LOW"])
    l.add_argument("--area", default=None)
    l.set_defaults(func=cmd_list)

    s = sub.add_parser("show", help="show one bug")
    s.add_argument("bug_id")
    s.set_defaults(func=cmd_show)

    f = sub.add_parser("fix", help="mark a bug fixed (requires its marked test to pass)")
    f.add_argument("bug_id")
    f.add_argument("--note", required=True, help="what fixed it / how verified")
    f.set_defaults(func=cmd_fix)

    mf = sub.add_parser("mark-fixed", help="mark a bug fixed unconditionally (no test-marker check)")
    mf.add_argument("bug_id")
    mf.add_argument("--note", required=True, help="what fixed it / how verified")
    mf.set_defaults(func=cmd_mark_fixed)

    ro = sub.add_parser("reopen", help="move a bug back to an active status")
    ro.add_argument("bug_id")
    ro.add_argument("--status", default="open", choices=["open", "deferred", "needs_verification"])
    ro.add_argument("--note", default="", help="optional reason, appended to history")
    ro.set_defaults(func=cmd_reopen)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = BugStore()
    return args.func(store, args)


if __name__ == "__main__":
    raise SystemExit(main())
