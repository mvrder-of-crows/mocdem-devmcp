"""Pytest plugin: enforce that every 'fixed' bug has a passing test.

Linked via the marker `@pytest.mark.bug("BUG-NNN")`. During a run we record the
call-phase outcome of every marked test, then at session finish we assert that
each bug whose status is 'fixed' in bugs.json has at least one marked test and
that all of its marked tests passed.

Rules:
- Only 'fixed' bugs are policed. An 'open' bug with a failing marked test is
  fine -- that's a repro waiting to be fixed.
- Set {project_name_upper}_BUGS_NO_ENFORCE=1 to skip the session-end assertion.

Registered as a plugin from the top-level conftest.py.
"""

from __future__ import annotations

import os
from collections import defaultdict
from pathlib import Path

import pytest

from devtools.bugs.store import BugStore

_outcomes: dict[str, list[str]] = defaultdict(list)


def pytest_configure(config) -> None:
    config.addinivalue_line(
        "markers",
        "bug(id): links a test to a tracked bug id, e.g. @pytest.mark.bug('BUG-001')",
    )


def _bug_ids_for(item) -> list[str]:
    ids: list[str] = []
    for marker in item.iter_markers(name="bug"):
        ids.extend(str(a) for a in marker.args)
    return ids


def pytest_runtest_logreport(report) -> None:
    if report.when != "call":
        return
    bug_ids = getattr(report, "_devtools_bug_ids", None)
    if not bug_ids:
        return
    for bug_id in bug_ids:
        _outcomes[bug_id].append(report.outcome)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.when == "call":
        report._devtools_bug_ids = _bug_ids_for(item)


def pytest_sessionstart(session) -> None:
    _outcomes.clear()


def pytest_sessionfinish(session, exitstatus) -> None:
    if os.environ.get("{project_name_upper}_BUGS_NO_ENFORCE") == "1":
        return
    bugs_path = Path(session.config.rootdir) / "bugs.json"
    if not bugs_path.exists():
        return
    try:
        store = BugStore(bugs_path)
    except Exception:
        return

    violations: list[str] = []
    for bug in store.filter(status="fixed"):
        outcomes = _outcomes.get(bug.id)
        if not outcomes:
            violations.append(
                f"{bug.id} is 'fixed' but no test is marked @pytest.mark.bug('{bug.id}')"
            )
        elif any(o != "passed" for o in outcomes):
            violations.append(
                f"{bug.id} is 'fixed' but a marked test did not pass "
                f"(outcomes: {outcomes})"
            )

    if violations:
        session.exitstatus = 1
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            reporter.write_sep("=", "BUG ENFORCEMENT FAILURES", red=True)
            for v in violations:
                reporter.write_line(f"  - {v}", red=True)
