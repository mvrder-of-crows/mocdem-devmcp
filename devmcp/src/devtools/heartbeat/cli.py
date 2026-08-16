"""Heartbeat CLI.

    DevMCP-heartbeat beat "what I just did" [--pending a --pending b]
                                [--file path] [--line N]
    DevMCP-heartbeat show
    DevMCP-heartbeat clear
"""

from __future__ import annotations

import argparse

from devtools.heartbeat.state import HeartbeatStore


def cmd_beat(store: HeartbeatStore, args) -> int:
    hb = store.beat(
        action=args.action,
        pending=args.pending or [],
        current_file=args.file or "",
        current_line=args.line,
    )
    print(f"Heartbeat @ {hb.updated_at}: {hb.action}")
    if hb.pending:
        for i, item in enumerate(hb.pending, 1):
            print(f"  {i}. {item}")
    return 0


def cmd_show(store: HeartbeatStore, args) -> int:
    hb = store.read()
    if hb is None:
        print("No heartbeat recorded.")
        return 0
    print(f"Last beat : {hb.updated_at}")
    print(f"Action    : {hb.action}")
    if hb.current_file:
        loc = hb.current_file + (f":{hb.current_line}" if hb.current_line >= 0 else "")
        print(f"At        : {loc}")
    if hb.pending:
        print("Pending:")
        for i, item in enumerate(hb.pending, 1):
            print(f"  {i}. {item}")
    if hb.context:
        print(f"Context   : {hb.context}")
    return 0


def cmd_clear(store: HeartbeatStore, args) -> int:
    store.clear()
    print("Heartbeat cleared.")
    return 0


def cmd_end(store: HeartbeatStore, args) -> int:
    hb = store.end(summary=args.summary or "")
    print(f"Session ended cleanly @ {hb.updated_at}.")
    if hb.summary:
        print(f"Summary: {hb.summary}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="DevMCP-heartbeat",
        description="DevMCP heartbeat",
    )
    sub = p.add_subparsers(dest="command", required=True)

    b = sub.add_parser("beat", help="record a new state snapshot")
    b.add_argument("action")
    b.add_argument("--pending", action="append", help="repeatable; an ordered next action")
    b.add_argument("--file", default="")
    b.add_argument("--line", type=int, default=-1)
    b.set_defaults(func=cmd_beat)

    s = sub.add_parser("show", help="show the current snapshot")
    s.set_defaults(func=cmd_show)

    c = sub.add_parser("clear", help="remove the snapshot")
    c.set_defaults(func=cmd_clear)

    e = sub.add_parser("end", help="mark the session as cleanly ended")
    e.add_argument("--summary", default="")
    e.set_defaults(func=cmd_end)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = HeartbeatStore()
    return args.func(store, args)


if __name__ == "__main__":
    raise SystemExit(main())
