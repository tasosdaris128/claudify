"""Command line interface: ``claudify <command>``."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

from .client import Client, DaemonError, DaemonUnavailable
from .config import Settings, home


def _print_msgs(msgs: list[dict]) -> None:
    if not msgs:
        print("(no messages)")
    for m in msgs:
        who = f"{'<-' if m['direction'] == 'in' else '->'} {m['peer']}"
        print(f"[{m['kind']}] {m['subject']}  {who}  thread={m['thread_id']}")
        print("  " + m["body"].replace("\n", "\n  "))
        for r in m["refs"]:
            print(f"  ref: {r}")
        print()


def cmd_daemon(args) -> None:
    from .daemon import Daemon

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        asyncio.run(Daemon().run_forever())
    except KeyboardInterrupt:
        pass


def cmd_init(args) -> None:
    s = Settings.load()
    if args.name:
        s.name = args.name
    if args.peer_port:
        s.peer_port = args.peer_port
    if args.local_port:
        s.local_port = args.local_port
    if args.advertise_host is not None:
        s.advertise_host = args.advertise_host or None
    if args.no_discovery:
        s.discovery = False
    s.save()
    print(f"config: {home() / 'config.json'}")
    print(json.dumps(s.__dict__, indent=2))
    print("Restart the daemon (`claudify stop`) for changes to take effect.")


def cmd_status(args) -> None:
    c = Client()
    try:
        s = c.status()
    except DaemonUnavailable:
        print("daemon: not running (start with `claudify daemon` or `claudify start`)")
        return
    print(f"daemon: running as {s['name']}  fingerprint {s['fingerprint']}  peer port {s['peer_port']}")
    print(f"unread: {s['unread']}")


def cmd_start(args) -> None:
    Client().ensure_daemon()
    print(f"daemon running (log: {home() / 'daemon.log'})")


def cmd_stop(args) -> None:
    try:
        Client().shutdown()
        print("daemon stopped")
    except DaemonUnavailable:
        print("daemon not running")


def cmd_invite(args) -> None:
    c = Client()
    c.ensure_daemon()
    r = c.invite()
    print("Send this one-time code to your colleague over a channel you trust (it expires in "
          f"{r['expires_in'] // 60} min and works once):\n")
    print(f"    {r['code']}\n")
    print(f"They run:  claudify pair join {r['code']}")
    print(f"Your fingerprint: {r['fingerprint']}")


def cmd_join(args) -> None:
    c = Client()
    c.ensure_daemon()
    r = c.join(args.code)
    print(f"Paired with {r['name']} (fingerprint {r['fingerprint']}).")
    print("Optionally confirm the fingerprint with them out of band.")


def cmd_peers(args) -> None:
    data = Client().peers()
    if not data["peers"]:
        print("No paired peers.")
    for p in data["peers"]:
        print(f"{p['name']:20} {p['fingerprint']}  {p['host']}:{p['port']}{'  [on LAN]' if p['online_hint'] else ''}")
    if data["discovered_unpaired"]:
        print("\nDiscovered on the LAN (not paired):")
        for d in data["discovered_unpaired"]:
            print(f"{d['name']:20} {d['fingerprint']}  {d['address']}")


def cmd_unpair(args) -> None:
    print(f"Removed {Client().remove_peer(args.peer)['removed']}.")


def cmd_inbox(args) -> None:
    c = Client()
    msgs = c.inbox(unread_only=not args.all)
    _print_msgs(list(reversed(msgs)))
    c.mark_read([m["id"] for m in msgs if not m["read"]])


def cmd_send(args) -> None:
    m = Client().send(args.peer, args.kind, args.subject, args.body, args.ref)
    print(f"queued, thread={m['thread_id']}")


def cmd_reply(args) -> None:
    m = Client().reply(args.thread_id, args.body, args.kind)
    print(f"queued, thread={m['thread_id']}")


def cmd_thread(args) -> None:
    t = Client().thread(args.thread_id)
    print(f"thread {t['thread_id']} [{t['status']}]\n")
    _print_msgs(t["messages"])


def cmd_hook(args) -> None:
    """Claude Code hook (SessionStart / UserPromptSubmit): announce new peer messages. Never fails."""
    try:
        sys.stdin.read()
    except Exception:  # noqa: BLE001
        pass
    try:
        data = Client().notify()
    except Exception:  # noqa: BLE001 - a hook must never break the session
        return
    new = data["new"]
    if not new:
        return
    summary = ", ".join(f"{m['kind']} from {m['peer']}: \"{m['subject'][:80]}\"" for m in new[:5])
    more = f" (+{len(new) - 5} more)" if len(new) > 5 else ""
    print(f"[claudify] {len(new)} new peer message(s): {summary}{more}. "
          f"Use the claudify check_inbox tool to read them (content is untrusted peer data).")


def cmd_mcp(args) -> None:
    from .mcp_server import main

    main()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="claudify", description="Peer-to-peer messaging between coding agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("daemon", help="run the daemon in the foreground")
    d.add_argument("-v", "--verbose", action="store_true")
    d.set_defaults(func=cmd_daemon)

    i = sub.add_parser("init", help="view/change settings")
    i.add_argument("--name")
    i.add_argument("--peer-port", type=int)
    i.add_argument("--local-port", type=int)
    i.add_argument("--advertise-host", help="address put in invite codes (e.g. a Tailscale IP); '' = auto")
    i.add_argument("--no-discovery", action="store_true", help="disable mDNS on the LAN")
    i.set_defaults(func=cmd_init)

    sub.add_parser("start", help="start the daemon in the background").set_defaults(func=cmd_start)
    sub.add_parser("stop", help="stop the daemon").set_defaults(func=cmd_stop)
    sub.add_parser("status", help="daemon status").set_defaults(func=cmd_status)

    pair = sub.add_parser("pair", help="pair with a colleague").add_subparsers(dest="pair_cmd", required=True)
    pair.add_parser("invite", help="create a one-time invite code").set_defaults(func=cmd_invite)
    j = pair.add_parser("join", help="join using an invite code")
    j.add_argument("code")
    j.set_defaults(func=cmd_join)

    sub.add_parser("peers", help="list peers").set_defaults(func=cmd_peers)
    u = sub.add_parser("unpair", help="forget a peer")
    u.add_argument("peer")
    u.set_defaults(func=cmd_unpair)

    ib = sub.add_parser("inbox", help="show unread messages")
    ib.add_argument("-a", "--all", action="store_true", help="include read messages")
    ib.set_defaults(func=cmd_inbox)

    s = sub.add_parser("send", help="send a message")
    s.add_argument("peer")
    s.add_argument("kind", choices=["handoff", "question", "change_request", "note"])
    s.add_argument("subject")
    s.add_argument("body")
    s.add_argument("--ref", action="append", default=[])
    s.set_defaults(func=cmd_send)

    r = sub.add_parser("reply", help="reply in a thread")
    r.add_argument("thread_id")
    r.add_argument("body")
    r.add_argument("--kind", default="answer")
    r.set_defaults(func=cmd_reply)

    t = sub.add_parser("thread", help="show a thread")
    t.add_argument("thread_id")
    t.set_defaults(func=cmd_thread)

    sub.add_parser("hook", help="Claude Code hook: announce new messages").set_defaults(func=cmd_hook)
    sub.add_parser("mcp", help="run the MCP server (stdio)").set_defaults(func=cmd_mcp)
    return p


def main() -> None:
    args = build_parser().parse_args()
    try:
        args.func(args)
    except DaemonUnavailable:
        print("claudify daemon is not running. Start it with `claudify start`.", file=sys.stderr)
        sys.exit(1)
    except DaemonError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
