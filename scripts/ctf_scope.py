#!/usr/bin/env python3
"""Check hosts against CTF_SCOPE (comma-separated hosts, *.domains, IPs, CIDRs).

Usage:
    python3 scripts/ctf_scope.py check <host> [<host> ...] [--scope 'a.com,10.0.0.0/8']
    python3 scripts/ctf_scope.py check <host> --scope '*.ctf.example.edu'

Exit codes: 0 all hosts in scope, 1 any host out of scope, 2 no scope configured.
Set CTF_SCOPE in the environment or pass --scope. Scope comes from the event
rules and the engagement policy; this check is a guard, not authorization.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys


def parse_rules(scope: str) -> list[str]:
    return [rule.strip().lower() for rule in scope.split(",") if rule.strip()]


def in_scope(host: str, rules: list[str]) -> bool:
    host = host.lower().strip("[]")
    for rule in rules:
        if rule.startswith("*.") and (host.endswith(rule[1:]) or host == rule[2:]):
            return True
        if host == rule:
            return True
        try:
            if ipaddress.ip_address(host) in ipaddress.ip_network(rule, strict=False):
                return True
        except ValueError:
            pass
    return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check",))
    parser.add_argument("hosts", nargs="+")
    parser.add_argument("--scope", default="", help="override CTF_SCOPE")
    args = parser.parse_args(argv)
    scope = args.scope or os.environ.get("CTF_SCOPE", "")
    rules = parse_rules(scope)
    if not rules:
        print("ctf_scope: CTF_SCOPE is not set (unrestricted); confirm scope first",
              file=sys.stderr)
        return 2
    out_of_scope = [host for host in args.hosts if not in_scope(host, rules)]
    for host in args.hosts:
        if host in out_of_scope:
            print(f"OUT OF SCOPE: {host} (not in {', '.join(rules)})")
        else:
            print(f"in scope: {host}")
    return 1 if out_of_scope else 0


if __name__ == "__main__":
    raise SystemExit(main())
