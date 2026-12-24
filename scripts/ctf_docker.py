#!/usr/bin/env python3
"""Docker helpers for local CTF challenge environments.

Run the challenge's own Dockerfile/compose instead of emulating the host stack.

Usage (from the repository root):
    python3 scripts/ctf_docker.py up <dir>          # docker compose up -d --build + ps
    python3 scripts/ctf_docker.py ps <dir>
    python3 scripts/ctf_docker.py logs <dir> [svc]
    python3 scripts/ctf_docker.py down <dir>        # down -v --remove-orphans
    python3 scripts/ctf_docker.py libc <image> [outdir]   # libc + ld for pwn
    python3 scripts/ctf_docker.py run <image> [cmd ...]   # throwaway container
    python3 scripts/ctf_docker.py shell <image>     # throwaway /bin/sh
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
# (saved name, path in image) for common glibc and musl images
LIBC_CANDIDATES = (
    ("libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
    ("libc.so.6", "/usr/lib/x86_64-linux-gnu/libc.so.6"),
    ("ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"),
    ("libc.musl-x86_64.so.1", "/lib/ld-musl-x86_64.so.1"),
)


def die(msg: str) -> "NoReturn":
    sys.exit(f"ctf_docker: {msg}")


def find_compose(directory: Path) -> Path:
    for name in COMPOSE_NAMES:
        p = directory / name
        if p.is_file():
            return p
    die(f"no compose file in {directory} ({', '.join(COMPOSE_NAMES)})")


def project_name(directory: Path) -> str:
    base = re.sub(r"[^a-z0-9_-]+", "-", directory.resolve().name.lower())
    return base.strip("-") or "ctf"


def compose_cmd(directory: Path, *args: str) -> list[str]:
    f = find_compose(directory)
    return ["docker", "compose", "-f", str(f), "-p", project_name(directory), *args]


def run(cmd: list[str], cwd: Path | None = None, check: bool = False) -> int:
    try:
        proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None)
    except FileNotFoundError as exc:
        die(str(exc))
    if check and proc.returncode != 0:
        die(f"command failed ({proc.returncode}): {' '.join(cmd)}")
    return proc.returncode


def cmd_up(a) -> int:
    d = a.dir.resolve()
    rc = run(compose_cmd(d, "up", "-d", "--build"), cwd=d)
    if rc == 0:
        run(compose_cmd(d, "ps"), cwd=d)
    return rc


def cmd_ps(a) -> int:
    return run(compose_cmd(a.dir.resolve(), "ps"))


def cmd_logs(a) -> int:
    extra = [a.service] if a.service else []
    return run(compose_cmd(a.dir.resolve(), "logs", "--tail", str(a.tail), *extra))


def cmd_down(a) -> int:
    return run(compose_cmd(a.dir.resolve(), "down", "-v", "--remove-orphans"))


def cmd_libc(a) -> int:
    out = Path(a.outdir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(["docker", "create", a.image, "/bin/sh"], capture_output=True, text=True)
    if proc.returncode != 0:
        die(f"cannot create container from {a.image}: {proc.stderr.strip()}")
    cid = proc.stdout.strip()
    try:
        found = []
        for name, path in LIBC_CANDIDATES:
            dest = out / name
            cp = subprocess.run(["docker", "cp", f"{cid}:{path}", str(dest)], capture_output=True)
            if cp.returncode == 0:
                found.append(name)
        if not found:
            die("no libc/ld found at common Debian/Ubuntu/Alpine paths")
        print(f"extracted {', '.join(found)} -> {out}")
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    return 0


def cmd_run(a) -> int:
    cmd = ["docker", "run", "--rm"]
    if sys.stdin.isatty() and sys.stdout.isatty():
        cmd.append("-it")
    cmd.append(a.image)
    cmd.extend(a.cmd or [])
    return run(cmd)


def cmd_shell(a) -> int:
    is_tty = sys.stdin.isatty() and sys.stdout.isatty()
    cmd = ["docker", "run", "--rm"] + (["-it"] if is_tty else []) + ["--entrypoint", "/bin/sh", a.image]
    return run(cmd)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("up"); p.add_argument("dir", type=Path); p.set_defaults(fn=cmd_up)
    p = sub.add_parser("ps"); p.add_argument("dir", type=Path); p.set_defaults(fn=cmd_ps)
    p = sub.add_parser("logs"); p.add_argument("dir", type=Path); p.add_argument("service", nargs="?"); p.add_argument("--tail", type=int, default=200); p.set_defaults(fn=cmd_logs)
    p = sub.add_parser("down"); p.add_argument("dir", type=Path); p.set_defaults(fn=cmd_down)
    p = sub.add_parser("libc"); p.add_argument("image"); p.add_argument("outdir", nargs="?", default="libc"); p.set_defaults(fn=cmd_libc)
    p = sub.add_parser("run"); p.add_argument("image"); p.add_argument("cmd", nargs=argparse.REMAINDER); p.set_defaults(fn=cmd_run)
    p = sub.add_parser("shell"); p.add_argument("image"); p.set_defaults(fn=cmd_shell)
    args = ap.parse_args()
    return args.fn(args) or 0


if __name__ == "__main__":
    raise SystemExit(main())
