from __future__ import annotations
import argparse
import json
from pathlib import Path
from .api import serve
from .config import DEFAULT_ROOT
from .errors import ChromieError
from .runtime import Runtime

def emit(payload: object) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))

def init_layout(root: Path) -> dict[str, object]:
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    for rel in ("runtime/mariadb", "runtime/server", "runtime/wine", "runtime/client", "state/mariadb", "state/wine-prefix", "state/x11", "logs", "backups", "config"):
        (root / rel).mkdir(parents=True, exist_ok=True)
    return {"root": str(root), "created_layout": True, "rehydrated": False, "note": "No runtime binaries, client files, database contents, or credentials were downloaded or synthesized."}

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chromie")
    parser.add_argument("--root", default=str(DEFAULT_ROOT))
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init-layout", "seal-authority", "verify", "status", "serve", "server-start", "server-stop", "client-preflight", "client-launch"):
        sub.add_parser(name)
    args = parser.parse_args(argv)
    root = Path(args.root)
    try:
        if args.command == "init-layout":
            emit(init_layout(root))
            return 0
        runtime = Runtime(root)
        if args.command == "seal-authority":
            emit(runtime.authority.seal())
        elif args.command == "verify":
            emit(runtime.authority.verify_all())
        elif args.command == "status":
            emit(runtime.status())
        elif args.command == "serve":
            serve(root)
        elif args.command == "server-start":
            emit(runtime.server.start())
        elif args.command == "server-stop":
            emit(runtime.server.stop())
        elif args.command == "client-preflight":
            emit(runtime.client.preflight())
        elif args.command == "client-launch":
            emit(runtime.client.launch())
        return 0
    except ChromieError as exc:
        emit({"success": False, "error": exc.to_dict()})
        return 2
    except KeyboardInterrupt:
        return 130

if __name__ == "__main__":
    raise SystemExit(main())
