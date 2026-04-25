from __future__ import annotations
import argparse
import sys
from collections.abc import Sequence
from . import collector, local, web

def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rt-tools",
        description="Unified RT tools: local refresh, web convert, and RT extraction.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("local", help="Run local RT refresh workflow")
    subparsers.add_parser("web", help="Run fk.accgood.com web convert workflow")
    collect_parser = subparsers.add_parser("collect", help="Extract rt_* values from a file or directory")
    collect_parser.add_argument("input", help="Input file or directory")
    collect_parser.add_argument("output", nargs="?", help="Output file, defaults to output.txt")
    args = parser.parse_args(argv)
    if args.command == "local":
        return local.main()
    if args.command == "web":
        return web.main()
    if args.command == "collect":
        collector_args = ["rt-tools collect", args.input]
        if args.output:
            collector_args.append(args.output)
        old_argv = sys.argv
        try:
            sys.argv = collector_args
            return collector.main()
        finally:
            sys.argv = old_argv
    parser.error(f"Unknown command: {args.command}")
    return 2
if __name__ == "__main__":
    raise SystemExit(main())
