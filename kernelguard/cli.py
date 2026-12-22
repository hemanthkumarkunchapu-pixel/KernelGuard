import argparse
import sys

from kernelguard.controller import TraceError, run_trace
from kernelguard.env_check import check_environment


def _positive_pid(value: str) -> int:
    try:
        pid = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("PID must be a positive integer") from exc
    if pid <= 0:
        raise argparse.ArgumentTypeError("PID must be a positive integer")
    return pid


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kernelguard",
        description=(
            "Observe execve, tcp_connect, and vfs_write events from the Linux "
            "kernel."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    trace_parser = commands.add_parser(
        "trace", help="trace execve, tcp_connect, and vfs_write events"
    )
    trace_parser.add_argument(
        "--output",
        metavar="FILE",
        help="append event lines to FILE",
    )
    trace_parser.add_argument(
        "--pid",
        type=_positive_pid,
        metavar="PID",
        help="trace only this process ID",
    )
    trace_parser.add_argument(
        "--follow-children",
        action="store_true",
        help="also trace processes spawned by --pid, recursively",
    )
    trace_parser.add_argument(
        "--quiet",
        action="store_true",
        help="do not print event lines to the terminal",
    )
    trace_parser.add_argument(
        "--debug",
        action="store_true",
        help="print the constants substituted into the BPF source",
    )
    trace_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="event output format",
    )
    commands.add_parser("doctor", help="check the environment")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = create_parser()
    args = parser.parse_args(argv)
    if args.command == "trace":
        if args.follow_children and args.pid is None:
            parser.error("--follow-children requires --pid")
        try:
            run_trace(
                output=args.output,
                quiet=args.quiet,
                output_format=args.format,
                debug=args.debug,
                pid=args.pid,
                follow_children=args.follow_children,
            )
            return 0
        except TraceError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return exc.exit_code
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
    if args.command == "doctor":
        failed = False
        for name, passed, detail in check_environment():
            status = "PASS" if passed else "FAIL"
            print(f"{status} {name}: {detail}")
            if not passed:
                failed = True
        return 1 if failed else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
