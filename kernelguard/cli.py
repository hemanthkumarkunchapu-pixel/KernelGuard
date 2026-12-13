import argparse

from kernelguard.controller import run_trace


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kernelguard",
        description="Observe execve calls from the Linux kernel.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("trace", help="trace execve events")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = create_parser().parse_args(argv)
    if args.command == "trace":
        run_trace()


if __name__ == "__main__":
    main()
