import unittest

from kernelguard.cli import create_parser
from kernelguard.controller import format_event


class CliTests(unittest.TestCase):
    def test_trace_command_parses(self):
        args = create_parser().parse_args(["trace"])
        self.assertEqual(args.command, "trace")

    def test_event_format(self):
        self.assertEqual(
            format_event(123, 45, "python", "/usr/bin/python"),
            "PID 123 (PPID 45) python: execve /usr/bin/python",
        )


if __name__ == "__main__":
    unittest.main()
