import unittest
import contextlib
import io
from unittest.mock import patch

from kernelguard.cli import create_parser, main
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

    def test_doctor_command_parses(self):
        args = create_parser().parse_args(["doctor"])
        self.assertEqual(args.command, "doctor")

    @patch("kernelguard.cli.check_environment")
    def test_doctor_returns_nonzero_for_failure(self, check_environment):
        check_environment.return_value = [
            ("Linux", True, "Linux"),
            ("BCC", False, "bcc import failed"),
        ]
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(["doctor"])

        self.assertEqual(exit_code, 1)
        self.assertIn("PASS Linux: Linux", output.getvalue())
        self.assertIn("FAIL BCC: bcc import failed", output.getvalue())

    @patch("kernelguard.cli.run_trace")
    def test_trace_reports_runtime_error_cleanly(self, run_trace):
        run_trace.side_effect = RuntimeError("native Linux required")
        output = io.StringIO()

        with contextlib.redirect_stderr(output):
            exit_code = main(["trace"])

        self.assertEqual(exit_code, 1)
        self.assertIn("ERROR: native Linux required", output.getvalue())


if __name__ == "__main__":
    unittest.main()
