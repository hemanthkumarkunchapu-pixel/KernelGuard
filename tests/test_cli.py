import unittest
import contextlib
import io
from unittest.mock import patch

from kernelguard.cli import create_parser, main
from kernelguard.controller import TraceError


class CliTests(unittest.TestCase):
    def test_trace_command_parses(self):
        args = create_parser().parse_args(["trace"])
        self.assertEqual(args.command, "trace")

    def test_trace_command_parses_output_and_quiet_options(self):
        args = create_parser().parse_args(
            ["trace", "--output", "events.log", "--quiet"]
        )
        self.assertEqual(args.output, "events.log")
        self.assertTrue(args.quiet)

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

    @patch("kernelguard.cli.run_trace")
    def test_trace_returns_trace_error_exit_code(self, run_trace):
        run_trace.side_effect = TraceError("BCC is missing", 3)
        output = io.StringIO()

        with contextlib.redirect_stderr(output):
            exit_code = main(["trace"])

        self.assertEqual(exit_code, 3)
        self.assertIn("ERROR: BCC is missing", output.getvalue())


if __name__ == "__main__":
    unittest.main()
