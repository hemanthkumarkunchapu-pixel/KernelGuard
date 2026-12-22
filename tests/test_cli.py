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
        self.assertIsNone(args.pid)

    def test_trace_command_parses_positive_pid(self):
        args = create_parser().parse_args(["trace", "--pid", "123"])
        self.assertEqual(args.pid, 123)

    def test_trace_command_parses_child_process_option(self):
        args = create_parser().parse_args(
            ["trace", "--pid", "123", "--follow-children"]
        )
        self.assertTrue(args.follow_children)

    def test_trace_command_rejects_invalid_pids(self):
        for value in ("0", "-1", "abc"):
            with self.subTest(value=value):
                with self.assertRaises(SystemExit) as raised:
                    create_parser().parse_args(["trace", "--pid", value])
                self.assertEqual(raised.exception.code, 2)

    def test_trace_command_parses_output_and_quiet_options(self):
        args = create_parser().parse_args(
            [
                "trace",
                "--output",
                "events.log",
                "--quiet",
                "--format",
                "json",
                "--debug",
            ]
        )
        self.assertEqual(args.output, "events.log")
        self.assertTrue(args.quiet)
        self.assertEqual(args.format, "json")
        self.assertTrue(args.debug)

    def test_trace_format_defaults_to_text(self):
        args = create_parser().parse_args(["trace"])
        self.assertEqual(args.format, "text")

    @patch("kernelguard.cli.run_trace")
    def test_trace_passes_json_format_to_controller(self, run_trace):
        exit_code = main(["trace", "--format", "json"])

        self.assertEqual(exit_code, 0)
        run_trace.assert_called_once_with(
            output=None,
            quiet=False,
            output_format="json",
            debug=False,
            pid=None,
            follow_children=False,
        )

    @patch("kernelguard.cli.run_trace")
    def test_trace_passes_pid_to_controller(self, run_trace):
        exit_code = main(["trace", "--pid", "123"])

        self.assertEqual(exit_code, 0)
        run_trace.assert_called_once_with(
            output=None,
            quiet=False,
            output_format="text",
            debug=False,
            pid=123,
            follow_children=False,
        )

    @patch("kernelguard.cli.run_trace")
    def test_trace_passes_follow_children_to_controller(self, run_trace):
        exit_code = main(["trace", "--pid", "123", "--follow-children"])

        self.assertEqual(exit_code, 0)
        run_trace.assert_called_once_with(
            output=None,
            quiet=False,
            output_format="text",
            debug=False,
            pid=123,
            follow_children=True,
        )

    @patch("kernelguard.cli.run_trace")
    def test_follow_children_requires_pid(self, run_trace):
        with self.assertRaises(SystemExit) as raised:
            main(["trace", "--follow-children"])

        self.assertEqual(raised.exception.code, 2)
        run_trace.assert_not_called()

    def test_invalid_trace_format_is_rejected(self):
        with self.assertRaises(SystemExit) as raised:
            create_parser().parse_args(["trace", "--format", "yaml"])

        self.assertEqual(raised.exception.code, 2)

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
