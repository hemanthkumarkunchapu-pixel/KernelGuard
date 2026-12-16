import contextlib
import datetime
import io
import unittest
from unittest.mock import MagicMock, patch

from kernelguard.controller import TraceError, format_event, run_trace


class EventFormatterTests(unittest.TestCase):
    def test_event_includes_millisecond_time_and_all_fields(self):
        timestamp = datetime.datetime(2025, 1, 2, 3, 4, 5, 678901)

        formatted = format_event(
            timestamp, 123, 45, 1000, "python", "/usr/bin/python"
        )

        self.assertEqual(
            formatted, "03:04:05.678 123 45 1000 python /usr/bin/python"
        )


class TraceErrorTests(unittest.TestCase):
    def test_rejects_non_root(self):
        with patch("kernelguard.controller._is_root", return_value=False):
            with self.assertRaises(TraceError) as raised:
                run_trace()

        self.assertEqual(raised.exception.exit_code, 2)
        self.assertIn("must be run as root", str(raised.exception))

    def test_reports_missing_bcc(self):
        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.importlib.import_module",
                side_effect=ImportError("No module named bcc"),
            ):
                with self.assertRaises(TraceError) as raised:
                    run_trace()

        self.assertEqual(raised.exception.exit_code, 3)
        self.assertIn("BCC is not installed", str(raised.exception))

    def test_compile_failure_shows_first_error_lines_and_doctor(self):
        bcc = MagicMock()
        bcc.BPF.side_effect = RuntimeError(
            "compile line 1\ncompile line 2\ncompile line 3\n"
            "compile line 4\ncompile line 5\ncompile line 6"
        )
        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.importlib.import_module",
                return_value=bcc,
            ):
                with self.assertRaises(TraceError) as raised:
                    run_trace()

        message = str(raised.exception)
        self.assertEqual(raised.exception.exit_code, 4)
        self.assertIn("compile line 1", message)
        self.assertIn("compile line 5", message)
        self.assertNotIn("compile line 6", message)
        self.assertIn("kernelguard doctor", message)

    def test_ctrl_c_cleans_up_and_prints_summary(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        bpf["events"].open_perf_buffer.side_effect = (
            lambda callback, lost_cb: lost_cb(0, 7)
        )
        output = io.StringIO()

        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.importlib.import_module",
                return_value=bcc,
            ):
                with contextlib.redirect_stdout(output):
                    run_trace()

        bpf.cleanup.assert_called_once_with()
        self.assertIn("TIME", output.getvalue())
        self.assertIn("Events lost: 7", output.getvalue())
        self.assertIn(
            "Trace summary: events seen=0, events lost=7, runtime=",
            output.getvalue(),
        )
        bpf["events"].open_perf_buffer.assert_called_once()


if __name__ == "__main__":
    unittest.main()
