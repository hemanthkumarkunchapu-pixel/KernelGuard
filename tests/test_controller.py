import contextlib
import ctypes
import datetime
import io
import os
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from kernelguard.cli import main
from kernelguard.controller import (
    EVENT_CONNECT,
    EVENT_EXECVE,
    EventRecord,
    TraceError,
    format_connect_event,
    format_connect_event_json,
    format_event,
    format_event_json,
    parse_event,
    run_trace,
)


class EventFormatterTests(unittest.TestCase):
    def test_event_includes_millisecond_time_and_all_fields(self):
        timestamp = datetime.datetime(2025, 1, 2, 3, 4, 5, 678901)

        formatted = format_event(
            timestamp, 123, 45, 1000, "python", "/usr/bin/python"
        )

        self.assertEqual(
            formatted, "03:04:05.678 execve 123 45 1000 python /usr/bin/python"
        )

    def test_json_formatter_emits_expected_fields_and_timestamp(self):
        timestamp = datetime.datetime(2025, 1, 2, 3, 4, 5, 678901)

        formatted = format_event_json(
            timestamp, 123, 45, 1000, "python", "/usr/bin/python"
        )

        import json

        event = json.loads(formatted)
        self.assertEqual(
            set(event),
            {"timestamp", "event", "pid", "ppid", "uid", "comm", "filename"},
        )
        self.assertEqual(event["timestamp"], "2025-01-02T03:04:05.678")
        self.assertEqual(event["event"], "execve")
        self.assertEqual(event["pid"], 123)
        self.assertEqual(event["filename"], "/usr/bin/python")

    def test_connect_parser_decodes_ipv4_and_network_order_port(self):
        event = EventRecord()
        event.event_type = EVENT_CONNECT
        event.timestamp_ns = 1_000_000_000
        event.pid = 123
        event.uid = 1000
        event.comm = b"python"
        event.family = socket.AF_INET
        event.destination_port_be = socket.htons(443)
        event.destination[:4] = socket.inet_pton(socket.AF_INET, "203.0.113.7")

        parsed = parse_event(
            ctypes.pointer(event),
            ctypes.sizeof(event),
            datetime.datetime(2025, 1, 2, 3, 4, 5),
            0,
        )

        self.assertEqual(parsed["event"], "connect")
        self.assertEqual(parsed["timestamp"], datetime.datetime(2025, 1, 2, 3, 4, 6))
        self.assertEqual(parsed["family"], "IPv4")
        self.assertEqual(parsed["destination_address"], "203.0.113.7")
        self.assertEqual(parsed["destination_port"], 443)

    def test_connect_parser_decodes_ipv6_destination(self):
        event = EventRecord()
        event.event_type = EVENT_CONNECT
        event.timestamp_ns = 0
        event.family = socket.AF_INET6
        event.destination_port_be = socket.htons(8443)
        event.destination[:] = socket.inet_pton(
            socket.AF_INET6, "2001:db8::1"
        )

        parsed = parse_event(
            ctypes.pointer(event),
            ctypes.sizeof(event),
            datetime.datetime(2025, 1, 2, 3, 4, 5),
            0,
        )

        self.assertEqual(parsed["family"], "IPv6")
        self.assertEqual(parsed["destination_address"], "2001:db8::1")
        self.assertEqual(parsed["destination_port"], 8443)

    def test_shared_layout_parses_each_event_type_at_its_full_size(self):
        self.assertEqual(ctypes.sizeof(EventRecord), 320)
        wall_clock = datetime.datetime(2025, 1, 2, 3, 4, 5)

        exec_event = EventRecord()
        exec_event.event_type = EVENT_EXECVE
        exec_event.timestamp_ns = 1_000_000_000
        exec_event.pid = 123
        exec_event.ppid = 45
        exec_event.uid = 1000
        exec_event.comm = b"python"
        exec_event.filename = b"/usr/bin/python"
        parsed_exec = parse_event(
            ctypes.pointer(exec_event),
            ctypes.sizeof(exec_event),
            wall_clock,
            0,
        )

        connect_event = EventRecord()
        connect_event.event_type = EVENT_CONNECT
        connect_event.timestamp_ns = 1_000_000_000
        connect_event.pid = 456
        connect_event.uid = 1000
        connect_event.comm = b"curl"
        connect_event.family = socket.AF_INET
        connect_event.destination_port_be = socket.htons(443)
        connect_event.destination[:4] = socket.inet_pton(
            socket.AF_INET, "203.0.113.7"
        )
        parsed_connect = parse_event(
            ctypes.pointer(connect_event),
            ctypes.sizeof(connect_event),
            wall_clock,
            0,
        )

        self.assertEqual(parsed_exec["event"], "execve")
        self.assertEqual(parsed_exec["filename"], "/usr/bin/python")
        self.assertEqual(parsed_connect["event"], "connect")
        self.assertEqual(parsed_connect["destination_port"], 443)

    def test_parser_ignores_trailing_perf_buffer_padding(self):
        event = EventRecord()
        event.event_type = EVENT_EXECVE
        event.timestamp_ns = 1_000_000_000
        event.pid = 123
        event.ppid = 45
        event.uid = 1000
        event.comm = b"python"
        event.filename = b"/usr/bin/python"
        event_size = ctypes.sizeof(EventRecord)
        padded_data = ctypes.create_string_buffer(
            ctypes.string_at(ctypes.byref(event), event_size) + b"\x00" * 4
        )
        wall_clock = datetime.datetime(2025, 1, 2, 3, 4, 5)

        parsed_exact = parse_event(
            ctypes.byref(event),
            event_size,
            wall_clock,
            0,
        )
        parsed_padded = parse_event(
            ctypes.cast(padded_data, ctypes.c_void_p),
            event_size + 4,
            wall_clock,
            0,
        )

        self.assertEqual(parsed_padded, parsed_exact)

    def test_connect_formatters_include_event_and_destination_fields(self):
        timestamp = datetime.datetime(2025, 1, 2, 3, 4, 5, 678901)

        formatted = format_connect_event(
            timestamp, 123, 1000, "curl", "IPv6", "2001:db8::1", 443
        )
        formatted_json = format_connect_event_json(
            timestamp, 123, 1000, "curl", "IPv6", "2001:db8::1", 443
        )

        self.assertEqual(
            formatted,
            "03:04:05.678 connect 123 - 1000 curl IPv6 [2001:db8::1]:443",
        )
        import json

        event = json.loads(formatted_json)
        self.assertEqual(event["event"], "connect")
        self.assertEqual(event["family"], "IPv6")
        self.assertEqual(event["destination_address"], "2001:db8::1")
        self.assertEqual(event["destination_port"], 443)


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
            "Trace summary: events seen=0, events lost=7, "
            "execve=0, connect=0, runtime=",
            output.getvalue(),
        )
        self.assertIn("execve=0, connect=0", output.getvalue())
        self.assertIn("parse_errors=0", output.getvalue())
        bpf["events"].open_perf_buffer.assert_called_once()

    def test_short_event_increments_parse_errors_without_raising(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        event = EventRecord()
        event.event_type = EVENT_EXECVE
        bpf["events"].open_perf_buffer.side_effect = (
            lambda callback, lost_cb: callback(
                0, ctypes.pointer(event), ctypes.sizeof(EventRecord) - 1
            )
        )
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        output = io.StringIO()

        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.importlib.import_module",
                return_value=bcc,
            ):
                with contextlib.redirect_stdout(output):
                    run_trace()

        self.assertIn("Trace summary: events seen=0", output.getvalue())
        self.assertIn("parse_errors=1", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    def test_summary_counts_both_event_types(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        exec_event = EventRecord()
        exec_event.event_type = EVENT_EXECVE
        exec_event.timestamp_ns = 0
        exec_event.pid = 123
        exec_event.ppid = 45
        exec_event.uid = 1000
        exec_event.comm = b"python"
        exec_event.filename = b"/usr/bin/python"
        connect_event = EventRecord()
        connect_event.event_type = EVENT_CONNECT
        connect_event.timestamp_ns = 0
        connect_event.pid = 456
        connect_event.uid = 1000
        connect_event.comm = b"curl"
        connect_event.family = socket.AF_INET
        connect_event.destination_port_be = socket.htons(443)
        connect_event.destination[:4] = socket.inet_pton(
            socket.AF_INET, "203.0.113.7"
        )

        def open_perf_buffer(callback, lost_cb):
            callback(0, ctypes.pointer(exec_event), ctypes.sizeof(exec_event))
            callback(
                0, ctypes.pointer(connect_event), ctypes.sizeof(connect_event)
            )
            lost_cb(0, 2)

        bpf["events"].open_perf_buffer.side_effect = open_perf_buffer
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        output = io.StringIO()

        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.importlib.import_module",
                return_value=bcc,
            ):
                with contextlib.redirect_stdout(output):
                    run_trace()

        self.assertIn(
            "execve 123 45 1000 python /usr/bin/python", output.getvalue()
        )
        self.assertIn(
            "connect 456 - 1000 curl IPv4 203.0.113.7:443",
            output.getvalue(),
        )
        self.assertIn(
            "Trace summary: events seen=2, events lost=2, execve=1, connect=1, runtime=",
            output.getvalue(),
        )

    def test_output_appends_header_and_events(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        event = EventRecord()
        event.event_type = EVENT_EXECVE
        event.timestamp_ns = 0
        event.pid = 123
        event.ppid = 45
        event.uid = 1000
        event.comm = b"python"
        event.filename = b"/usr/bin/python"
        event_pointer = ctypes.pointer(event)

        def open_perf_buffer(callback, lost_cb):
            callback(0, event_pointer, ctypes.sizeof(event))

        bpf["events"].open_perf_buffer.side_effect = open_perf_buffer
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        output = io.StringIO()

        with tempfile.TemporaryDirectory() as directory:
            output_path = os.path.join(directory, "events.log")
            with open(output_path, "w", encoding="utf-8") as event_file:
                event_file.write("previous line\n")
            with patch("kernelguard.controller._is_root", return_value=True):
                with patch(
                    "kernelguard.controller.importlib.import_module",
                    return_value=bcc,
                ):
                    with contextlib.redirect_stdout(output):
                        run_trace(output=output_path)

            with open(output_path, encoding="utf-8") as event_file:
                contents = event_file.read()

        self.assertTrue(contents.startswith("previous line\n"))
        self.assertIn("TIME", contents)
        self.assertIn("123 45 1000 python /usr/bin/python", contents)
        self.assertIn(f"Output file: {output_path}", output.getvalue())
        self.assertIn(f"output={output_path}", output.getvalue())

    def test_json_output_emits_jsonl_without_text_header(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        event = EventRecord()
        event.event_type = EVENT_EXECVE
        event.timestamp_ns = 0
        event.pid = 123
        event.ppid = 45
        event.uid = 1000
        event.comm = b"python"
        event.filename = b"/usr/bin/python"

        def open_perf_buffer(callback, lost_cb):
            callback(0, ctypes.pointer(event), ctypes.sizeof(event))

        bpf["events"].open_perf_buffer.side_effect = open_perf_buffer
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        terminal_output = io.StringIO()

        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.importlib.import_module",
                return_value=bcc,
            ):
                with contextlib.redirect_stdout(terminal_output):
                    run_trace(output_format="json")

        lines = terminal_output.getvalue().splitlines()
        json_lines = [line for line in lines if line.startswith("{")]

        self.assertEqual(len(json_lines), 1)
        import json

        event_data = json.loads(json_lines[0])
        self.assertEqual(
            set(event_data),
            {"timestamp", "event", "pid", "ppid", "uid", "comm", "filename"},
        )
        self.assertEqual(event_data["event"], "execve")
        self.assertEqual(event_data["pid"], 123)
        self.assertEqual(event_data["filename"], "/usr/bin/python")
        self.assertNotIn("TIME", terminal_output.getvalue())

    def test_json_output_skips_header_and_writes_jsonl_to_file(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        event = EventRecord()
        event.event_type = EVENT_EXECVE
        event.timestamp_ns = 0
        event.pid = 123
        event.ppid = 45
        event.uid = 1000
        event.comm = b"python"
        event.filename = b"/usr/bin/python"

        def open_perf_buffer(callback, lost_cb):
            callback(0, ctypes.pointer(event), ctypes.sizeof(event))

        bpf["events"].open_perf_buffer.side_effect = open_perf_buffer
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        terminal_output = io.StringIO()

        with tempfile.TemporaryDirectory() as directory:
            output_path = os.path.join(directory, "events.jsonl")
            with patch("kernelguard.controller._is_root", return_value=True):
                with patch(
                    "kernelguard.controller.importlib.import_module",
                    return_value=bcc,
                ):
                    with contextlib.redirect_stdout(terminal_output):
                        run_trace(
                            output=output_path,
                            quiet=True,
                            output_format="json",
                        )

            with open(output_path, encoding="utf-8") as event_file:
                lines = event_file.read().splitlines()

        import json

        self.assertEqual(len(lines), 1)
        self.assertEqual(
            set(json.loads(lines[0])),
            {"timestamp", "event", "pid", "ppid", "uid", "comm", "filename"},
        )
        self.assertNotIn("TIME", terminal_output.getvalue())
        self.assertNotIn("/usr/bin/python", terminal_output.getvalue())
        self.assertIn("Trace summary: events seen=1", terminal_output.getvalue())

    def test_quiet_suppresses_events_but_prints_summary(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        event = EventRecord()
        event.event_type = EVENT_EXECVE
        event.timestamp_ns = 0
        event.pid = 123
        event.ppid = 45
        event.uid = 1000
        event.comm = b"python"
        event.filename = b"/usr/bin/python"

        def open_perf_buffer(callback, lost_cb):
            callback(0, ctypes.pointer(event), ctypes.sizeof(event))

        bpf["events"].open_perf_buffer.side_effect = open_perf_buffer
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        output = io.StringIO()

        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.importlib.import_module",
                return_value=bcc,
            ):
                with contextlib.redirect_stdout(output):
                    run_trace(quiet=True)

        terminal_output = output.getvalue()
        self.assertIn("Tracing execve and tcp_connect events", terminal_output)
        self.assertIn("Trace summary: events seen=1", terminal_output)
        self.assertNotIn("TIME", terminal_output)
        self.assertNotIn("/usr/bin/python", terminal_output)

    def test_unwritable_output_fails_before_loading_bpf(self):
        bcc = MagicMock()
        output = io.StringIO()

        with tempfile.TemporaryDirectory() as directory:
            output_path = os.path.join(directory, "missing", "events.log")
            with patch("kernelguard.controller._is_root", return_value=True):
                with patch(
                    "kernelguard.controller.importlib.import_module",
                    return_value=bcc,
                ):
                    with contextlib.redirect_stderr(output):
                        exit_code = main(["trace", "--output", output_path])

        self.assertEqual(exit_code, 1)
        self.assertIn("Could not open output file", output.getvalue())
        bcc.BPF.assert_not_called()


if __name__ == "__main__":
    unittest.main()
