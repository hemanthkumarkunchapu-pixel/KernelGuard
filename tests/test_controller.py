import contextlib
import ctypes
import datetime
import io
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from kernelguard.cli import main
from kernelguard.controller import (
    EVENT_CONNECT,
    EVENT_EXECVE,
    EVENT_WRITE,
    EventRecord,
    TraceError,
    format_connect_event,
    format_connect_event_json,
    format_event,
    format_event_json,
    format_write_event,
    format_write_event_json,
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
        self.assertEqual(ctypes.sizeof(EventRecord), 336)
        c_source = (
            Path(__file__).parents[1]
            / "kernelguard"
            / "ebpf"
            / "execve_trace.c"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "_Static_assert(sizeof(struct kernelguard_event) == "
            f"{ctypes.sizeof(EventRecord)},",
            c_source,
        )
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

    def test_write_parser_decodes_path_byte_count_and_truncation(self):
        event = EventRecord()
        event.event_type = EVENT_WRITE
        event.timestamp_ns = 1_000_000_000
        event.pid = 123
        event.uid = 1000
        event.comm = b"python"
        event.path_components = 3
        filename = (
            b"app.log\0"
            + b"\0" * 24
            + b"log\0"
            + b"\0" * 28
            + b"var\0"
        )
        ctypes.memmove(
            ctypes.addressof(event) + EventRecord.filename.offset,
            filename,
            len(filename),
        )
        event.byte_count = 4096
        event.truncated = 1

        parsed = parse_event(
            ctypes.pointer(event),
            ctypes.sizeof(event),
            datetime.datetime(2025, 1, 2, 3, 4, 5),
            0,
        )

        self.assertEqual(parsed["event"], "write")
        self.assertEqual(parsed["filename"], "/var/log/app.log")
        self.assertEqual(parsed["byte_count"], 4096)
        self.assertTrue(parsed["truncated"])

    def test_write_parser_joins_component_slots_in_path_order(self):
        event = EventRecord()
        event.event_type = EVENT_WRITE
        event.timestamp_ns = 0
        event.path_components = 3
        filename = (
            b"app.log\0" + b"\0" * 24 + b"var\0" + b"\0" * 28 + b"log\0"
        )
        ctypes.memmove(
            ctypes.addressof(event) + EventRecord.filename.offset,
            filename,
            len(filename),
        )

        parsed = parse_event(
            ctypes.pointer(event),
            ctypes.sizeof(event),
            datetime.datetime(2025, 1, 2, 3, 4, 5),
            0,
        )

        self.assertEqual(parsed["filename"], "/log/var/app.log")
        self.assertFalse(parsed["truncated"])

    def test_write_parser_ignores_empty_component_slots(self):
        event = EventRecord()
        event.event_type = EVENT_WRITE
        event.timestamp_ns = 0
        event.path_components = 3
        filename = bytearray(256)
        filename[:32] = b"leaf\0" + b"\0" * 27
        filename[64:96] = b"root\0" + b"\0" * 27
        ctypes.memmove(
            ctypes.addressof(event) + EventRecord.filename.offset,
            bytes(filename),
            len(filename),
        )

        parsed = parse_event(
            ctypes.pointer(event),
            ctypes.sizeof(event),
            datetime.datetime(2025, 1, 2, 3, 4, 5),
            0,
        )

        self.assertEqual(parsed["filename"], "/root/leaf")

    def test_write_parser_preserves_base_name_fallback_format(self):
        event = EventRecord()
        event.event_type = EVENT_WRITE
        event.timestamp_ns = 0
        event.filename = b"app.log"
        event.truncated = 1

        parsed = parse_event(
            ctypes.pointer(event),
            ctypes.sizeof(event),
            datetime.datetime(2025, 1, 2, 3, 4, 5),
            0,
        )

        self.assertEqual(parsed["filename"], "app.log")
        self.assertTrue(parsed["truncated"])

    def test_write_formatters_include_event_details_and_truncation(self):
        timestamp = datetime.datetime(2025, 1, 2, 3, 4, 5, 678901)

        formatted = format_write_event(
            timestamp, 123, 1000, "python", "/var/log/app.log", 4096, True
        )
        formatted_json = format_write_event_json(
            timestamp, 123, 1000, "python", "/var/log/app.log", 4096, True
        )

        self.assertEqual(
            formatted,
            "03:04:05.678 write 123 - 1000 python /var/log/app.log "
            "bytes=4096 truncated=true",
        )
        import json

        event = json.loads(formatted_json)
        self.assertEqual(event["event"], "write")
        self.assertEqual(event["filename"], "/var/log/app.log")
        self.assertEqual(event["byte_count"], 4096)
        self.assertTrue(event["truncated"])


class TraceErrorTests(unittest.TestCase):
    def setUp(self):
        if not hasattr(os, "major"):
            major = patch.object(os, "major", lambda device: 8, create=True)
            minor = patch.object(os, "minor", lambda device: 1, create=True)
            major.start()
            minor.start()
            self.addCleanup(major.stop)
            self.addCleanup(minor.stop)

    def test_rejects_non_root(self):
        with patch("kernelguard.controller._is_root", return_value=False):
            with self.assertRaises(TraceError) as raised:
                run_trace()

        self.assertEqual(raised.exception.exit_code, 2)
        self.assertIn("must be run as root", str(raised.exception))

    def test_missing_pid_fails_before_loading_bpf(self):
        bcc = MagicMock()
        output = io.StringIO()
        with patch("kernelguard.controller._pid_exists", return_value=False):
            with patch(
                "kernelguard.controller.importlib.import_module",
                return_value=bcc,
            ):
                with contextlib.redirect_stderr(output):
                    exit_code = main(["trace", "--pid", "987654"])

        self.assertEqual(exit_code, 1)
        self.assertIn("ERROR: Process with PID 987654 does not exist", output.getvalue())
        bcc.BPF.assert_not_called()

    def test_follow_children_requires_pid(self):
        with self.assertRaises(TraceError) as raised:
            run_trace(follow_children=True)

        self.assertIn("--follow-children requires --pid", str(raised.exception))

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
            lambda callback, lost_cb: lost_cb(7)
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
        source = bcc.BPF.call_args.kwargs["text"]
        self.assertIn(
            f"#define KERNELGUARD_TRACER_TGID {os.getpid()}U",
            source,
        )
        self.assertIn("#define KERNELGUARD_OUTPUT_INODE 0ULL", source)
        self.assertIn("#define KERNELGUARD_OUTPUT_DEVICE 0ULL", source)
        self.assertIn("#define KG_TARGET_TGID 0", source)
        self.assertNotIn("@TRACER_TGID@", source)
        self.assertIn("TIME", output.getvalue())
        self.assertIn("Events lost: 7", output.getvalue())
        self.assertIn(
            "Trace summary: events seen=0, events lost=7, "
            "execve=0, connect=0, write=0, runtime=",
            output.getvalue(),
        )
        self.assertIn("execve=0, connect=0, write=0", output.getvalue())
        self.assertIn("parse_errors=0", output.getvalue())
        bpf["events"].open_perf_buffer.assert_called_once()

    def test_pid_is_substituted_and_shown_in_startup_and_summary(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        output = io.StringIO()

        with patch("kernelguard.controller._pid_exists", return_value=True):
            with patch("kernelguard.controller._is_root", return_value=True):
                with patch(
                    "kernelguard.controller.importlib.import_module",
                    return_value=bcc,
                ):
                    with contextlib.redirect_stdout(output):
                        run_trace(pid=123)

        source = bcc.BPF.call_args.kwargs["text"]
        self.assertIn("#define KG_TARGET_TGID 123", source)
        self.assertNotIn("@TARGET_TGID@", source)
        self.assertIn(
            "Tracing execve, tcp_connect, and vfs_write events for PID 123;",
            output.getvalue(),
        )
        self.assertIn("Trace summary:", output.getvalue())
        self.assertIn("pid=123", output.getvalue())

    def test_follow_children_seeds_pid_map_and_sets_bpf_constant(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        pid_map = MagicMock()
        bpf.__getitem__.side_effect = lambda name: (
            pid_map if name == "target_pids" else MagicMock()
        )
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        output = io.StringIO()

        with patch("kernelguard.controller._pid_exists", return_value=True):
            with patch("kernelguard.controller._is_root", return_value=True):
                with patch(
                    "kernelguard.controller.importlib.import_module",
                    return_value=bcc,
                ):
                    with contextlib.redirect_stdout(output):
                        run_trace(pid=123, follow_children=True)

        key, value = pid_map.__setitem__.call_args.args
        self.assertEqual(key.value, 123)
        self.assertEqual(value.value, 1)
        source = bcc.BPF.call_args.kwargs["text"]
        self.assertIn("#define KG_FOLLOW_CHILDREN 1", source)
        self.assertNotIn("@FOLLOW_CHILDREN@", source)
        self.assertIn("and its child processes", output.getvalue())
        self.assertIn("follow_children=true", output.getvalue())

    def test_follow_children_map_error_cleans_up_and_reports_failure(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        pid_map = MagicMock()
        pid_map.__setitem__.side_effect = RuntimeError("map unavailable")
        bpf.__getitem__.side_effect = lambda name: (
            pid_map if name == "target_pids" else MagicMock()
        )

        with patch("kernelguard.controller._pid_exists", return_value=True):
            with patch("kernelguard.controller._is_root", return_value=True):
                with patch(
                    "kernelguard.controller.importlib.import_module",
                    return_value=bcc,
                ):
                    with self.assertRaises(TraceError) as raised:
                        run_trace(pid=123, follow_children=True)

        self.assertEqual(raised.exception.exit_code, 4)
        self.assertIn("Could not initialize PID tracking", str(raised.exception))
        bpf.cleanup.assert_called_once_with()

    def test_ctrl_c_inside_event_callback_cleans_up_and_prints_summary(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        bpf["events"].open_perf_buffer.side_effect = (
            lambda callback, lost_cb: callback(0, None, 0)
        )
        bpf.perf_buffer_poll.side_effect = AssertionError(
            "polling should stop after the callback receives Ctrl-C"
        )
        output = io.StringIO()

        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.parse_event",
                side_effect=KeyboardInterrupt,
            ):
                with patch(
                    "kernelguard.controller.importlib.import_module",
                    return_value=bcc,
                ):
                    with contextlib.redirect_stdout(output):
                        run_trace()

        bpf.cleanup.assert_called_once_with()
        self.assertIn("Trace summary: events seen=0", output.getvalue())
        self.assertIn("parse_errors=0", output.getvalue())

    def test_ctrl_c_inside_write_formatter_cleans_up_and_prints_summary(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        event = {
            "event": "write",
            "timestamp": datetime.datetime(2025, 1, 2, 3, 4, 5),
            "pid": 123,
            "uid": 1000,
            "comm": "python",
            "filename": "/tmp/output.txt",
            "byte_count": 1,
            "truncated": False,
        }
        bpf["events"].open_perf_buffer.side_effect = (
            lambda callback, lost_cb: callback(0, None, 1)
        )
        bpf.perf_buffer_poll.side_effect = AssertionError(
            "polling should stop after the callback receives Ctrl-C"
        )
        output = io.StringIO()

        with patch("kernelguard.controller._is_root", return_value=True):
            with patch(
                "kernelguard.controller.parse_event",
                return_value=event,
            ):
                with patch(
                    "kernelguard.controller.format_write_event_json",
                    side_effect=KeyboardInterrupt,
                ):
                    with patch(
                        "kernelguard.controller.importlib.import_module",
                        return_value=bcc,
                    ):
                        with contextlib.redirect_stdout(output):
                            run_trace(output_format="json")

        bpf.cleanup.assert_called_once_with()
        self.assertIn("Trace summary: events seen=1", output.getvalue())
        self.assertIn("write=1", output.getvalue())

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

    def test_summary_counts_all_event_types(self):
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
        write_event = EventRecord()
        write_event.event_type = EVENT_WRITE
        write_event.timestamp_ns = 0
        write_event.pid = 789
        write_event.uid = 1000
        write_event.comm = b"python"
        write_event.filename = b"/tmp/output.txt"
        write_event.byte_count = 512

        def open_perf_buffer(callback, lost_cb):
            callback(0, ctypes.pointer(exec_event), ctypes.sizeof(exec_event))
            callback(
                0, ctypes.pointer(connect_event), ctypes.sizeof(connect_event)
            )
            callback(0, ctypes.pointer(write_event), ctypes.sizeof(write_event))
            lost_cb(2)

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
            "write 789 - 1000 python /tmp/output.txt bytes=512",
            output.getvalue(),
        )
        self.assertIn(
            "Trace summary: events seen=3, events lost=2, execve=1, "
            "connect=1, write=1, runtime=",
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

    def test_output_file_identity_is_substituted_into_bpf_source(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        bpf.perf_buffer_poll.side_effect = KeyboardInterrupt
        output = io.StringIO()
        debug_output = io.StringIO()
        fstat_results = []
        real_fstat = os.fstat

        def capture_fstat(file_descriptor):
            result = real_fstat(file_descriptor)
            fstat_results.append((file_descriptor, result))
            return result

        with tempfile.TemporaryDirectory() as directory:
            output_path = os.path.join(directory, "events.log")
            with patch("kernelguard.controller._is_root", return_value=True):
                with patch(
                    "kernelguard.controller.os.fstat",
                    side_effect=capture_fstat,
                ) as fstat:
                    with patch(
                        "kernelguard.controller.importlib.import_module",
                        return_value=bcc,
                    ):
                        with contextlib.redirect_stdout(output):
                            with contextlib.redirect_stderr(debug_output):
                                run_trace(output=output_path, debug=True)

            self.assertEqual(fstat.call_count, 1)
            self.assertEqual(len(fstat_results), 1)
            file_descriptor, output_stat = fstat_results[0]
            self.assertGreater(file_descriptor, 0)
            source = bcc.BPF.call_args.kwargs["text"]

        self.assertIn(
            f"#define KERNELGUARD_OUTPUT_INODE {output_stat.st_ino}ULL",
            source,
        )
        self.assertIn(
            "#define KERNELGUARD_OUTPUT_DEVICE "
            f"{(os.major(output_stat.st_dev) << 20) | os.minor(output_stat.st_dev)}ULL",
            source,
        )
        self.assertIn(
            f"#define KERNELGUARD_TRACER_TGID {os.getpid()}U",
            source,
        )
        self.assertIn(
            f"#define KERNELGUARD_TRACER_TGID {os.getpid()}U",
            debug_output.getvalue(),
        )
        self.assertIn(
            f"#define KERNELGUARD_OUTPUT_INODE {output_stat.st_ino}ULL",
            debug_output.getvalue(),
        )
        self.assertIn(
            "#define KERNELGUARD_OUTPUT_DEVICE "
            f"{(os.major(output_stat.st_dev) << 20) | os.minor(output_stat.st_dev)}ULL",
            debug_output.getvalue(),
        )

    def test_self_write_event_is_skipped_but_other_pid_is_written(self):
        bcc = MagicMock()
        bpf = bcc.BPF.return_value
        terminal_output = io.StringIO()

        with tempfile.TemporaryDirectory() as directory:
            output_path = os.path.join(directory, "trace_out.jsonl")
            self_event = EventRecord()
            self_event.event_type = EVENT_WRITE
            self_event.timestamp_ns = 0
            self_event.pid = os.getpid()
            self_event.uid = 1000
            self_event.comm = b"python"
            self_event.filename = os.fsencode(output_path)
            self_event.byte_count = 1024

            other_event = EventRecord()
            other_event.event_type = EVENT_WRITE
            other_event.timestamp_ns = 0
            other_event.pid = os.getpid() + 1
            other_event.uid = 1000
            other_event.comm = b"python"
            other_event.filename = b"/tmp/other.txt"
            other_event.byte_count = 12

            def open_perf_buffer(callback, lost_cb):
                callback(0, ctypes.pointer(self_event), ctypes.sizeof(self_event))
                callback(0, ctypes.pointer(other_event), ctypes.sizeof(other_event))

            bpf["events"].open_perf_buffer.side_effect = open_perf_buffer
            bpf.perf_buffer_poll.side_effect = KeyboardInterrupt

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

        self.assertEqual(len(lines), 1)
        self.assertIn('"pid": %d' % (os.getpid() + 1), lines[0])
        self.assertIn('"filename": "/tmp/other.txt"', lines[0])
        self.assertNotIn("trace_out.jsonl", "\n".join(lines))
        self.assertIn("Trace summary: events seen=1", terminal_output.getvalue())
        self.assertIn("write=1", terminal_output.getvalue())
        self.assertIn("self_skipped=1", terminal_output.getvalue())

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
        self.assertIn(
            "Tracing execve, tcp_connect, and vfs_write events",
            terminal_output,
        )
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
