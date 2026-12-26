"""End-to-end check of `kernelguard trace --pid`.

Run as root (any directory):
    sudo python3 tools/pid_filter_check.py

It starts a demo process that waits, traces only that process, lets it write
three files and make one TCP connection, makes writes from a different process,
stops the tracer and checks the recorded events.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEMO_CODE = """
import socket, sys
port = int(sys.argv[1])
sys.stdin.readline()
for n in "abc":
    with open("/tmp/kg_demo_%s.txt" % n, "w") as f:
        f.write(n)
s = socket.socket()
s.connect(("127.0.0.1", port))
s.close()
"""


def read_text(path):
    with open(path, errors="replace") as f:
        return f.read()


def wait_for(path, text, timeout, proc):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return text in read_text(path)
        if text in read_text(path):
            return True
        time.sleep(0.5)
    return False


def main():
    if os.geteuid() != 0:
        print("FAIL: run as root: sudo python3 tools/pid_filter_check.py")
        return 2

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    port = listener.getsockname()[1]

    demo = subprocess.Popen(
        [sys.executable, "-c", DEMO_CODE, str(port)], stdin=subprocess.PIPE
    )
    log = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
    log_path = log.name
    tracer = subprocess.Popen(
        [sys.executable, "-m", "kernelguard", "trace", "--format", "json",
         "--pid", str(demo.pid)],
        cwd=REPO_ROOT, stdout=log, stderr=subprocess.STDOUT,
    )
    ok = False
    try:
        if not wait_for(log_path, "Tracing", 120, tracer):
            text = read_text(log_path)
            errors = [l for l in text.splitlines() if "error" in l.lower()]
            print("FAIL: the tracer did not start. First error lines:")
            print("\n".join(errors[:8]) or text[-1500:])
            return 1

        demo.stdin.write(b"\n")
        demo.stdin.flush()
        demo.stdin.close()
        subprocess.run(
            ["bash", "-c", "for i in 1 2 3; do echo o > /tmp/kg_other_$i.txt; done"]
        )
        demo.wait(timeout=30)
        time.sleep(2)
        tracer.send_signal(signal.SIGINT)
        tracer.wait(timeout=20)
        ok = True
    except Exception as exc:
        print("FAIL:", exc)
        return 1
    finally:
        for proc in (demo, tracer):
            if proc.poll() is None:
                proc.kill()
        listener.close()
        log.close()
        for i in "abc":
            for prefix in ("kg_demo_%s.txt",):
                try:
                    os.remove("/tmp/" + prefix % i)
                except OSError:
                    pass
        for i in "123":
            try:
                os.remove("/tmp/kg_other_%s.txt" % i)
            except OSError:
                pass

    events, summary = [], []
    for line in read_text(log_path).splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
        elif line.startswith("Trace summary"):
            summary.append(line)

    pid = demo.pid
    wrote = {
        os.path.basename(e.get("filename", ""))
        for e in events
        if e.get("event") == "write" and e.get("pid") == pid
    }
    checks = []
    for name in ("kg_demo_a.txt", "kg_demo_b.txt", "kg_demo_c.txt"):
        checks.append(("write event for %s" % name, name in wrote))
    connects = [
        e for e in events
        if e.get("event") == "connect" and e.get("pid") == pid
        and e.get("destination_address") == "127.0.0.1"
        and e.get("destination_port") == port
    ]
    checks.append(("connect event to 127.0.0.1:%d" % port, bool(connects)))
    others = [e for e in events if e.get("pid") != pid]
    checks.append(("no events from other processes (%d found)" % len(others), not others))
    checks.append((
        "no kg_other file in any event",
        not any("kg_other" in json.dumps(e) for e in events),
    ))

    print("Traced PID %d, %d events recorded" % (pid, len(events)))
    for line in summary:
        print(line)
    all_ok = True
    for label, passed in checks:
        print(("PASS  " if passed else "FAIL  ") + label)
        all_ok = all_ok and passed
    print("RESULT: " + ("PASS" if all_ok else "FAIL"))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
