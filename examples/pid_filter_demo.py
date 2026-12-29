"""Pause, then trigger connect and write events to test PID filtering."""
import os
import socket
import tempfile


def main() -> None:
    print(f"PID: {os.getpid()}", flush=True)
    input("Start the tracer with --pid, then press Enter here...")

    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with socket.create_connection(server.getsockname(), timeout=5):
            print("connect triggered", flush=True)

    with tempfile.NamedTemporaryFile(prefix="kg-pid-demo-") as handle:
        handle.write(b"kernelguard-pid-demo\n")
        handle.flush()
        print("write triggered", flush=True)


if __name__ == "__main__":
    main()
