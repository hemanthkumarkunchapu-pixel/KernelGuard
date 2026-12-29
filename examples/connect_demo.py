"""Open a local TCP connection so KernelGuard can log a connect event."""
import socket


def main() -> int:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            print(f"connected to 127.0.0.1:{port}", flush=True)
    return port


if __name__ == "__main__":
    main()
