"""Write to a temporary file so KernelGuard can log a vfs_write event."""
import tempfile

PAYLOAD = b"kernelguard-write-demo\n"


def main() -> None:
    with tempfile.NamedTemporaryFile(prefix="kg-demo-") as handle:
        handle.write(PAYLOAD)
        handle.flush()
        print(f"wrote {len(PAYLOAD)} bytes to {handle.name}", flush=True)


if __name__ == "__main__":
    main()
