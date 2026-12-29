"""Run a child program so KernelGuard can log an execve event."""
import subprocess


def main() -> None:
    subprocess.run(["/bin/echo", "kernelguard-exec-demo"], check=True)


if __name__ == "__main__":
    main()
