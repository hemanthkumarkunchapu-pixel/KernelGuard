import importlib
import os
import platform
from typing import List, Tuple


CheckResult = Tuple[str, bool, str]


def check_environment() -> List[CheckResult]:
    results: List[CheckResult] = []

    system = platform.system()
    kernel_release = platform.release()
    is_linux = system == "Linux"
    results.append(("Linux", is_linux, system or "Unknown"))

    kernel_passed = bool(kernel_release)
    results.append(
        (
            "Kernel version",
            kernel_passed,
            kernel_release or "Unable to determine kernel version",
        )
    )

    try:
        is_root = os.geteuid() == 0
    except (AttributeError, OSError):
        is_root = False
    results.append(
        (
            "Root",
            is_root,
            "Running as root" if is_root else "Not running as root",
        )
    )

    try:
        importlib.import_module("bcc")
        bcc_passed = True
        bcc_detail = "bcc import succeeded"
    except ImportError as exc:
        bcc_passed = False
        bcc_detail = f"bcc import failed: {exc}"
    results.append(("BCC", bcc_passed, bcc_detail))

    btf_path = "/sys/kernel/btf/vmlinux"
    has_btf = os.path.exists(btf_path)
    header_paths = []
    if kernel_release:
        header_paths = [
            f"/lib/modules/{kernel_release}/build",
            f"/usr/src/linux-headers-{kernel_release}",
        ]
    has_headers = any(os.path.exists(path) for path in header_paths)

    if has_btf:
        btf_detail = btf_path
    elif has_headers:
        btf_detail = next(path for path in header_paths if os.path.exists(path))
    else:
        btf_detail = "BTF file and kernel headers not found"
    results.append(
        (
            "BTF or kernel headers",
            has_btf or has_headers,
            btf_detail,
        )
    )

    return results
