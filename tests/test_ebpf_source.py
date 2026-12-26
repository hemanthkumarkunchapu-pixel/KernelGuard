import re
import unittest
from pathlib import Path


class EbpfSourceTests(unittest.TestCase):
    def test_kernel_types_are_defined_before_includes(self):
        source_path = (
            Path(__file__).resolve().parents[1]
            / "kernelguard"
            / "ebpf"
            / "execve_trace.c"
        )
        source = source_path.read_text()
        preamble = source.split("#include", 1)[0]

        for name in ("bpf_wq", "bpf_task_work"):
            with self.subTest(name=name):
                self.assertRegex(preamble, re.compile(
                    r"\bstruct\s+" + re.escape(name) + r"\s*\{"
                ))


if __name__ == "__main__":
    unittest.main()
