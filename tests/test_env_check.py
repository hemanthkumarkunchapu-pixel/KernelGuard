import unittest
from unittest.mock import patch

from kernelguard.env_check import check_environment


class EnvironmentCheckTests(unittest.TestCase):
    @patch("kernelguard.env_check.importlib.import_module")
    @patch("kernelguard.env_check.os.path.exists")
    @patch("kernelguard.env_check.os.geteuid", create=True)
    @patch("kernelguard.env_check.platform.release")
    @patch("kernelguard.env_check.platform.system")
    def test_environment_passes_on_linux(
        self,
        system,
        release,
        geteuid,
        exists,
        import_module,
    ):
        system.return_value = "Linux"
        release.return_value = "6.8.0-test"
        geteuid.return_value = 0
        exists.side_effect = lambda path: path == "/sys/kernel/btf/vmlinux"
        import_module.return_value = object()

        results = check_environment()

        self.assertEqual([name for name, _, _ in results], [
            "Linux",
            "Kernel version",
            "Root",
            "BCC",
            "BTF or kernel headers",
        ])
        self.assertTrue(all(passed for _, passed, _ in results))

    @patch("kernelguard.env_check.importlib.import_module")
    @patch("kernelguard.env_check.os.path.exists")
    @patch("kernelguard.env_check.os.geteuid", create=True)
    @patch("kernelguard.env_check.platform.release")
    @patch("kernelguard.env_check.platform.system")
    def test_environment_fails_on_windows(
        self,
        system,
        release,
        geteuid,
        exists,
        import_module,
    ):
        system.return_value = "Windows"
        release.return_value = "10"
        geteuid.side_effect = AttributeError
        exists.return_value = False
        import_module.side_effect = ImportError("bcc is unavailable")

        results = check_environment()

        self.assertFalse(results[0][1])
        self.assertFalse(results[2][1])
        self.assertFalse(results[3][1])
        self.assertFalse(results[4][1])

    @patch("kernelguard.env_check.importlib.import_module")
    @patch("kernelguard.env_check.os.path.exists")
    @patch("kernelguard.env_check.os.geteuid", create=True)
    @patch("kernelguard.env_check.platform.release")
    @patch("kernelguard.env_check.platform.system")
    def test_kernel_headers_satisfy_btf_check(
        self,
        system,
        release,
        geteuid,
        exists,
        import_module,
    ):
        system.return_value = "Linux"
        release.return_value = "6.8.0-test"
        geteuid.return_value = 1000
        exists.side_effect = lambda path: path == "/lib/modules/6.8.0-test/build"
        import_module.return_value = object()

        results = check_environment()

        self.assertTrue(results[4][1])
        self.assertIn("/lib/modules/6.8.0-test/build", results[4][2])

    @patch("kernelguard.env_check.importlib.import_module")
    @patch("kernelguard.env_check.os.path.exists")
    @patch("kernelguard.env_check.os.geteuid", create=True)
    @patch("kernelguard.env_check.platform.release")
    @patch("kernelguard.env_check.platform.system")
    def test_environment_passes_linux_check_in_wsl(
        self,
        system,
        release,
        geteuid,
        exists,
        import_module,
    ):
        system.return_value = "Linux"
        release.return_value = "6.18.58.1-microsoft-standard-WSL2"
        geteuid.return_value = 0
        exists.return_value = True
        import_module.return_value = object()

        results = check_environment()

        self.assertTrue(results[0][1])
        self.assertEqual(results[0][2], "Linux")


if __name__ == "__main__":
    unittest.main()
