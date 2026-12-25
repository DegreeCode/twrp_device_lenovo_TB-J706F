"""Release v1.0.1 invariants: version wiring, virt suite alignment, docs, and tools."""

from pathlib import Path
import py_compile
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class V1ReleaseTest(unittest.TestCase):
    def test_v1_version_and_verifier(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertIn("TW_DEVICE_VERSION := J706F-v1.0.1\n", board)

        verifier = (ROOT / "verify_source.py").read_text()
        choice_line = next(
            line for line in verifier.splitlines()
            if "parser.add_argument('--version'" in line
        )
        self.assertIn("'v1.0'", choice_line)
        self.assertIn("'v1.0.1'", choice_line)
        self.assertIn("default='v1.0.1'", choice_line)
        self.assertIn('v1_0 = args.version in ("v1.0", "v1.0.1")', verifier)
        self.assertIn('v1_0_1 = args.version == "v1.0.1"', verifier)
        self.assertIn("if v1_0:\n        beta6 = 3", verifier)

    def test_virt_suite_policy_alignment_and_syntax(self):
        suite = (ROOT / "tests/virt/suite.py").read_text()
        policy = (ROOT / "tests/virt/policy.sh").read_text()
        isolation = (ROOT / "tests/virt/isolation.sh").read_text()

        marker = "PASS 2-tier policy enforced controlled writes and protected partitions"
        self.assertIn(marker, suite)
        self.assertIn(marker, policy)
        self.assertIn("J706F: controlled update-binary ZIP allowed", policy)
        self.assertIn("J706F: OTA envelope verified, installation disabled", policy)
        self.assertIn("j706f-wipe --check-policy", policy)
        self.assertIn("J706F: controlled factory reset failed:", policy)
        self.assertIn("fscrypt_v1_parser=ready", isolation)

        for script in sorted((ROOT / "tests/virt").glob("*.sh")):
            subprocess.run(["sh", "-n", str(script)], check=True)
        for pyfile in sorted((ROOT / "tests/virt").glob("*.py")):
            py_compile.compile(str(pyfile), doraise=True)

    def test_audit_tools_compile_and_docs_complete(self):
        for pyfile in sorted((ROOT / "tools").glob("*.py")):
            py_compile.compile(str(pyfile), doraise=True)

        readme = (ROOT / "README.md").read_text()
        for required in (
            "J706F-v1.0.1",
            "verify_source.py --version v1.0.1",
            "ALLOW_MISSING_DEPENDENCIES=true",
            "j706f-bootctl",
            "j706f-profile",
            "j706f-wipe",
            "j706f-decrypt",
            "Emergency Recovery",
            "Known Limitations",
        ):
            self.assertIn(required, readme)

        todo = (ROOT / "TODO.md").read_text()
        self.assertIn("[x]", todo)
        self.assertIn("microSD", todo)
        self.assertIn("fastboot", todo.lower())


if __name__ == "__main__":
    unittest.main()
