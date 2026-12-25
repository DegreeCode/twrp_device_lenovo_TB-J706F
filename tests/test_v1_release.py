"""Release v1.1.0 invariants: version wiring, Korean language pack, virt suite alignment, docs, and tools."""

from pathlib import Path
import py_compile
import subprocess
import xml.etree.ElementTree as ET
import unittest

ROOT = Path(__file__).resolve().parents[1]


class V1ReleaseTest(unittest.TestCase):
    def test_v1_version_and_verifier(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertIn("TW_DEVICE_VERSION := J706F-v1.1.0\n", board)
        self.assertIn("TW_EXTRA_LANGUAGES := true\n", board)

        verifier = (ROOT / "verify_source.py").read_text()
        choice_line = next(
            line for line in verifier.splitlines()
            if "parser.add_argument('--version'" in line
        )
        self.assertIn("'v1.0'", choice_line)
        self.assertIn("'v1.0.1'", choice_line)
        self.assertIn("'v1.0.2'", choice_line)
        self.assertIn("'v1.1.0'", choice_line)
        self.assertIn("default='v1.1.0'", choice_line)
        self.assertIn('v1_0 = args.version in ("v1.0", "v1.0.1", "v1.0.2", "v1.1.0")', verifier)
        self.assertIn('v1_0_1 = args.version in ("v1.0.1", "v1.0.2", "v1.1.0")', verifier)
        self.assertIn('v1_0_2 = args.version in ("v1.0.2", "v1.1.0")', verifier)
        self.assertIn('v1_1 = args.version == "v1.1.0"', verifier)
        self.assertIn("if v1_0:\n        beta6 = 3", verifier)
        self.assertIn("writable_media=v1_1", verifier)

    def test_korean_language_pack_complete_and_valid(self):
        ko_path = ROOT / "recovery/root/twres/languages/ko.xml"
        ko_root = ET.fromstring(ko_path.read_text(encoding="utf-8"))
        display = ko_root.findtext("./display")
        self.assertEqual(display, "Korean")
        fonts = {
            r.get("name"): r.get("filename")
            for r in ko_root.findall("./resources/resource[@type='fontoverride']")
        }
        for slot in ("font_l", "font_m", "font_s", "fixed"):
            self.assertEqual(fonts.get(slot), "DroidSansFallback.ttf")
        ko_strings = {
            s.get("name"): (s.text or "")
            for s in ko_root.findall("./resources/string")
        }
        self.assertGreaterEqual(len(ko_strings), 500)
        self.assertIn("yes", ko_strings["yes_continue"].lower())
        en_path = ROOT.parent / "work/bootable_recovery/gui/theme/common/languages/en.xml"
        if en_path.is_file():
            en_root = ET.fromstring(en_path.read_text(encoding="utf-8"))
            en_strings = {
                s.get("name"): (s.text or "")
                for s in en_root.findall("./resources/string")
            }
            self.assertEqual(set(ko_strings.keys()), set(en_strings.keys()))
            for key, en_val in en_strings.items():
                ko_val = ko_strings[key]
                for ph in ("{1}", "{2}", "%tw_cpu_temp%", "%tw_battery%", "%tw_active_slot%",
                           "%tw_version%", "%tw_file%", "%llu", "%i%%"):
                    if ph in en_val:
                        self.assertIn(ph, ko_val, f"Missing placeholder {ph} in ko.xml key={key}")

    def test_virt_suite_policy_alignment_and_syntax(self):
        suite = (ROOT / "tests/virt/suite.py").read_text()
        policy = (ROOT / "tests/virt/policy.sh").read_text()
        isolation = (ROOT / "tests/virt/isolation.sh").read_text()

        marker = "PASS 2-tier policy enforced controlled writes and protected partitions"
        self.assertIn(marker, suite)
        self.assertIn(marker, policy)
        self.assertIn("J706F: controlled update-binary ZIP allowed", policy)
        self.assertIn("J706F: controlled A/B payload.bin OTA allowed", policy)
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
            "J706F-v1.1.0",
            "verify_source.py --version v1.1.0",
            "ScopedOtaSlotUnlock",
            "persistent.sqlite",
            "/external_sd",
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
