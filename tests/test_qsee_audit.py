"""Offline checks for the J706F QSEECom inventory. No firmware required."""

import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_qsee


class InventoryTest(unittest.TestCase):
    def test_firmware_identity_before_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "unexpected.img"
            image.write_bytes(b"wrong firmware")
            with self.assertRaisesRegex(ValueError, "digest"):
                audit_qsee.verify(image, audit_qsee.VENDOR_SHA256)

    def test_gpt_checks_both_crcs(self):
        image = bytearray(3 * 4096)
        entry = 8192
        image[entry] = 1
        image[entry + 56:entry + 62] = "ssd".encode("utf-16le")
        header = 4096
        struct.pack_into("<8sII", image, header, b"EFI PART", 0x10000, 92)
        struct.pack_into("<QIII", image, header + 72, 2, 1, 128,
                         zlib.crc32(image[entry:entry + 128]))
        struct.pack_into("<I", image, header + 16, zlib.crc32(image[header:header + 92]))
        self.assertEqual(audit_qsee.gpt(image), ["ssd"])
        for index in [header + 32, entry + 56]:
            corrupt = bytearray(image)
            corrupt[index] ^= 1
            with self.assertRaises(ValueError):
                audit_qsee.gpt(corrupt)

    def test_policy_parser_ignores_unrelated_strings(self):
        patch = ('static bool ProtectJ706FPartitions() {\n'
                 'const char* names[] = {"boot_a", "persist"};\n'
                 'log("ssd"); }')
        self.assertEqual(audit_qsee.policy_names(patch), ["boot_a", "persist"])


if __name__ == "__main__":
    unittest.main()
