"""Offline audit regressions with synthetic fstab and ELF inputs."""

import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from test_helpers import ROOT, make_elf

with mock.patch.object(sys, "path", [str(ROOT / "tools"), *sys.path]):
    import audit_security_hal as hal


class AuditToolsTest(unittest.TestCase):
    def test_fstab_keys_preserve_colliding_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = [base / name for name in ("row/fstab.qcom", "zui/fstab.qcom", "other/fstab.ext")]
            for i, path in enumerate(paths):
                path.parent.mkdir()
                path.write_text(f"device{i} /data f2fs ro wait\nmetadata /metadata ext4 ro wait\n")
            config = base / "config"
            config.touch()
            manifest = base / "manifest.xml"
            manifest.write_text("<manifest/>")
            output = subprocess.check_output([sys.executable, ROOT / "tools/audit_fbe.py",
                                              "--fstab", *paths, "--config", config,
                                              "--manifest", manifest])
            profiles = json.loads(output)["vendor_profiles"]
            self.assertEqual({k: v["/data"]["partition"] for k, v in profiles.items()},
                             {str(paths[0]): "device0", str(paths[1]): "device1", "fstab.ext": "device2"})

    def test_hal_library_search_order_and_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            vendor, recovery = base / "vendor", base / "recovery"
            vendor.write_bytes(b"synthetic")
            header = bytearray(4096)
            header[:8] = b"ANDROID!"
            archive = gzip.compress(b"mock cpio")
            struct.pack_into("<I", header, 16, len(archive))
            struct.pack_into("<II", header, 36, 4096, 2)
            recovery.write_bytes(header + archive)
            ramdisk = [("system/lib64/system.so", None, b""),
                       ("system/lib64/hw/nested.so", None, b"")]
            raw = make_elf()
            blobs = {"etc/init/qseecomd.rc": b"service vendor.qseecomd /vendor/bin/qseecomd",
                     "bin/qseecomd": raw + b"daemon", "lib64/nested.so": raw,
                     "lib64/hw/only.so": raw, "lib64/hw/nested.so": raw}
            for service, name in hal.SERVICES.items():
                blobs[f"etc/init/{name}.rc"] = f"service {service} /vendor/bin/hw/{name}".encode()
                blobs["bin/hw/" + name] = raw
            for plugin in hal.PLUGINS:
                blobs["lib64/hw/" + plugin] = raw

            def output(cmd, **kwargs):
                if cmd[0] == "readelf":
                    if cmd[-1].read_bytes() == blobs["bin/qseecomd"]:
                        return "(NEEDED) [system.so]\n(NEEDED) [nested.so]\n(NEEDED) [only.so]"
                    return ""
                self.assertEqual(cmd[0], "debugfs")
                return blobs.get(cmd[2].removeprefix("cat /"), b"")

            digest = hashlib.sha256(vendor.read_bytes()).hexdigest()
            with mock.patch.object(hal, "VENDOR_SHA256", digest), \
                    mock.patch.object(hal, "entries", return_value=ramdisk), \
                    mock.patch.object(subprocess, "check_output", side_effect=output):
                report = hal.audit(vendor, recovery, "debugfs")
            self.assertEqual(report["unresolved"], [])
            self.assertIn("lib64/nested.so", report["vendor"])
            self.assertNotIn("lib64/hw/nested.so", report["vendor"])
            self.assertIn("lib64/hw/only.so", report["vendor"])
