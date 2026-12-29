#!/usr/bin/env python3
"""Compare S630601 ROW service dependencies to a local recovery ramdisk."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build import entries

VENDOR_SHA256 = "20ddb56fa02836bba1c276efa2d6463f73e3c05698f1df2ed4269d7a160b3478"
SERVICES = {
    "gatekeeper-1-0": "android.hardware.gatekeeper@1.0-service-qti",
    "keymaster-4-0": "android.hardware.keymaster@4.0-service-qti",
    "qseecom-service": "vendor.qti.hardware.qseecom@1.0-service",
}
PLUGINS = ("android.hardware.gatekeeper@1.0-impl-qti.so", "vendor.qti.hardware.qseecom@1.0-impl.so")


def ramdisk_libs(path):
    with path.open("rb") as f:
        header = f.read(4096)
        if header[:8] != b"ANDROID!" or struct.unpack_from("<II", header, 36) != (4096, 2):
            raise ValueError("expected recovery v2")
        kernel, _, size = struct.unpack_from("<3I", header, 8)
        f.seek(4096 + ((kernel + 4095) & ~4095))
        return {name for name, _, _ in entries(gzip.decompress(f.read(size)))
                if name.startswith("system/lib64/")}


def audit(vendor, recovery, debugfs):
    with vendor.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != VENDOR_SHA256:
            raise ValueError("expected the S630601 ROW vendor image")
    available = ramdisk_libs(recovery)

    def read(name):
        return subprocess.check_output([debugfs, "-R", "cat /" + name, vendor],
                                       stderr=subprocess.DEVNULL)

    pending = ["lib64/hw/" + name for name in PLUGINS]
    for service, name in SERVICES.items():
        path = "bin/hw/" + name
        rc = read("etc/init/" + name + ".rc").decode()
        if f"service {service} /vendor/{path}" not in rc.splitlines():
            raise ValueError("unexpected service definition " + service)
        pending.append(path)
    rc = read("etc/init/qseecomd.rc").decode()
    if "service vendor.qseecomd /vendor/bin/qseecomd" not in rc.splitlines():
        raise ValueError("unexpected service definition vendor.qseecomd")
    pending.append("bin/qseecomd")

    files, missing = {}, set()
    with tempfile.TemporaryDirectory() as tmp:
        elf = Path(tmp) / "input"
        while pending:
            name = pending.pop()
            if name in files or name in missing:
                continue
            raw = read(name)
            # Match the service LD_LIBRARY_PATH. Explicit plugins already
            # have a hw/ path and must never fall back to a different file.
            if not raw and name.startswith("lib64/") and not name.startswith("lib64/hw/"):
                hw = "lib64/hw/" + Path(name).name
                if hw in files:
                    continue
                raw = read(hw)
                if raw:
                    name = hw
            if not raw:
                missing.add(name)
                continue
            if raw[:6] != b"\x7fELF\x02\x01" or raw[18:20] != b"\xb7\0":
                raise ValueError("expected AArch64 ELF " + name)
            elf.write_bytes(raw)
            table = subprocess.check_output(["readelf", "-dW", elf], text=True)
            needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", table)
            files[name] = {"sha256": hashlib.sha256(raw).hexdigest(), "needed": needed}
            for lib in needed:
                if not re.fullmatch(r"[a-zA-Z0-9+._@-]+", lib):
                    raise ValueError("unexpected SONAME")
                if "system/lib64/" + lib not in available:
                    pending.append("lib64/" + lib)
    return {"services": SERVICES, "vendor": files, "unresolved": sorted(missing)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vendor", type=Path)
    parser.add_argument("recovery", type=Path)
    parser.add_argument("--debugfs", default="/usr/sbin/debugfs")
    parser.add_argument("--pins", type=Path, help="emit hashes of vendor executables and libraries")
    args = parser.parse_args()
    report = audit(args.vendor, args.recovery, args.debugfs)
    print(json.dumps(report, sort_keys=True, indent=2))
    if args.pins:
        if report["unresolved"]:
            raise SystemExit("unresolved libraries, refusing to pin this set")
        with args.pins.open("x") as output:
            for path, item in sorted(report["vendor"].items()):
                print(item["sha256"], " /vendor/" + path, file=output)
