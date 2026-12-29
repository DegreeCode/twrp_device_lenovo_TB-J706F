#!/usr/bin/env python3
"""Offline S630601 QSEECom listener inventory. Never run a vendor ELF."""

import argparse
import hashlib
import gzip
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile
import zipfile
import zlib

from audit_security_hal import VENDOR_SHA256, ramdisk_libs

ROW_SHA256 = "45b22e6f9800ed903ac870332d75e8037073712ceea1304758ed3e358f1a51b3"
READY = "vendor.sys.listeners.registered"
SONAME = re.compile(r"[a-zA-Z0-9+._@-]+\.so")
CONFIG = ("QSEECOM", "SCSI_UFSHCD", "SCSI_UFS_QCOM", "CHR_DEV_SG", "BLK_DEV_BSG")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(path, expected):
    require(path.is_file(), "expected regular file")
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected,
                "unexpected image digest: " + path.name)


def gpt(image):
    """Check the header and partition array, then report names only."""
    pos = image.index(b"EFI PART")
    require(pos == 4096, "unexpected ROW sector size")
    header = bytearray(image[pos:pos + 92])
    size, expected = struct.unpack_from("<II", header, 12)
    struct.pack_into("<I", header, 16, 0)
    require(size == 92 and zlib.crc32(header) == expected, "bad GPT header")
    lba, count, stride, checksum = struct.unpack_from("<QIII", header, 72)
    entries = image[lba * pos:lba * pos + count * stride]
    require(stride == 128 and len(entries) == count * stride and
            zlib.crc32(entries) == checksum, "bad GPT array")
    return [entries[i+56:i+128].decode("utf-16le").split("\0")[0]
            for i in range(0, len(entries), stride) if any(entries[i:i+16])]


def kernel_config(boot):
    require(boot.startswith(b"ANDROID!"), "bad boot header")
    size = struct.unpack_from("<I", boot, 8)[0]
    page = struct.unpack_from("<I", boot, 36)[0]
    kernel = gzip.decompress(boot[page:page + size])
    pos = kernel.index(b"IKCFG_ST") + 8
    return zlib.decompress(kernel[pos:], 31).decode().splitlines()


def policy_names(patch):
    start = patch.index("static bool ProtectJ706FPartitions()")
    names = patch[start:patch.index("};", start)]
    return sorted(re.findall(r'"([a-z0-9_]+)"', names))


def calls(objdump, elf):
    """Collect static direct calls only. Dynamic dispatch is not inferred."""
    code = subprocess.check_output([objdump, "-dC", elf], text=True)
    result = {}
    for section in re.split(r"(?m)^[0-9a-f]+ <", code)[1:]:
        caller = section.split(">:", 1)[0]
        if "@plt" in caller:
            continue
        targets = set(re.findall(r"\b(?:bl|b)\s+\w+ <([^+>]+?)(?:@plt)?>", section))
        if "KeymasterUtils::" in caller and {"property_get", "usleep"} <= targets:
            result[caller] = ["property_get", "usleep"]
        elif caller in {"rpmb_init_service", "rpmb_init", "rpmb_start", "rpmb_ufs_init",
                        "rpmb_read", "rpmb_write", "rpmb_ufs_read", "rpmb_ufs_write",
                        "ssd_init_service", "ssd_start", "fs_start", "gpfs_static_start"}:
            result[caller] = sorted(t for t in targets if t.startswith(("rpmb_", "QSEECom_"))
                                    or t in {"ioctl", "read", "write", "fsync", "rename", "unlink",
                                             "open", "openat", "__open_2", "mkdir", "unlinkat"})
    return result


def audit(args):
    verify(args.vendor, VENDOR_SHA256)
    verify(args.stock, ROW_SHA256)
    available = ramdisk_libs(args.recovery)
    with zipfile.ZipFile(args.stock) as archive:
        layouts = {str(i): gpt(archive.read(f"TB-J706F_S630601_230828_ROW_SVC/image/gpt_main{i}.bin"))
                   for i in range(6)}
        flags = kernel_config(archive.read("TB-J706F_S630601_230828_ROW_SVC/image/boot.img"))
    patch = (Path(__file__).resolve().parents[1] / "patches/super-size.patch").read_text()
    protected = policy_names(patch)

    def read(name):
        require(re.fullmatch(r"[a-zA-Z0-9+._@/-]+", name) and ".." not in name, "unexpected path")
        return subprocess.check_output([args.debugfs, "-R", "cat /" + name, args.vendor],
                                       stderr=subprocess.DEVNULL)

    def config(name):
        raw = read(name)
        require(raw, "missing vendor file: " + name)
        return raw.decode()

    rc = config("etc/init/qseecomd.rc")
    ueventd = config("ueventd.rc")
    contexts = config("etc/selinux/vendor_file_contexts")
    require("service vendor.qseecomd /vendor/bin/qseecomd" in rc, "unexpected daemon")
    daemon = read("bin/qseecomd")
    dynamic = sorted(s.decode() for s in set(re.findall(rb"\x00(lib[\w.+-]+\.so)(?=\x00)", daemon)))
    graph, edges, absent = {}, {}, set()
    pending = ["bin/qseecomd", "lib64/libkeymasterdeviceutils.so",
               "lib64/hw/android.hardware.gatekeeper@1.0-impl-qti.so",
               "lib64/libqtikeymaster4.so", "lib64/hw/vendor.qti.hardware.qseecom@1.0-impl.so"]
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory) / "object"
        while pending:
            name = pending.pop()
            if name in graph or name in absent:
                continue
            data = read(name)
            if not data:
                absent.add(name)
                continue
            require(data.startswith(b"\x7fELF\x02\x01") and data[18:20] == b"\xb7\x00", name)
            tmp.write_bytes(data)
            info = subprocess.check_output(["readelf", "-dW", tmp], text=True)
            deps = sorted(re.findall(r"\(NEEDED\).*?\[(.*?)\]", info))
            require(all(SONAME.fullmatch(d) for d in deps), "invalid ELF dependency")
            graph[name] = {"needed": deps, "sha256": hashlib.sha256(data).hexdigest(),
                           "references_listener_property": READY.encode() + b"\0" in data}
            if name == "bin/qseecomd":
                pending.extend("lib64/" + d for d in dynamic if d not in deps)
            pending.extend("lib64/" + d for d in deps if "system/lib64/" + d not in available)
            if name in ("lib64/libkeymasterdeviceutils.so", "lib64/libssd.so",
                        "lib64/librpmb.so", "lib64/libdrmfs.so"):
                edges[name] = calls(args.objdump, tmp)
    required = {"lib64/librpmb.so", "lib64/libssd.so", "lib64/libdrmfs.so",
                "lib64/libkeymasterdeviceutils.so"}
    require(required <= edges.keys(), "incomplete security library set")
    require({"rpmb_read", "rpmb_write"} <= set(edges["lib64/librpmb.so"].get("rpmb_start", [])),
            "cannot establish listener dispatch from this objdump output")
    names = {name for table in layouts.values() for name in table}
    return {
        "vendor_sha256": VENDOR_SHA256,
        "stock_sha256": ROW_SHA256,
        "recovery_sha256": hashlib.sha256(args.recovery.read_bytes()).hexdigest(),
        "ordinary_protected": protected,
        "gpt_entry_counts": {n: len(t) for n, t in layouts.items()},
        "ssd_present": "ssd" in names,
        "ssd_protected": "ssd" in protected,
        "rpmb_is_gpt_entry": "rpmb" in names,
        "config": {key: "CONFIG_" + key + "=y" in flags for key in CONFIG},
        "daemon_waits_for_qseecom": "wait /dev/qseecom" in rc,
        "listener_candidates": sorted(set(dynamic) - set(graph["bin/qseecomd"]["needed"])),
        "daemon_has_rpmb_initialization_check": b"RPMB_INIT failed" in daemon,
        "daemon_has_ssd_initialization_check": b"SSD_INIT failed" in daemon,
        "rpmblib_has_sg_pattern": b"/dev/sg%d" in read("lib64/librpmb.so"),
        "ssd_library_names_partition": b"/by-name/ssd" in read("lib64/libssd.so"),
        "vendor_bsg_rule": any(line.startswith("/dev/0:0:0:49476 ") for line in ueventd.splitlines()),
        "vendor_sg_context": "vendor_sg_device" in contexts,
        "secure_storage_paths": re.findall(r"<gp_(?:data|persist)_path>\s*(\S+)",
                                           config("etc/gpfspath_oem_config.xml")),
        "dependencies": graph, "static_calls": edges,
        "not_resolved_in_examined_roots": sorted(absent),
        "decision": "no_write_not_established",
        "scope": "Static evidence only. No inference of actual writes or successful initialization.",
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("vendor", "stock", "recovery"):
        ap.add_argument("--" + arg, type=Path, required=True)
    ap.add_argument("--debugfs", default="/usr/sbin/debugfs")
    ap.add_argument("--objdump", default="llvm-objdump")
    print(json.dumps(audit(ap.parse_args()), sort_keys=True, indent=2))
