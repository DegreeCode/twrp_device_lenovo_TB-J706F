#!/usr/bin/env python3
"""Run the J706F recovery in an isolated ARM64 VM.

Requires qemu-system-aarch64, dtc, mke2fs and an ARM64 kernel with loop,
ext4, binderfs, simpledrm, fbdev emulation and device mapper built in.
Only the guest initramfs is changed. No host volumes, USB or network
devices are passed to the VM. The supplied kernel and image must be trusted.
"""

import argparse
import gzip
import hashlib
import io
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from build import entries
from super import super_image


def append(out, name, body, mode=0o100644):
    raw = name.encode() + b"\0"
    fields = [len(out), mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(raw), 0]
    out.extend(b"070701" + b"".join(b"%08x" % x for x in fields) + raw)
    out.extend(bytes(-len(out) % 4))
    out.extend(body)
    out.extend(bytes(-len(out) % 4))


def package():
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_STORED) as z:
        # Force the block provider to fetch more than the first block.
        z.writestr("padding", bytes(150000))
        z.writestr(
            "META-INF/com/google/android/update-binary",
            (HERE / "updater.sh").read_bytes(),
        )
    return data.getvalue()


def ramdisk(image, extra, peer):
    with image.open("rb") as f:
        header = f.read(4096)
        if header[:8] != b"ANDROID!" or struct.unpack_from("<II", header, 36) != (
            4096,
            2,
        ):
            raise ValueError("expected Android v2 recovery")
        k, _, r = struct.unpack_from("<3I", header, 8)
        f.seek(4096 + ((k + 4095) // 4096) * 4096)
        raw = gzip.decompress(f.read(r))
    # Only substitute the guest's board wiring. Keep the TWRP executable intact.
    out = bytearray()
    original = None
    for name, h, body in entries(raw):
        if name == "TRAILER!!!":
            break
        if name == "system/bin/recovery":
            original = hashlib.sha256(body).digest()
        if name == "system/bin/minadbd":
            if b"/tmp/lab.trace" in body or b"/tmp/lab.trace" not in peer:
                raise ValueError("expected a stock minadbd and a distinct test peer")
            body = peer
        if name == "prop.default":
            body += b"\nro.vndk.version=31\nsys.use_memfd=true\n"
        if name == "init.recovery.qcom.rc":
            # Retain the device's Health HAL trigger, but not its USB or panel setup.
            health = [
                action
                for action in body.split(b"\n\n")
                if b"start health-hal-2-1" in action
            ]
            body = (HERE / "init.rc").read_bytes() + b"\n" + b"\n\n".join(health) + b"\n"
        if name == "system/etc/recovery.fstab":
            body = (HERE / "recovery.fstab").read_bytes()
        out.extend(h[:54] + b"%08x" % len(body) + h[62:] + body)
        out.extend(bytes(-len(out) % 4))
    for name, body in extra.items():
        append(out, name, body)
    append(out, "TRAILER!!!", b"", 0)
    copied = next(b for n, _, b in entries(out) if n == "system/bin/recovery")
    if hashlib.sha256(copied).digest() != original:
        raise ValueError("recovery executable changed")
    print("Recovery executable SHA-256", original.hex(), flush=True)
    return gzip.compress(out, compresslevel=1, mtime=0)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("--kernel", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--slot", choices=["a", "b"], default="a")
    ap.add_argument(
        "--peer", type=Path, required=True, help="guest-only minadbd from build-peer.sh"
    )
    ap.add_argument(
        "--missing", action="store_true", help="test refusal with no misc device"
    )
    args = ap.parse_args()
    if not args.image.is_file() or not args.kernel.is_file():
        ap.error("only regular kernel and image files are accepted")
    args.out.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=args.out) as tmp:
        tmp = Path(tmp).resolve()
        fs = tmp / "storage.img"
        with fs.open("xb") as f:
            f.truncate(56 * 1024 * 1024)
        subprocess.run(
            [
                "mke2fs",
                "-q",
                "-t",
                "ext4",
                "-O",
                "^orphan_file,^metadata_csum_seed",
                "-F",
                fs,
            ],
            check=True,
        )
        extra = {
            "super.img": super_image(tmp),
            "storage.img": fs.read_bytes(),
            "setup.sh": (HERE / "setup.sh").read_bytes(),
            "check.sh": (HERE / "check.sh").read_bytes(),
        }
        extra["backup.sh"] = (HERE / "backup.sh").read_bytes()
        extra["restore.sh"] = (HERE / "restore.sh").read_bytes()
        extra["zip.sh"] = (HERE / "zip.sh").read_bytes()
        extra["good.zip"] = extra["fail.zip"] = package()
        extra["bad.zip"] = extra["good.zip"][:-32]
        if args.missing:
            extra["omit-misc"] = b"1"
        rd = tmp / "initrd.gz"
        rd.write_bytes(ramdisk(args.image, extra, args.peer.read_bytes()))
        base = [
            "qemu-system-aarch64",
            "-nodefaults",
            "-no-user-config",
            "-no-reboot",
            "-accel",
            "tcg",
            "-cpu",
            "max",
            "-smp",
            "1",
            "-m",
            "1536",
            "-nic",
            "none",
            "-monitor",
            "none",
            "-display",
            "none",
        ]
        machine = "virt,gic-version=3"
        dt = tmp / "virt.dtb"
        subprocess.run(base + ["-machine", machine + ",dumpdtb=" + str(dt)], check=True)
        dts = subprocess.check_output(
            ["dtc", "-q", "-I", "dtb", "-O", "dts", dt], text=True
        )

        # Linux simpledrm supplies an in-memory console for minuitwrp.
        if dts.count("chosen {") != 1 or not dts.endswith("\n\t};\n};\n"):
            raise ValueError("unexpected QEMU virt device tree")
        dts = dts.replace(
            "chosen {",
            """reserved-memory {
            #size-cells = <2>;
            #address-cells = <2>;
            ranges;
            display: framebuffer@90000000 {
                reg = <0 0x90000000 0 0x800000>;
                no-map;
            };
        };
        chosen {
            ranges;
            #size-cells = <2>;
            #address-cells = <2>;""",
        ).replace(
            "\n\t};\n};\n",
            """
            framebuffer@90000000 {
                compatible = "simple-framebuffer";
                memory-region = <&display>;
                reg = <0 0x90000000 0 0x800000>;
                width = <800>; height = <500>; stride = <3200>;
                format = "x8b8g8r8";
            };
        };
};
""",
        )
        subprocess.run(
            ["dtc", "-q", "-I", "dts", "-O", "dtb", "-o", dt],
            input=dts,
            text=True,
            check=True,
        )
        cmdline = "console=ttyAMA0 loglevel=3 audit=0 panic=1 androidboot.hardware=qcom androidboot.slot_suffix=_a androidboot.selinux=permissive androidboot.mode=recovery androidboot.serialno=lab"
        cmdline = cmdline.replace("slot_suffix=_a", "slot_suffix=_" + args.slot)
        log = args.out / "console.log"
        with log.open("wb") as stream:
            result = subprocess.run(
                base
                + [
                    "-machine",
                    machine,
                    "-serial",
                    "stdio",
                    "-dtb",
                    dt,
                    "-kernel",
                    args.kernel,
                    "-initrd",
                    rd,
                    "-append",
                    cmdline,
                ],
                check=False,
                stdin=subprocess.DEVNULL,
                stdout=stream,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
        if result.returncode or b"LAB PASS" not in log.read_bytes().splitlines():
            raise SystemExit(f"guest failed: {log}")


if __name__ == "__main__":
    main()
