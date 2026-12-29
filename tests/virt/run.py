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
from slots import fixtures, slot_ui
from images import image_actions
from ota import packages
from media import create_volume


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
    ui_table = ("system/etc/twrp.fstab" if any(n == "system/etc/twrp.fstab"
                                               for n, _, _ in entries(raw))
                else "system/etc/recovery.fstab")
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
        if name == "twres/landscape.xml" and "ui-target" in extra:
            body = slot_ui(body, extra["ui-target"].decode())
        if name == "twres/landscape.xml" and "image-probe.sh" in extra:
            body = image_actions(body)
        if name == ui_table:
            body = (HERE / "recovery.fstab").read_bytes()
            if "isolation.sh" in extra:
                body += (b"\n/data ext4 /dev/block/loop12 flags=backup=0\n"
                         b"/dev/block/by-name/metadata /metadata ext4 ro wait\n"
                         b"/dev/block/loop12 /alias_data ext4 ro wait\n"
                         b"/dev/block/by-name/persist /alias_persist ext4 ro wait\n"
                         b"/dev/block/loop17 /alias_ssd ext4 ro wait\n"
                         b"/dev/block/by-name/keystore /alias_keystore ext4 ro wait\n")
            if "media-kind" in extra:
                body = body.replace(b"/external_sd ext4 ", b"/external_sd vfat ")
        out.extend(h[:54] + b"%08x" % len(body) + h[62:] + body)
        out.extend(bytes(-len(out) % 4))
    for name, body in extra.items():
        executable = name in ("slot-client", "io-fault", "fscrypt-test", "lab-gatekeeper",
                              "system/bin/j706f-stage")
        append(out, name, body, 0o100755 if executable else 0o100644)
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
    missing = ap.add_mutually_exclusive_group()
    missing.add_argument("--missing", action="store_true", help="omit misc")
    missing.add_argument("--missing-persist", action="store_true", help="omit persist")
    missing.add_argument("--missing-ssd", action="store_true", help="omit ssd")
    missing.add_argument("--duplicate-ssd", action="store_true", help="alias ssd to persist")
    ap.add_argument("--client", type=Path, help="static ARM64 slot-client for fastbootd")
    ap.add_argument("--empty-target", action="store_true", help="omit inactive LP extents")
    ap.add_argument("--mock-lun", action="store_true", help="exercise the read-only UFS path on loop15")
    ap.add_argument("--slot-ui", action="store_true", help="exercise the slot button and completion page")
    ap.add_argument("--io-fault", type=Path, help="static ARM64 guest mapper fault helper")
    ap.add_argument("--images", action="store_true", help="exercise RAM image validation")
    ap.add_argument("--policy-only", action="store_true", help="test default read-only policy")
    layout = ap.add_mutually_exclusive_group()
    layout.add_argument("--media", choices=["fat32", "exfat", "ntfs"], help="test a generated removable volume")
    ap.add_argument("--super-test", action="store_true", help="round-trip both LP metadata slots")
    layout.add_argument("--isolation", action="store_true", help="inject invalid data mount entries")
    ap.add_argument("--fscrypt", type=Path, help="static ARM64 fscrypt test executable with j706f-stage alongside")
    ap.add_argument("--gatekeeper", type=Path, help="Colab-built guest Gatekeeper test")
    ap.add_argument("--gatekeeper-lib", type=Path, help="matching ARM64 libgatekeeper.so")
    args = ap.parse_args()
    invalid_map = args.missing or args.missing_persist or args.missing_ssd or args.duplicate_ssd
    if bool(args.gatekeeper) != bool(args.gatekeeper_lib) or (args.gatekeeper and not args.isolation):
        ap.error("use both Gatekeeper inputs with --isolation")
    if args.fscrypt and (args.media or args.policy_only or args.slot_ui or args.images or
                         args.io_fault or invalid_map or args.super_test):
        ap.error("--fscrypt requires a normal guest")
    if args.super_test and (args.media or args.slot_ui or args.images or args.io_fault or
                            args.policy_only or invalid_map or args.empty_target):
        ap.error("--super-test requires a complete A/B map")
    if args.media and (args.slot_ui or args.images or args.io_fault or args.policy_only or
                       invalid_map or args.empty_target or args.mock_lun):
        ap.error("--media requires a normal partition map")
    if args.policy_only and (args.slot_ui or args.images or args.io_fault or
                             invalid_map or args.empty_target):
        ap.error("--policy-only requires a normal partition map")
    if args.images and (not args.client or args.slot != "a" or args.slot_ui or args.io_fault
                        or invalid_map or args.mock_lun or args.empty_target):
        ap.error("--images needs --client and a normal A fixture")
    if args.io_fault and (args.slot != "a" or args.slot_ui or args.mock_lun or
                          args.empty_target or invalid_map):
        ap.error("--io-fault requires a complete slot A fixture")
    if args.slot_ui and (not args.client or invalid_map):
        ap.error("--slot-ui needs --client and a complete partition map")
    if args.mock_lun and (not args.client or args.empty_target):
        ap.error("--mock-lun requires --client and populated slots")
    if args.empty_target and not args.client:
        ap.error("--empty-target requires --client")
    if not args.image.is_file() or not args.kernel.is_file():
        ap.error("only regular kernel and image files are accepted")
    args.out.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=args.out) as tmp:
        tmp = Path(tmp).resolve()
        fs = tmp / "storage.img"
        if args.media:
            create_volume(fs, args.media)
        else:
            with fs.open("xb") as f:
                f.truncate((160 if args.super_test else 56) * 1024 * 1024)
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
            "super.img": super_image(tmp, args.slot if args.empty_target else None),
            "storage.img": fs.read_bytes(),
            "setup.sh": (HERE / "setup.sh").read_bytes(),
            "check.sh": (HERE / "check.sh").read_bytes(),
        }
        if args.fscrypt:
            disk = tmp / "fscrypt.img"
            with disk.open("xb") as f:
                f.truncate(32 * 1024 * 1024)
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-O",
                            "encrypt,^orphan_file,^metadata_csum_seed", disk], check=True)
            extra["fscrypt.img"] = disk.read_bytes()
            extra["fscrypt-test"] = args.fscrypt.read_bytes()
            # The export probe is a tests-only module, absent from production.
            extra["system/bin/j706f-stage"] = args.fscrypt.with_name("j706f-stage").read_bytes()
            extra["fscrypt.sh"] = (HERE / "fscrypt.sh").read_bytes()
        if args.gatekeeper:
            extra["lab-gatekeeper"] = args.gatekeeper.read_bytes()
            extra["system/lib64/libgatekeeper.so"] = args.gatekeeper_lib.read_bytes()
        if args.isolation:
            extra["isolation.sh"] = (HERE / "isolation.sh").read_bytes()
        if args.media:
            extra["media.sh"] = (HERE / "media.sh").read_bytes()
            extra["hotplug.sh"] = (HERE / "hotplug.sh").read_bytes()
            extra["parts.sh"] = (HERE.parents[1] / "tools/j706f-parts.sh").read_bytes()
            extra["media-kind"] = args.media.encode()
        if args.super_test:
            extra["super-test.sh"] = (HERE / "super-test.sh").read_bytes()
            labels = [f"{part}_{slot}" for slot in "ab"
                      for part in ("system", "system_ext", "product", "vendor")]
            extra["logical.sha256"] = "".join(
                f"{hashlib.sha256((tmp / name).read_bytes()).hexdigest()}  {name}\n"
                for name in labels).encode()
        extra["backup.sh"] = (HERE / "backup.sh").read_bytes()
        extra["restore.sh"] = (HERE / "restore.sh").read_bytes()
        extra["zip.sh"] = (HERE / "zip.sh").read_bytes()
        extra["good.zip"] = extra["fail.zip"] = package()
        extra["bad.zip"] = extra["good.zip"][:-32]
        if args.policy_only:
            extra["policy.sh"] = (HERE / "policy.sh").read_bytes()
            extra.update(packages((HERE / "updater.sh").read_bytes()))
        else:
            extra["ota.sh"] = (HERE / "ota.sh").read_bytes()
            extra.update(packages((HERE / "updater.sh").read_bytes()))
        if args.client:
            extra.update(fixtures(args.slot, args.client))
            extra["slot-test.sh"] = (HERE / "slot-test.sh").read_bytes()
            if args.slot_ui:
                extra["ui-target"] = b"B" if args.slot == "a" else b"A"
            if args.mock_lun:
                extra["mock-lun"] = b"1"
            if args.empty_target:
                extra["empty-target"] = b"1"
        if args.images:
            extra["image-probe.sh"] = (HERE / "image-probe.sh").read_bytes()
        if args.io_fault:
            extra["io-fault"] = args.io_fault.read_bytes()
            extra["io-test.sh"] = (HERE / "io-test.sh").read_bytes()
        if args.missing:
            extra["omit-misc"] = b"1"
        if args.duplicate_ssd:
            extra["duplicate-ssd"] = b"1"
        if args.missing_ssd:
            extra["omit-ssd"] = b"1"
        if args.missing_persist:
            extra["omit-persist"] = b"1"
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
        if not args.policy_only:
            cmdline += " androidboot.j706f_lab=1"
        if args.client:
            cmdline += " androidboot.verifiedbootstate=orange"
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
                timeout=600,
            )
        if result.returncode or b"LAB PASS" not in log.read_bytes().splitlines():
            raise SystemExit(f"guest failed: {log}")


if __name__ == "__main__":
    main()
