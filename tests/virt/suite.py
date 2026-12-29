#!/usr/bin/env python3
"""Run the diskless J706F recovery matrix and retain per-guest evidence.

Build slot-client.c, io-fault.c and fscrypt.c as static ARM64 Linux executables first.
Place the test-only ARM64 j706f-stage next to the fscrypt executable.
Use the same trusted kernel and sideload peer as run.py. The media cases
require mformat, mkfs.exfat and mkntfs on the host PATH.
"""

import argparse
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
COMMON = (
    "PASS protected 33 internal devices",
    "PASS all 33 internal devices stayed read-only",
    "PASS persist rejected writes",
    "PASS Health HAL started automatically and stayed running",
)
FULL = COMMON + (
    "PASS insufficient space refused before backup",
    "PASS full disk during backup",
    "PASS boot and recovery SHA-256 backups",
    "PASS rejected mixed-targets",
    "PASS rejected linked-target",
    "PASS rejected wrong-device",
    "PASS rejected wrong-slot",
    "PASS rejected wrong-partition",
    "PASS rejected replaced-image",
    "PASS rejected interrupted-set",
    "PASS rejected missing-digest",
    "PASS rejected corrupt-backup",
    "PASS rejected truncated-backup",
    "PASS TWRP restored exact boot image",
    "PASS read-only OTA incremental",
    "PASS read-only OTA downgrade",
    "PASS read-only OTA valid",
    "PASS sideload OTA inspected without application",
    "PASS malformed ZIP rejected",
    "PASS failing updater produced no success marker",
    "PASS local ZIP updater ran once",
    "PASS malformed sideload rejected",
    "PASS mock USB sideload",
)


def cases(helper, fscrypt):
    yield "privacy", ["--isolation", "--fscrypt", fscrypt], COMMON + (
        "PASS unrelated key denied access", "PASS fscrypt v2 exact readback",
        "PASS refused data", "PASS passive HIDL", "PASS rejected occupied metadata",
    )
    for kind in ("fat32", "exfat", "ntfs"):
        yield "media-" + kind, ["--media", kind], COMMON + (
            "external backup and RAM restore",
            "split backup, missing and damaged chunks, exact reassembly",
            "PASS detached medium unavailable",
            "PASS remounted medium and verified backup",
        )
    yield "super", ["--super-test"], COMMON + (
        "PASS both super metadata slots", "PASS super round trip",
    )
    for slot, other in (("a", "b"), ("b", "a")):
        yield slot, ["--slot", slot], FULL + (
            "PASS Boot HAL vendor unmount, idle exit and restart",
            f"PASS fastbootd {slot} -> {other} -> {slot}",
        )
    for case, option, reason in (
        ("protected", "--mock-lun", "read-only-HAL"),
        ("empty", "--empty-target", "empty-logical-partitions"),
    ):
        yield case, [option], FULL + (f"PASS refused {reason}",)
        yield "ui-" + case, [option, "--slot-ui"], (
            "Slot UI before=A target=B result=A:1:failed",
            "PASS slot UI reported failure",
        )
    for slot, other in (("A", "B"), ("B", "A")):
        yield "ui-" + slot.lower(), ["--slot", slot.lower(), "--slot-ui"], (
            f"Slot UI before={slot} target={other} result={other}:0:successful",
            "PASS slot UI reported success",
        )
    yield "policy", ["--policy-only"], COMMON + (
        "PASS 2-tier policy enforced controlled writes and protected partitions",
    )
    yield "images", ["--images"], ("PASS rejected image changed", "PASS valid image staged in RAM only")
    yield "io", ["--io-fault", helper], COMMON + (
        "PASS interrupted backup",
        "PASS interrupted restore",
        "PASS backup and restore retry",
    )
    yield "duplicate-ssd", ["--duplicate-ssd"], (
        "J706F: cannot protect ssd", "PASS refused duplicate partition mapping",
    )
    for name, flag in (("misc", "--missing"), ("persist", "--missing-persist"),
                       ("ssd", "--missing-ssd")):
        yield "missing-" + name, [flag], (
            "J706F: cannot protect " + name,
            "PASS refused incomplete partition map",
        )


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def has_version(text, version):
    # twrp.cpp prints TW_VERSION_STR followed by a separate Git revision.
    return bool(re.search(r"^Starting TWRP 3\.7\.1_12-" + re.escape(version) +
                          r"(?:-g?[0-9a-f]{7,40}(?:-dirty)?)?(?=\s|$)", text, re.M))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    for name in ("kernel", "peer", "client", "io-fault", "fscrypt", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    parser.add_argument("--only", action="append", help="repeat a named case in a fresh directory")
    args = parser.parse_args()
    selected = list(cases(args.io_fault, args.fscrypt))
    if args.only:
        unknown = set(args.only) - {case[0] for case in selected}
        if unknown:
            parser.error("unknown case(s): " + ", ".join(sorted(unknown)))
        selected = [case for case in selected if case[0] in args.only]
    inputs = {k: digest(v) for k, v in vars(args).items() if k not in ("jobs", "out", "only")}
    if any(name == "privacy" for name, _, _ in selected):
        inputs["stage"] = digest(args.fscrypt.with_name("j706f-stage"))
    version = re.search(r"^TW_DEVICE_VERSION\s*:=\s*(\S+)$",
                        (HERE.parents[1] / "BoardConfig.mk").read_text(), re.M)[1]
    args.out.mkdir(parents=True, exist_ok=False)
    cmd = [sys.executable, "-B", HERE / "run.py", args.image, "--kernel", args.kernel,
           "--peer", args.peer, "--client", args.client]

    def run(case):
        name, flags, checks = case
        folder = args.out / name
        with (args.out / (name + ".log")).open("xb") as log:
            proc = subprocess.run(cmd + ["--out", folder] + flags, stdout=log,
                                  stderr=subprocess.STDOUT, check=False)
        console = folder / "console.log"
        text = console.read_text(errors="replace") if console.exists() else ""
        missing = [marker for marker in checks if marker not in text]
        if not has_version(text, version):
            missing.append(version)
        ok = proc.returncode == 0 and not missing and "LAB PASS" in text.splitlines()
        print(name, "PASS" if ok else "FAIL", flush=True)
        return name, {"passed": ok, "returncode": proc.returncode, "missing": missing}

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = dict(pool.map(run, selected))
    report = {"version": version, "sha256": inputs, "cases": results}
    (args.out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    if not all(case["passed"] for case in results.values()):
        raise SystemExit("guest failure, see " + str(args.out))


if __name__ == "__main__":
    main()
