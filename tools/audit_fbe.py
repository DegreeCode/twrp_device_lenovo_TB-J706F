#!/usr/bin/env python3
"""Inspect extracted vendor declarations and a target kernel config offline."""

import argparse
from collections import Counter
import json
from pathlib import Path
import xml.etree.ElementTree as ET

REQUIRED = (
    "F2FS_FS", "FS_ENCRYPTION", "FS_ENCRYPTION_INLINE_CRYPT",
    "BLK_INLINE_ENCRYPTION", "DM_DEFAULT_KEY", "CRYPTO_XTS", "CRYPTO_CTS",
)
HALS = ("keymaster", "security.keymint", "gatekeeper", "weaver")


def inspect_fstab(path):
    rows = [line.split() for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    result = {}
    for mount in ("/metadata", "/data"):
        matches = [r for r in rows if len(r) >= 5 and r[1] == mount]
        if len(matches) != 1:
            raise ValueError(f"{path.name} requires one {mount} entry")
        source, _, fs, mount_opts, manager = matches[0][:5]
        flags = manager.split(",")
        result[mount] = {
            "partition": Path(source).name, "filesystem": fs,
            "inlinecrypt": "inlinecrypt" in mount_opts.split(","),
            "encryption": [f for f in flags if f.startswith(
                ("fileencryption=", "metadata_encryption=", "keydirectory=", "wrappedkey"))],
            "destructive_flags": sorted({"formattable", "check"} & set(flags)),
        }
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fstab", type=Path, nargs="+", required=True)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--manifest", type=Path, nargs="+", required=True)
    args = ap.parse_args()
    config = dict(line.split("=", 1) for line in args.config.read_text().splitlines()
                  if line.startswith("CONFIG_") and "=" in line)
    services = {}
    for xml in args.manifest:
        for hal in ET.parse(xml).getroot().findall("hal"):
            name = hal.findtext("name", "")
            if name in ("android.hardware." + part for part in HALS):
                services.setdefault(name, []).extend(v.text for v in hal.findall("fqname"))
    counts = Counter(path.name for path in args.fstab)
    profiles = {path.name if counts[path.name] == 1 else str(path): inspect_fstab(path)
                for path in args.fstab}
    print(json.dumps({
        "vendor_profiles": profiles,
        "declared_services": services,
        "kernel": {k: config.get("CONFIG_" + k, "n") for k in REQUIRED},
        "active_policy": "unknown",
        "userdata_access": "disabled",
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
