#!/usr/bin/env python3
"""Read S630601 public firmware declarations, never live storage or key material."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from audit_qsee import ROW_SHA256, VENDOR_SHA256, gpt, policy_names, require, verify

ROOT = Path(__file__).resolve().parents[1]
BASE = "TB-J706F_S630601_230828_ROW_SVC/image/"
ORIGINAL = set("boot_a boot_b recovery_a recovery_b dtbo_a dtbo_b vbmeta_a vbmeta_b "
               "vbmeta_system_a vbmeta_system_b super metadata userdata misc persist".split())
FACTORY = set("ssd keystore frp fpinfo lenovocust lenovoraw cdt ddr devinfo dip spunvm limits "
              "uefivarstore secdata modemst1 modemst2 fsg fsc".split())


def check_policy(names, labels):
    expected = ORIGINAL | FACTORY
    require(len(names) == len(set(names)), "duplicate protection entry")
    require(expected <= set(names), "missing protected partition")
    require(set(names) <= set(labels), "unknown partition in protection list")
    require(len(labels) == len(set(labels)), "ambiguous ROW partition label")
    require(not {"rpmb", "RPMB"} & set(labels), "unexpected RPMB mapping")


def inspect(stock, vendor, debugfs):
    verify(stock, ROW_SHA256)
    verify(vendor, VENDOR_SHA256)
    patch = (ROOT / "patches/super-size.patch").read_text()
    names = policy_names(patch)
    with tempfile.TemporaryDirectory() as folder, zipfile.ZipFile(stock) as archive:
        tmp = Path(folder)
        tables = {str(i): gpt(archive.read(BASE + f"gpt_main{i}.bin")) for i in range(6)}
        labels = [part for table in tables.values() for part in table]
        check_policy(names, labels)

        def extract(member, name):
            dest = tmp / name
            with archive.open(BASE + member) as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out, 1024 * 1024)
            return dest

        def read(image, command):
            return subprocess.check_output([debugfs, "-R", command, image],
                                           stderr=subprocess.DEVNULL)

        def config(image, path):
            raw = read(image, "cat " + path)
            require(raw, "missing configuration " + path)
            return raw.decode()

        def dependencies(path):
            elf = tmp / "library"
            elf.write_bytes(read(vendor, "cat " + path))
            text = subprocess.check_output(["readelf", "-dW", elf], text=True)
            return re.findall(r"\(NEEDED\).*?\[(.*?)\]", text)

        # Inspect the public template directory list only. Never copy file contents out.
        template = extract("persist.img", "persist")
        top = read(template, "ls -p /").decode().splitlines()
        directories = sorted(row.split("/")[5] for row in top if re.match(r"^/\d+/04", row)
                             and row.split("/")[5] not in (".", "..", "lost+found"))
        system = extract("super_2.img", "system")
        init = config(system, "/system/etc/init/hw/init.rc")
        ks = config(system, "/system/etc/init/keystore.rc")
        wv = config(vendor, "/etc/init/android.hardware.drm@1.3-service.widevine.rc")
        qcom = config(vendor, "/etc/init/hw/init.qcom.rc")
        target = config(vendor, "/etc/init/hw/init.target.rc")
        contexts = config(vendor, "/etc/selinux/vendor_file_contexts")
        paths = config(vendor, "/etc/gpfspath_oem_config.xml")
        profiles = {}
        for variant in ("default", "qcom", "emmc"):
            rows = config(vendor, "/etc/fstab." + variant).splitlines()
            data, = [line.split() for line in rows if line.split()[1:2] == ["/data"]]
            profiles[variant] = [opt for opt in data[4].split(",") if opt.startswith(
                ("fileencryption=", "metadata_encryption=", "keydirectory=", "wrappedkey"))]
        evidence = {
            "widevine_uses_media_directory": "mkdir /data/vendor/mediadrm " in wv,
            "widevine_links_wvhidl": "libwvhidl.so" in dependencies(
                "/bin/hw/android.hardware.drm@1.3-service.widevine"),
            "oemcrypto_links_qseecom": "libQSEEComAPI.so" in dependencies("/lib64/liboemcrypto.so"),
            "platform_mediadrm": "mkdir /data/mediadrm " in init,
            "android_keystore_data_path": "/data/misc/keystore" in ks,
            "persist_drm_label": "/mnt/vendor/persist/drm(" in contexts,
            "persist_license_reference": "/mnt/vendor/persist/data/pfm/licenses" in qcom,
            "secure_filesystem_data": "mkdir /data/vendor/tzstorage " in qcom,
            "secure_filesystem_persist": "/mnt/vendor/persist/data/" in paths,
            "lenovocust_mounted": "by-name/lenovocust /lenovocust" in target,
        }
        require(all(evidence.values()), "unexpected stock storage declarations")
        require(directories, "empty or unreadable persist template")
        return {
            "stock_sha256": ROW_SHA256, "vendor_sha256": VENDOR_SHA256,
            "primary_gpt_by_lun": tables, "declarations": evidence, "fstab_profiles": profiles,
            "template_directories": directories,
            "source_policy": {"original": sorted(ORIGINAL), "added": sorted(FACTORY),
                              "outside_named_guard": sorted(set(labels) - set(names))},
            "observed_l1_level": None, "device_root_key_location": None,
            "device_specific_recoverability": "not established by a generic service package",
            "warning": "Unlisted partitions are not approved for writes. GPT, RPMB and TEE state "
                       "are outside the named partition guard.",
        }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stock", type=Path, required=True)
    ap.add_argument("--vendor", type=Path, required=True)
    ap.add_argument("--debugfs", default="/usr/sbin/debugfs")
    args = ap.parse_args()
    print(json.dumps(inspect(args.stock, args.vendor, args.debugfs), indent=2, sort_keys=True))
