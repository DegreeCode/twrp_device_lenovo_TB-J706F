"""Shared host compiler, patch reader and ROM fixtures."""

import atexit
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PATCH = (ROOT / "patches/super-size.patch").read_text()


def patch_live_text(start_marker, end_marker):
    """Read added and context lines in [start_marker, end_marker)."""
    start = PATCH.index(start_marker)
    end = PATCH.index(end_marker, start + len(start_marker))
    # A marker can start inside a line. Keep its original diff prefix.
    start = PATCH.rfind("\n", 0, start) + 1
    return "\n".join(line[1:] for line in PATCH[start:end].splitlines()
                     if line.startswith(("+", " ")) and not line.startswith("+++ "))


def write_fake_properties(base: Path):
    header = base / "sys/system_properties.h"
    header.parent.mkdir(parents=True, exist_ok=True)
    header.write_text(
        "#pragma once\n"
        "#define PROP_VALUE_MAX 92\n"
        'extern "C" int __system_property_get(const char* name, char* value);\n'
    )


def compile_cpp(source_or_path, out_bin, *, include_dirs=(), libs=(), is_file=False):
    source = [source_or_path] if is_file else ["-x", "c++", "-"]
    subprocess.run(
        ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
         f"-I{ROOT / 'bootctrl'}", *(f"-I{p}" for p in include_dirs),
         *source, *libs, "-o", out_bin],
        input=None if is_file else source_or_path, text=True, check=True,
    )


def compile_harnesses(test_class, **harnesses):
    """Build independent (source, libs) pairs in a class-scoped directory."""
    directory = tempfile.TemporaryDirectory()
    test_class.addClassCleanup(directory.cleanup)
    base = Path(directory.name)
    write_fake_properties(base)
    with ThreadPoolExecutor(max_workers=3) as pool:
        builds = [
            pool.submit(compile_cpp, source, base / name, include_dirs=(base,), libs=libs)
            for name, (source, libs) in harnesses.items()
        ]
        for build in builds:
            build.result()
    return base


@lru_cache(maxsize=1)
def get_cached_profile_tool() -> Path:
    directory = tempfile.TemporaryDirectory(prefix="j706f-profile-")
    atexit.register(directory.cleanup)
    binary = Path(directory.name) / "j706f-profile"
    compile_cpp(ROOT / "bootctrl/ProfileTool.cpp", binary, is_file=True)
    return binary


def make_elf(*, e_type=2, machine=0xB7, version=1, phoff=64,
             phentsize=56, phnum=1, size=120, ei_class=2, ei_data=1,
             ei_version=1):
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = ei_class
    header[5] = ei_data
    header[6] = ei_version
    struct.pack_into("<HHI", header, 16, e_type, machine, version)
    struct.pack_into("<Q", header, 32, phoff)
    struct.pack_into("<H", header, 54, phentsize)
    struct.pack_into("<H", header, 56, phnum)
    if size > 64:
        header.extend(b"\x00" * (size - 64))
    return bytes(header)


F2FS_INLINE = (
    "/dev/block/by-name/userdata /data f2fs "
    "noatime,nosuid,nodev,discard,inlinecrypt "
    "latemount,wait,check,formattable,fileencryption=ice,wrappedkey\n"
)
F2FS_INLINE_METADATA = (
    F2FS_INLINE.replace(
        "fileencryption=ice,wrappedkey",
        "fileencryption=ice,wrappedkey,metadata_encryption=aes-256-xts",
    )
)


def hidl_manifest(km_version="4.0"):
    return f"""<manifest version="1.0" type="device">
  <hal format="hidl">
    <name>android.hardware.keymaster</name>
    <transport>hwbinder</transport>
    <version>{km_version}</version>
    <interface><name>IKeymasterDevice</name><instance>default</instance></interface>
  </hal>
  <hal format="hidl">
    <name>android.hardware.gatekeeper</name>
    <transport>hwbinder</transport>
    <version>1.0</version>
    <interface><name>IGatekeeper</name><instance>default</instance></interface>
  </hal>
</manifest>
"""


KEYMINT_AIDL_MANIFEST = """<manifest version="1.0" type="device">
  <hal format="aidl">
    <name>android.hardware.security.keymint</name>
    <version>1</version>
    <fqname>IKeyMintDevice/default</fqname>
  </hal>
  <hal format="hidl">
    <name>android.hardware.gatekeeper</name>
    <version>1.0</version>
  </hal>
</manifest>
"""


def standard_binaries(km_version="4.0"):
    elf = make_elf()
    return {
        "bin/qseecomd": elf,
        "bin/hw/vendor.qti.hardware.qseecom@1.0-service": elf,
        f"bin/hw/android.hardware.keymaster@{km_version}-service-qti": elf,
        "bin/hw/android.hardware.gatekeeper@1.0-service-qti": elf,
    }


def create_rom_vendor(base, name, *, props=None, fstabs=None, manifests=None,
                      binaries=None, km_version="4.0"):
    if fstabs is None:
        fstabs = {"fstab.default": F2FS_INLINE}
    if manifests is None:
        manifests = {"manifest.xml": hidl_manifest(km_version)}
    if binaries is None:
        binaries = standard_binaries(km_version)
    root = base / name
    (root / "etc").mkdir(parents=True, exist_ok=True)
    if props is not None:
        text = "".join(f"{key}={value}\n" for key, value in props.items())
        (root / "build.prop").write_text(text)
    for fstab_name, content in fstabs.items():
        (root / "etc" / fstab_name).write_text(content)
    for rel, content in manifests.items():
        target = root / "etc" / "vintf" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    for rel, content in binaries.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return root
