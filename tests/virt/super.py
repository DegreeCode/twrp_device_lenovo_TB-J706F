"""Create a small, conventional A/B liblp image for the diskless guest."""

import hashlib
import struct
import subprocess

MIB = 1024 * 1024


def super_image(tmp, only_slot=None):
    # Layout follows fs_mgr/liblp/include/liblp/metadata_format.h, v10.0.
    # Both slots have separate read-only extents and distinct ext4 labels.
    names = ("system", "system_ext", "product", "vendor")
    capacity = 8 * MIB
    slots = 3
    device_size = MIB + capacity * len(names) * 2
    geometry = bytearray(struct.pack("<II32xIII", 0x616C4467, 52, 65536, slots, 4096))
    geometry[8:40] = hashlib.sha256(geometry).digest()
    partitions, extents, groups, devices = [], [], [], []
    image = bytearray(device_size)
    for suffix in ("_a", "_b"):
        group = ("qti_dynamic_partitions" + suffix).encode()
        groups.append(struct.pack("<36sIQ", group, 0, capacity * len(names)))
        for name in names:
            label = name + suffix
            index = len(extents)
            if only_slot and suffix != "_" + only_slot:
                partitions.append(struct.pack("<36s4I", label.encode(), 1, 0, 0, len(groups) - 1))
                continue
            start = MIB + index * capacity
            partitions.append(
                struct.pack("<36s4I", label.encode(), 1, index, 1, len(groups) - 1)
            )
            extents.append(struct.pack("<QIQI", capacity // 512, 0, start // 512, 0))
            target = tmp / label
            with target.open("xb") as f:
                f.truncate(capacity)
            subprocess.run(
                [
                    "mke2fs",
                    "-q",
                    "-F",
                    "-t",
                    "ext4",
                    "-L",
                    label,
                    "-O",
                    "^has_journal,^orphan_file,^metadata_csum_seed",
                    target,
                ],
                check=True,
            )
            image[start : start + capacity] = target.read_bytes()
    devices.append(struct.pack("<QIIQ36sI", 2048, MIB, 0, device_size, b"super", 0))
    tables = bytearray()
    descriptors = bytearray()
    for rows in (partitions, extents, groups, devices):
        descriptors.extend(struct.pack("<III", len(tables), len(rows), len(rows[0])))
        tables.extend(b"".join(rows))
    header = bytearray(
        struct.pack(
            "<IHHI32xI32s",
            0x414C5030,
            10,
            0,
            128,
            len(tables),
            hashlib.sha256(tables).digest(),
        )
        + descriptors
    )
    header[12:44] = hashlib.sha256(header).digest()
    for at in (4096, 8192):
        image[at : at + 52] = geometry
    for i in range(2 * slots):
        at = 12288 + i * 65536
        image[at : at + len(header) + len(tables)] = header + tables
    return image
