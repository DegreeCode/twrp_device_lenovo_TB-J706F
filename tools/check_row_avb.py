#!/usr/bin/env python3
"""Offline ROW boot-chain preflight using a trusted AOSP avbtool.py."""

import argparse
import hashlib
import runpy
from pathlib import Path

ROW_KEY = "7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directory", type=Path, help="unpacked, unsparsed ROW images")
    ap.add_argument("--avbtool", type=Path, required=True, help="trusted local AOSP Python source")
    opts = ap.parse_args()
    avb = runpy.run_path(str(opts.avbtool))

    def load(name, key_digest):
        path = opts.directory / (name + ".img")
        check(path.is_file() and 256 <= path.stat().st_size <= 1024 * 1024, name + " size")
        blob = path.read_bytes()
        header = avb["AvbVBMetaHeader"](blob[:256])
        offset = 256 + header.authentication_data_block_size
        end = offset + header.auxiliary_data_block_size
        check(header.algorithm_type and not header.flags and end <= len(blob), name + " policy")
        aux = blob[offset:end]
        start = header.public_key_offset
        key = aux[start:start + header.public_key_size]
        check(hashlib.sha256(key).hexdigest() == key_digest, name + " untrusted key")
        check(avb["verify_vbmeta_signature"](header, blob), name + " signature")
        check(header.descriptors_offset + header.descriptors_size <= len(aux), name + " descriptors")
        items = avb["parse_descriptors"](aux[header.descriptors_offset:
                                              header.descriptors_offset + header.descriptors_size])
        named = [d for d in items if hasattr(d, "partition_name")]
        result = {d.partition_name: d for d in named}
        check(len(result) == len(named), name + " duplicate partition")
        print(name, "signature verified, rollback index", header.rollback_index)
        return result

    root = load("vbmeta", ROW_KEY)
    check(set(root) == {"boot", "dtbo", "recovery", "vendor", "vbmeta_system"}, "ROW root map")
    chain = root["vbmeta_system"]
    check(isinstance(chain, avb["AvbChainPartitionDescriptor"]) and
          chain.rollback_index_location == 2, "unexpected vbmeta_system chain")
    system = load("vbmeta_system", hashlib.sha256(chain.public_key).hexdigest())
    check(set(system) == {"product", "system", "system_ext"}, "ROW system map")
    for entry in [root["vendor"], *system.values()]:
        check(isinstance(entry, avb["AvbHashtreeDescriptor"]) and entry.image_size > 0,
              "missing hashtree declaration")
    for name in ("boot", "dtbo", "recovery"):
        d = root[name]
        check(isinstance(d, avb["AvbHashDescriptor"]) and d.hash_algorithm == "sha256" and
              d.image_size > 0 and not d.flags, name + " hash descriptor")
        path = opts.directory / (name + ".img")
        check(path.is_file() and path.stat().st_size >= d.image_size, name + " truncated")
        digest = hashlib.sha256(d.salt)
        with path.open("rb") as f:
            remaining = d.image_size
            while remaining:
                data = f.read(min(1048576, remaining))
                check(data, name + " short read")
                remaining -= len(data)
                digest.update(data)
        check(digest.digest() == d.digest, name + " digest")
        print(name, "verified", d.image_size, "bytes")
    print("Logical hashtrees and hardware rollback counters remain unverified.")


if __name__ == "__main__":
    main()
