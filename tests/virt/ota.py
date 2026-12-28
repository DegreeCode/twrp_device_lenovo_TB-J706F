"""Synthetic OTA envelopes for read-only checks. No flashable OS payload."""

import base64
import hashlib
import io
import struct
import zipfile


def properties(data, metadata):
    def digest(blob):
        return base64.b64encode(hashlib.sha256(blob).digest()).decode()

    return (f"FILE_SIZE={len(data)}\nFILE_HASH={digest(data)}\n"
            f"METADATA_SIZE={len(metadata)}\nMETADATA_HASH={digest(metadata)}\n")


def packages(updater):
    manifest = b"\x18\x80\x20"
    for name in (b"boot", b"recovery", b"dtbo", b"vbmeta", b"vbmeta_system",
                 b"system", b"system_ext", b"product", b"vendor"):
        inner = b"\x0a" + bytes([len(name)]) + name
        inner += b"\x3a\x24\x08\x01\x12\x20" + bytes(32)
        manifest += b"\x6a" + bytes([len(inner)]) + inner
    metadata = struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0) + manifest
    data = metadata + bytes(150000)
    fields = "ota-type=AB\npre-device=J706F\n"
    props = properties(data, metadata)
    for case in ("valid", "foreign", "mixed", "wipe", "duplicate", "compressed",
                 "truncated", "corrupt", "badmeta", "missing", "incremental", "serial", "downgrade"):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as z:
            info = fields
            if case == "foreign":
                info = fields.replace("J706F", "OTHER")
            if case == "wipe":
                info += "ota-wipe=yes\n"
            if case == "incremental":
                info += "pre-build-incremental=some-other-build\n"
            if case == "serial":
                info += "serialno=synthetic\n"
            if case == "downgrade":
                info += "spl-downgrade=yes\n"
            if case == "duplicate":
                info += "pre-device=J706F\n"
            z.writestr("META-INF/com/android/metadata", info)
            if case == "mixed":
                z.writestr("META-INF/com/google/android/update-binary", updater)
            if case != "missing":
                content = data
                if case == "truncated":
                    content = data[:20]
                if case == "corrupt":
                    content = data[:-1] + b"x"
                z.writestr("payload.bin", content, compress_type=(
                    zipfile.ZIP_DEFLATED if case == "compressed" else zipfile.ZIP_STORED))
            z.writestr("payload_properties.txt",
                       properties(data, metadata[:-1]) if case == "badmeta" else props)
        yield "ota-" + case + ".zip", output.getvalue()
