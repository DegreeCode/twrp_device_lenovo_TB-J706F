"""Independent reference images for the ARM64 guest Boot Control tests."""

import struct
import zlib


def gpt(active, blocked=None):
    disk = bytearray(16 * 4096)
    entries = bytearray(8192)
    for i, slot in enumerate("ab"):
        flags = (4 if slot == active else 0) | (128 if blocked == slot else 64)
        struct.pack_into(
            "<16s16sQQQ72s", entries, 128 * i,
            b"boot-type", ("guid-" + slot).encode(), 4 + i, 4 + i,
            flags << 48, ("boot_" + slot).encode("utf-16-le"),
        )
    for here, other, start in ((1, 15, 2), (15, 1, 13)):
        header = bytearray(struct.pack(
            "<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, here, other, 4, 12,
            b"j706f-lab", start, 64, 128, zlib.crc32(entries),
        ))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        disk[here * 4096:here * 4096 + 92] = header
        disk[start * 4096:start * 4096 + len(entries)] = entries
    return disk


def fixtures(slot, client):
    other = "b" if slot == "a" else "a"
    initial, switched = gpt(slot), gpt(other)
    # Each header and array has a valid CRC but the two copies disagree.
    split = initial[:13 * 4096] + switched[13 * 4096:]
    result = {
        "slot-client": client.read_bytes(),
        "gpt-initial": initial, "gpt-switched": switched,
        "gpt-blocked": gpt(slot, other), "gpt-split": split,
    }
    for name in ("boot_a", "boot_b", "recovery_a", "recovery_b"):
        body = bytearray(3 * 4096)
        struct.pack_into("<8s8I I", body, 0, b"ANDROID!", 16, 0, 16, 0, 0, 0, 0, 4096, 2)
        struct.pack_into("<III", body, 12, 0x8000, 16, 0x1000000)
        struct.pack_into("<I", body, 32, 0x100)
        struct.pack_into("<IIQ", body, 1644, 1660, 16, 0x1f00000)
        body.extend(b"synthetic-dtb".ljust(16))
        body[4096:4112] = name.encode().ljust(16)
        body[8192:8208] = b"synthetic-initrd"
        result[name + ".img"] = body
    return result


def slot_ui(layout, target):
    """Drive the existing button actions and observe the completion page in RAM."""
    import xml.etree.ElementTree as ET

    root = ET.fromstring(layout)
    buttons = [
        actions for actions in root.findall(".//button/actions")
        if actions.find("action[.='tw_action=setbootslot']") is not None
        and actions.find(f"action[.='tw_action_param={target}']") is not None
    ]
    if len(buttons) != 1:
        raise ValueError("expected one slot button")
    actions = buttons[0]
    before = ET.Element("action", function="set")
    before.text = "property.lab.slot.before=%tw_active_slot%"
    actions.insert(0, before)
    # A startup theme reload can enter main2 twice. Trigger the button
    # from a separate guest page after the main GUI is accepting commands.
    start = b'<page name="main2">'
    end = b'<page name="action_complete">'
    if layout.count(start) != 1 or layout.count(end) != 1:
        raise ValueError("missing recovery pages")
    trigger = b'<page name="lab_slot"><action>' + ET.tostring(actions) + b"</action></page>"
    observers = bytearray()
    page = root.find(".//page[@name='action_complete']")
    for text in page.findall("text"):
        cond = text.find("condition[@var1='tw_operation_status']")
        if cond is None:
            continue
        label = text.findtext("text").split("=")[0].removeprefix("{@")
        if label not in ("failed", "successful"):
            raise ValueError("unexpected completion label")
        observer = ET.Element("action")
        observer.append(cond)
        result = ET.SubElement(observer, "action", function="set")
        result.text = "property.lab.slot.result=%tw_active_slot%:%tw_operation_status%:" + label
        observers.extend(ET.tostring(observer))
    return layout.replace(start, trigger + start).replace(end, end + observers)
