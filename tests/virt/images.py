"""Invoke the real flashimage action on synthetic files in the QEMU guest."""

import xml.etree.ElementTree as ET


def image_actions(layout):
    # Record each completion status before the next GUI command resets it.
    action = ET.Element("action")
    actions = ET.SubElement(action, "actions")

    def add(fn, value=""):
        ET.SubElement(actions, "action", function=fn).text = value

    for case in ("recovery", "both", "short", "sparse", "overflow", "nodigest", "changed", "valid"):
        add("cmd", "sh /image-probe.sh " + case)
        add("set", "tw_zip_location=/tmp/j706f-lab")
        add("set", "tw_file=candidate.img")
        add("set", "tw_flash_partition=" + ("/recovery;" if case == "recovery" else "/boot;"))
        add("set", "tw_flash_both_slots=" + ("1" if case == "both" else "0"))
        add("flashimage")
        add("set", f"property.lab.image.{case}=%tw_operation_status%")
        add("cmd", "sha256sum /tmp/j706f-lab/boot.img >>/tmp/image-results")
    add("set", "property.lab.image.done=1")
    marker = b'<page name="main2">'
    if layout.count(marker) != 1:
        raise ValueError("missing TWRP home page")
    page = b'<page name="lab_images">' + ET.tostring(action) + b"</page>"
    return layout.replace(marker, page + marker)
