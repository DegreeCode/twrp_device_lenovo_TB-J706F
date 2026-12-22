"""Create a disposable volume for the diskless J706F guest."""

import subprocess


def create_volume(path, fs):
    with path.open("xb") as image:
        image.truncate(80 * 1024 * 1024)
    commands = {
        "fat32": ["mformat", "-i", path, "-F", "-v", "J706FLAB", "::"],
        "exfat": ["mkfs.exfat", "-L", "J706FLAB", path],
        "ntfs": ["mkntfs", "-F", "-Q", "-s", "512", "-L", "J706FLAB", path],
    }
    subprocess.run(commands[fs], check=True)
