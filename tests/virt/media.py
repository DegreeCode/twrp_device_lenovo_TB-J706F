"""Create a disposable volume for the diskless J706F guest."""

import subprocess


def create_volume(path, fs):
    with path.open("xb") as image:
        image.truncate(80 * 1024 * 1024)
    commands = {
        "fat32": ["mformat", "-i", path, "-F", "-v", "J706FLAB", "::"],
    }
    subprocess.run(commands[fs], check=True)
