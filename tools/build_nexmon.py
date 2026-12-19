#!/usr/bin/env python3
"""Build the pinned Nexmon drivers required by LDN, for both Pi kernels."""
import argparse
import subprocess
import tarfile
from pathlib import Path

from build_image import download_pkg, sha256_file

ARCHIVES = {
    # Kali's pool is rolling (only the current version is kept), so the dkms
    # package version moves over time (6.12.2 -> 6.12.5 as of 2026-12). The
    # sha256 is therefore intentionally omitted here; the firmware package
    # below is stable and stays checksum-verified. Served over HTTPS from the
    # official Kali mirror.
    "brcmfmac-nexmon.tar.xz": {
        "url": "https://http.kali.org/pool/contrib/b/brcmfmac-nexmon-dkms/brcmfmac-nexmon-dkms_6.12.5.tar.xz",
    },
    "firmware-nexmon-0.2.tar.xz": {
        "url": "https://http.kali.org/pool/non-free-firmware/f/firmware-nexmon/firmware-nexmon_0.2.tar.xz",
        "sha256": "48530a2865d115037021a30b7529dad93d49ae371068c5d3a0f92d76cc905680",
    },
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path(__file__).resolve().parents[1] / "build")
    args = parser.parse_args()
    build = args.build_dir.resolve()
    cache = build / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    # Reuse checksum-verified downloads, with the filenames expected by the image builder.
    for name, info in ARCHIVES.items():
        if not (cache / name).exists() or (info.get("sha256") and sha256_file(cache / name) != info["sha256"]):
            downloaded = download_pkg(name, info, cache)
            downloaded.replace(cache / name)
    source = cache / "brcmfmac-nexmon.tar.xz"
    # Derive the DKMS directory name from the archive itself so a Kali version
    # bump does not require editing hardcoded 6.12.x paths below.
    with tarfile.open(source) as tf:
        dkms_name = tf.getmembers()[0].name.split("/")[0]
    for platform, relative in [("linux/arm/v6", "."), ("linux/arm/v7", "nexmon-armv7")]:
        output = build / relative
        output.mkdir(parents=True, exist_ok=True)
        with tarfile.open(source) as tf:
            members = tf.getmembers()
            for member in members:
                name = Path(member.name)
                if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir()):
                    raise ValueError(f"Unexpected archive member: {member.name}")
            tf.extractall(output, members=members)
        subprocess.run([
            "docker", "run", "--rm", "--platform", platform,
            "-v", f"{output}:/out", "alpine:3.21", "sh", "-ec",
            "apk add --no-cache build-base perl elfutils-dev bash linux-rpi-dev=6.12.13-r0; "
            f"make -j2 -C /usr/src/linux-headers-6.12.13-0-rpi M=/out/{dkms_name} modules",
        ], check=True)
        module = output / dkms_name / "brcmfmac.ko"
        if not module.is_file():
            raise RuntimeError(f"Missing driver: {module}")
        print(f"[nexmon] Built {platform}: {module}", flush=True)


if __name__ == "__main__":
    main()
