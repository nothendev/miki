#!/usr/bin/env python3
"""Cross-build and bundle miki with the official, checksum-pinned AMD64 Wintun DLL."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import shutil
import subprocess
from urllib.request import urlopen
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent.parent
TARGET = "x86_64-pc-windows-gnu"
WINTUN_VERSION = "0.14.1"
WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"


def main():
    subprocess.run(["cargo", "build", "--release", "--target", TARGET], cwd=ROOT, check=True)
    cache = ROOT / "target" / f"wintun-{WINTUN_VERSION}.zip"
    if cache.exists():
        data = cache.read_bytes()
    else:
        with urlopen(f"https://www.wintun.net/builds/wintun-{WINTUN_VERSION}.zip", timeout=30) as response:
            data = response.read()
    if sha256(data).hexdigest() != WINTUN_SHA256:
        raise RuntimeError("Official Wintun archive checksum mismatch")
    if not cache.exists():
        cache.write_bytes(data)
    bundle = ROOT / "target" / "miki-windows-x86_64"
    bundle.mkdir(exist_ok=True)
    shutil.copy2(ROOT / "target" / TARGET / "release" / "miki.exe", bundle / "miki.exe")
    shutil.copy2(ROOT / "LICENSE", bundle / "LICENSE")
    shutil.copy2(ROOT / "README.md", bundle / "README.md")
    for name in ["alice.toml", "bob.toml", "custom-relays.toml"]:
        (bundle / "examples").mkdir(exist_ok=True)
        shutil.copy2(ROOT / "examples" / name, bundle / "examples" / name)
    with ZipFile(BytesIO(data)) as archive:
        for source, destination in [
            ("wintun/bin/amd64/wintun.dll", "wintun.dll"),
            ("wintun/LICENSE.txt", "WINTUN-LICENSE.txt"),
            ("wintun/README.md", "WINTUN-README.md"),
        ]:
            (bundle / destination).write_bytes(archive.read(source))
    (bundle / "SHA256SUMS").write_text("".join(
        f"{sha256((bundle / name).read_bytes()).hexdigest()}  {name}\n"
        for name in ["miki.exe", "wintun.dll"]
    ), encoding="utf-8")
    output = ROOT / "target" / "miki-windows-x86_64.zip"
    # Package only known files, never a user's configuration or private identities.
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for name in ["miki.exe", "wintun.dll", "LICENSE", "README.md", "WINTUN-LICENSE.txt", "WINTUN-README.md", "SHA256SUMS", "examples/alice.toml", "examples/bob.toml", "examples/custom-relays.toml"]:
            archive.write(bundle / name, f"{bundle.name}/{name}")
    print(f"Windows bundle: {output}")


if __name__ == "__main__":
    main()
