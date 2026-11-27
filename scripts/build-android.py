#!/usr/bin/env python3
"""Build miki's Rust JNI engine and Android APK using an installed SDK/NDK."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
TARGETS = {
    "arm64-v8a": ("aarch64-linux-android", "aarch64-linux-android"),
    "x86_64": ("x86_64-linux-android", "x86_64-linux-android"),
}


def sdk_path():
    for candidate in [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
                      str(Path.home() / "Android/Sdk")]:
        if candidate and (Path(candidate) / "platforms").is_dir():
            return Path(candidate).resolve()
    raise RuntimeError("Set ANDROID_HOME to an Android SDK with platform 36 installed")


def native(sdk):
    override = os.environ.get("ANDROID_NDK_HOME")
    if override:
        ndk = Path(override)
    else:
        candidates = [path for path in (sdk / "ndk").glob("*")
                      if path.is_dir() and all(part.isdigit() for part in path.name.split("."))]
        if not candidates:
            raise RuntimeError("Install Android NDK r28+ or set ANDROID_NDK_HOME")
        ndk = max(candidates, key=lambda path: tuple(int(part) for part in path.name.split(".")))
    host = {"Linux": "linux-x86_64", "Darwin": "darwin-x86_64", "Windows": "windows-x86_64"}[platform.system()]
    toolchain = ndk / "toolchains/llvm/prebuilt" / host / "bin"
    suffix = ".cmd" if platform.system() == "Windows" else ""
    for abi, (target, compiler) in TARGETS.items():
        env = os.environ.copy()
        cc = str(toolchain / f"{compiler}26-clang{suffix}")
        ar = str(toolchain / ("llvm-ar.exe" if suffix else "llvm-ar"))
        if not Path(cc).is_file():
            raise RuntimeError(f"Missing NDK compiler: {cc}")
        env[f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER"] = cc
        env[f"CC_{target.replace('-', '_')}"] = cc
        env[f"AR_{target.replace('-', '_')}"] = ar
        # Android 15+ devices may use 16 KiB pages. Align ELF LOAD segments as
        # well as allowing AGP to align the uncompressed libraries in the APK.
        env[f"CARGO_TARGET_{target.upper().replace('-', '_')}_RUSTFLAGS"] = "-C link-arg=-Wl,-z,max-page-size=16384"
        subprocess.run(["cargo", "build", "--locked", "--release", "--lib", "--target", target],
                       cwd=ROOT, env=env, check=True)
        output = ROOT / "android/app/build/rustJniLibs" / abi
        output.mkdir(parents=True, exist_ok=True)
        cargo_target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        if not cargo_target.is_absolute():
            cargo_target = ROOT / cargo_target
        shutil.copy2(cargo_target / target / "release/libmiki.so", output / "libmiki.so")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-only", action="store_true", help="Build JNI libraries without invoking Gradle")
    args = parser.parse_args()
    sdk = sdk_path()
    if args.native_only:
        native(sdk)
        return
    env = os.environ.copy()
    env["ANDROID_HOME"] = str(sdk)
    wrapper = "gradlew.bat" if platform.system() == "Windows" else "./gradlew"
    subprocess.run([wrapper, ":app:assembleDebug", ":app:lintDebug"], cwd=ROOT / "android", env=env, check=True)
    output = ROOT / "target/miki-android-debug.apk"
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "android/app/build/outputs/apk/debug/app-debug.apk", output)
    print(f"Android APK: {output}")


if __name__ == "__main__":
    main()
