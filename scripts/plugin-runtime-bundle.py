"""04B-04-03C: Windows x64 feature NSIS bundle gate (not runtime admission).

Use the 04B-03B builder and independent verification, the accepted manifest
pin, explicit file mapping, and actual NSIS payload extraction. No installer
or bundled executable is run. Build workspace and tools must be trusted and
exclusive; this is not an installation ACL or runtime lease.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("runtime_build", ROOT / "scripts/plugin-runtime-build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
check = builder.check
require = check.require
TARGET = "x86_64-pc-windows-msvc"
NAMESPACE = "plugin-runtime"
PREFIX = "plugin-runtime/windows-x64/v1"
STAGE_REL = "target/prism-plugin-runtime-stage"
STAGE = ROOT / STAGE_REL
CONFIG = ROOT / "app/src-tauri/tauri.plugin-runtime.conf.json"
BASE_CONFIG = ROOT / "app/src-tauri/tauri.conf.json"
INSTALLERS = ROOT / "target" / TARGET / "release/bundle/nsis"
RECEIPT = ROOT / "target/prism-plugin-runtime-bundle-evidence.json"
MANIFEST_PIN = {
    "bytes": 1655,
    "sha256": "16223243189ba0472b7efb6660c0dd2b691de67b600bc3e4197dd9d7c66c576f",
}
LICENSE_PIN = {
    "bytes": 160555,
    "sha256": "ed34dd8e3f0a78dbaf00d0444ce8e285b015b765379c2e17880455f70370f8e9",
}
FILES = (
    "cloud/cloud-payload.zip", "cloud/manifest.json",
    "host/node.exe", "host/plugin-broker.mjs", "host/plugin-sandbox-launch.ps1",
    "licenses/cloud/LICENSE", "licenses/node/LICENSE", "resource-manifest.json",
)
BASE_RESOURCES = {
    "../../extension/build/chromium/": "extension/chromium/",
    "../../extension/build/firefox/": "extension/firefox/",
    "../../packaging/linux/README-extension.txt": "extension/README.txt",
}
# Reserved runtime-only filenames must not also appear elsewhere in the NSIS
# listing. Ordinary app/extension/native messaging resources remain allowed.
RESERVED = {Path(p).name.casefold() for p in FILES
            if p not in ("cloud/manifest.json", "licenses/cloud/LICENSE", "licenses/node/LICENSE")}
RESERVED.update({"npm", "npm.cmd", "npm.ps1", "npx", "npx.cmd", "npx.ps1",
                 "corepack", "corepack.cmd", "corepack.ps1"})


def file_pins(lock):
    c = lock["cloud"]
    cloud_license = next(p for p in c["payload_files"] if p["path"] == "LICENSE")
    pins = {
        "host/node.exe": lock["node"],
        **{p["path"]: p for p in lock["host_scripts"]},
        "cloud/manifest.json": c["manifest"],
        "cloud/cloud-payload.zip": c["payload"],
        "licenses/cloud/LICENSE": cloud_license,
        "licenses/node/LICENSE": LICENSE_PIN,
        "resource-manifest.json": MANIFEST_PIN,
    }
    require(set(pins) == set(FILES), "Changed bundle resource inventory")
    return pins


def verify_resources(stage):
    """Read exact approved bytes, independent of the staged manifest's claims."""
    lock = builder.load_lock()
    stage = builder.safe_directory(stage)
    pins = file_pins(lock)
    # The external pin includes the seven-file manifest, including license
    # bytes. Neither an edited manifest nor an edited lock can bless new files.
    raw = builder.pinned_file(stage / "resource-manifest.json", MANIFEST_PIN)
    resources = {n: builder.pinned_file(stage / n, pins[n])
                 for n in FILES if n != "resource-manifest.json"}
    expected = builder.expected_tree(lock, resources)
    require(expected["resource-manifest.json"] == raw,
            "Accepted manifest differs from canonical fixed inputs")
    builder.verify_tree(stage, expected)
    for pin in lock["host_scripts"]:
        require(builder.pinned_file(ROOT / pin["source"], pin) == resources[pin["path"]],
                "Staged host differs from compiled-in source")
    return expected


def verify_config(config=CONFIG, base_config=BASE_CONFIG):
    # Exact JSON field set and mapping, no glob/directory copy for plugin files,
    # no altered updater, installer hooks or capabilities. The original
    # frontend build is retained after the direct-build preflight.
    base_config = Path(base_config)
    for alternate in ("tauri.windows.conf.json", "tauri.windows.conf.json5",
                      "Tauri.windows.toml"):
        require(not os.path.lexists(base_config.parent / alternate),
                "Unexpected automatic Windows Tauri override")
    base = check.parse_json(base_config.read_bytes())
    require(base["bundle"]["resources"] == BASE_RESOURCES,
            "Unexpected base Tauri resource map")
    require(base["build"]["beforeBuildCommand"] == "npm run build",
            "Unexpected base frontend build command")
    expected = {"build": {"beforeBuildCommand":
        "python -I -S ../scripts/plugin-runtime-bundle.py preflight && npm run build"},
        "bundle": {
        "createUpdaterArtifacts": False, "targets": ["nsis"],
        "resources": {**BASE_RESOURCES, **{
            "../../" + STAGE_REL + "/" + n: PREFIX + "/" + n for n in FILES}},
    }}
    config = check.parse_json(Path(config).read_bytes())
    require(config == expected, "Unexpected feature Tauri resource map or settings")
    return config


def preflight(stage=STAGE):
    verify_config()
    return verify_resources(stage)


def listing_paths(text):
    # 7-Zip `l -slt -ba` prints technical member records without archive
    # headers. Only use Path records; never use them as extraction destinations.
    return [line[len("Path = "):].replace("\\", "/")
            for line in text.splitlines() if line.startswith("Path = ")]


def verify_listing(paths):
    expected = {PREFIX + "/" + n for n in FILES}
    dirs = {p.as_posix() for n in expected for p in Path(n).parents if p != Path(".")}
    selected = set()
    for path in paths:
        # Fail closed on traversal, absolute paths, ADS, and alias components.
        parts = path.split("/")
        require(all(part and part not in (".", "..") and ":" not in part
                    and not part.endswith((".", " ")) for part in parts),
                "Unsafe installer listing path")
        in_namespace = parts[0].casefold() == NAMESPACE
        if in_namespace:
            require(path in expected or path in dirs, "Unexpected installer runtime path: " + path)
            if path in expected:
                require(path not in selected, "Duplicate installer runtime member")
                selected.add(path)
        else:
            require(parts[-1].casefold() not in RESERVED,
                    "Unexpected runtime-only filename outside resource namespace")
    require(selected == expected, "Missing installer runtime member")
    return selected


def verify_extracted(root, expected):
    # Include the parent namespace so extra versions, architectures and
    # unrelated files beside v1 are rejected as well.
    root = builder.safe_directory(root)
    builder.verify_tree(root / NAMESPACE,
                        {"windows-x64/v1/" + n: raw for n, raw in expected.items()})


def installer_identity(path):
    path = Path(path).absolute()
    builder.safe_directory(path.parent)
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_size > 0 and
            not (getattr(meta, "st_file_attributes", 0) & 0x400),
            "Invalid installer file")
    with path.open("rb") as f:
        digest = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return {"name": path.name, "bytes": meta.st_size, "sha256": digest.hexdigest()}


def verify_installer(installer, sevenzip, expected):
    """Inspect actual installer bytes, not a copy of the staging directory."""
    installer = Path(installer).absolute()
    sevenzip = Path(sevenzip).absolute()
    require(sevenzip.is_file(), "7-Zip executable unavailable")
    before = installer_identity(installer)
    listing = subprocess.run(
        [str(sevenzip), "l", "-tNsis", "-slt", "-ba", "-sccUTF-8", str(installer)],
        check=True, capture_output=True, text=True, encoding="utf-8", timeout=180)
    paths = listing_paths(listing.stdout)
    verify_listing(paths)
    with tempfile.TemporaryDirectory(prefix="prism-nsis-inspect-") as tmp:
        extraction = Path(tmp) / "extracted"
        # No installer execution or registry mutation. Do not use -spf.
        subprocess.run([str(sevenzip), "x", "-tNsis", "-y", "-sccUTF-8",
                        "-o" + str(extraction), str(installer)], check=True, timeout=300)
        verify_extracted(extraction, expected)
    require(installer_identity(installer) == before, "Installer changed during inspection")
    return {
        "schema_version": 1,
        "target": TARGET,
        "status": "verified-nsis-payload-only",
        "runtime_ready": False,
        "installer": before,
        "resource_prefix": PREFIX,
        "resource_manifest_sha256": MANIFEST_PIN["sha256"],
        "files": [{"path": PREFIX + "/" + n, "bytes": len(expected[n]),
                   "sha256": check.digest(expected[n])} for n in FILES],
    }


def emit_receipt(path, receipt):
    path = builder.absent_output(path)
    builder.put(path, (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def package(node_archive, cloud_root, cloud_archive, sevenzip):
    require(sys.platform == "win32", "Feature NSIS packaging requires Windows")
    # Fail before running Tauri; the builder independently re-derives from the
    # approved distribution and Cloud source. The accepted manifest and map
    # are checked again directly, including the actual source checkout bytes.
    builder.absent_output(RECEIPT)
    require("TAURI_CONFIG" not in os.environ, "Unexpected inherited Tauri config override")
    require(Path(sevenzip).is_file(), "7-Zip executable unavailable")
    require(not list(INSTALLERS.glob("*_x64-setup.exe")), "Stale NSIS installer exists")
    preflight(STAGE)
    source = ["--cloud-root", str(Path(cloud_root).absolute())] if cloud_root is not None else [
        "--cloud-archive", str(Path(cloud_archive).absolute())]
    subprocess.run([sys.executable, "-I", "-S", str(ROOT / "scripts/plugin-runtime-build.py"),
                    "verify", *source, "--node-archive", str(Path(node_archive).absolute()),
                    "--output", str(STAGE)], cwd=ROOT, check=True, timeout=180)
    expected = preflight(STAGE)
    print("PASS: feature bundle preflight verified locked resources and explicit NSIS mapping", flush=True)
    # npm ci supplies this local locked CLI. The toolchain Node is only a build
    # tool; host/node.exe is never executed or taken from PATH.
    cli = ROOT / "app/node_modules/@tauri-apps/cli/tauri.js"
    node = shutil.which("node.exe")
    require(node is not None and cli.is_file(), "Locked Tauri CLI/build Node missing")
    subprocess.run([node, str(cli), "build", "--target", TARGET, "--bundles", "nsis",
                    "--config", str(CONFIG)], cwd=ROOT / "app", check=True)
    # Verify exactly the new installer and ensure the staging bytes did not drift.
    after = preflight(STAGE)
    require(after == expected, "Resource staging changed during packaging")
    candidates = list(INSTALLERS.glob("*_x64-setup.exe"))
    require(len(candidates) == 1, "Expected exactly one x64 NSIS installer")
    receipt = verify_installer(candidates[0], sevenzip, expected)
    emit_receipt(RECEIPT, receipt)
    for item in receipt["files"]:
        print("bundled_resource=" + item["path"] + " bytes=" + str(item["bytes"]) +
              " sha256=" + item["sha256"])
    print("bundled_installer_sha256=" + receipt["installer"]["sha256"])
    print("PASS: actual NSIS installer contains exactly eight locked runtime resources")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    pre = sub.add_parser("preflight")
    pre.add_argument("--stage", default=STAGE, type=Path)
    pack = sub.add_parser("package")
    pack.add_argument("--node-archive", required=True, type=Path)
    source = pack.add_mutually_exclusive_group(required=True)
    source.add_argument("--cloud-root", type=Path)
    source.add_argument("--cloud-archive", type=Path)
    pack.add_argument("--sevenzip", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "preflight":
            preflight(args.stage)
            print("PASS: accepted resource tree and explicit feature bundle mapping")
        else:
            package(args.node_archive, args.cloud_root, args.cloud_archive, args.sevenzip)
        return 0
    except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError) as exc:
        print("Runtime bundle rejected: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
