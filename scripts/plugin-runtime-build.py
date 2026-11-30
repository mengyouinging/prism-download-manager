"""04B-04-03B: build/verify a locked Windows x64 resource tree, never execute Node.

All inputs are pinned before use. Only the frozen Cloud packager is run, in
a private scratch directory populated with verified bytes. This is a build
tool, not an installer or runtime admission mechanism.
"""
import argparse
import contextlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from io import BytesIO, StringIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load("runtime_lock", "plugin-runtime-lock.py")
canonical = load("canonical_candidate", "plugin-stage04b02-candidate.py")
require = check.require
MANIFEST = "resource-manifest.json"
LICENSE_LIMIT = 2 * 1024 * 1024


def load_lock():
    return check.validate_lock(ROOT, check.parse_json((ROOT / check.LOCK).read_bytes()))


def safe_directory(path):
    path = Path(path).absolute()
    require(".." not in path.parts, "Parent traversal in directory")
    for directory in reversed((path, *path.parents)):
        meta = directory.lstat()
        require(stat.S_ISDIR(meta.st_mode) and
                not (getattr(meta, "st_file_attributes", 0) & 0x400),
                "Unsafe directory or reparse point")
    return path


def pinned_file(path, pin, exact=True):
    safe_directory(Path(path).parent)
    return check.read_pinned(Path(path), pin, exact=exact)


def absent_output(path):
    path = Path(path).absolute()
    safe_directory(path.parent)
    require(path.name not in ("", ".", "..") and not os.path.lexists(path),
            "Output must be a new path in an existing safe directory")
    return path


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(raw)


def zip_member(z, name, limit, exact=None):
    # Never extract names supplied by the archive. Windows case aliases and
    # duplicate entries of selected files are refused, even with a valid CRC.
    hits = [i for i in z.infolist() if i.filename.casefold() == name.casefold()]
    require(len(hits) == 1 and hits[0].filename == name, "Missing or ambiguous archive member")
    i = hits[0]
    mode = (i.external_attr >> 16) & 0o170000
    require(not i.is_dir() and (i.create_system != 3 or mode in (0, stat.S_IFREG))
            and not (i.external_attr & 0x400) and not (i.flag_bits & 1),
            "Unsafe archive member")
    require(0 < i.file_size <= limit and (exact is None or i.file_size == exact),
            "Archive member size mismatch")
    with z.open(i) as f:
        raw = f.read(limit + 1)
    require(len(raw) == i.file_size, "Archive member length mismatch")
    return raw


def node_resources(archive, node):
    raw = pinned_file(archive, node["distribution"], exact=False)
    prefix = node["distribution"]["filename"][:-4] + "/"
    with zipfile.ZipFile(BytesIO(raw)) as z:
        exe = zip_member(z, prefix + "node.exe", node["max_bytes"], node["bytes"])
        require(check.digest(exe) == node["sha256"], "Approved Node digest mismatch")
        # Full, unchanged distribution LICENSE includes Node and bundled
        # dependency notices. Do not copy npm, corepack or any other executable.
        license_raw = zip_member(z, prefix + "LICENSE", LICENSE_LIMIT)
    require(bool(license_raw.strip()) and b"\0" not in license_raw, "Invalid Node LICENSE")
    return {"host/node.exe": exe, "licenses/node/LICENSE": license_raw}


def cloud_sources(lock, root=None, archive=None):
    c = lock["cloud"]
    pins = {i["path"]: i for i in c["payload_files"]}
    pins[c["packager"]["path"]] = c["packager"]
    require((root is None) != (archive is None), "Choose one Cloud input")
    if root is not None:
        root = safe_directory(root)
        top = subprocess.check_output(["git", "-C", str(root), "rev-parse", "--show-toplevel"],
                                      text=True, timeout=30).strip()
        revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                           text=True, timeout=30).strip()
        require(Path(top).resolve() == root.resolve() and revision == c["revision"],
                "Unexpected Cloud checkout identity")
        names = {p.relative_to(root).as_posix() for p in
                 [*root.glob("src/*.mjs"), *root.glob("drives/*.json")]}
        require(names == {n for n in pins if n.startswith(("src/", "drives/"))},
                "Unexpected Cloud source inventory")
        return {n: pinned_file(root / n, pin) for n, pin in pins.items()}
    raw = pinned_file(archive, c["source_archive"])
    prefix = "prism-cloud-plugins-" + c["revision"] + "/"
    with zipfile.ZipFile(BytesIO(raw)) as z:
        require(z.comment == c["revision"].encode("ascii"), "Unexpected Cloud archive revision")
        result = {n: zip_member(z, prefix+n, pin["bytes"], pin["bytes"])
                  for n, pin in pins.items()}
    for n, pin in pins.items():
        require(check.digest(result[n]) == pin["sha256"], "Cloud source digest mismatch")
    return result


def prepare_resources(lock, node_archive, cloud_root=None, cloud_archive=None):
    resources = node_resources(node_archive, lock["node"])
    for pin in lock["host_scripts"]:
        resources[pin["path"]] = pinned_file(ROOT / pin["source"], pin)
    sources = cloud_sources(lock, cloud_root, cloud_archive)
    with tempfile.TemporaryDirectory(prefix="prism-locked-cloud-") as tmp:
        root = Path(tmp) / "cloud"
        root.mkdir()
        for name, raw in sources.items():
            put(root / name, raw)
        # The packager was independently pinned and copied, not run in an
        # arbitrary caller checkout. -I ignores user Python import settings.
        result = subprocess.run([sys.executable, "-I", "-S", str(root / "scripts/package.py")],
                                cwd=root, capture_output=True, text=True, timeout=60)
        require(result.returncode == 0, "Frozen Cloud packager failed: " + result.stderr[-2000:])
        candidate = Path(tmp) / "candidate"
        with contextlib.redirect_stdout(StringIO()):
            canonical.build(root, candidate)
        # Reuse the original exact inventory, manifest and native-pin checks.
        check.verify(ROOT, root, candidate, lock=lock)
        for key in ("manifest", "payload"):
            pin = lock["cloud"][key]
            resources["cloud/" + pin["path"]] = pinned_file(candidate / pin["path"], pin)
        resources["licenses/cloud/LICENSE"] = sources["LICENSE"]
    return resources


def manifest_bytes(lock, resources):
    return (json.dumps({
        "schema_version": 1,
        "resource_set": lock["resource_set"],
        "target": lock["target"],
        "status": "built-resources-only",
        "runtime_ready": False,
        "node": {
            "version": lock["node"]["version"],
            "distribution_sha256": lock["node"]["distribution"]["sha256"],
        },
        "cloud": {
            "revision": lock["cloud"]["revision"],
            "candidate_version": lock["cloud"]["candidate_version"],
            "packager_sha256": lock["cloud"]["packager"]["sha256"],
        },
        "files": [{"path": name, "bytes": len(raw), "sha256": check.digest(raw)}
                  for name, raw in sorted(resources.items())],
    }, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def expected_tree(lock, resources):
    expected_names = {"host/node.exe", "host/plugin-broker.mjs",
                      "host/plugin-sandbox-launch.ps1", "cloud/manifest.json",
                      "cloud/cloud-payload.zip", "licenses/node/LICENSE",
                      "licenses/cloud/LICENSE"}
    require(set(resources) == expected_names, "Unexpected resource output inventory")
    return {**resources, MANIFEST: manifest_bytes(lock, resources)}


def verify_tree(root, expected):
    root = safe_directory(root)
    dirs = {str(parent).replace("\\", "/") for n in expected for parent in Path(n).parents
            if parent != Path(".")}
    seen_files, seen_dirs = set(), set()

    def walk(directory):
        for item in directory.iterdir():
            name = item.relative_to(root).as_posix()
            meta = item.lstat()
            require(not (getattr(meta, "st_file_attributes", 0) & 0x400),
                    "Reparse output member")
            if stat.S_ISDIR(meta.st_mode):
                require(name in dirs, "Unexpected output directory")
                seen_dirs.add(name)
                walk(item)
            else:
                require(stat.S_ISREG(meta.st_mode) and name in expected,
                        "Unexpected or non-regular output file")
                raw = expected[name]
                pinned_file(item, {"bytes": len(raw), "sha256": check.digest(raw)})
                seen_files.add(name)

    walk(root)
    require(seen_files == set(expected) and seen_dirs == dirs, "Missing output member")


def stage(output, expected):
    output = absent_output(output)
    scratch = Path(tempfile.mkdtemp(prefix=".prism-runtime-build-", dir=output.parent))
    try:
        for name, raw in sorted(expected.items()):
            put(scratch / name, raw)
        verify_tree(scratch, expected)
        # Do not reuse, merge into, or overwrite an existing staging tree.
        # Build parent is trusted and must not have concurrent writers.
        absent_output(output)
        scratch.rename(output)
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Node distribution redirect refused")


def fetch_node(output, node):
    output = absent_output(output)
    pin = node["distribution"]
    opener = urllib.request.build_opener(NoRedirect())
    scratch = Path(tempfile.mkdtemp(prefix=".prism-node-download-", dir=output.parent))
    try:
        archive = scratch / pin["filename"]
        with opener.open(pin["url"], timeout=60) as response, archive.open("xb") as f:
            require(response.status == 200 and response.geturl() == pin["url"],
                    "Unexpected Node download response")
            remaining = pin["max_bytes"]
            while True:
                block = response.read(min(1024 * 1024, remaining + 1))
                if not block:
                    break
                require(len(block) <= remaining, "Node archive exceeds size bound")
                f.write(block)
                remaining -= len(block)
        pinned_file(archive, pin, exact=False)
        absent_output(output)
        archive.rename(output)
    finally:
        shutil.rmtree(scratch)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    fetch = sub.add_parser("fetch-node")
    fetch.add_argument("--output", required=True, type=Path)
    for command in ("build", "verify"):
        action = sub.add_parser(command)
        source = action.add_mutually_exclusive_group(required=True)
        source.add_argument("--cloud-root", type=Path, help="exact frozen Git checkout")
        source.add_argument("--cloud-archive", type=Path, help="exact frozen source ZIP")
        action.add_argument("--node-archive", required=True, type=Path)
        action.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        lock = load_lock()
        if args.command == "fetch-node":
            fetch_node(args.output, lock["node"])
            print("PASS: pinned Node Windows x64 distribution acquired")
            return 0
        if args.command == "build":
            absent_output(args.output)
        expected = expected_tree(lock, prepare_resources(
            lock, args.node_archive, args.cloud_root, args.cloud_archive))
        if args.command == "build":
            stage(args.output, expected)
        else:
            verify_tree(args.output, expected)
        print("built_node_bytes=" + str(len(expected["host/node.exe"])))
        print("resource_manifest_sha256=" + check.digest(expected[MANIFEST]))
        print("PASS: built locked runtime resource tree" if args.command == "build" else
              "PASS: verified locked runtime resource tree")
        return 0
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        print(f"Resource build rejected: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
