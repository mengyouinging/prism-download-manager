"""04B-04-03A: offline preflight for the Windows x64 locked resource inputs.

The committed lock is a build inventory, not an execution grant. Existing
installation.rs compiled pins, locked file handles, ACLs and admission checks
remain authoritative. This command does not download, install or run resources.
"""
import argparse
import hashlib
import json
import re
import stat
import sys
import zipfile
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = "packaging/windows/plugin-runtime-lock.json"
INSTALL = "crates/prism-core/src/plugin/installation.rs"
CANDIDATE_BUILDER = "scripts/plugin-stage04b02-candidate.py"
CLOUD_REVISION = "252529671c5464ddfdf546b4001173dc5d3b3ab6"
NODE_VERSION = "24.22.3"
NODE_BYTES = 93944648
# Official release SHASUMS in https://nodejs.org/en/blog/release/v24.22.3.
# The distribution pin binds the complete original LICENSE as well as node.exe.
NODE_DISTRIBUTION_SHA = "e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f"
CLOUD_PACKAGER_SHA = "7ba4e08021a5bed59b3d257b4d0152ef16b8f90f992d9a2b8521da21683a0184"
CLOUD_PACKAGER_BYTES = 2929
CLOUD_ARCHIVE_SHA = "c87729cc56399b9fa1ddf08ddb6fcc5c82d63c7d77d417f462e5b3e854fc7d9e"
CLOUD_ARCHIVE_BYTES = 33616
HOST_PATHS = (
    ("scripts/plugin-broker.mjs", "host/plugin-broker.mjs", "lf"),
    ("scripts/plugin-sandbox-launch.ps1", "host/plugin-sandbox-launch.ps1", "crlf"),
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_keys(value, keys, label):
    require(type(value) is dict and set(value) == set(keys.split()), f"Invalid {label} fields")


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "Duplicate JSON field")
        value[key] = item
    return value


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def single(pattern, text, label):
    matches = re.findall(pattern, text, re.MULTILINE)
    require(len(matches) == 1, f"Cannot identify compiled {label}")
    return matches[0]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned_digest(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "Invalid SHA-256 pin")
    return value


def positive_size(value):
    require(type(value) is int and value > 0, "Invalid resource size")
    return value


def compiled_pins(root):
    text = (root / INSTALL).read_text(encoding="utf-8")
    pins = {
        name: single(r'^\s*(?:pub\(crate\) )?const '+name+r': &str = "([0-9a-f]{64})";$',
                     text, name)
        for name in ("NODE_SHA", "MANIFEST_SHA", "PAYLOAD_SHA")
    }
    node_limit = single(r"^const MAX_NODE: usize = ([0-9 *]+);$", text, "MAX_NODE")
    require(node_limit == "128 * 1024 * 1024", "Review changed native Node size limit")
    pins["max_node"] = 128 * 1024 * 1024
    table = single(r"(?s)const FILES: &\[\(&str, usize, &str\)\] = &\[(.*?)\];",
                   text, "cloud file table")
    row = r'\("([^"]+)", ([0-9]+), "([0-9a-f]{64})"\),'
    require(re.fullmatch(r"(?:\s*"+row+r")+\s*", table) is not None,
            "Review changed native file table format")
    files = [{"path": p, "bytes": int(n), "sha256": h} for p,n,h in re.findall(row, table)]
    require(len(files) == 14 and len({e["path"] for e in files}) == 14,
            "Unexpected compiled cloud inventory")
    # Ensure the native installer still embeds these exact host sources.
    for const, filename in (("BROKER", "plugin-broker.mjs"), ("LAUNCHER", "plugin-sandbox-launch.ps1")):
        embedded = single(r'^const '+const+r': &\[u8\] = include_bytes!\("([^"]+)"\);$',
                          text, const)
        require(embedded == "../../../../scripts/"+filename, "Changed native host script source")
    builder = (root / CANDIDATE_BUILDER).read_text(encoding="utf-8")
    for name in ("MANIFEST_SHA", "PAYLOAD_SHA"):
        value = single(r"^"+name+r" = '([0-9a-f]{64})'$", builder, name+" builder")
        require(value == pins[name], "Canonical builder/native pin mismatch")
    return pins, files


def validate_lock(root, lock):
    exact_keys(lock, "schema_version resource_set target status runtime_ready node host_scripts cloud", "lock")
    require(type(lock["schema_version"]) is int and lock["schema_version"] == 1, "Unsupported lock schema")
    require(lock["resource_set"] == "prism-plugin-windows-x64-v1" and
            lock["target"] == "x86_64-pc-windows-msvc" and
            lock["status"] == "locked-inputs-only" and lock["runtime_ready"] is False,
            "Unexpected resource target or readiness")
    pins, files = compiled_pins(root)

    node = lock["node"]
    exact_keys(node, "version url path sha256 max_bytes bytes distribution", "Node")
    require(node["version"] == NODE_VERSION and
            node["url"] == f"https://nodejs.org/dist/v{NODE_VERSION}/win-x64/node.exe" and
            node["path"] == "host/node.exe" and
            pinned_digest(node["sha256"]) == pins["NODE_SHA"] and
            positive_size(node["max_bytes"]) == pins["max_node"] and
            positive_size(node["bytes"]) == NODE_BYTES <= node["max_bytes"], "Changed Node identity")
    dist = node["distribution"]
    exact_keys(dist, "filename url sha256 max_bytes", "Node distribution")
    filename = f"node-v{NODE_VERSION}-win-x64.zip"
    require(dist["filename"] == filename and
            dist["url"] == f"https://nodejs.org/dist/v{NODE_VERSION}/{filename}" and
            pinned_digest(dist["sha256"]) == NODE_DISTRIBUTION_SHA and
            positive_size(dist["max_bytes"]) == 128 * 1024 * 1024,
            "Changed Node distribution identity")
    host = lock["host_scripts"]
    require(type(host) is list and len(host) == len(HOST_PATHS), "Unexpected host inventory")
    for item, (source, dest, encoding) in zip(host, HOST_PATHS):
        exact_keys(item, "source path encoding bytes sha256", "host script")
        require((item["source"], item["path"], item["encoding"]) == (source,dest,encoding),
                "Unexpected host script mapping")
        positive_size(item["bytes"])
        pinned_digest(item["sha256"])

    cloud = lock["cloud"]
    exact_keys(cloud, "repository revision candidate_version manifest payload payload_files packager source_archive", "Cloud")
    packager = cloud["packager"]
    exact_keys(packager, "path bytes sha256", "Cloud packager")
    require(packager["path"] == "scripts/package.py" and
            positive_size(packager["bytes"]) == CLOUD_PACKAGER_BYTES and
            pinned_digest(packager["sha256"]) == CLOUD_PACKAGER_SHA, "Changed Cloud packager identity")
    archive = cloud["source_archive"]
    exact_keys(archive, "bytes sha256", "Cloud snapshot")
    require(positive_size(archive["bytes"]) == CLOUD_ARCHIVE_BYTES and
            pinned_digest(archive["sha256"]) == CLOUD_ARCHIVE_SHA, "Changed Cloud snapshot identity")
    require(cloud["repository"] == "mengyouinging/prism-cloud-plugins" and
            cloud["revision"] == CLOUD_REVISION and
            cloud["candidate_version"] == "0.3.0-dev."+pins["PAYLOAD_SHA"][:16],
            "Changed Cloud identity")
    for key, filename, const in (("manifest","manifest.json","MANIFEST_SHA"),
                                  ("payload","cloud-payload.zip","PAYLOAD_SHA")):
        item = cloud[key]
        exact_keys(item, "path bytes sha256", key)
        require(item["path"] == filename and pinned_digest(item["sha256"]) == pins[const],
                "Changed Cloud candidate pin")
        positive_size(item["bytes"])
    require(type(cloud["payload_files"]) is list, "Invalid Cloud file table")
    for item in cloud["payload_files"]:
        exact_keys(item, "path bytes sha256", "Cloud file")
        positive_size(item["bytes"])
        pinned_digest(item["sha256"])
    require(cloud["payload_files"] == files, "Cloud file inventory differs from native pins")
    return lock


def read_pinned(path, pin, exact=True):
    # Preflight only; no native runtime lease is acquired here.
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and
            not (getattr(meta, "st_file_attributes", 0) & 0x400),
            "Non-regular or reparse resource")
    limit = pin["bytes"] if exact else pin["max_bytes"]
    require(0 < meta.st_size <= limit and (not exact or meta.st_size == limit),
            f"Resource size mismatch: {path.name}")
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    require(len(raw) == meta.st_size and digest(raw) == pin["sha256"],
            f"Resource digest mismatch: {path.name}")
    return raw


def verify(root, cloud_root, candidate_dir, node_path=None, lock=None):
    lock = validate_lock(root, parse_json((root / LOCK).read_bytes()) if lock is None else lock)
    for item in lock["host_scripts"]:
        raw = read_pinned(root / item["source"], item)
        # The PowerShell checkout is explicitly CRLF (.gitattributes).
        # Do not normalize or silently accept alternate bytes.
        if item["encoding"] == "crlf":
            require(b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"") and
                    b"\r" not in raw.replace(b"\r\n", b""), "Launcher checkout must be CRLF")
        else:
            require(b"\r" not in raw, "Broker checkout must be LF")

    c = lock["cloud"]
    inventory = {item["path"]:item for item in c["payload_files"]}
    names = {p.relative_to(cloud_root).as_posix() for p in
             [*cloud_root.glob("src/*.mjs"), *cloud_root.glob("drives/*.json"),
              cloud_root/"LICENSE", cloud_root/"upstream-lock.json"]}
    require(names == set(inventory), "Unexpected Cloud build source inventory")
    for name,item in inventory.items():
        read_pinned(cloud_root/name, item)
    require({p.name for p in candidate_dir.iterdir()} ==
            {c["manifest"]["path"], c["payload"]["path"]}, "Unexpected candidate directory inventory")
    manifest = parse_json(read_pinned(candidate_dir/c["manifest"]["path"], c["manifest"]))
    require(manifest["id"] == "cloud" and manifest["version"] == c["candidate_version"] and
            manifest["checksum"] == c["payload"]["sha256"], "Candidate manifest identity mismatch")
    raw = read_pinned(candidate_dir/c["payload"]["path"], c["payload"])
    with zipfile.ZipFile(BytesIO(raw)) as z:
        entries = z.infolist()
        require(len(entries) == len(inventory) and {i.filename for i in entries} == set(inventory),
                "Unexpected ZIP inventory")
        for item in entries:
            pin = inventory[item.filename]
            require(not item.is_dir() and item.file_size == pin["bytes"] and
                    item.create_system == 3 and (item.external_attr >> 16) & 0o170000 == 0o100000,
                    "Non-regular or mismatched candidate ZIP entry")
            require(digest(z.read(item)) == pin["sha256"], "Candidate member digest mismatch")
        require(z.testzip() is None, "Candidate ZIP CRC failed")
    if node_path is None:
        return None
    return len(read_pinned(node_path, lock["node"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cloud-root", required=True, type=Path)
    parser.add_argument("--candidate-dir", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--node", type=Path)
    mode.add_argument("--without-node", action="store_true",
                      help="Explicit partial preflight; no full PASS marker")
    args = parser.parse_args()
    try:
        node_size = verify(ROOT, args.cloud_root, args.candidate_dir, args.node)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"Resource lock rejected: {exc}", file=sys.stderr)
        return 1
    if node_size is None:
        print("PASS: resource lock source and canonical candidate verified; Node NOT RUN")
    else:
        print(f"node_bytes={node_size}")
        print("PASS: locked Windows x64 Node, host scripts and canonical Cloud resources")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
