//! 04B-02: host-only, pinned Windows development candidate installation.
//! This is NOT a publisher/signature verifier, a public updater, or a Tauri
//! command. 04A's checksum-only catalog never grants execution authority.
//! Store must be a host-provisioned, existing local directory. No secrets here.
//! Same-user/admin compromise, privileged filesystem manipulation and final
//! installer ACL/DLL-search hardening are outside this development gate.
use super::Manifest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::{self, File, OpenOptions}, io::{Cursor, Read, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt}, path::{Component, Path, PathBuf, Prefix}};
use uuid::Uuid;

type R<T> = Result<T, &'static str>;
// Frozen cloud source 252529671c5464ddfdf546b4001173dc5d3b3ab6.
// Rebuilt from the independently received, SHA-256 verified source archive.
const MANIFEST_SHA: &str = "b7c7a53d171b3114cfa19b56084ed333fae42f6691d5395d117c112989209889";
const PAYLOAD_SHA: &str = "edbacb91f652aef53eeca5a5ca245ae46a977fe2b2134b84d6b17cb36a5cc0db";
// Node official release post, https://nodejs.org/en/blog/release/v24.22.3
// Windows x64 standalone executable. Fixed reviewed digest, NOT supplied by candidate.
pub(crate) const NODE_SHA: &str = "86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6";
const MAX_NODE: usize = 128 * 1024 * 1024;
const MAX_MANIFEST: usize = 128 * 1024;
const MAX_PAYLOAD: usize = 32 * 1024 * 1024;
const REPARSE: u32 = 0x400;
const OPEN_REPARSE_POINT: u32 = 0x00200000;
const BACKUP_SEMANTICS: u32 = 0x02000000;
const BROKER: &[u8] = include_bytes!("../../../../scripts/plugin-broker.mjs");
const LAUNCHER: &[u8] = include_bytes!("../../../../scripts/plugin-sandbox-launch.ps1");
// Exact regular files; never derive an output path from an untrusted ZIP name.
const FILES: &[(&str, usize, &str)] = &[
    ("LICENSE", 1083, "cb4e21d5cd81cdd47b7237476cbf2fc38d7322f2c92a1c71477b03791fd85673"),
    ("drives/123.json", 138, "fabf3544dfae80b98bb821d881e56d08b2599c8600e3a2b93f9069aa7c49e1ac"),
    ("drives/ali.json", 169, "1c925481ac218b72e186f929c4a0e11698d93a3002e288615233a78954633f18"),
    ("drives/baidu.json", 142, "12355a4e21b93262699d238d6c83610665efed6eb2fd0cb4697d73e227ab91ce"),
    ("drives/mobile.json", 150, "b08a3b52650ddaf3db6f8d09fee4ed8afd1701fed17e5d3e6a6beed9c0530662"),
    ("drives/quark.json", 141, "088bc7ed0bf84fe6d46e6855c158623da8c2bf3be004d9675dd3ad009f93c432"),
    ("drives/tianyi.json", 142, "6990610f4f948eddafc9e1ba51b26b1f93d675ef17be60346a0509e95091466b"),
    ("drives/uc.json", 133, "3f5abe74d3fc0e27c8c07471e067206147bab1a5a7a3ec6844bfc86386352ed8"),
    ("drives/xunlei.json", 144, "5e9307b82c5ee6a89e9432b2d011f0e7e1e40e51f19a19162473b6275ad47bb4"),
    ("src/adapter.mjs", 9729, "73384aff4bbab390eec4f28367490dc7306353fd27c9b006e248ce5136997531"),
    ("src/sandbox-adapter.mjs", 8375, "f478c8d6df6f44b79bcfba6b1fed59a07dd5f838d81d666098bc0e960b0a7883"),
    ("src/sandbox-worker.mjs", 1892, "2f8e764e6efa1c6b31b303e3b8046c37deee36754105cf34fa451041fe97ab16"),
    ("src/worker.mjs", 1380, "f7194d8ba311b905b4c0f77f7642a15165bffa711ab65f0e211f5684eb6fde62"),
    ("upstream-lock.json", 157, "5aac9368e6489f5f87f3a08b6601a81c2cdef855a2f991ff7210a7e924591d81"),
];

fn digest(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn equal(bytes: &[u8], expected: &str) -> R<()> {
    if digest(bytes) != expected { return Err("unapproved resource digest"); }
    Ok(())
}
fn io<T>(result: std::io::Result<T>) -> R<T> { result.map_err(|_| "installation filesystem operation failed") }

// Do not canonicalize away a junction before inspecting it. Walk top-down,
// reject non-local/non-normal paths and retain non-delete-shared directory
// handles. These guards address ordinary replacement races, not an adversary
// already able to act as the host user or administrator.
fn directory(path: &Path) -> R<File> {
    let handle = io(OpenOptions::new().read(true).share_mode(0x3)
        .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS).open(path))?;
    let m = io(handle.metadata())?;
    if !m.is_dir() || m.file_attributes() & REPARSE != 0 { return Err("unsafe installation directory"); }
    Ok(handle)
}
fn ancestors(path: &Path) -> R<Vec<File>> {
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || !matches!(parts.next(), Some(Component::RootDir)) || parts.any(|c| !matches!(c, Component::Normal(_))) {
        return Err("installation requires absolute local path");
    }
    let mut dirs: Vec<_> = path.ancestors().filter(|p| p.has_root()).collect();
    dirs.reverse();
    dirs.into_iter().map(directory).collect()
}
fn file_meta(f: &File) -> R<std::fs::Metadata> {
    let m = io(f.metadata())?;
    if !m.is_file() || m.file_attributes() & REPARSE != 0 { return Err("unsafe installation file"); }
    Ok(m)
}
fn locked_file(path: &Path, max: usize) -> R<(File, Vec<u8>)> {
    // Deny write and delete sharing; read and hash the same open handle that
    // will remain held until the supervisor has confirmed native cleanup.
    let mut f = io(OpenOptions::new().read(true).share_mode(1).custom_flags(OPEN_REPARSE_POINT).open(path))?;
    if file_meta(&f)?.len() > max as u64 { return Err("installation resource too large"); }
    let mut bytes = Vec::new();
    io((&mut f).take(max as u64 + 1).read_to_end(&mut bytes))?;
    if bytes.len() > max { return Err("installation resource too large"); }
    Ok((f, bytes))
}
fn source(path: &Path, max: usize) -> R<Vec<u8>> {
    let _parents = ancestors(path.parent().ok_or("source parent missing")?)?;
    Ok(locked_file(path, max)?.1)
}
fn create_file(path: &Path, bytes: &[u8]) -> R<()> {
    let mut f = io(OpenOptions::new().write(true).create_new(true).share_mode(0)
        .custom_flags(OPEN_REPARSE_POINT).open(path))?;
    file_meta(&f)?;
    io(f.write_all(bytes))?;
    io(f.sync_all())
}

fn manifest(bytes: &[u8], payload: &[u8]) -> R<Manifest> {
    equal(bytes, MANIFEST_SHA)?;
    equal(payload, PAYLOAD_SHA)?;
    let m: Manifest = serde_json::from_slice(bytes).map_err(|_| "invalid approved manifest")?;
    m.validate().map_err(|_| "invalid approved manifest")?;
    m.verify_payload(payload).map_err(|_| "approved payload mismatch")?;
    if m.id != "cloud" || m.checksum != PAYLOAD_SHA { return Err("invalid approved identity"); }
    Ok(m)
}
fn extract(payload: &[u8]) -> R<Vec<(&'static str, Vec<u8>)>> {
    let mut zip = zip::ZipArchive::new(Cursor::new(payload)).map_err(|_| "invalid candidate ZIP")?;
    if zip.len() != FILES.len() { return Err("candidate ZIP entry count mismatch"); }
    let mut seen = BTreeSet::new();
    let mut files = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|_| "invalid candidate ZIP entry")?;
        let &(name, size, hash) = FILES.iter().find(|(n, _, _)| entry.name_raw() == n.as_bytes())
            .ok_or("unexpected candidate ZIP path")?;
        if !seen.insert(name) || entry.is_dir() || entry.size() != size as u64
            || entry.unix_mode().is_some_and(|m| m & 0o170000 != 0 && m & 0o170000 != 0o100000) {
            return Err("unsafe candidate ZIP entry");
        }
        let mut bytes = Vec::new();
        io((&mut entry).take(size as u64 + 1).read_to_end(&mut bytes))?;
        if bytes.len() != size { return Err("candidate ZIP length mismatch"); }
        equal(&bytes, hash)?;
        files.push((name, bytes));
    }
    if seen.len() != FILES.len() { return Err("incomplete candidate ZIP"); }
    Ok(files)
}

struct StoreGuard { _dirs: Vec<File>, _lock: File }
impl StoreGuard {
    fn acquire(root: &Path) -> R<Self> {
        let dirs = ancestors(root)?;
        // Persistent lock file, no truncation. An exclusive sharing mode is
        // held across processes and across the entire active runtime session.
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .share_mode(0).custom_flags(OPEN_REPARSE_POINT).open(root.join("store.lock"))
            .map_err(|_| "installation store busy or unavailable")?;
        file_meta(&f)?;
        Ok(Self { _dirs: dirs, _lock: f })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection { active: String, previous: Option<String> }
fn valid_id(id: &str) -> bool { Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id) }
fn selection(root: &Path) -> R<Option<Selection>> {
    let p = root.join("selection.json");
    match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("installation selection inaccessible"),
        Ok(_) => (),
    }
    let (_, bytes) = locked_file(&p, 4096)?;
    let s: Selection = serde_json::from_slice(&bytes).map_err(|_| "invalid installation selection")?;
    if !valid_id(&s.active) || s.previous.as_ref().is_some_and(|p| !valid_id(p) || p == &s.active) {
        return Err("invalid installation generation");
    }
    Ok(Some(s))
}
fn commit(root: &Path, s: &Selection) -> R<()> {
    let bytes = serde_json::to_vec(s).map_err(|_| "selection encoding failed")?;
    let tmp = root.join(format!(".selection-{}.tmp", Uuid::new_v4()));
    create_file(&tmp, &bytes)?;
    // One same-directory replacement is the only activation point. No old
    // generation is overwritten or removed, even if activation fails.
    io(fs::rename(&tmp, root.join("selection.json")))
}
fn exact_dir(path: &Path, expected: &[&str]) -> R<()> {
    let mut actual = BTreeSet::new();
    for entry in io(fs::read_dir(path))? {
        let name = io(entry)?.file_name().into_string().map_err(|_| "invalid installation entry")?;
        if !actual.insert(name) { return Err("duplicate installation entry"); }
    }
    if actual != expected.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>() { return Err("unexpected installation files"); }
    Ok(())
}
struct Generation { root: PathBuf, manifest: Manifest, _dirs: Vec<File>, _files: Vec<File> }
fn generation(root: &Path, id: &str) -> R<Generation> {
    if !valid_id(id) { return Err("invalid installation generation"); }
    let dir = root.join(id);
    let mut dirs = ancestors(&dir)?;
    for rel in ["host", "cloud", "cloud/src", "cloud/drives"] { dirs.push(directory(&dir.join(rel))?); }
    exact_dir(&dir, &["host", "cloud", "manifest.json", "cloud-payload.zip"])?;
    exact_dir(&dir.join("host"), &["node.exe", "plugin-broker.mjs", "plugin-sandbox-launch.ps1"])?;
    exact_dir(&dir.join("cloud"), &["src", "drives", "upstream-lock.json", "LICENSE"])?;
    exact_dir(&dir.join("cloud/src"), &["adapter.mjs", "sandbox-adapter.mjs", "sandbox-worker.mjs", "worker.mjs"])?;
    exact_dir(&dir.join("cloud/drives"), &["123.json", "ali.json", "baidu.json", "mobile.json", "quark.json", "tianyi.json", "uc.json", "xunlei.json"])?;
    let (mf, m) = locked_file(&dir.join("manifest.json"), MAX_MANIFEST)?;
    let (zf, z) = locked_file(&dir.join("cloud-payload.zip"), MAX_PAYLOAD)?;
    let manifest = manifest(&m, &z)?;
    extract(&z)?;
    let mut files = vec![mf, zf];
    for &(name, len, hash) in FILES {
        let (f, b) = locked_file(&dir.join("cloud").join(name), len)?;
        if b.len() != len { return Err("installed file length mismatch"); }
        equal(&b, hash)?;
        files.push(f);
    }
    for (name, bytes) in [("plugin-broker.mjs", BROKER), ("plugin-sandbox-launch.ps1", LAUNCHER)] {
        let (f, b) = locked_file(&dir.join("host").join(name), bytes.len())?;
        if b != bytes { return Err("installed host script mismatch"); }
        files.push(f);
    }
    let (f, b) = locked_file(&dir.join("host/node.exe"), MAX_NODE)?;
    equal(&b, NODE_SHA)?;
    files.push(f);
    Ok(Generation { root: dir, manifest, _dirs: dirs, _files: files })
}

/// New generation is built from approved bytes only; selection is changed
/// after full verification. Failed/incomplete directories are unreferenced,
/// never automatically executed or recursively deleted through unknown paths.
pub(crate) fn install(root: &Path, manifest_path: &Path, payload_path: &Path, node_path: &Path) -> R<String> {
    let _guard = StoreGuard::acquire(root)?;
    let prior = selection(root)?;
    let _old = prior.as_ref().map(|s| generation(root, &s.active)).transpose()?;
    let m = source(manifest_path, MAX_MANIFEST)?;
    let z = source(payload_path, MAX_PAYLOAD)?;
    manifest(&m, &z)?;
    let files = extract(&z)?;
    let node = source(node_path, MAX_NODE)?;
    equal(&node, NODE_SHA)?;
    let id = Uuid::new_v4().to_string();
    let dir = root.join(&id);
    io(fs::create_dir(&dir))?;
    let mut guards = vec![directory(&dir)?];
    for rel in ["host", "cloud", "cloud/src", "cloud/drives"] {
        let path = dir.join(rel); io(fs::create_dir(&path))?; guards.push(directory(&path)?);
    }
    create_file(&dir.join("manifest.json"), &m)?;
    create_file(&dir.join("cloud-payload.zip"), &z)?;
    create_file(&dir.join("host/node.exe"), &node)?;
    create_file(&dir.join("host/plugin-broker.mjs"), BROKER)?;
    create_file(&dir.join("host/plugin-sandbox-launch.ps1"), LAUNCHER)?;
    for (name, bytes) in files { create_file(&dir.join("cloud").join(name), &bytes)?; }
    let _verified = generation(root, &id)?;
    commit(root, &Selection { active: id.clone(), previous: prior.map(|s| s.active) })?;
    Ok(id)
}
/// Revalidate the previous generation. A corrupt active generation can be
/// replaced by a verified previous one but may not become a rollback target.
pub(crate) fn rollback(root: &Path) -> R<String> {
    let _guard = StoreGuard::acquire(root)?;
    let s = selection(root)?.ok_or("no installed candidate")?;
    let prev = s.previous.ok_or("no previous installation")?;
    let _verified = generation(root, &prev)?;
    let old = generation(root, &s.active).ok();
    commit(root, &Selection { active: prev.clone(), previous: old.as_ref().map(|_| s.active) })?;
    Ok(prev)
}

/// Unforgeable outside this module. Its lifetime is the installation lease.
pub(crate) struct Prepared { generation: Generation, _store: StoreGuard }
impl Prepared {
    pub(crate) fn root(&self) -> &Path { &self.generation.root }
    pub(crate) fn manifest(&self) -> Manifest { self.generation.manifest.clone() }
}
pub(crate) fn prepare(root: &Path) -> R<Prepared> {
    let store = StoreGuard::acquire(root)?;
    let s = selection(root)?.ok_or("no installed candidate")?;
    Ok(Prepared { generation: generation(root, &s.active)?, _store: store })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_archive_and_selection_rejected() {
        assert!(extract(b"not a ZIP").is_err());
        assert!(manifest(b"{}", b"arbitrary").is_err());
        assert!(!valid_id("../selection.json"));
        assert!(!valid_id("C:/selection.json"));
    }
    #[test]
    #[ignore = "Windows CI; actual approved cloud package"]
    fn actual_approved_archive_structure() {
        let path = PathBuf::from(std::env::var_os("PRISM_APPROVED_PAYLOAD").expect("approved payload"));
        let original = source(&path, MAX_PAYLOAD).unwrap();
        equal(&original, PAYLOAD_SHA).unwrap();
        assert_eq!(extract(&original).unwrap().len(), FILES.len());
        // Modify both local and central first-entry name without changing
        // offsets, sizes or contents. Direct parser test bypasses whole-ZIP
        // pin intentionally; production always checks the whole pin first.
        let central = original.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        assert_eq!(&original[30..37], b"LICENSE");
        assert_eq!(&original[central+46..central+53], b"LICENSE");
        for bad in [b"../evil", b"C:/evil", b"license", b"L:ICENS"] {
            let mut modified = original.clone();
            modified[30..37].copy_from_slice(bad);
            modified[central+46..central+53].copy_from_slice(bad);
            assert!(extract(&modified).is_err());
            assert!(equal(&modified, PAYLOAD_SHA).is_err());
        }
        // Equal-length duplicate path, and a non-regular Unix entry.
        let mut duplicate = original.clone();
        let name = b"drives/ali.json";
        let offsets: Vec<_> = original.windows(name.len()).enumerate()
            .filter_map(|(i,w)| (w == name).then_some(i)).collect();
        assert_eq!(offsets.len(), 2);
        for i in offsets { duplicate[i..i+name.len()].copy_from_slice(b"drives/123.json"); }
        assert!(extract(&duplicate).is_err());
        let mut symlink = original.clone();
        symlink[central+38..central+42].copy_from_slice(&(0o120777u32 << 16).to_le_bytes());
        assert!(extract(&symlink).is_err());
        println!("PASS: approved archive and rejected unsafe names");
    }
    #[test]
    fn store_lease_and_reparse_rejected() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("store");
        fs::create_dir(&dir).unwrap();
        let lock = StoreGuard::acquire(&dir).unwrap();
        assert!(fs::rename(&dir,d.path().join("renamed")).is_err());
        assert!(StoreGuard::acquire(&dir).is_err());
        drop(lock);
        assert!(StoreGuard::acquire(&dir).is_ok());
        // FILE_FLAG_OPEN_REPARSE_POINT must reject a junction even without
        // Windows developer-mode symbolic-link privileges. mklink /J uses
        // ordinary directory junctions. No deletion of target contents.
        let target = tempfile::tempdir().unwrap();
        let junction = d.path().join("junction");
        let status = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"]).arg(&junction).arg(target.path()).status().unwrap();
        assert!(status.success(), "junction fixture creation failed");
        assert!(StoreGuard::acquire(&junction).is_err());
        fs::remove_dir(&junction).unwrap();
        assert!(target.path().is_dir());
    }
}
