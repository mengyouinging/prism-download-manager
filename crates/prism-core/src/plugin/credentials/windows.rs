//! Windows user-scoped DPAPI. No LOCAL_MACHINE or plaintext fallback.
use super::*;
use crate::ipc::private_windows as private;
use std::{ffi::c_void, fs::{self, File}, io::{Read, ErrorKind}, path::{Path, PathBuf}, ptr};

const MAX_BLOB:usize=256*1024;
const ROOT:&str="plugin-credentials-v1";
const MAGIC:&[u8]=b"PRISM-DPAPI-1\0";
#[repr(C)]
struct Blob { len:u32, data:*mut u8 }
impl Blob {
    fn input(bytes:&[u8])->Self { Self{len:bytes.len() as u32,data:bytes.as_ptr().cast_mut()} }
}
#[link(name="crypt32")]
unsafe extern "system" {
    fn CryptProtectData(input:*const Blob, description:*const u16, entropy:*const Blob,
        reserved:*mut c_void,prompt:*mut c_void,flags:u32,output:*mut Blob)->i32;
    fn CryptUnprotectData(input:*const Blob, description:*mut *mut u16, entropy:*const Blob,
        reserved:*mut c_void,prompt:*mut c_void,flags:u32,output:*mut Blob)->i32;
}
#[link(name="kernel32")]
unsafe extern "system" { fn LocalFree(memory:*mut c_void)->*mut c_void; }
struct Output(Blob);
impl Drop for Output {
    fn drop(&mut self){if !self.0.data.is_null(){unsafe{
        wipe_wire(std::slice::from_raw_parts_mut(self.0.data,self.0.len as usize));
        LocalFree(self.0.data.cast());
    }}}
}
fn transform(bytes:&[u8],key:Key,encrypt:bool)->Result<Secret>{
    if bytes.is_empty()||bytes.len()>MAX_BLOB{return Err(Error::Invalid)}
    let entropy=key.entropy();let entropy=Blob::input(&entropy);let input=Blob::input(bytes);
    let mut out=Output(Blob{len:0,data:ptr::null_mut()});
    // CRYPTPROTECT_UI_FORBIDDEN only; bind to the current Windows user.
    let ok=unsafe{if encrypt{CryptProtectData(&input,ptr::null(),&entropy,ptr::null_mut(),ptr::null_mut(),1,&mut out.0)}
        else{CryptUnprotectData(&input,ptr::null_mut(),&entropy,ptr::null_mut(),ptr::null_mut(),1,&mut out.0)}};
    if ok==0||out.0.data.is_null()||out.0.len==0||out.0.len as usize>MAX_BLOB{return Err(Error::Protection)}
    Ok(Secret(unsafe{std::slice::from_raw_parts(out.0.data,out.0.len as usize)}.to_vec()))
}
fn storage<T>(r:std::io::Result<T>)->Result<T>{r.map_err(|_|Error::Storage)}

/// Open only below an existing, trusted Core data root. Keep non-delete-shared
/// ancestor/directory handles and an exclusive verified lock for this object's
/// lifetime. This is not exposed to the WebView, plugins, or a custom path IPC.
/// No automatic repair of unsafe ACLs; reject and leave the data untouched.
pub(crate) struct Vault { root:PathBuf,_lock:File,_dir:File,_ancestors:Vec<File> }
impl Vault {
    pub(crate) fn open(data_root:&Path)->Result<Self>{
        let ancestors=storage(private::guard_ancestors(data_root))?;
        let root=data_root.join(ROOT);
        let dir=storage(private::private_directory(&root))?;
        let path=root.join("vault.lock");
        let lock=match private::create_private(&path){
            Ok(f)=>f,
            Err(e) if e.kind()==ErrorKind::AlreadyExists=>storage(private::open_private(&path,true))?,
            Err(_)=>return Err(Error::Storage),
        };
        Ok(Self{root,_lock:lock,_dir:dir,_ancestors:ancestors})
    }
    fn path(&self,key:Key)->PathBuf{self.root.join(format!("{}.dpapi",key.label()))}
    fn put(&mut self,key:Key,secret:&Secret)->Result<()> {
        let path=self.path(key);
        match private::open_private(&path,false){
            Ok(f)=>drop(f),Err(e) if e.kind()==ErrorKind::NotFound=>(),Err(_)=>return Err(Error::Storage),
        }
        let ciphertext=transform(&secret.0,key,true)?;
        let mut bytes=Vec::with_capacity(MAGIC.len()+ciphertext.0.len());
        bytes.extend_from_slice(MAGIC);bytes.extend_from_slice(&ciphertext.0);
        // Atomic same-directory replacement; plaintext never passed to a file API.
        storage(private::write_private(&path,&bytes))
    }
    fn get(&self,key:Key)->Result<Secret>{
        let f=match private::open_private(&self.path(key),false){
            Ok(f)=>f,Err(e) if e.kind()==ErrorKind::NotFound=>return Err(Error::Missing),Err(_)=>return Err(Error::Storage),
        };
        if storage(f.metadata())?.len()>(MAX_BLOB+MAGIC.len()) as u64{return Err(Error::Invalid)}
        let mut bytes=Vec::new();storage(f.take((MAX_BLOB+MAGIC.len()+1) as u64).read_to_end(&mut bytes))?;
        if bytes.len()>MAX_BLOB+MAGIC.len(){return Err(Error::Invalid)}
        let cipher=bytes.strip_prefix(MAGIC).ok_or(Error::Invalid)?;
        let clear=transform(cipher,key,false)?;
        if clear.0.is_empty()||clear.0.len()>MAX_SECRET{return Err(Error::Invalid)}
        Ok(clear)
    }
    fn delete(&mut self,key:Key)->Result<()> {
        let path=self.path(key);
        match private::open_private(&path,false){
            Ok(f)=>drop(f),Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(()),Err(_)=>return Err(Error::Storage),
        }
        storage(fs::remove_file(path))
    }
    pub(crate) fn save_openlist(&mut self,key:OpenListAccount,secret:&OpenListAuthorization)->Result<()>{self.put(Key::OpenList(key),&secret.0)}
    pub(crate) fn load_openlist(&self,key:OpenListAccount)->Result<OpenListAuthorization>{
        let mut secret=self.get(Key::OpenList(key))?;
        // On invalid UTF-8 keep the original buffer in a wiping guard.
        if std::str::from_utf8(&secret.0).is_err(){return Err(Error::Invalid)}
        let text=String::from_utf8(std::mem::take(&mut secret.0)).map_err(|_|Error::Invalid)?;
        OpenListAuthorization::new(text)
    }
    pub(crate) fn delete_openlist(&mut self,key:OpenListAccount)->Result<()>{self.delete(Key::OpenList(key))}
    pub(crate) fn save_drive(&mut self,key:DriveAccount,secret:&DriveCredential)->Result<()>{self.put(Key::Drive(key),&secret.0)}
    pub(crate) fn load_drive(&self,key:DriveAccount)->Result<DriveCredential>{Ok(DriveCredential(self.get(Key::Drive(key))?))}
    pub(crate) fn delete_drive(&mut self,key:DriveAccount)->Result<()>{self.delete(Key::Drive(key))}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_dpapi_roundtrip_and_scope_refusal(){
        let d=tempfile::tempdir().unwrap();
        let a=OpenListAccount(uuid::Uuid::new_v4());let b=OpenListAccount(uuid::Uuid::new_v4());
        let drive=DriveAccount{drive:Drive::Baidu,id:a.0};
        let other=DriveAccount{drive:Drive::Ali,id:a.0};
        let secret="synthetic-openlist-04b03a-only";
        let mut v=Vault::open(d.path()).unwrap();
        assert!(Vault::open(d.path()).is_err());
        assert!(matches!(v.load_openlist(a),Err(Error::Missing)));
        v.save_openlist(a,&OpenListAuthorization::new(secret.into()).unwrap()).unwrap();
        v.save_drive(drive,&DriveCredential::new(b"synthetic-drive-04b03a-only".to_vec()).unwrap()).unwrap();
        let p=v.path(Key::OpenList(a));let encrypted=fs::read(&p).unwrap();
        let drive_cipher=fs::read(v.path(Key::Drive(drive))).unwrap();
        assert!(!drive_cipher.windows(b"synthetic-drive-04b03a-only".len()).any(|w|w==b"synthetic-drive-04b03a-only"));
        assert!(encrypted.starts_with(MAGIC));
        assert!(!encrypted.windows(secret.len()).any(|w|w==secret.as_bytes()));
        assert!(v.load_openlist(a).unwrap().wire()==secret);
        assert!(v.load_drive(drive).unwrap().0.0.as_slice()==b"synthetic-drive-04b03a-only");
        // Copy a valid ciphertext to another account or credential category.
        // The additional entropy binds the ciphertext to its original key.
        private::write_private(&v.path(Key::OpenList(b)),&encrypted).unwrap();
        assert!(matches!(v.load_openlist(b),Err(Error::Protection)));
        private::write_private(&v.path(Key::Drive(other)),&drive_cipher).unwrap();
        assert!(matches!(v.load_drive(other),Err(Error::Protection)));
        private::write_private(&v.path(Key::Drive(other)),&encrypted).unwrap();
        assert!(matches!(v.load_drive(other),Err(Error::Protection)));
        let mut corrupt=encrypted.clone();corrupt.truncate(MAGIC.len()+8);
        private::write_private(&p,&corrupt).unwrap();assert!(v.load_openlist(a).is_err());
        v.save_openlist(a,&OpenListAuthorization::new("synthetic-replacement".into()).unwrap()).unwrap();
        drop(v);
        let mut v=Vault::open(d.path()).unwrap();assert!(v.load_openlist(a).unwrap().wire()=="synthetic-replacement");
        v.delete_openlist(a).unwrap();v.delete_openlist(a).unwrap();assert!(matches!(v.load_openlist(a),Err(Error::Missing)));
        v.delete_drive(drive).unwrap();assert!(matches!(v.load_drive(drive),Err(Error::Missing)));
        // Wrong ACL must fail before DPAPI or overwrite, even if the current
        // user is allowed to read the insecure file by Windows.
        private::insecure_fixture(&p,false).unwrap();fs::write(&p,&encrypted).unwrap();
        assert!(matches!(v.load_openlist(a),Err(Error::Storage)));
        assert!(v.save_openlist(a,&OpenListAuthorization::new(secret.into()).unwrap()).is_err());
        assert!(v.delete_openlist(a).is_err());assert!(fs::read(&p).unwrap()==encrypted);
        drop(v);
        let bad=tempfile::tempdir().unwrap();private::insecure_fixture(&bad.path().join(ROOT),true).unwrap();
        assert!(Vault::open(bad.path()).is_err());
        println!("PASS: user DPAPI, account/category binding, ciphertext-only storage, replace/delete and unsafe ACL refusal");
    }
}
