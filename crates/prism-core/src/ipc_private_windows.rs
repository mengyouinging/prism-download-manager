//! Create browser IPC metadata with a protected user/SYSTEM DACL BEFORE
//! writing bytes. No intermediate world-readable token file on Windows.
use std::{ffi::c_void,fs::{self,File,OpenOptions},io::{self,Write},os::windows::{ffi::OsStrExt,io::{FromRawHandle,AsRawHandle},fs::{MetadataExt,OpenOptionsExt}},path::{Path,Component,Prefix},ptr};
type Handle=*mut c_void;
#[repr(C)]
struct SecurityAttributes{length:u32,descriptor:*mut c_void,inherit:i32}
#[link(name="advapi32")]
unsafe extern "system"{
    fn OpenProcessToken(process:Handle,access:u32,token:*mut Handle)->i32;
    fn GetTokenInformation(token:Handle,class:i32,buffer:*mut c_void,len:u32,needed:*mut u32)->i32;
    fn ConvertSidToStringSidW(sid:*const c_void,text:*mut *mut u16)->i32;
    fn GetSecurityInfo(handle:Handle,object_type:i32,information:u32,owner:*mut *mut c_void,
        group:*mut *mut c_void,dacl:*mut *mut c_void,sacl:*mut *mut c_void,desc:*mut *mut c_void)->u32;
    fn GetSecurityDescriptorControl(desc:*const c_void,control:*mut u16,revision:*mut u32)->i32;
    fn GetAclInformation(acl:*const c_void,info:*mut c_void,len:u32,class:i32)->i32;
    fn GetAce(acl:*const c_void,index:u32,ace:*mut *mut c_void)->i32;
    fn ConvertStringSidToSidW(text:*const u16,sid:*mut *mut c_void)->i32;
    fn EqualSid(a:*const c_void,b:*const c_void)->i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text:*const u16,revision:u32,desc:*mut *mut c_void,len:*mut u32)->i32;
}
#[link(name="kernel32")]
unsafe extern "system"{
    fn GetCurrentProcess()->Handle;
    fn CloseHandle(handle:Handle)->i32;
    fn LocalFree(memory:*mut c_void)->*mut c_void;
    fn CreateDirectoryW(name:*const u16,security:*const SecurityAttributes)->i32;
    fn CreateFileW(name:*const u16,access:u32,share:u32,security:*const SecurityAttributes,
        disposition:u32,flags:u32,template:Handle)->Handle;
}
struct Token(Handle);
impl Drop for Token{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
struct Local(*mut c_void);
impl Drop for Local{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
fn current_sid()->io::Result<String>{
    let mut raw=ptr::null_mut();
    if unsafe{OpenProcessToken(GetCurrentProcess(),0x8,&mut raw)}==0{return Err(io::Error::last_os_error())}
    let token=Token(raw);
    let mut needed=0u32;
    let result=unsafe{GetTokenInformation(token.0,1,ptr::null_mut(),0,&mut needed)};
    let size_error=io::Error::last_os_error();
    if result!=0||size_error.raw_os_error()!=Some(122)||needed< std::mem::size_of::<usize>() as u32||needed>1024*1024{
        return Err(io::Error::other("Invalid token user buffer"))
    }
    let mut words=vec![0usize;(needed as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe{GetTokenInformation(token.0,1,words.as_mut_ptr().cast(),needed,&mut needed)}==0{return Err(io::Error::last_os_error())}
    // TOKEN_USER begins with SID_AND_ATTRIBUTES.Sid; aligned allocation.
    let sid=words[0] as *const c_void;
    if sid.is_null(){return Err(io::Error::other("No user SID"))}
    let mut raw_text=ptr::null_mut::<u16>();
    if unsafe{ConvertSidToStringSidW(sid,&mut raw_text)}==0{return Err(io::Error::last_os_error())}
    let text=Local(raw_text.cast());
    if text.0.is_null(){return Err(io::Error::other("No user SID string"))}
    let mut n=0usize;
    while n<184&&unsafe{*raw_text.add(n)}!=0{n+=1;}
    if n==184{return Err(io::Error::other("Invalid user SID string"))}
    let s=String::from_utf16(unsafe{std::slice::from_raw_parts(raw_text,n)}).map_err(io::Error::other)?;
    if !s.starts_with("S-1-")||!s.bytes().skip(2).all(|b|b.is_ascii_digit()||b==b'-'){
        return Err(io::Error::other("Invalid user SID string"))
    }
    Ok(s)
}
const REPARSE:u32=0x400;
const OPEN_REPARSE:u32=0x00200000;
const DIRECTORY:u32=0x02000000;
fn invalid()->io::Error { io::Error::other("Private object security verification failed") }
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
fn name(path:&Path)->io::Result<Vec<u16>>{
    let mut n:Vec<u16>=path.as_os_str().encode_wide().collect();
    if n.contains(&0){return Err(invalid())}
    n.push(0);Ok(n)
}
fn descriptor(sddl:&str)->io::Result<Local>{
    let mut desc=ptr::null_mut();
    if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(),1,&mut desc,ptr::null_mut())}==0{
        return Err(io::Error::last_os_error())
    }
    if desc.is_null(){return Err(invalid())} Ok(Local(desc))
}
fn private_descriptor()->io::Result<Local>{
    let sid=current_sid()?;
    // Set owner explicitly (elevated tokens may otherwise default to the
    // Administrators group). No inheritance, no generic group allow ACEs.
    let extra=if sid=="S-1-5-18"{String::new()}else{format!("(A;;FA;;;{sid})")};
    descriptor(&format!("O:{sid}D:P(A;;FA;;;SY){extra}"))
}
fn attrs(desc:&Local)->SecurityAttributes{
    SecurityAttributes{length:std::mem::size_of::<SecurityAttributes>() as u32,descriptor:desc.0,inherit:0}
}
fn sid_ptr(text:&str)->io::Result<Local>{
    let mut sid=ptr::null_mut();
    if unsafe{ConvertStringSidToSidW(wide(text).as_ptr(),&mut sid)}==0||sid.is_null(){return Err(invalid())}
    Ok(Local(sid))
}
#[repr(C)]
struct AclSize { ace_count:u32, bytes_in_use:u32, bytes_free:u32 }

// Verify the actual handle, not a pathname or a predicted SDDL. Reject null,
// inherited, extra, object/callback and non-allow ACEs, wrong owner and masks.
// This exact policy is intentionally narrow: current user + LocalSystem.
fn verify(f:&File,is_dir:bool)->io::Result<()> {
    let m=f.metadata()?;
    if m.file_attributes()&REPARSE!=0 || (if is_dir{!m.is_dir()}else{!m.is_file()}) {return Err(invalid())}
    let user_text=current_sid()?;
    let user=sid_ptr(&user_text)?;
    let system=sid_ptr("S-1-5-18")?;
    let mut owner=ptr::null_mut();let mut acl=ptr::null_mut();let mut sd=ptr::null_mut();
    let result=unsafe{GetSecurityInfo(f.as_raw_handle(),1,0x5,&mut owner,ptr::null_mut(),&mut acl,ptr::null_mut(),&mut sd)};
    let sd=Local(sd);
    if result!=0||sd.0.is_null()||owner.is_null()||acl.is_null()||unsafe{EqualSid(owner,user.0)}==0{return Err(invalid())}
    let mut control=0u16;let mut rev=0u32;
    if unsafe{GetSecurityDescriptorControl(sd.0,&mut control,&mut rev)}==0||control&0x1004!=0x1004{return Err(invalid())}
    let mut size=AclSize{ace_count:0,bytes_in_use:0,bytes_free:0};
    if unsafe{GetAclInformation(acl,(&mut size as *mut AclSize).cast(),std::mem::size_of::<AclSize>() as u32,2)}==0{return Err(invalid())}
    let single=user_text=="S-1-5-18";
    if size.ace_count!=(if single{1}else{2})||size.bytes_in_use<8{return Err(invalid())}
    let mut saw_user=false;let mut saw_system=false;
    for i in 0..size.ace_count{
        let mut ace=ptr::null_mut();
        if unsafe{GetAce(acl,i,&mut ace)}==0||ace.is_null(){return Err(invalid())}
        let offset=(ace as usize).checked_sub(acl as usize).ok_or_else(invalid)?;
        let available=(size.bytes_in_use as usize).checked_sub(offset).ok_or_else(invalid)?;
        if available<16{return Err(invalid())}
        // ACCESS_ALLOWED_ACE: 4-byte header, 4-byte mask, variable SID.
        let p=ace.cast::<u8>();
        let header=unsafe{std::slice::from_raw_parts(p,8)};
        let length=u16::from_le_bytes([header[2],header[3]]) as usize;
        let mask=u32::from_le_bytes([header[4],header[5],header[6],header[7]]);
        if header[0]!=0||header[1]!=0||length<16||length>available||mask!=0x001f01ff{return Err(invalid())}
        let sid=unsafe{p.add(8)};
        // Validate variable SID length before EqualSid reads it.
        let subauthorities=unsafe{*sid.add(1)} as usize;
        if unsafe{*sid}!=1||subauthorities>15||8+4*subauthorities!=length-8{return Err(invalid())}
        if unsafe{EqualSid(sid.cast(),system.0)}!=0&&!saw_system{saw_system=true;}
        else if !single&&unsafe{EqualSid(sid.cast(),user.0)}!=0&&!saw_user{saw_user=true;}
        else{return Err(invalid())}
    }
    if !saw_system||(!single&&!saw_user){return Err(invalid())} Ok(())
}
fn create_file_with_descriptor(path:&Path,desc:&Local)->io::Result<File>{
    let attrs=attrs(desc);
    let h=unsafe{CreateFileW(name(path)?.as_ptr(),0xc0000000,0,&attrs,1,0x80|OPEN_REPARSE,ptr::null_mut())};
    if h==(-1isize as Handle){return Err(io::Error::last_os_error())}
    if h.is_null(){return Err(invalid())}
    Ok(unsafe{File::from_raw_handle(h)})
}
pub(crate) fn create_private(path:&Path)->io::Result<File>{
    let f=create_file_with_descriptor(path,&private_descriptor()?)?;
    // The handle is still exclusive and the file empty: no token bytes have
    // been written if security verification fails.
    verify(&f,false)?;Ok(f)
}
pub(crate) fn open_private(path:&Path,exclusive:bool)->io::Result<File>{
    let f=OpenOptions::new().read(true).share_mode(if exclusive{0}else{1}).custom_flags(OPEN_REPARSE).open(path)?;
    verify(&f,false)?;Ok(f)
}
fn open_dir(path:&Path)->io::Result<File>{
    let f=OpenOptions::new().read(true).share_mode(3).custom_flags(OPEN_REPARSE|DIRECTORY).open(path)?;
    let m=f.metadata()?;
    if !m.is_dir()||m.file_attributes()&REPARSE!=0{return Err(invalid())}Ok(f)
}
// Vault callers retain these handles until the operation/instance ends. No
// network paths, reparse points or parent components, no canonicalization
// that would hide a junction. Ancestor ACLs need not be private.
pub(crate) fn guard_ancestors(path:&Path)->io::Result<Vec<File>>{
    let mut parts=path.components();
    if !matches!(parts.next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)))
        ||!matches!(parts.next(),Some(Component::RootDir))||parts.any(|c|!matches!(c,Component::Normal(_))){return Err(invalid())}
    let mut dirs:Vec<_>=path.ancestors().filter(|p|p.has_root()).collect();dirs.reverse();
    dirs.into_iter().map(open_dir).collect()
}
pub(crate) fn private_directory(path:&Path)->io::Result<File>{
    let desc=private_descriptor()?;let attrs=attrs(&desc);
    if unsafe{CreateDirectoryW(name(path)?.as_ptr(),&attrs)}==0{
        let err=io::Error::last_os_error();if err.raw_os_error()!=Some(183){return Err(err)}
    }
    let f=open_dir(path)?;verify(&f,true)?;Ok(f)
}
pub(crate) fn write_private(path:&Path,bytes:&[u8])->io::Result<()>{
    let dir=path.parent().filter(|d|!d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp=dir.join(format!(".prism-ipc-{}.tmp",uuid::Uuid::new_v4()));
    let mut created=false;
    let result=(||{
        // Separate create and check so a failed ACL check still removes the
        // empty temporary file. Never repair an existing insecure object.
        let mut f=create_file_with_descriptor(&tmp,&private_descriptor()?)?;created=true;
        verify(&f,false)?;
        f.write_all(bytes)?;f.sync_all()?;drop(f);
        fs::rename(&tmp,path)
    })();
    if created&&result.is_err(){let _=fs::remove_file(&tmp);}
    result
}

#[cfg(test)]
pub(crate) fn insecure_fixture(path:&Path,directory:bool)->io::Result<()>{
    let desc=descriptor(&format!("O:{}D:P(A;;FA;;;WD)",current_sid()?))?;
    if directory{
        if unsafe{CreateDirectoryW(name(path)?.as_ptr(),&attrs(&desc))}==0{return Err(io::Error::last_os_error())}
    }else{drop(create_file_with_descriptor(path,&desc)?);}
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn actual_private_acl_and_rejected_broad_acl(){
        let d=tempfile::tempdir().unwrap();
        let good=d.path().join("ipc.json");write_private(&good,b"synthetic").unwrap();
        assert!(open_private(&good,false).is_ok());
        write_private(&good,b"updated").unwrap();assert!(open_private(&good,false).is_ok());
        let bad=d.path().join("broad");insecure_fixture(&bad,false).unwrap();
        assert!(open_private(&bad,false).is_err());
        let bad_dir=d.path().join("broad-dir");insecure_fixture(&bad_dir,true).unwrap();
        assert!(private_directory(&bad_dir).is_err());
        let dir=d.path().join("private");drop(private_directory(&dir).unwrap());
        assert!(private_directory(&dir).is_ok());
        // Real junction, using the same privilege-free fixture as 04B-02.
        let link=d.path().join("junction");
        let status=std::process::Command::new("cmd.exe").args(["/D","/C","mklink","/J"])
            .arg(&link).arg(&dir).status().unwrap();
        assert!(status.success(),"junction fixture creation failed");
        assert!(private_directory(&link).is_err());
        assert!(guard_ancestors(&link).is_err());
        fs::remove_dir(&link).unwrap();
        println!("PASS: actual protected owner/user/SYSTEM ACL and broad ACL refusal");
    }
}
