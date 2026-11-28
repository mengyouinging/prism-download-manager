//! Create browser IPC metadata with a protected user/SYSTEM DACL BEFORE
//! writing bytes. No intermediate world-readable token file on Windows.
use std::{ffi::c_void,fs::{self,File},io::{self,Write},os::windows::{ffi::OsStrExt,io::FromRawHandle},path::Path,ptr};
type Handle=*mut c_void;
#[repr(C)]
struct SecurityAttributes{length:u32,descriptor:*mut c_void,inherit:i32}
#[link(name="advapi32")]
unsafe extern "system"{
    fn OpenProcessToken(process:Handle,access:u32,token:*mut Handle)->i32;
    fn GetTokenInformation(token:Handle,class:i32,buffer:*mut c_void,len:u32,needed:*mut u32)->i32;
    fn ConvertSidToStringSidW(sid:*const c_void,text:*mut *mut u16)->i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text:*const u16,revision:u32,desc:*mut *mut c_void,len:*mut u32)->i32;
}
#[link(name="kernel32")]
unsafe extern "system"{
    fn GetCurrentProcess()->Handle;
    fn CloseHandle(handle:Handle)->i32;
    fn LocalFree(memory:*mut c_void)->*mut c_void;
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
fn create_private(path:&Path)->io::Result<File>{
    let sid=current_sid()?;
    // Protected DACL, no inherited allow ACEs. AppContainer restricted SID
    // cannot satisfy this DACL merely by sharing the normal user's SID.
    let sddl:Vec<u16>=format!("D:P(A;;FA;;;SY)(A;;FA;;;{sid})").encode_utf16().chain(Some(0)).collect();
    let mut desc=ptr::null_mut();
    if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),1,&mut desc,ptr::null_mut())}==0{
        return Err(io::Error::last_os_error())
    }
    let desc=Local(desc);
    let attrs=SecurityAttributes{length:std::mem::size_of::<SecurityAttributes>() as u32,descriptor:desc.0,inherit:0};
    // Use an absolute verbatim path on Windows where possible. The caller
    // supplies the app's own metadata path, never a plugin-controlled name.
    let name:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
    let h=unsafe{CreateFileW(name.as_ptr(),0x40000000,0,&attrs,1,0x80,ptr::null_mut())};
    if h==(-1isize as Handle){return Err(io::Error::last_os_error())}
    if h.is_null(){return Err(io::Error::other("Invalid private file handle"))}
    Ok(unsafe{File::from_raw_handle(h)})
}
pub(super) fn write_private(path:&Path,bytes:&[u8])->io::Result<()>{
    let dir=path.parent().filter(|d|!d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp=dir.join(format!(".prism-ipc-{}.tmp",uuid::Uuid::new_v4()));
    let mut created=false;
    let result=(||{
        let mut f=create_private(&tmp)?;created=true;
        f.write_all(bytes)?;f.sync_all()?;drop(f);
        fs::rename(&tmp,path)
    })();
    if created&&result.is_err(){let _=fs::remove_file(&tmp);}
    result
}
