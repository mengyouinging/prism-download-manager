// No browser preference edits, no registry writes, no native-host impersonation.
use serde_json::{Value,json};
const CHROME_ID:&str="ngpampappnmepgilojfohadhhmbhlaek";
const EDGE_ID:&str="llbjbkhnmlidjebalopleeepgdfgcpec";
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord,Debug)]
enum Hint{NotFound,Disabled,NotChecked,PresentUnknown,Enabled}
impl Hint{
    fn code(self)->&'static str{match self{
        Self::NotFound=>"not_found",Self::NotChecked=>"not_checked",Self::Disabled=>"disabled_hint",
        Self::PresentUnknown=>"present_unknown",Self::Enabled=>"enabled_hint"}}
}
fn chromium_value(v:&Value)->Hint{
    let Some(o)=v.as_object()else{return Hint::PresentUnknown};
    let reasons=o.get("disable_reasons").or_else(||o.get("disable_reason"));
    let disabled=reasons.is_some_and(|r|r.as_array().is_some_and(|a|!a.is_empty())||r.as_i64().is_some_and(|n|n!=0));
    let state=o.get("state").and_then(Value::as_i64);
    if disabled||state==Some(0){Hint::Disabled}
    else if state==Some(1)||reasons.is_some_and(|r|r.as_array().is_some_and(|a|a.is_empty())){Hint::Enabled}
    else{Hint::PresentUnknown}
}
fn firefox_value(v:&Value)->Hint{
    let Some(a)=v.get("addons").and_then(Value::as_array)else{return Hint::NotChecked};
    a.iter().filter(|x|{
        let name=x.pointer("/defaultLocale/name").and_then(Value::as_str).unwrap_or("");
        let id=x.get("id").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        name.eq_ignore_ascii_case("IDM Integration Module")||name.eq_ignore_ascii_case("IDM CC")
            ||id.ends_with("@internetdownloadmanager.com")
    }).map(|x|{
        if x["active"]==true&&x["userDisabled"]!=true&&x["appDisabled"]!=true{Hint::Enabled}
        else if x["active"]==false||x["userDisabled"]==true||x["appDisabled"]==true{Hint::Disabled}
        else{Hint::PresentUnknown}
    }).max().unwrap_or(Hint::NotFound)
}
#[cfg(windows)]
mod win{
    use super::*;
    use std::{fs::{self,File},io::Read,path::{Path,PathBuf},process::Command};
    use winreg::{RegKey,enums::{HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE,KEY_READ,KEY_WOW64_32KEY,KEY_WOW64_64KEY}};
    fn read(p:&Path)->Result<Option<Value>,()>{
        if !p.try_exists().map_err(|_|())?{return Ok(None)}
        let m=fs::symlink_metadata(p).map_err(|_|())?;
        if !m.file_type().is_file()||m.len()>32*1024*1024{return Err(())}
        let mut b=Vec::new();
        File::open(p).map_err(|_|())?.take(32*1024*1024+1).read_to_end(&mut b).map_err(|_|())?;
        if b.len()>32*1024*1024{return Err(())}
        serde_json::from_slice(&b).map(Some).map_err(|_|())
    }
    fn profiles(root:&Path,chrome:bool)->Result<Vec<PathBuf>,()>{
        if !root.try_exists().map_err(|_|())?{return Ok(vec![])}
        let mut out=Vec::new();
        for entry in fs::read_dir(root).map_err(|_|())?.take(256){
            let entry=entry.map_err(|_|())?;
            if !entry.file_type().map_err(|_|())?.is_dir(){continue}
            let p=entry.path();
            if !chrome||p.join("Preferences").is_file()||p.join("Secure Preferences").is_file()||p.join("Extensions").is_dir(){
                out.push(p);
            }
        }
        Ok(out)
    }
    fn chromium(root:&Path)->Hint{
        let Ok(ps)=profiles(root,true)else{return Hint::NotChecked};
        let mut all=Hint::NotFound;
        for p in ps{
            for id in [CHROME_ID,EDGE_ID]{
                let mut seen=None;let mut failed=false;
                for f in ["Secure Preferences","Preferences"]{
                    match read(&p.join(f)){
                        Ok(Some(v))=>{
                            if let Some(x)=v.pointer(&format!("/extensions/settings/{id}")){
                                let next=chromium_value(x);
                                seen=Some(match seen{None=>next,Some(old) if old==next=>old,Some(_)=>Hint::PresentUnknown});
                            }
                        },
                        Ok(None)=>{},
                        Err(_)=>failed=true,
                    }
                }
                let h=if failed&&seen==Some(Hint::Disabled){Hint::PresentUnknown}else{seen.unwrap_or_else(||if p.join("Extensions").join(id).is_dir(){Hint::PresentUnknown}
                    else if failed{Hint::NotChecked}else{Hint::NotFound})};
                all=all.max(h);
            }
        }
        all
    }
    fn firefox(root:&Path)->Hint{
        let Ok(ps)=profiles(root,false)else{return Hint::NotChecked};
        ps.iter().map(|p|match read(&p.join("extensions.json")){
            Ok(Some(v))=>firefox_value(&v),_=>Hint::NotChecked
        }).max().unwrap_or(Hint::NotFound)
    }
    fn installed()->bool{
        let cu=RegKey::predef(HKEY_CURRENT_USER);
        if cu.open_subkey_with_flags(r"Software\DownloadManager",KEY_READ).is_ok(){return true}
        for hive in [HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE]{
            let base=RegKey::predef(hive);
            for flag in [KEY_READ|KEY_WOW64_32KEY,KEY_READ|KEY_WOW64_64KEY]{
                if let Ok(uninstall)=base.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Uninstall",flag){
                    for k in uninstall.enum_keys().flatten().take(1024){
                        if let Ok(item)=uninstall.open_subkey_with_flags(k,flag){
                            if item.get_value::<String,_>("DisplayName").is_ok_and(|s|s.to_ascii_lowercase().contains("internet download manager")){
                                return true
                            }
                        }
                    }
                }
            }
        }
        false
    }
    pub fn scan()->Value{
        let local=std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let roaming=std::env::var_os("APPDATA").map(PathBuf::from);
        let chrome=local.as_ref().map(|p|chromium(&p.join(r"Google\Chrome\User Data"))).unwrap_or(Hint::NotChecked);
        let edge=local.as_ref().map(|p|chromium(&p.join(r"Microsoft\Edge\User Data"))).unwrap_or(Hint::NotChecked);
        let ff=roaming.as_ref().map(|p|firefox(&p.join(r"Mozilla\Firefox\Profiles"))).unwrap_or(Hint::NotChecked);
        json!({"supported":true,"desktop_detected":installed(),"browsers":[
            {"id":"chrome","hint":chrome.code()},{"id":"edge","hint":edge.code()},{"id":"firefox","hint":ff.code()}]})
    }
    pub fn open(browser:&str)->Result<(),String>{
        let (relative,url)=match browser{
            "chrome"=>(r"Google\Chrome\Application\chrome.exe","chrome://extensions/"),
            "edge"=>(r"Microsoft\Edge\Application\msedge.exe","edge://extensions/"),
            "firefox"=>(r"Mozilla Firefox\firefox.exe","about:addons"),
            _=>return Err("Unsupported browser".into()),
        };
        for var in ["ProgramFiles","ProgramFiles(x86)","LOCALAPPDATA"]{
            if let Some(dir)=std::env::var_os(var){
                let p=PathBuf::from(dir).join(relative);
                if p.is_absolute()&&p.is_file(){
                    return Command::new(p).arg(url).spawn().map(|_|()).map_err(|_|"Open browser extensions manually".into())
                }
            }
        }
        Err("Open browser extensions manually".into())
    }
}
#[cfg(windows)]pub use win::{scan,open};
#[cfg(not(windows))]
pub fn scan()->Value{json!({"supported":false,"desktop_detected":false,"browsers":[]})}
#[cfg(not(windows))]
pub fn open(_: &str)->Result<(),String>{Err("Open browser extensions manually".into())}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn preference_hints(){
        assert_eq!(chromium_value(&json!({"state":1,"disable_reasons":[]})),Hint::Enabled);
        assert_eq!(chromium_value(&json!({"state":1,"disable_reasons":[1]})),Hint::Disabled);
        assert_eq!(chromium_value(&json!({})),Hint::PresentUnknown);
        assert_eq!(firefox_value(&json!({"addons":[{"defaultLocale":{"name":"IDM Integration Module"},"active":true}]})),Hint::Enabled);
        assert_eq!(firefox_value(&json!({"addons":[{"defaultLocale":{"name":"Unrelated"},"active":true}]})),Hint::NotFound);
    }
}
