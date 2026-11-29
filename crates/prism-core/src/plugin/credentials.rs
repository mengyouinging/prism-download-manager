//! 04B-03A: host-only credential boundaries. No webview commands, no worker
//! credential API. Browser and plugin wire tokens remain compatible with v1.
//! The account vault cannot store either IPC token type.
use std::sync::atomic::{compiler_fence, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Invalid, RandomUnavailable, Storage, Protection, Missing,
}
pub(crate) type Result<T> = std::result::Result<T, Error>;

// Best-effort wiping of buffers owned here; not a guarantee about copies in
// HTTP/JSON, OS APIs, allocators, or crash dumps.
pub(crate) fn wipe_wire(bytes: &mut [u8]) {
    for byte in bytes { unsafe { std::ptr::write_volatile(byte, 0) }; }
    compiler_fence(Ordering::SeqCst);
}
struct Secret(Vec<u8>);
impl Drop for Secret { fn drop(&mut self) { wipe_wire(&mut self.0); } }
impl Secret {
    fn text(&self) -> &str { std::str::from_utf8(&self.0).expect("validated secret text") }
    fn random() -> Result<Self> {
        let mut raw = [0u8; 32];
        if getrandom::fill(&mut raw).is_err() { wipe_wire(&mut raw); return Err(Error::RandomUnavailable); }
        let hex = hex::encode(raw);
        wipe_wire(&mut raw);
        Ok(Self(hex.into_bytes()))
    }
    fn matches(&self, wire: &str) -> bool {
        let a = self.0.as_slice(); let b = wire.as_bytes();
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x,y)| acc | (x ^ y)) == 0
    }
}

// Deliberately no Debug, Display, Serialize, or implicit conversion between
// these types. Explicit wire access is required at the existing IPC boundary.
pub(crate) struct BrowserToken(Secret);
impl BrowserToken {
    pub(crate) fn generate() -> Result<Self> { Ok(Self(Secret::random()?)) }
    pub(crate) fn wire(&self) -> &str { self.0.text() }
    pub(crate) fn matches(&self, wire: &str) -> bool { self.0.matches(wire) }
}
pub(super) struct SessionToken(Secret);
impl SessionToken {
    pub(super) fn generate() -> Result<Self> { Ok(Self(Secret::random()?)) }
    pub(super) fn wire(&self) -> &str { self.0.text() }
    pub(super) fn matches(&self, wire: &str) -> bool { self.0.matches(wire) }
    // The registry and its supervisor own separate, wiped buffers.
    pub(super) fn duplicate(&self) -> Self { Self(Secret(self.0.0.clone())) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all="lowercase")]
pub(crate) enum Drive { Baidu, Ali, Quark, #[serde(rename="123")] Pan123, Mobile, Tianyi, Xunlei, Uc }
impl Drive {
    fn name(self) -> &'static str { match self {
        Self::Baidu => "baidu", Self::Ali => "ali", Self::Quark => "quark", Self::Pan123 => "123",
        Self::Mobile => "mobile", Self::Tianyi => "tianyi", Self::Xunlei => "xunlei", Self::Uc => "uc",
    } }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenListAccount(pub(crate) uuid::Uuid);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DriveAccount { pub(crate) drive: Drive, pub(crate) id: uuid::Uuid }
#[derive(Clone, Copy)]
enum Key { OpenList(OpenListAccount), Drive(DriveAccount) }
impl Key {
    fn label(self) -> String { match self {
        Self::OpenList(a) => format!("openlist-{}", a.0),
        Self::Drive(a) => format!("drive-{}-{}", a.drive.name(), a.id),
    } }
    fn entropy(self) -> Vec<u8> { format!("Prism/cloud/account-credential/v1/{}", self.label()).into_bytes() }
}
const MAX_SECRET: usize = 16384;
// OpenList's Authorization value is opaque, not the Prism Bearer token.
// ASCII header validation also prevents CRLF injection and silent UTF-8 loss.
pub(crate) struct OpenListAuthorization(Secret);
impl OpenListAuthorization {
    pub(crate) fn new(value: String) -> Result<Self> {
        let secret = Secret(value.into_bytes());
        if secret.0.is_empty() || secret.0.len() > MAX_SECRET || !secret.0.iter().all(|&b| (0x20..=0x7e).contains(&b))
            || secret.0.first() == Some(&b' ') || secret.0.last() == Some(&b' ') { return Err(Error::Invalid); }
        Ok(Self(secret))
    }
    pub(super) fn wire(&self) -> &str { self.0.text() }
}
// Reserved host-side per-drive storage. Not interpreted, sent to the worker,
// or used as OpenList authorization. Actual upstream login is out of scope.
pub(crate) struct DriveCredential(Secret);
impl DriveCredential {
    pub(crate) fn new(value: Vec<u8>) -> Result<Self> {
        let secret = Secret(value);
        if secret.0.is_empty() || secret.0.len() > MAX_SECRET { return Err(Error::Invalid); }
        Ok(Self(secret))
    }
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::Vault;

// Host-provisioned OpenList account policy. One drive per grant; mount and
// operation lists are positive allowlists. The service UUID is a local
// configuration identity, not authentication of a plaintext HTTP peer.
#[cfg(windows)]
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountPolicy {
    pub(crate) service_id: uuid::Uuid,
    pub(crate) port: u16,
    pub(crate) drive: Drive,
    pub(crate) mounts: Vec<String>,
    pub(crate) operations: Vec<super::Capability>,
    pub(crate) allowed_hosts: Vec<String>,
    pub(crate) ttl_seconds: u64,
}
#[cfg(windows)]
impl AccountPolicy {
    pub(super) fn validate(&self) -> Result<()> {
        use std::collections::HashSet;
        let valid_mount = |p: &str| p.len() <= 1024 && p.starts_with('/') && p != "/"
            && p[1..].split('/').all(|x| !x.is_empty() && x != "." && x != ".."
                && !x.ends_with(' ') && !x.ends_with('.') && !x.chars().any(|c| c.is_control() || "\\%?#:".contains(c)));
        // Current frozen cloud manifest contains only share hosts. No generic
        // direct CDN or manual handoff permission is inferred from it.
        let approved: &[&str] = match self.drive {
            Drive::Baidu => &["pan.baidu.com"], Drive::Ali => &["www.alipan.com", "www.aliyundrive.com"],
            Drive::Quark => &["pan.quark.cn"], Drive::Pan123 => &["www.123pan.com"],
            Drive::Mobile => &["caiyun.139.com"], Drive::Tianyi => &["cloud.189.cn"],
            Drive::Xunlei => &["pan.xunlei.com"], Drive::Uc => &["drive.uc.cn"],
        };
        if self.service_id.is_nil() || self.port == 0 || !(1..=90).contains(&self.ttl_seconds)
            || self.mounts.is_empty() || self.mounts.len() > 32 || !self.mounts.iter().all(|m| valid_mount(m))
            || self.mounts.iter().collect::<HashSet<_>>().len() != self.mounts.len()
            || self.operations.is_empty() || self.operations.iter().collect::<HashSet<_>>().len() != self.operations.len()
            || self.allowed_hosts.len() > approved.len()
            || self.allowed_hosts.iter().collect::<HashSet<_>>().len() != self.allowed_hosts.len()
            || !self.allowed_hosts.iter().all(|h| approved.contains(&h.as_str()))
            || (self.operations.contains(&super::Capability::Refresh) && !self.operations.contains(&super::Capability::Resolve)) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
#[cfg(windows)]
#[derive(serde::Serialize)]
pub(super) struct ScopedWire<'a> {
    port: u16, mounts: &'a [String], allowed_hosts: &'a [String], token: &'a str,
    scope: ScopeWire<'a>,
}
#[cfg(windows)]
#[derive(serde::Serialize)]
struct ScopeWire<'a> {
    account_id: uuid::Uuid,
    #[serde(flatten)] policy: &'a AccountPolicy,
}
#[cfg(windows)]
impl AccountPolicy {
    pub(super) fn wire<'a>(&'a self, account: OpenListAccount, auth: &'a OpenListAuthorization) -> ScopedWire<'a> {
        ScopedWire { port: self.port, mounts: &self.mounts, allowed_hosts: &self.allowed_hosts,
            token: auth.wire(), scope: ScopeWire { account_id: account.0, policy: self } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinct_tokens_and_account_keys() {
        let browser = BrowserToken::generate().unwrap();
        let session = SessionToken::generate().unwrap();
        assert!(browser.matches(browser.wire()) && session.matches(session.wire()));
        assert!(!browser.matches(session.wire()) && !session.matches(browser.wire()));
        let id = uuid::Uuid::new_v4();
        let open = Key::OpenList(OpenListAccount(id));
        for drive in [Drive::Baidu, Drive::Ali, Drive::Quark, Drive::Pan123, Drive::Mobile, Drive::Tianyi, Drive::Xunlei, Drive::Uc] {
            let key = Key::Drive(DriveAccount{drive,id});
            assert!(open.entropy() != key.entropy());
        }
        assert!(Key::Drive(DriveAccount{drive:Drive::Ali,id}).entropy() != Key::Drive(DriveAccount{drive:Drive::Baidu,id}).entropy());
        assert!(OpenListAuthorization::new("secret\r\nInjected: yes".into()).is_err());
        assert!(OpenListAuthorization::new(" secret ".into()).is_err());
        assert!(OpenListAuthorization::new("中".into()).is_err());
        assert!(OpenListAuthorization::new("a".repeat(MAX_SECRET+1)).is_err());
        assert!(DriveCredential::new(vec![]).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn settings_cannot_include_authentication_fields() {
        let good = serde_json::json!({"service_id":uuid::Uuid::new_v4(),"port":1234,"drive":"baidu",
            "mounts":["/fixture"],"operations":["list"],"allowed_hosts":[],"ttl_seconds":60});
        assert!(serde_json::from_value::<AccountPolicy>(good.clone()).unwrap().validate().is_ok());
        for field in ["token","ipc_token","session_token","cookie","authorization"] {
            let mut bad=good.clone(); bad[field]=serde_json::json!("synthetic");
            assert!(serde_json::from_value::<AccountPolicy>(bad).is_err());
        }
        let mut bad=good.clone();bad["allowed_hosts"]=serde_json::json!(["pan.quark.cn"]);
        assert!(serde_json::from_value::<AccountPolicy>(bad).unwrap().validate().is_err());
    }
}
