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
    #[cfg(windows)]
    pub(super) fn valid_authenticated(&self) -> bool {
        let bytes=self.0.0.as_slice();
        bytes.len()>=16 && (!bytes.get(..7).is_some_and(|s|s.eq_ignore_ascii_case(b"Bearer ")) || bytes.len()>=23)
    }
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

// 04B-03B-02: independently provisioned, host-only endpoint authority.
// A DPAPI record with no endpoint authority can be read for explicit removal,
// but cannot start an installed session or be silently upgraded.
#[cfg(windows)]
#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointTrust {
    pub(crate) account_id: uuid::Uuid,
    pub(crate) service_id: uuid::Uuid,
    pub(crate) drive: Drive,
    pub(crate) mount_roots: Vec<String>,
    pub(crate) ca_pem: String,
    pub(crate) leaf_sha256: String,
}
#[cfg(windows)]
fn canonical_mount(p: &str) -> bool {
    p.len() <= 1024 && p.starts_with('/') && p != "/" &&
        p[1..].split('/').all(|s| !s.is_empty() && s.bytes().all(|b|
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'))
}
#[cfg(windows)]
fn mount_overlap(a: &str, b: &str) -> bool {
    a == b || a.strip_prefix(b).is_some_and(|s| s.starts_with('/')) ||
        b.strip_prefix(a).is_some_and(|s| s.starts_with('/'))
}
#[cfg(windows)]
fn canonical_mounts(mounts: &[String]) -> bool {
    !mounts.is_empty() && mounts.len() <= 32 &&
        mounts.iter().all(|s| canonical_mount(s)) &&
        mounts.iter().enumerate().all(|(i,a)|
            mounts[..i].iter().all(|b| !mount_overlap(a,b)))
}
#[cfg(windows)]
impl EndpointTrust {
    fn valid(&self) -> bool {
        let pem = self.ca_pem.trim();
        self.account_id != uuid::Uuid::nil() && self.service_id != uuid::Uuid::nil()
            && canonical_mounts(&self.mount_roots)
            && self.ca_pem.len() <= 8192 && self.ca_pem.is_ascii()
            && pem.starts_with("-----BEGIN CERTIFICATE-----")
            && pem.ends_with("-----END CERTIFICATE-----")
            && pem.matches("-----BEGIN").count() == 1 && pem.matches("-----END").count() == 1
            && self.leaf_sha256.len() == 64
            && self.leaf_sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

// Host-provisioned account policy, not an upstream assertion of mount ownership.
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
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub(crate) endpoint: Option<EndpointTrust>,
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
        if self.service_id.is_nil() || self.port == 0 || !(1..=super::lease::MAX_SCOPED_LIFETIME.as_secs()).contains(&self.ttl_seconds)
            || self.mounts.is_empty() || self.mounts.len() > 32 || !self.mounts.iter().all(|m| valid_mount(m))
            || self.mounts.iter().collect::<HashSet<_>>().len() != self.mounts.len()
            || self.operations.is_empty() || self.operations.iter().collect::<HashSet<_>>().len() != self.operations.len()
            || self.allowed_hosts.len() > approved.len()
            || self.allowed_hosts.iter().collect::<HashSet<_>>().len() != self.allowed_hosts.len()
            || !self.allowed_hosts.iter().all(|h| approved.contains(&h.as_str()))
            || (self.operations.contains(&super::Capability::Refresh) && !self.operations.contains(&super::Capability::Resolve)) {
            return Err(Error::Invalid);
        }
        if let Some(trust) = &self.endpoint {
            if !trust.valid() || trust.service_id != self.service_id || trust.drive != self.drive
                || !canonical_mounts(&self.mounts)
                || !self.mounts.iter().all(|m| trust.mount_roots.contains(m)) {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    pub(super) fn validate_authenticated(&self, account: OpenListAccount) -> Result<()> {
        self.validate()?;
        if self.endpoint.as_ref().is_none_or(|e| e.account_id != account.0) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    // Updating an account rotates its secret or narrows its authority. Trust
    // anchor replacement, rebind, or expansion requires explicit removal
    // followed by host reprovisioning (no implicit legacy migration).
    pub(super) fn permits_update(&self, next: &Self) -> bool {
        self.endpoint.is_some() && self.endpoint == next.endpoint &&
            self.service_id == next.service_id && self.port == next.port && self.drive == next.drive
            && next.ttl_seconds <= self.ttl_seconds
            && next.mounts.iter().all(|m| self.mounts.contains(m))
            && next.operations.iter().all(|c| self.operations.contains(c))
            && next.allowed_hosts.iter().all(|h| self.allowed_hosts.contains(h))
    }

    // Do not silently assign overlapping mount authorities to different
    // accounts at the same local endpoint, even under a different UUID.
    pub(super) fn conflicts(&self, other: &Self) -> bool {
        if self.port != other.port && self.service_id != other.service_id {
            return self.endpoint.as_ref().zip(other.endpoint.as_ref())
                .is_some_and(|(a,b)| a.leaf_sha256==b.leaf_sha256);
        }
        let (Some(a), Some(b)) = (&self.endpoint, &other.endpoint) else { return true; };
        self.port != other.port || self.service_id != other.service_id
            || a.ca_pem != b.ca_pem || a.leaf_sha256 != b.leaf_sha256
            || a.mount_roots.iter().any(|m| b.mount_roots.iter().any(|n| mount_overlap(m,n)))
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

#[cfg(all(test,windows))]
const TEST_ENDPOINT_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIC7DCCAdSgAwIBAgICA+gwDQYJKoZIhvcNAQELBQAwJTEjMCEGA1UEAwwaUHJp\nc20gc3ludGhldGljIENJIG9ubHkgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAx\nMDAwMDAwWjAlMSMwIQYDVQQDDBpQcmlzbSBzeW50aGV0aWMgQ0kgb25seSBDQTCC\nASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKN/i3/aVaPdQ0rBeCDlSG/7\njmY/xqZ4PS8PJfyveyzTwvCf8qof2Z8g2vH0kC+JuFmLxuBkQJ8MZxLERIfHFAJq\nX8rWdyKEM7ERApbZebUFkJPR7yOKVYciqzY1YTGELW9WNVTkOPKttJEtmU7t7MYh\nFmvL0HJoT1LS7sBV5Xb+OCdFBj616fb+CtyCNAh+V8XehX4hs8f4dF5uoFVJ/AHI\niDBHgpCooQXreOU34WCQ9x56mxXXz/6XbAMGhSSWkWJ4s42CUhJbwRF0uFu0lEQ0\n9Uj7Ww0rj+vP+B86pNegW6inQANtOvuEsuolqCNtlGrfhyXFMIauNd3uJi0wzr8C\nAwEAAaMmMCQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwDQYJ\nKoZIhvcNAQELBQADggEBAAtjN8q6YLYlscHGA6Va3+ZvoSxBbCtA3WAUiQ4T6dWa\npGX+BKI6xALATvbnAoly+fuyjSGxWyzUiYANdrmeS8PeYry9vf86s8Qf15weNbgm\n5/055BeCAh208dFv1H/+4hN9frNDCzZMgUVDzbGRsXSY9tLf0Kwm5oDtNYOaarhc\nSq3RhcuAcuADyTmOBazXw3OkrXX552jDjarxnotnuRtZNPKelzWJv8BfeXsNAe/E\nsqv1phOv9cmUHBCmBee9Rk3/iR4q92oj636WU5PXca+Ux6E5igwvggrc+X5jbb39\nGzSG6hVpT31J+aaq8H+QSWBiRXAvphUxhP6/aFXTkS4=\n-----END CERTIFICATE-----\n";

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
    fn endpoint_authority_cannot_be_expanded_or_rebound() {
        let account = OpenListAccount(uuid::Uuid::new_v4());
        let service = uuid::Uuid::new_v4();
        let mut p = AccountPolicy {
            service_id:service, port:5244, drive:Drive::Baidu, mounts:vec!["/fixture".into()],
            operations:vec![super::super::Capability::List], allowed_hosts:vec![], ttl_seconds:60,
            endpoint:None,
        };
        assert!(p.validate_authenticated(account).is_err());
        p.endpoint=Some(EndpointTrust{account_id:account.0,service_id:service,drive:Drive::Baidu,
            mount_roots:vec!["/fixture".into()],
            ca_pem:TEST_ENDPOINT_CA.into(),
            leaf_sha256:"a".repeat(64)});
        assert!(p.validate_authenticated(account).is_ok());
        assert!(p.validate_authenticated(OpenListAccount(uuid::Uuid::new_v4())).is_err());
        let mut q=p.clone();q.ttl_seconds=30;assert!(p.permits_update(&q));
        q.ttl_seconds=61;assert!(!p.permits_update(&q));
        q=p.clone();q.mounts=vec!["/fixture/extra".into()];assert!(q.validate().is_err());
        q=p.clone();q.endpoint.as_mut().unwrap().mount_roots.push("/fixture/extra".into());assert!(q.validate().is_err());
        q=p.clone();q.mounts=vec!["/Fixture".into()];assert!(q.validate().is_err());
        q=p.clone();q.endpoint.as_mut().unwrap().leaf_sha256="b".repeat(64);assert!(!p.permits_update(&q));
        q=p.clone();q.endpoint.as_mut().unwrap().account_id=uuid::Uuid::new_v4();assert!(p.conflicts(&q));
        q.mounts=vec!["/another".into()];q.endpoint.as_mut().unwrap().mount_roots=q.mounts.clone();
        assert!(!p.conflicts(&q));
        q.port=5245;q.service_id=uuid::Uuid::new_v4();q.endpoint.as_mut().unwrap().service_id=q.service_id;
        assert!(p.conflicts(&q)); // the same leaf cannot identify unrelated endpoints
        q.endpoint.as_mut().unwrap().leaf_sha256="c".repeat(64);assert!(!p.conflicts(&q));
        assert!(!OpenListAuthorization::new("Bearer 123456789".into()).unwrap().valid_authenticated());
        assert!(OpenListAuthorization::new("Bearer 1234567890123456".into()).unwrap().valid_authenticated());
        println!("PASS: authenticated account authority and non-expanding policy");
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
