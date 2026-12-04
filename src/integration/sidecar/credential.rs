use super::*;
use crate::vault::private_file::PrivateFile;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Material {
    v: u8,
    origin: String,
    principal: String,
    token: String,
}
impl Drop for Material {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

pub(super) fn pair(
    database: &std::path::Path,
    mut flags: BTreeMap<String, OsString>,
) -> Result<()> {
    let file = PathBuf::from(flags.remove("--file").ok_or(Error::Configuration)?);
    let origin = flags
        .remove("--origin")
        .and_then(|s| s.into_string().ok())
        .ok_or(Error::Configuration)?;
    let workflow = flags
        .remove("--workflow")
        .and_then(|s| s.into_string().ok())
        .ok_or(Error::Configuration)?;
    let revision = flags
        .remove("--revision")
        .and_then(|s| s.into_string().ok())
        .ok_or(Error::Configuration)?;
    if !flags.is_empty() || !database.is_absolute() {
        return Err(Error::Configuration);
    }
    let url = url::Url::parse(&origin).map_err(|_| Error::Configuration)?;
    if url.scheme() != "http"
        || !matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            && !matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback())
        || url.port().is_none()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.origin().ascii_serialization() != origin
    {
        return Err(Error::Configuration);
    }
    let file = PrivateFile::new(&file).map_err(|_| Error::Configuration)?;
    let lock = file.try_lock().map_err(|_| Error::Busy)?;
    if file
        .read_if_exists()
        .map_err(|_| Error::Configuration)?
        .is_some()
    {
        return Err(Error::Conflict);
    }
    let mut api = Integration::open(database)?;
    super::super::facade::Bundle::read(&api.store.connection, &workflow, &revision)?;
    let (principal, credential) = api.create_disabled_principal()?;
    let result = (|| {
        api.allow_workflow(&principal, &workflow, &revision)?;
        let material = Material {
            v: 1,
            origin,
            principal: principal.clone(),
            token: credential
                .expose_for_protected_storage()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        };
        let bytes =
            Zeroizing::new(serde_json::to_vec(&material).map_err(|_| Error::Configuration)?);
        file.write(&bytes, false, &lock)
            .map_err(|_| Error::Configuration)?;
        api.activate_profile_principal(&principal)
    })();
    if result.is_err() {
        api.revoke_principal(&principal)?;
    }
    result
}

pub(super) fn authorization(
    headers: &HeaderMap,
) -> Result<(String, super::super::facade::Credential)> {
    if headers.get_all("authorization").iter().count() != 1 {
        return Err(Error::PermissionDenied);
    }
    let value = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::PermissionDenied)?;
    let (principal, token) = value
        .strip_prefix("Bearer ")
        .and_then(|s| s.split_once(':'))
        .ok_or(Error::PermissionDenied)?;
    if principal.len() != 35
        || !principal.starts_with("pr_")
        || !principal[3..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || token.len() != 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::PermissionDenied);
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&token[index * 2..index * 2 + 2], 16)
            .map_err(|_| Error::PermissionDenied)?;
    }
    Ok((
        principal.to_owned(),
        super::super::facade::Credential::from_bytes(*bytes),
    ))
}
