//! Value-free launcher observations, never authorization or an exit receipt.
use super::macos_model::{self, Birth, MacOrigin, Mode, Object};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub format: String,
    pub nonce: String,
    pub profile_sha256: String,
    pub request_sha256: String,
    pub birth: Birth,
    pub credential: Object,
}
impl Witness {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let record: Self = macos_model::parse_metadata(bytes).map_err(|_| Error::Corrupt)?;
        record.validate()?;
        Ok(record)
    }
    pub fn validate(&self) -> Result<()> {
        self.birth.validate().map_err(|_| Error::Corrupt)?;
        self.credential.validate().map_err(|_| Error::Corrupt)?;
        if self.format != "acpflow-macos-witness/v1"
            || !super::valid_nonce(&self.nonce)
            || !macos_model::valid_digest(&self.profile_sha256)
            || !macos_model::valid_digest(&self.request_sha256)
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    /// Claimed metadata only: the controller must separately sample the actual
    /// original helper birth/credentials and authenticate the original FD.
    pub fn matches(&self, origin: &MacOrigin, mode: Mode) -> Result<()> {
        self.validate()?;
        origin.validate(mode).map_err(|_| Error::Corrupt)?;
        if self.nonce != origin.request.nonce
            || self.profile_sha256 != origin.request.profile_sha256
            || self.request_sha256 != origin.request_sha256
            || self.birth.boot != origin.boot
            || self.birth.pid == origin.controller.pid
            || self.birth.same_process(&origin.controller)
            || self.birth.audit[1..5] != origin.controller.audit[1..5]
            || self.credential != origin.credential
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
