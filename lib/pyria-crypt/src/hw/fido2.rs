use fido2_rs::{
    assertion::AssertRequest,
    credentials::{Extensions, Opt},
    device::Device,
};
use anyhow::{Result, anyhow};
use zeroize::Zeroizing;
use crate::error::PyriaCryptError;

use super::crypto::HwHmac;
use sha2::{Digest, Sha256};

pub struct Fido2Crypt {
  device: Device,
  pin: Zeroizing<Option<String>>,
  fido2_data: Fido2Data
}
pub struct Fido2Data {
  rp_id: String,
  client_data: String,
  credential_id: Vec<u8>
}

fn assert_request(from: &Fido2Data) -> Result<AssertRequest> {
  let mut request = AssertRequest::new();
  request
      .set_rp(&from.rp_id)
      .map_err(|e| anyhow!("set rp: {e}"))?;
  request
      .set_client_data(&from.client_data)
      .map_err(|e| anyhow!("set client data: {e}"))?;
  request
      .set_allow_credential(&from.credential_id)
      .map_err(|e| anyhow::anyhow!("set allow credential: {e}"))?;
  request
      .set_extensions(Extensions::HMAC_SECRET)
      .map_err(|e| anyhow::anyhow!("set extensions: {e}"))?;
  request
      .set_uv(Opt::True)
      .map_err(|e| anyhow::anyhow!("set uv: {e}"))?;
  request
      .set_up(Opt::True)
      .map_err(|e| anyhow::anyhow!("set up: {e}"))?;
  Ok(request)
}

impl Fido2Crypt {
  pub fn open(device: Device, pin: Zeroizing<Option<String>>, data: Fido2Data) -> Result<Self> {
    Ok(Self {
      device,
      pin,
      fido2_data: data
    })
  }
}

/// Domain separator for the hmac-secret salt, so the same credential used
/// by another tool (or another pyria purpose) never yields the same output.
pub const FIDO2_HMAC_SALT_DOMAIN: &[u8] = b"pyria:fido2:hmac-salt:v1\0";

/// The 32-byte hmac-secret salt for `data`. The authenticator computes
/// `HMAC-SHA256(CredRandom, salt)`, so this is what makes the output depend
/// on the input at all.
pub fn hmac_salt(data: &[u8]) -> [u8; 32] {
  let mut digest = Sha256::new();
  digest.update(FIDO2_HMAC_SALT_DOMAIN);
  digest.update(data);
  digest.finalize().into()
}

impl HwHmac for Fido2Crypt {
  fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    let mut request = assert_request(&self.fido2_data)?;
    let salt = Zeroizing::new(hmac_salt(&data));
    request
      .set_hmac_salt(salt.as_slice())
      .map_err(|e| anyhow!("set hmac salt: {e}"))?;
    let assertion = self.device.get_assertion(request, self.pin.as_deref())?;
    for assertion in assertion.iter() {
      // one 32-byte salt in, exactly one 32-byte output back
      let hmac_secret = assertion.hmac_secret();
      if hmac_secret.len() != 32 {
        continue;
      }
      let mut res = Zeroizing::new([0u8; 32]);
      res.copy_from_slice(hmac_secret);
      return Ok(res);
    }
    Err(anyhow!(PyriaCryptError::HardwareFailed {
      reason: String::from("FIDO2 device returned no valid assertions for HMAC.")
    }))
  }
}