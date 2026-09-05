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

impl HwHmac for Fido2Crypt {
  fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    let mut request = assert_request(&self.fido2_data)?;
    let hmac_data = {
      let mut digest = Sha256::new();
      digest.update(data);
      let arr = digest.finalize();
      let mut res = [0u8; 32];
      res.clone_from_slice(arr.as_slice());
      res
    };
    request.set_client_data_hash(hmac_data)?;
    let assertion = self.device.get_assertion(request, self.pin.as_deref())?;
    for assertion in assertion.iter() {
      let hmac_secret = assertion.hmac_secret();
      if hmac_secret.len() < 32 {
        continue;
      }
      let mut res = [0u8; 32];
      res.clone_from_slice(hmac_secret);
      return Ok(Zeroizing::new(res))
    }
    return Err(anyhow!(PyriaCryptError::HardwareFailed { reason: String::from("FIDO2 device returned no valid assertions for HMAC.") }))
  }
}