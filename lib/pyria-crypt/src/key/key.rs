use std::sync::Arc;

use anyhow::anyhow;
use argon2::Params;
use hkdf::Hkdf;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
  error::PyriaCryptError,
  hw::crypto::{HwHmac, HwSeal},
  key::KeyDerivationStage,
};

pub struct Key {
  pub(crate) stages: Vec<KeyDerivationStage>,
}
impl Key {
  pub fn builder() -> KeyBuilder {
    KeyBuilder::new()
  }
  pub fn derive(&self) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut stack: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(self.stages.len());
    for stage in &self.stages {
      use KeyDerivationStage::*;
      match stage {
        StackPush { data } => {
          stack.push(data.clone());
        }
        Hmac { device } => {
          let data = pop(&mut stack)?;
          if let Some(device) = device {
            stack.push(vectorize_slice(device.hmac(data)?));
            continue;
          }
          let salt = pop(&mut stack)?;
          let mut result = Zeroizing::new([0u8; 32]);
          let hkdf = Hkdf::<Sha256>::new(Some(salt.as_ref()), data.as_ref());
          hkdf.expand(&[], result.as_mut_slice())?;
          stack.push(vectorize_slice(result));
        }
        Unseal { device } => {
          let blob = pop(&mut stack)?;
          stack.push(device.unseal(blob)?);
        }
        ArgonKDF {
          style,
          params,
          version,
        } => {
          let data = pop(&mut stack)?;
          let salt = pop(&mut stack)?;
          let size = params.output_len().unwrap_or(32);
          let argon = argon2::Argon2::new(*style, *version, params.clone());
          let mut result = Zeroizing::new(vec![0u8; size]);
          argon
            .hash_password_into(data.as_ref(), salt.as_ref(), result.as_mut_slice())
            .map_err(|e| anyhow::anyhow!(e))?;
          stack.push(result);
        }
        HkdfExpand { desired_size } => {
          let data = pop(&mut stack)?;
          let salt = pop(&mut stack)?;
          let mut result = Zeroizing::new(vec![0u8; *desired_size]);

          if *desired_size > 32 {
            let hkdf = Hkdf::<Sha512>::new(Some(salt.as_ref()), data.as_ref());
            hkdf.expand(&[], &mut result)?;
            stack.push(result);
          } else {
            let hkdf = Hkdf::<Sha256>::new(Some(salt.as_ref()), data.as_ref());
            hkdf.expand(&[], &mut result)?;
            stack.push(result);
          }
        }
        StackDuplicate => {
          let data = pop(&mut stack)?;
          stack.push(data.clone());
          stack.push(data);
        }
      }
    }
    let key = pop(&mut stack)?;
    // a program that leaves values behind almost certainly consumed the
    // wrong ones (e.g. a salt where key material was meant), so refuse it
    // instead of returning whatever happened to end up on top
    if !stack.is_empty() {
      return Err(anyhow::anyhow!(PyriaCryptError::KeyDerivationFailed {
        reason: format!(
          "{} unused value(s) left on the stack after derivation",
          stack.len()
        ),
      }));
    }
    Ok(key)
  }
  pub fn derive_sized<const S: usize>(&self) -> anyhow::Result<Zeroizing<[u8; S]>> {
    size_vector(self.derive()?)
  }
}

fn pop<T>(stack: &mut Vec<T>) -> anyhow::Result<T> {
  match stack.pop() {
    Some(it) => Ok(it),
    None => Err(anyhow::anyhow!(PyriaCryptError::KeyDerivationFailed {
      reason: String::from("Stack was empty when a value was expected.")
    })),
  }
}
fn vectorize_slice<T: Zeroize + Clone, const S: usize>(
  input: Zeroizing<[T; S]>,
) -> Zeroizing<Vec<T>> {
  Zeroizing::new(input.to_vec())
}
fn size_vector<T: Zeroize + Copy + Default, const S: usize>(
  input: Zeroizing<Vec<T>>,
) -> anyhow::Result<Zeroizing<[T; S]>> {
  if input.len() != S {
    return Err(anyhow::anyhow!(PyriaCryptError::KeyDerivationFailed {
      reason: format!("derived {} bytes, expected {S}", input.len()),
    }));
  }
  // fill in place so no un-zeroized copy of the key is left on the stack
  let mut res = Zeroizing::new([T::default(); S]);
  res.copy_from_slice(input.as_slice());
  Ok(res)
}

pub struct KeyBuilder {
  stages: Vec<KeyDerivationStage>,
}
impl KeyBuilder {
  pub fn new() -> Self {
    Self { stages: vec![] }
  }
  pub fn build(self) -> Key {
    Key {
      stages: self.stages,
    }
  }
  pub fn then_hmac_using(mut self, hardware: Option<Arc<dyn HwHmac>>) -> Self {
    self
      .stages
      .push(KeyDerivationStage::Hmac { device: hardware });
    self
  }
  pub fn then_unseal_using(mut self, hardware: Arc<dyn HwSeal>) -> Self {
    self.stages.push(KeyDerivationStage::Unseal {
      device: hardware.clone(),
    });
    self
  }
  pub fn with_data(mut self, data: Zeroizing<Vec<u8>>) -> Self {
    self.stages.push(KeyDerivationStage::StackPush { data });
    self
  }
  pub fn then_argon2id(
    mut self,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: Option<usize>,
  ) -> anyhow::Result<Self> {
    self.stages.push(KeyDerivationStage::ArgonKDF {
      style: argon2::Algorithm::Argon2id,
      version: argon2::Version::V0x13,
      params: Params::new(m_cost, t_cost, p_cost, output_len)
        .map_err(|e| anyhow!("argon2 error: {}", e))?,
    });
    Ok(self)
  }
  pub fn then_expand(mut self, desired_size: usize) -> Self {
    self
      .stages
      .push(KeyDerivationStage::HkdfExpand { desired_size });
    self
  }
  pub fn then(mut self, stage: KeyDerivationStage) -> Self {
    self.stages.push(stage);
    self
  }
}
