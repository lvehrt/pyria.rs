use anyhow::Result;
use zeroize::Zeroizing;

/// Represents a hardware device which offers an HMAC-SHA256 action using it's
/// own salt value(s).
pub trait HwHmac {
  fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>>;
}

/// Represents a hardware device which offers seal/unseal actions for binary
/// data.
pub trait HwSeal {
  fn seal(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>>;
  fn unseal(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>>;
}


impl <T: HwHmac> HwHmac for std::sync::Mutex<T> {
  fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    let lock = self.lock();
    let guard = {
      if let Err(e) = lock {
        e.into_inner()
      } else if let Ok(guard) = lock {
        guard
      } else {
        unreachable!()
      }
    };
    guard.hmac(data)
  }
}

impl <T: HwSeal> HwSeal for std::sync::Mutex<T> {
  fn seal(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let lock = self.lock();
    let guard = {
      if let Err(e) = lock {
        e.into_inner()
      } else if let Ok(guard) = lock {
        guard
      } else {
        unreachable!()
      }
    };
    guard.seal(data)
  }
  fn unseal(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let lock = self.lock();
    let guard = {
      if let Err(e) = lock {
        e.into_inner()
      } else if let Ok(guard) = lock {
        guard
      } else {
        unreachable!()
      }
    };
    guard.unseal(data)
  }
}