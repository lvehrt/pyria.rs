//! Lowercase hex for the binary fields of the token JSON.

pub fn encode(bytes: &[u8]) -> String {
  const DIGITS: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    out.push(DIGITS[usize::from(b >> 4)] as char);
    out.push(DIGITS[usize::from(b & 0xF)] as char);
  }
  out
}

pub fn decode(text: &str) -> anyhow::Result<Vec<u8>> {
  if !text.len().is_multiple_of(2) {
    anyhow::bail!("hex string has odd length");
  }
  (0..text.len())
    .step_by(2)
    .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|e| anyhow::anyhow!("bad hex: {e}")))
    .collect()
}

pub(crate) mod serde_hex {
  use serde::{Deserialize, Deserializer, Serializer};

  pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&super::encode(bytes))
  }
  pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(d)?;
    super::decode(&text).map_err(serde::de::Error::custom)
  }
}

#[cfg(test)]
mod tests {
  #[test]
  fn roundtrip() {
    let data = [0u8, 1, 0x7f, 0x80, 0xff];
    assert_eq!(super::encode(&data), "00017f80ff");
    assert_eq!(super::decode("00017f80ff").unwrap(), data);
    assert!(super::decode("abc").is_err());
    assert!(super::decode("zz").is_err());
  }
}
