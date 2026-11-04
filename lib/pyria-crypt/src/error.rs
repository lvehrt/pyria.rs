use thiserror::Error;
#[derive(Error, Debug, Clone)]
pub enum PyriaCryptError {
  #[error("Hardware Failed: {reason}")]
  HardwareFailed { reason: String },
  #[error("Key Derivation Failed: {reason}")]
  KeyDerivationFailed { reason: String },
}
