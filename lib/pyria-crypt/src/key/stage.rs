use std::sync::Arc;

use zeroize::Zeroizing;

use crate::hw::crypto::{HwHmac, HwSeal};


/// This describes a stage in deriving a secure key.
pub enum KeyDerivationStage {
  /// Pushes a value onto the working stack. This can be used to push constants,
  /// binary blobs, or passwords you would like to HMAC, unseal, or run a KDF on.
  StackPush {
    data: Zeroizing<Vec<u8>>
  },
  /// Represents a HMAC stage.
  /// ## Requirements
  /// - There must be two or more values available to HMAC at this stage. A HwHmac implementation counts as one.
  /// ## Behavior
  /// - If `device` is not `None`, use this device for this HMAC operation.
  /// - If `device` is `None`, use a software-based HMAC-SHA256
  /// - The final value is pushed onto the stack.
  Hmac {
    device: Option<Arc<dyn HwHmac>>,
  },
  /// Represents a stage where a blob is unsealed by a hardware device.
  /// ## Requirements
  /// - There must be one value available to use as binary data in the unsealing process
  /// ## Behavior
  /// - Uses `device` to unseal.
  /// - The unsealed value is pushed onto the stack.
  Unseal {
    device: Arc<dyn HwSeal>,
  },
  /// Represents a stage where an Argon2 KDF is applied to the most recent two values.
  /// 
  /// The `data` parameter is the first-popped stack entry, and the `salt` is the second-popped stack entry.
  /// 
  /// `Algorithm::Argon2id` is recommended for security purposes.
  ArgonKDF {
    style: argon2::Algorithm,
    params: argon2::Params,
    version: argon2::Version
  },

  /// Represents a stage where a Software-Based HMAC function is used with the intent of
  /// expanding values to a certain size
  /// ## Requirements
  /// - There must be one value available to use as binary data in the unsealing process
  /// - `desired_size` must be less than or equal to 64.
  /// ## Behavior
  /// - When `desired_size` is less than or equal to 32, SHA256 is used as the hashing function.
  /// - When `desired_size` is between 33 and 64, SHA512 is used as the hashing function.

  HkdfExpand {
    desired_size: usize
  },

  // Duplicate the most recent item on the stack. [..., b, a] becomes [..., b, a, a]
  StackDuplicate
  
}