{
  lib,
  rustPlatform,
  pkg-config,
  tpm2-tss,
  libfido2,
  openssl,
  cryptsetup,
  udev,
}:
rustPlatform.buildRustPackage {
  pname = "pyria-rs";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../bin
      ../lib
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [
    pkg-config
    rustPlatform.bindgenHook
  ];
  buildInputs = [
    tpm2-tss
    libfido2
    openssl
    cryptsetup
    udev
  ];

  # hardware tests are #[ignore]d; run them via checks.tpm2 instead
  cargoTestFlags = [ "--workspace" ];

  meta = {
    description = "pyria's libraries and binaries for reproducible secure environments";
    platforms = lib.platforms.linux;
  };
}
