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

  # libcryptsetup resolves token handlers with dlvsym(…, "CRYPTSETUP_TOKEN_1.0"),
  # which needs a named version script; rustc's own anonymous one can't be
  # combined with it, so a tiny C shim carries the versioned entry points
  postInstall = ''
    $CC -shared -fPIC -o $out/lib/libcryptsetup-token-pyria-hybrid.so \
      lib/pyria-luks-token/shim.c \
      -L$out/lib -lpyria_luks_token \
      -Wl,--version-script=lib/pyria-luks-token/token.map \
      -Wl,-rpath,$out/lib
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    $NM -D --with-symbol-versions $out/lib/libcryptsetup-token-pyria-hybrid.so \
      | grep -q 'cryptsetup_token_open_pin@@CRYPTSETUP_TOKEN_1.0'
    runHook postInstallCheck
  '';

  meta = {
    description = "pyria's libraries and binaries for reproducible secure environments";
    platforms = lib.platforms.linux;
  };
}
