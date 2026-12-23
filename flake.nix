{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        workspace = pkgs.callPackage ./nix/workspace.nix { };
        pyria = pkgs.callPackage ./bin/pyria/package.nix { inherit workspace; };
        pyria-sudo = pkgs.callPackage ./bin/pyria-sudo/package.nix { inherit workspace; };
        default = pyria;
      });

      checks = forAllSystems (
        pkgs:
        let
          workspace = self.packages.${pkgs.stdenv.hostPlatform.system}.workspace;
        in
        {
          # build + `cargo test` (hardware tests are #[ignore]d here)
          inherit workspace;
          clippy = workspace.overrideAttrs (old: {
            pname = "pyria-rs-clippy";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
            buildPhase = ''
              runHook preBuild
              cargo clippy --workspace --all-targets --offline -- -D warnings
              runHook postBuild
            '';
            doCheck = false;
            doInstallCheck = false;
            installPhase = "touch $out";
          });
          fmt = pkgs.runCommand "pyria-rs-fmt" { nativeBuildInputs = [ pkgs.rustfmt ]; } ''
            cd ${./.}
            find . -name '*.rs' -not -path './target/*' -print0 \
              | xargs -0 rustfmt --check --edition 2024 --config-path ${./rustfmt.toml}
            touch $out
          '';
          # the #[ignore]d TPM2 tests against a throwaway swtpm
          tpm2 = pkgs.callPackage ./nix/tests/tpm2.nix { inherit workspace; };
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
          # root on LUKS2 unlocked by stock systemd-cryptsetup via the pyria token
          luks-initrd = pkgs.testers.runNixOSTest (import ./nix/tests/luks-initrd.nix { inherit self; });
          # FIDO2 slots against QEMU's emulated CanoKey (a real CTAP2 authenticator)
          luks-fido2 = pkgs.testers.runNixOSTest (import ./nix/tests/luks-fido2.nix { inherit self; });
          # pyria-sudo against real run0 + polkit
          sudo = pkgs.testers.runNixOSTest (import ./nix/tests/sudo.nix { inherit self; });
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.workspace ];
          packages = [
            pkgs.clippy
            pkgs.rustfmt
            pkgs.rust-analyzer
            pkgs.swtpm
            pkgs.tpm2-tools
          ];
        };
      });
    };
}
