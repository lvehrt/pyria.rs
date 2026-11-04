# Root on LUKS2, unlocked in the systemd initrd by *stock* systemd-cryptsetup
# through the pyria-hybrid token plugin: passphrase AND TPM2 (PCR 7 + PCR 15
# required to be zero). Modelled on nixpkgs' systemd-initrd-luks-tpm2 test.
{ self }:
{ lib, pkgs, ... }:
let
  pyria = self.packages.${pkgs.stdenv.hostPlatform.system}.workspace;
  # what the pyria.nix module would set up (see reports/review-and-plan.md)
  tokenPlugin = {
    boot.initrd.systemd.storePaths = [
      "${pyria}/lib/libcryptsetup-token-pyria-hybrid.so"
      "${pyria}/lib/libpyria_luks_token.so"
    ];
    # libcryptsetup finds token plugins on the library search path (nixpkgs
    # patch); systemd-cryptsetup's wrapper only prefixes its own dir
    boot.initrd.systemd.services."systemd-cryptsetup@" = {
      overrideStrategy = "asDropin";
      environment.LD_LIBRARY_PATH = "${pyria}/lib";
    };
  };
in
{
  name = "pyria-luks-initrd";

  nodes.machine =
    { pkgs, ... }:
    {
      virtualisation = {
        emptyDiskImages = [ 512 ];
        useBootLoader = true;
        mountHostNixStore = true;
        efi.OVMF = pkgs.OVMFFull; # only OVMFFull measures into the TPM
        useEFIBoot = true;
        tpm.enable = true;
        memorySize = 2048;
      };
      boot.loader.systemd-boot.enable = true;
      boot.initrd.availableKernelModules = [ "tpm_tis" ];
      environment.systemPackages = [
        pkgs.cryptsetup
        pkgs.tpm2-tools
        pyria
      ];

      specialisation.boot-luks.configuration = {
        imports = [ tokenPlugin ];
        boot.initrd.luks.devices = lib.mkVMOverride {
          cryptroot = {
            device = "/dev/vdb";
            # extend PCR 15 with the volume key once unlocked, so the pyria
            # key (bound to PCR 15 = 0) can't be released afterwards
            crypttabExtraOpts = [ "tpm2-measure-pcr=yes" ];
          };
        };
        virtualisation.rootDevice = "/dev/mapper/cryptroot";
      };
    };

  testScript =
    { nodes, ... }:
    let
      boot-luks = nodes.machine.specialisation.boot-luks.configuration.system.build.toplevel;
    in
    # python
    ''
      pyria_env = "LD_LIBRARY_PATH=${pyria}/lib"
      zero = "0x" + "0" * 64

      def pcr15():
          out = machine.succeed("tpm2_pcrread -Q -o /dev/stdout sha256:15 | od -An -tx1 | tr -d ' \\n'")
          return out.strip()

      machine.wait_for_unit("multi-user.target")

      with subtest("enroll a pyria keyslot next to a recovery passphrase"):
          machine.succeed("echo -n recovery > /run/rec && echo -n 'correct horse' > /run/pass")
          machine.succeed("cryptsetup luksFormat -q --iter-time=1 /dev/vdb /run/rec")
          machine.succeed("cryptsetup luksOpen -q --key-file /run/rec /dev/vdb cryptroot")
          machine.succeed("mkfs.ext4 -q /dev/mapper/cryptroot && cryptsetup close cryptroot")
          assert pcr15() == "0" * 64, "PCR 15 must be zero before any measured unlock"
          machine.succeed("pyria luks enroll /dev/vdb --existing-key-file /run/rec --passphrase-file /run/pass |& systemd-cat -t pyria")
          dump = machine.succeed("cryptsetup luksDump /dev/vdb")
          assert "pyria-hybrid" in dump, dump
          machine.succeed(f"{pyria_env} pyria luks open /dev/vdb --passphrase-file /run/pass")
          machine.fail(f"echo -n nope > /run/bad && {pyria_env} pyria luks open /dev/vdb --passphrase-file /run/bad")

      with subtest("stock systemd-cryptsetup unlocks root through the token"):
          machine.succeed("${boot-luks}/bin/switch-to-configuration boot")
          machine.succeed("sync")
          machine.crash()
          machine.start()
          machine.wait_for_console_text("PIN")
          machine.send_console("correct horse\n")
          machine.wait_for_unit("multi-user.target")
          assert "/dev/mapper/cryptroot on / type ext4" in machine.succeed("mount")
          log = machine.succeed("journalctl -b -o cat --no-pager | grep -iE 'pyria|token' || true")
          print(log)

      with subtest("PCR 15 was extended, so the token now refuses (filesystem-confusion defence)"):
          assert pcr15() != "0" * 64, "tpm2-measure-pcr=yes must have extended PCR 15"
          machine.succeed("echo -n 'correct horse' > /run/pass")
          out = machine.fail(f"{pyria_env} pyria luks open /dev/vdb --passphrase-file /run/pass 2>&1")
          assert "temporarily unavailable" in out, out
          # the recovery passphrase is unaffected
          machine.succeed("cryptsetup open --test-passphrase --key-file /run/rec /dev/vdb")
    '';
}
