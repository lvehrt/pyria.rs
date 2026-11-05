# Root on LUKS2 in the systemd initrd, opened by stock systemd-cryptsetup with
# a pyria keyslot (passphrase AND TPM2: PCR 7, plus PCR 15 required to be
# zero). Two ways in, one boot each:
#
#   boot-plugin   libcryptsetup token plugin; systemd asks for the "LUKS2
#                 token PIN". No volume-key measurement: systemd disables
#                 token plugins whenever tpm2-measure-pcr is set.
#   boot-keyfile  an initrd unit runs `pyria luks key-file` before
#                 systemd-cryptsetup, which picks the key up from
#                 /run/cryptsetup-keys.d and measures the volume key into
#                 PCR 15 (tpm2-measure-pcr=yes). Afterwards the pyria key
#                 can't be released again until reboot.
#
# Modelled on nixpkgs' systemd-initrd-luks-tpm2 test.
{ self }:
{ lib, pkgs, ... }:
let
  pyria = self.packages.${pkgs.stdenv.hostPlatform.system}.workspace;
  keyFile = "/run/cryptsetup-keys.d/cryptroot.key";

  plugin = {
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

  pcrExtend = {
    # systemd >= 257 extends PCRs through the io.systemd.PCRExtend varlink
    # socket. NixOS ships the unit in the initrd (tpm2.enable) but never
    # enables it (upstream [Install] sections aren't applied), so
    # tpm2-measure-pcr=yes silently does nothing. ConditionSecurity=measured-os
    # on the socket still applies.
    boot.initrd.systemd.sockets.systemd-pcrextend = {
      overrideStrategy = "asDropin";
      wantedBy = [ "sockets.target" ];
    };
  };

  keyfileUnlock = {
    boot.initrd.systemd.storePaths = [
      "${pyria}/bin/pyria"
      "${pkgs.coreutils}/bin/rm"
    ];
    boot.initrd.systemd.services.pyria-luks-cryptroot = {
      description = "pyria key for cryptroot";
      wantedBy = [ "systemd-cryptsetup@cryptroot.service" ];
      before = [ "systemd-cryptsetup@cryptroot.service" ];
      after = [
        "dev-vdb.device"
        "tpm2.target"
      ];
      requires = [ "dev-vdb.device" ];
      unitConfig.DefaultDependencies = false;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${pyria}/bin/pyria luks key-file /dev/vdb --output ${keyFile}";
        # 2: TPM refused; systemd-cryptsetup then asks for the recovery passphrase
        SuccessExitStatus = [ 2 ];
      };
    };
    # systemd never erases auto-discovered key files, and the initrd's /run
    # survives into the real root
    boot.initrd.systemd.services.pyria-luks-cryptroot-cleanup = {
      wantedBy = [ "cryptsetup.target" ];
      after = [ "systemd-cryptsetup@cryptroot.service" ];
      before = [ "cryptsetup.target" ];
      unitConfig.DefaultDependencies = false;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.coreutils}/bin/rm -f ${keyFile}";
      };
    };
  };

  luksRoot = measure: {
    boot.initrd.luks.devices = lib.mkVMOverride {
      cryptroot = {
        device = "/dev/vdb";
        crypttabExtraOpts = lib.optional measure "tpm2-measure-pcr=yes";
      };
    };
    virtualisation.rootDevice = "/dev/mapper/cryptroot";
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

      specialisation.boot-plugin.configuration = {
        imports = [
          plugin
          (luksRoot false)
        ];
      };
      specialisation.boot-keyfile.configuration = {
        imports = [
          keyfileUnlock
          pcrExtend
          (luksRoot true)
        ];
        # systemd-cryptsetup only measures the volume key on a "measured OS":
        # a stub that set StubPcrKernelImage (lanzaboote ≥ 1.2 does), or this.
        # Plain systemd-boot here doesn't, so without it PCR 15 is silently
        # left alone.
        boot.kernelParams = [ "systemd.tpm2_measured_os=1" ];
      };
    };

  testScript =
    { nodes, ... }:
    let
      spec = nodes.machine.specialisation;
      boot-plugin = spec.boot-plugin.configuration.system.build.toplevel;
      boot-keyfile = spec.boot-keyfile.configuration.system.build.toplevel;
    in
    # python
    ''
      pyria_env = "LD_LIBRARY_PATH=${pyria}/lib"

      def pcr15():
          out = machine.succeed("TPM2TOOLS_TCTI=device:/dev/tpmrm0 tpm2_pcrread sha256:15")
          # "  sha256:\n    15: 0x00…00"
          return out.split("15:")[1].split()[0].lower().removeprefix("0x")

      def reboot_into(toplevel):
          # the ESP already has an entry per specialisation (named by hash);
          # switching through bootctl also works from the profile-less
          # encrypted root, where switch-to-configuration can't
          entry = machine.succeed(f"grep -l '{toplevel}' /boot/loader/entries/*.conf | head -n1").strip()
          machine.succeed(f"bootctl set-default $(basename {entry})")
          machine.succeed("sync")
          machine.crash()
          machine.start()

      def write_secrets():
          machine.succeed("echo -n recovery > /run/rec && echo -n 'correct horse' > /run/pass && echo -n nope > /run/bad")

      machine.wait_for_unit("multi-user.target")

      with subtest("enroll a pyria keyslot next to a recovery passphrase"):
          write_secrets()
          machine.succeed("cryptsetup luksFormat -q --iter-time=1 /dev/vdb /run/rec")
          machine.succeed("cryptsetup luksOpen -q --key-file /run/rec /dev/vdb cryptroot")
          machine.succeed("mkfs.ext4 -q /dev/mapper/cryptroot && cryptsetup close cryptroot")
          assert pcr15() == "0" * 64, "PCR 15 must be zero before any measured unlock"
          machine.succeed("pyria luks enroll /dev/vdb --existing-key-file /run/rec --passphrase-file /run/pass |& systemd-cat -t pyria")
          assert "pyria-hybrid" in machine.succeed("cryptsetup luksDump /dev/vdb")
          machine.succeed(f"{pyria_env} pyria luks open /dev/vdb --passphrase-file /run/pass")
          machine.fail(f"{pyria_env} pyria luks open /dev/vdb --passphrase-file /run/bad")
          machine.succeed("pyria luks key-file /dev/vdb --passphrase-file /run/pass --output /run/k && test $(stat -c %a /run/k) = 400")
          machine.fail("pyria luks key-file /dev/vdb --passphrase-file /run/bad --output /run/k2")

      with subtest("boot 1: stock systemd-cryptsetup unlocks root through the token plugin"):
          machine.succeed("${boot-plugin}/bin/switch-to-configuration boot")
          reboot_into("${boot-plugin}")
          machine.wait_for_console_text("LUKS2 token PIN")
          machine.send_console("correct horse\n")
          machine.wait_for_unit("multi-user.target")
          assert "/dev/mapper/cryptroot on / type ext4" in machine.succeed("mount")
          assert pcr15() == "0" * 64, "no measurement on the plugin path"

      with subtest("boot 2: key file from the pyria initrd unit, measured into PCR 15"):
          reboot_into("${boot-keyfile}")
          machine.wait_for_console_text("pyria passphrase")
          machine.send_console("correct horse\n")
          machine.wait_for_unit("multi-user.target")
          assert "/dev/mapper/cryptroot on / type ext4" in machine.succeed("mount")
          machine.succeed("journalctl -b -u pyria-luks-cryptroot.service --no-pager | grep -q 'written to'")
          machine.fail("test -e ${keyFile}")

      with subtest("PCR 15 was extended, so the pyria key is now refused (filesystem-confusion defence)"):
          assert pcr15() != "0" * 64, "tpm2-measure-pcr=yes must have extended PCR 15"
          write_secrets()
          out = machine.fail(f"{pyria_env} pyria luks open /dev/vdb --passphrase-file /run/pass 2>&1")
          assert "temporarily unavailable" in out, out
          status = machine.execute("pyria luks key-file /dev/vdb --passphrase-file /run/pass --output /run/k3")[0]
          assert status == 2, f"key-file must exit 2 when the TPM refuses, got {status}"
          # the recovery passphrase is unaffected
          machine.succeed("cryptsetup open --test-passphrase --key-file /run/rec /dev/vdb")
    '';
}
