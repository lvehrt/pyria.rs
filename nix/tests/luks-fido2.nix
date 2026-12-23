# FIDO2 slots against a real CTAP2 authenticator: QEMU's emulated CanoKey
# (canokey-core, which implements hmac-secret and client PINs, and
# approves user presence by itself). Userspace only; the initrd wiring is
# pyria.nix's job and is tested by luks-initrd.nix for the TPM2 path.
#
# Covers: enrollment with PIN + touch, key-file with the right and wrong
# passphrase and PIN, the TPM2 -> FIDO2 fallback once a TPM slot's policy
# fails, the token plugin declining FIDO2 tokens, and the key being
# unplugged.
{ self }:
{ lib, hostPkgs, ... }:
let
  pin = "246810";
  pyria = self.packages.${hostPkgs.stdenv.hostPlatform.system}.workspace;
in
{
  name = "pyria-luks-fido2";

  qemu.package = hostPkgs.qemu_test.override { canokeySupport = true; };

  nodes.machine =
    { pkgs, ... }:
    let
      setPin = pkgs.writers.writePython3Bin "set-fido2-pin" {
        libraries = [ pkgs.python3Packages.fido2 ];
      } ''
        import sys
        from fido2.hid import CtapHidDevice
        from fido2.ctap2 import Ctap2, ClientPin

        dev = next(CtapHidDevice.list_devices())
        ClientPin(Ctap2(dev)).set_pin(sys.argv[1])
      '';
    in
    {
      virtualisation = {
        emptyDiskImages = [ 64 ];
        tpm.enable = true;
        memorySize = 1024;
        qemu.options = [
          "-device pci-ohci,id=usb-bus"
          "-device canokey,id=canokey0,bus=usb-bus.0,file=/tmp/canokey-file"
        ];
      };
      boot.initrd.availableKernelModules = [ "tpm_tis" ];
      environment.systemPackages = [
        pkgs.cryptsetup
        pkgs.tpm2-tools
        pkgs.libfido2
        pyria
        setPin
      ];
      environment.variables.TPM2TOOLS_TCTI = "device:/dev/tpmrm0";
    };

  testScript =
    # python
    ''
      weak = "--allow-weak-argon2 --argon2-memory 8192 --argon2-time 1 --argon2-lanes 1"
      kf = "pyria luks key-file /dev/vdb --tries 1"

      def status(cmd):
          code, out = machine.execute(f"{cmd} 2>&1")
          machine.log(out)
          return code, out

      machine.wait_for_unit("multi-user.target")
      machine.wait_until_succeeds("fido2-token -L | grep -q .")

      with subtest("set up a volume, a PIN on the key, and the secrets"):
          machine.succeed("set-fido2-pin ${pin}")
          machine.succeed(
              "echo -n recovery > /run/rec; echo -n 'fido pass' > /run/pass;"
              " echo -n nope > /run/bad; echo -n ${pin} > /run/pin; echo -n 000000 > /run/badpin"
          )
          machine.succeed("cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 /dev/vdb /run/rec")

      with subtest("enroll a passphrase + FIDO2 slot (PIN + touch)"):
          machine.succeed(
              f"pyria luks enroll /dev/vdb --fido2 --fido2-pin-file /run/pin"
              f" --existing-key-file /run/rec --passphrase-file /run/pass {weak}"
          )
          out = machine.succeed("pyria luks list /dev/vdb")
          assert "passphrase + FIDO2" in out and "PIN + touch" in out, out
          token = machine.succeed("cryptsetup token export --token-id 0 /dev/vdb")
          assert '"client-pin":true' in token.replace(" ", ""), token

      with subtest("key-file opens it with the right PIN and passphrase"):
          code, out = status(f"{kf} --fido2-pin-file /run/pin --passphrase-file /run/pass --output /run/k1")
          assert code == 0, out
          machine.succeed("cryptsetup open --test-passphrase --key-file /run/k1 /dev/vdb")
          machine.succeed("test $(stat -c %a /run/k1) = 400")

      with subtest("wrong passphrase: exit 1, no key"):
          code, out = status(f"{kf} --fido2-pin-file /run/pin --passphrase-file /run/bad --output /run/k2")
          assert code == 1, out
          assert "wrong passphrase" in out, out
          machine.fail("test -e /run/k2")

      with subtest("wrong PIN: exit 1, the key reports it, the PIN counter moves"):
          code, out = status(f"{kf} --fido2-pin-file /run/badpin --passphrase-file /run/pass --output /run/k3")
          assert code == 1, out
          assert "wrong security key PIN" in out, out
          machine.fail("test -e /run/k3")
          # a correct PIN resets the counter again
          code, out = status(f"{kf} --fido2-pin-file /run/pin --passphrase-file /run/pass --output /run/k3")
          assert code == 0, out

      with subtest("a TPM2 slot whose policy fails is skipped for the FIDO2 slot"):
          machine.succeed(
              "echo -n 'tpm pass' > /run/tpmpass;"
              f" pyria luks enroll /dev/vdb --tpm2-pcrs 16 --existing-key-file /run/rec --passphrase-file /run/tpmpass {weak}"
          )
          code, out = status(f"{kf} --passphrase-file /run/tpmpass --output /run/k4")
          assert code == 0 and "passphrase + TPM2" in out, out
          machine.succeed("tpm2_pcrextend 16:sha256=" + "ab" * 32)
          code, out = status(f"{kf} --fido2-pin-file /run/pin --passphrase-file /run/pass --output /run/k5")
          assert code == 0, out
          assert "can't open on this boot" in out and "passphrase + FIDO2" in out, out
          machine.succeed("cryptsetup open --test-passphrase --key-file /run/k5 /dev/vdb")

      with subtest("the token plugin declines FIDO2 tokens (and the dead TPM one)"):
          out = machine.fail("LD_LIBRARY_PATH=${pyria}/lib pyria luks open /dev/vdb --passphrase-file /run/pass 2>&1")
          assert "temporarily unavailable" in out, out

      with subtest("remove the dead TPM2 slot"):
          machine.succeed("pyria luks remove /dev/vdb --token 1 --yes")
          out = machine.succeed("pyria luks list /dev/vdb")
          assert "TPM2" not in out, out

      with subtest("key unplugged: exit 2 after the timeout, so systemd asks for recovery"):
          machine.send_monitor_command("device_del canokey0")
          machine.wait_until_fails("fido2-token -L | grep -q .")
          code, out = status(f"{kf} --fido2-timeout 3 --fido2-pin-file /run/pin --passphrase-file /run/pass --output /run/k6")
          assert code == 2, out
          assert "plug in your security key" in out, out
          machine.fail("test -e /run/k6")
          machine.succeed("cryptsetup open --test-passphrase --key-file /run/rec /dev/vdb")
    '';
}
