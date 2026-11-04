# pyria-sudo against real run0 + polkit: no setuid sudo installed at all.
{ self }:
{ pkgs, ... }:
let
  pyria-sudo = self.packages.${pkgs.stdenv.hostPlatform.system}.pyria-sudo;
in
{
  name = "pyria-sudo";

  nodes.machine = {
    security.sudo.enable = false;
    security.polkit.enable = true;
    # the test can't type a password into polkit; let wheel through
    security.polkit.extraConfig = ''
      polkit.addRule(function(action, subject) {
        if (action.id == "org.freedesktop.systemd1.manage-units" && subject.isInGroup("wheel"))
          return polkit.Result.YES;
      });
    '';
    users.users.bob = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };
    users.users.alice.isNormalUser = true;
    users.users.eve.isNormalUser = true;
    environment.systemPackages = [ pyria-sudo ];
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")

    def as_user(user, cmd):
        return machine.succeed(f"su - {user} -c {cmd!r}").strip()

    with subtest("no setuid sudo on the system"):
        machine.fail("find /run/wrappers/bin -name sudo | grep -q .")
        assert as_user("bob", "readlink -f $(command -v sudo)").endswith("/bin/pyria-sudo")

    with subtest("plain command runs as root"):
        assert as_user("bob", "sudo id -u") == "0"

    with subtest("-u runs as another user"):
        assert as_user("bob", "sudo -u alice id -un") == "alice"
        assert as_user("bob", "sudo --user=alice id -un") == "alice"

    with subtest("-i is a login shell in the target's home"):
        assert as_user("bob", "sudo -i pwd") == "/root"
        assert as_user("bob", "sudo -iu alice pwd") == "/home/alice"

    with subtest("-s runs the command through a shell"):
        assert as_user("bob", "sudo -s echo '$((6*7))'") == "42"

    with subtest("environment: dropped by default, -E keeps safe vars only"):
        assert as_user("bob", "FOO=bar sudo printenv FOO || echo unset") == "unset"
        assert as_user("bob", "FOO=bar sudo -E printenv FOO") == "bar"
        assert as_user("bob", "LD_PRELOAD=/nonexistent sudo -E printenv LD_PRELOAD || echo unset") == "unset"
        assert as_user("bob", "sudo FOO=baz printenv FOO") == "baz"

    with subtest("-- and -k"):
        assert as_user("bob", "sudo -- id -u") == "0"
        as_user("bob", "sudo -k")

    with subtest("polkit still decides: a non-wheel user is refused"):
        machine.fail("su - eve -c 'sudo -n id -u'")
  '';
}
