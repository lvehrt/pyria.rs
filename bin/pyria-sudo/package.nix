# `sudo` as a run0 front-end. Separate from the workspace package so that
# installing pyria-rs doesn't shadow a real sudo by accident.
{ runCommand, workspace }:
runCommand "pyria-sudo-${workspace.version}"
  {
    meta = workspace.meta // {
      description = "sudo front-end for systemd's run0 (no setuid binary)";
      mainProgram = "sudo";
    };
  }
  ''
    mkdir -p $out/bin
    ln -s ${workspace}/bin/pyria-sudo $out/bin/sudo
    ln -s ${workspace}/bin/pyria-sudo $out/bin/pyria-sudo
  ''
