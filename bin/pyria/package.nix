# the pyria CLI plus the libcryptsetup token plugin it enrolls for
{ runCommand, workspace }:
runCommand "pyria-${workspace.version}"
  {
    meta = workspace.meta // {
      mainProgram = "pyria";
    };
    passthru.tokenPlugin = "${workspace}/lib/libcryptsetup-token-pyria-hybrid.so";
  }
  ''
    mkdir -p $out/bin $out/lib
    ln -s ${workspace}/bin/pyria $out/bin/pyria
    ln -s ${workspace}/lib/libcryptsetup-token-pyria-hybrid.so $out/lib/
    ln -s ${workspace}/lib/libpyria_luks_token.so $out/lib/
  ''
