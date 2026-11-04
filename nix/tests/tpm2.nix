# Runs the #[ignore]d hardware tests against a throwaway swtpm inside the
# build sandbox. No real TPM is touched.
{ workspace, swtpm }:
workspace.overrideAttrs (old: {
  pname = "pyria-rs-tpm2-tests";
  nativeCheckInputs = (old.nativeCheckInputs or [ ]) ++ [ swtpm ];
  # swtpm needs a writable state dir and a free port; the sandbox has both
  preCheck = ''
    export TPM_STATE=$(mktemp -d)
    swtpm socket --tpm2 --tpmstate dir=$TPM_STATE \
      --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
      --flags not-need-init,startup-clear &
    SWTPM_PID=$!
    for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/2321) 2>/dev/null && break; sleep 0.1; done
    export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321
    export TCTI=$TPM2TOOLS_TCTI
  '';
  postCheck = "kill $SWTPM_PID";
  cargoTestFlags = [ "--workspace" ];
  checkFlags = [
    "--ignored"
    "--test-threads=1"
  ];
  installPhase = "touch $out";
  doInstallCheck = false;
})
