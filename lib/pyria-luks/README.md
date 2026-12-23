# `pyria-luks`

a small and simple wrapper over `libcryptsetup` that makes managing LUKS2
devices far simpler from rustspace.

currently requires `CAP_SYS_ADMIN` for opening/closing, as the kernel requires
it for `/dev/mapper/*` access and `dm-crypt` uses `/dev/mapper/` access to
mount encrypted devices. we're sketching a rootless alternative.
## multi-factor keyslots

pyria keyslots need a passphrase AND a hardware factor (a TPM2, or a FIDO2
security key with its PIN and a touch). see
[`docs/crypto/hybrid-enrollment.md`](../../docs/crypto/hybrid-enrollment.md)
for the design, the token format, and how they're unlocked at boot.
