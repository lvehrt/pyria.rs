# pyria hybrid keyslots

A pyria keyslot is an ordinary LUKS2 keyslot. What makes it pyria's is
how its key is made: it is derived from **a passphrase AND a hardware
factor** (a TPM2 or a FIDO2 security key). Neither one alone gets in.

`systemd-cryptenroll` can enroll a TPM2, a FIDO2 key and a passphrase on
the same volume, but its slots are OR-ed: any one of them opens the volume
by itself. The AND is the reason pyria-luks exists. (systemd's
`--tpm2-with-pin` is also an AND, for the TPM2 only. It's more widely
used, and it has TPM dictionary-attack lockout, which pyria doesn't have
yet.)

The code:
- the derivation: `lib/pyria-luks/src/recipe.rs`;
- the token format: `lib/pyria-luks/src/token.rs`;
- in-process unlock: `lib/pyria-luks/src/unlock.rs`;
- the CLI: `bin/pyria/src/main.rs`.

## The intended setup

On one volume:

| keyslot | opened by | used for |
|---|---|---|
| pyria TPM2 | pyria passphrase + TPM2 (PCRs 7 + 15, with 15 required to be zero) | every boot whose firmware and secure boot state match the enrolled ones |
| pyria FIDO2 | pyria passphrase + security key PIN + touch | when the TPM slot can't open: a different boot path, a firmware update, a cleared TPM |
| plain passphrase | a long recovery passphrase, written down | when both hardware factors are gone |

**Keep the plain recovery keyslot.** A firmware update, a secure boot key
change or a TPM clear will (correctly) stop the TPM slot from opening. A
lost or broken security key, or a blocked PIN, stops the FIDO2 slot. On AMD
firmware TPMs, some BIOS updates reset the TPM. `pyria luks list` warns
when no plain keyslot is left.

## Derivation

Every slot first stretches the passphrase:

```
k1 = Argon2id(passphrase, argon2-salt)   32 bytes; 256 MiB, t=3, p=4 by default
                                         (enrollment refuses less than 64 MiB / t=3)
```

**TPM2** (token v1, or v2 with a `tpm2` factor):

```
S   = HMAC_tpm("pyria:tpm2:salt:v1")             hardware-bound salt
k2  = HMAC_tpm(k1)
key = HKDF-SHA512(salt = S, ikm = k2)            64 bytes
```

**FIDO2** (token v2 with a `fido2` factor; one touch):

```
k2  = hmac-secret(SHA256("pyria:fido2:hmac-salt:v1\0" || k1))
key = HKDF-SHA512(salt = argon2-salt, ikm = k2)  64 bytes
```

**None** (`--no-tpm2`, testing only):

```
key = HKDF-SHA512(salt = argon2-salt, ikm = k1)
```

In both hardware schemes, what the hardware is asked about is `k1`. So
every passphrase guess needs the hardware again, and a hardware answer
someone captured is only good for that one passphrase.

The 64-byte key is the passphrase of the LUKS2 keyslot. That keyslot uses
PBKDF2 at 1,000 iterations, as `systemd-cryptenroll` does for its random
keys: a slow KDF on top of a uniformly random key adds nothing but boot
time.

Known-answer tests pin both derivations. The FIDO2 one was cross-checked
against an independent implementation of the formulas above. Changing
either derivation would make every enrolled slot unopenable, so it has to
come with a new token version.

### The TPM2 factor

- **Storage primary.** The TPM recreates the same ECC P-256 storage primary
  in the owner hierarchy on every use, from the template unique
  `pyria:tpm2:primary:v1`. Its TPM name is pinned in the token and checked
  on every use. A different TPM, a cleared owner hierarchy, or a bus
  interposer substituting its own primary is refused.
- **HMAC key.** It's a keyed-hash HMAC-SHA256 object whose only
  authorization is a `PolicyPCR` policy, with no password auth. It can't
  be duplicated. The key is generated in software at enrollment and
  imported over a salted session. That's what makes it possible to bind
  it to a *future* PCR value: PCR 15 is already non-zero while you enroll
  from a booted system. The software copy computes the key once and is
  then wiped. From then on only the TPM can compute the HMAC, and only
  while the policy holds.
- **Sessions.** Every session that carries a secret is salted with the
  storage primary, so a TPM bus sniffer sees only ciphertext.
- **PCR 15 = 0.** With `tpm2-measure-pcr=yes`, systemd-cryptsetup extends
  PCR 15 with every volume key it unlocks. A slot that requires PCR 15 to
  still be zero can therefore only be used *before* anything else was
  unlocked. That defeats the "filesystem confusion" attack, where an
  attacker's look-alike root volume gets unlocked and their init then asks
  the TPM for the key.
- **Pre-check.** Before asking for anything, `pyria luks key-file` checks
  whether the policy holds right now. The TPM computes `PolicyPCR` over its
  current PCRs in a throwaway session, and the result is compared with the
  slot's policy digest. Slots that can't open on this boot are skipped
  without wasting a passphrase entry. With several TPM2 slots (say, one per
  boot path), the one matching the current boot is picked.

### The FIDO2 factor

- **Credential.** A *non-resident* hmac-secret credential (ES256) under
  relying-party id `io.pyria.luks`. Nothing is stored on the key; the
  credential id lives in the token.
- **User verification.** As in `systemd-cryptenroll`, the PIN goes to
  libfido2, which sends it as a pinUvAuthParam. The `uv` option is sent
  only to keys with built-in UV (biometrics). The returned authenticator
  data must have UP set, and UV too when the slot needs the PIN; a key that
  skipped either is refused. This also matters for the key itself:
  hmac-secret uses different secrets with and without UV, so a slot
  enrolled with the PIN opens only with it.
- **Finding the right key.** At unlock, the plugged-in keys are asked
  silently (no touch, no PIN) whether they hold the credential, so with
  several keys or several FIDO2 slots the right pair is picked before
  anyone is asked for a PIN.
- **PIN lockout.** A FIDO2 key blocks its PIN after 8 wrong tries (and wants
  to be re-plugged after 3 in a row). That blocks every use of the key,
  including systemd-cryptenroll slots and homed. `key-file` stops after
  `--tries` wrong PINs.

## Token format

The LUKS2 token type is `pyria-hybrid`, and one token goes with each pyria
keyslot. Nothing in it is secret.

```json
{
  "type": "pyria-hybrid",
  "keyslots": ["1"],
  "pyria-version": 2,
  "argon2-salt": "<hex, 32 bytes>",
  "argon2": { "m_cost": 262144, "t_cost": 3, "p_cost": 4 },
  "tpm2": {
    "public": "<hex TPM2B_PUBLIC>",
    "private": "<hex TPM2B_PRIVATE, encrypted to the storage primary>",
    "policy-digest": "<hex>",
    "pcrs": [7, 15],
    "primary-name": "<hex>"
  }
}
```

or, for a FIDO2 slot, instead of `tpm2`:

```json
  "fido2": {
    "rp-id": "io.pyria.luks",
    "credential-id": "<hex>",
    "client-pin": true,
    "user-presence": true
  }
```

Versions:
- **1:** passphrase, plus optionally TPM2.
- **2:** passphrase, plus at most one of `tpm2` or `fido2`. New tokens are
  written as v2. A v2 TPM2 token derives exactly the same key as a v1
  token with the same fields, and v1 tokens are still read.

## Enrolling

All three commands need an existing passphrase (normally the recovery
one) to authorize adding a keyslot. It's checked before any hardware is
touched.

```sh
# TPM2 slot. Run it from the boot path the slot should open on, because
# PCR 7 is bound to its current value. PCR 15 is bound to zero.
pyria luks enroll /dev/disk/by-partlabel/<part>

# FIDO2 slot: asks for the key's PIN; touch the key twice
# (once to create the credential, once to compute the key)
pyria luks enroll /dev/disk/by-partlabel/<part> --fido2

# what's on the volume
pyria luks list /dev/disk/by-partlabel/<part>
```

Options:
- `--tpm2-pcrs`: which PCRs to bind (default `7,15`).
- `--no-pcr15-zero`: bind PCR 15 to its current value instead of zero.
- `--fido2-device /dev/hidrawN`: which key to use, when several are
  plugged in.
- `--fido2-no-pin`: enroll touch-only.
- `--argon2-memory`, `--argon2-time`, `--argon2-lanes`: Argon2id costs.
- `--header`: a detached header.

The FIDO2 key needs a PIN set beforehand, for example with
`fido2-token -S /dev/hidrawN`.

### Re-enrolling after a firmware or secure boot change

1. Boot.
2. Unlock with the FIDO2 slot (it's offered automatically) or the recovery
   passphrase.
3. Re-enroll and remove the stale slot:
   ```sh
   pyria luks list /dev/…                  # note the dead TPM2 slot's token id
   pyria luks enroll /dev/…                # new TPM2 slot, current PCR 7
   pyria luks remove /dev/… --token <old>
   ```

`remove` takes out both the token and its keyslot. It refuses to remove the
last active keyslot.

## Unlocking at boot

`systemd-cryptsetup` disables token plugins whenever `tpm2-measure-pcr=yes`
is set: it can't measure a volume key a plugin produced. The PCR 15
protection needs that measurement. So pyria hands systemd a **key file**
instead:

```
pyria-luks-<name>.service   (initrd, before systemd-cryptsetup@<name>.service)
  pyria luks key-file <device> --output /run/cryptsetup-keys.d/<name>.key
systemd-cryptsetup@<name>   finds the key file, unlocks, measures into PCR 15
pyria-luks-<name>-cleanup   deletes the key file (the initrd's /run survives into the real root)
```

### `pyria luks key-file`

```
pyria luks key-file <device> --output <path> [--header H] [--tries N]
                    [--fido2-timeout SECS] [--passphrase-file F] [--fido2-pin-file F]
```

The order it tries things in:

1. **TPM2 slots whose policy holds right now** (see "Pre-check" above). It
   asks for the pyria passphrase up to `--tries` times (default 3).
2. **FIDO2 slots.**
   - If no key is plugged in, it says so and waits up to `--fido2-timeout`
     seconds (default 30).
   - It picks the key that holds an enrolled credential.
   - It asks for the key's PIN, then the passphrase, then a touch. Wrong
     PINs and wrong passphrases each get `--tries` attempts.
3. Passphrase-only slots (testing).

Prompts go through `systemd-ask-password`, so the console and plymouth
agents answer them. Status lines ("touch your security key now", "plug in
your security key …") go to stderr, so the unit should have
`StandardError=journal+console`.

Exit codes:

| code | meaning | what systemd does next |
|---|---|---|
| 0 | the key was written (mode 0400) | unlocks with it |
| 1 | out of passphrase or PIN attempts, or a hard error | no key file: asks for a passphrase (recovery) |
| 2 | no hardware factor can open the volume on this boot | the same; the unit treats 2 as success (`SuccessExitStatus=2`) |

Wrong passphrases on a TPM2 slot do **not** fall through to FIDO2: that's a
user error, not a hardware refusal.

### Token plugin

`libcryptsetup-token-pyria-hybrid.so` handles TPM2 slots wherever token
plugins are used: `cryptsetup open --token-only`, and systemd-cryptsetup
*without* `tpm2-measure-pcr`. It declines FIDO2 tokens with `-EAGAIN`,
because the plugin interface carries only one PIN, the pyria passphrase. Use
`key-file` for those.

### Requirements in the initrd

- `boot.initrd.systemd.tpm2.enable`. This brings the TCTI device library,
  which tpm2-tss loads with dlopen, so it isn't a dependency of `bin/pyria`.
- The `systemd-pcrextend` socket enabled.
- A measured OS: lanzaboote sets `StubPcrKernelImage`. Plain systemd-boot
  needs `systemd.tpm2_measured_os=1`. Boots without systemd-stub (grub)
  need `SYSTEMD_FORCE_MEASURE=1` in pid 1's environment.
- For FIDO2: `/dev/hidraw*`, i.e. udev running, with `usbhid`, `hid-generic`
  and `hidraw` available. The unit runs as root, so no uaccess rules are
  needed.
- `tpm2-measure-pcr=yes` on **every** volume the initrd unlocks. A volume
  unlocked without it before the pyria one leaves PCR 15 at zero.

## Choosing PCRs

- **PCR 7** records the secure boot state and *which db certificate
  verified each boot stage*. It only means something with your own secure
  boot keys.
- **PCR 15 = 0** is the filesystem-confusion defence described above.
- **PCR 11** (the UKI) changes with every kernel, initrd and cmdline, so it
  is left out until signed PCR policies exist.

**Several boot paths have different PCR 7 values.** For example, lanzaboote
with your own keys, and a second path through Microsoft's UEFI CA → a
distro's shim/grub/kernel. A TPM2 slot opens only on the path it was
enrolled from.

On a path through a widely trusted chain whose initrd isn't signature
checked (grub doesn't check it), PCR 7 doesn't identify *your* system.
Anyone can boot the same signed shim, grub and kernel with their own
initrd, get the same PCR 7 with PCR 15 still zero, and use the TPM to
compute the HMAC for them. The passphrase is still needed, but on that
path the TPM factor only adds "on this machine".

So either:
- enroll the TPM2 slot from the path with your own keys only, and let the
  other path fall through to the FIDO2 slot; or
- add a second TPM2 slot for the other path, accepting that it's weaker.

`key-file` picks whichever TPM2 slot matches the current boot, so this is
an enrollment decision; nothing in the boot configuration changes.

## Not covered yet

- **No dictionary-attack lockout.** The TPM2 HMAC key has no authValue, so
  wrong passphrases don't count against the TPM's lockout; only Argon2
  slows guessing. systemd's `--tpm2-with-pin` has lockout.
- **Signed PCR 11 policies** (`PolicyAuthorize`), so kernel updates don't
  need re-enrollment.
- **The HKDF stages have no `info` label.** Adding one changes derived keys,
  so it would need a new token version.
