# pyria.rs

*in memory of envoidia*

> never *ever* roll your own \[encryption]
\- lexi "kwzuu" lovehart

pyria's custom-built libraries and binaries for reproducible secure environments.

## featuring the following

### binaries

#### `pyria-sudo`

a WIP drop-in `sudo` replacement that reroutes to systemd's `run0`. remove a
setuid binary from your system today! deployed currently on cachyos.

#### `pyria` \[WIP]

a WIP installation assistant and system manager for the `pyria.nix` project and
related endeavours.

### libraries

#### `pyria-core` \[WIP]

fundamental reusables across all pyria utilities.

#### `pyria-crypt`

cryptography utilities a simple step or two above primitives, to ensure proper
compatability and standardized key derivation across pyria projects.

currently actively supports FIDO2 devices, with experimental TPM2 seal/unseal
and PCR binding available (do note i do not have the hardware necessary to test
this, use TPM2 at your own risk until i can get a test bench)

#### `pyria-disk` \[WIP]

experimental all-in-one for linux-specific disk partitioning and management from
rustspace, used in the pyria install process. 

#### `pyria-luks` \[WIP]

rust-based utility which allows various interactions with LUKS2 devices. depends
on libcryptsetup, but allows some actions without root. 

#### `pyria-ui` \[WIP]

generic ui functions used within pyria binaries, especially during the active
installation progress.

