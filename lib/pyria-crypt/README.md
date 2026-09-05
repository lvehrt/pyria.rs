# `pyria-crypt`

a simple library that assists `pyria` and related projects in deriving unique
and cryptographilcally secure keys. offers hardware-based extensibility via the
`HwHmac` and `HwSeal` traits, with implementations and specializations available
for `TPM2` and `FIDO2` devices.

## Note on TPM2 PCR binding support

this support is planned for pyria but largely assisted by claude at this point,
as i do not have the hardware necessary to properly test it at this time. usage
of pcr binding technology in pyria is experimental and bound to fail at any
point due to this. if you can make it properly, i beg you to. if you experience
issues, they are at your own risk.