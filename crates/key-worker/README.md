# firmica-key-worker

Resource-controlled companion process isolating private key material behind anonymous stdio
pipes on Linux, macOS, and Windows.

## Backend Features

All four backends are enabled by default and can be toggled independently:

- `keystore`: PKCS#12/PFX, JKS/JCEKS Java keystores, and encrypted PKCS#8.
- `pkcs11`: Native PKCS#11 hardware token / smart card modules.
- `nss`: Mozilla Firefox / NSS SQL software certificate databases.
- `dnie`: Direct PC/SC Spanish DNIe 2.0/3.0/4.0 and ISO 7816-4 / PKCS#15 (zero OpenSSL when built alone).

## License

EUPL-1.2
