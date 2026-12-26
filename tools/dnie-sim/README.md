# `dnie-sim` — Standalone Multi-Interface Spanish DNIe 3.0 / 4.0 Simulator

`dnie-sim` is a completely self-contained, project-agnostic pure-Rust smart-card simulator (its own independent Cargo workspace under `tools/dnie-sim/`, `EUPL-1.2`, **zero Firmica dependencies**) for testing Spanish **DNIe 3.0 / 4.0**, **FNMT CERES**, **ICAO Doc 9303 eMRTD**, and **PKI revocation (CRL/OCSP)** integrations without physical hardware.

> All generated keys and certificates are strictly synthetic test material (`AC RAIZ DNIE TEST` → `AC DNIE 001 TEST`, `AC RAIZ FNMT-RCM TEST`, and `CSCA ESPANA TEST` → `DS DNIE TEST`).

## Simulated Capabilities

- **Dual citizen certificates** matching the official Spanish DGP-FNMT DPC:
  - `CertAutenticacion` (`ID=01`): policy OID `2.16.724.1.2.2.2.4`, `KeyUsage=digitalSignature`, `QCCompliance`
  - `CertFirma` (`ID=02`): policy OID `2.16.724.1.2.2.2.3`, `KeyUsage=nonRepudiation`, `QCCompliance`, `QCQSCD`, `QcType(id-etsi-qct-esign)`, `CKA_ALWAYS_AUTHENTICATE=TRUE` / PKCS#15 `userConsent=1`
  - `AC DNIE 001 TEST` (`ID=03`): intermediate CA certificate stored on-card
- **PIN / PUK & Reader behaviors**: 3-strike PIN retry counter → `CKR_PIN_LOCKED` / `69 83`, PIN change (`C_SetPIN` / `00 24`), PUK unblock (`CKU_SO` + `C_InitPIN` / `00 2C`), `CKU_CONTEXT_SPECIFIC` per-signature re-authentication, PIN-pad protected authentication path (`CKF_PROTECTED_AUTHENTICATION_PATH`), multi-slot topologies, real `C_WaitForSlotEvent`, hot-unplug (`CKR_DEVICE_REMOVED`), and live fault injection.
- **Contact Spanish DNIe CEN CWA-14890 (`--apdu-profile dnie-cwa14890`)**: Synthetic test-CVCA ISO/IEC 9796-2 CVC hierarchy (`3F00/601F`, `3F00/6020`), `90 B8` chip serial, `PSO:VERIFY CERTIFICATE`, `EXTERNAL`/`INTERNAL AUTHENTICATE`, 2-key 3DES-CBC + ISO 9797-1 Alg 3 Retail MAC Secure Messaging (`CLA=0x0C`), and authentic Spanish DNIe 8-byte-header zlib-compressed certificates.
- **Contactless NFC & Full ICAO Doc 9303 eMRTD (`--apdu-profile dnie-nfc-pace` & `nfc-bridge`)**:
  - **BSI TR-03110 PACE-ECDH-GM-AES-CBC-CMAC-128** (`brainpoolP256r1` & `secp256r1`) with **both 6-digit CAN (`pwd_ref=0x02`) and TD1 MRZ (`pwd_ref=0x01`)**, plus ISO 7816-4 AES-128-CBC/CMAC Secure Messaging (`CLA=0x0C`).
  - **Passive Authentication**: Real RFC 5652 CMS `SignedData` `EF.SOD` (`2.23.136.1.1.1`) signed by synthetic `DS DNIE TEST` ← `CSCA ESPANA TEST` (verifiable via `openssl cms -verify`), covering check-digit-valid `EF.DG1` (TD1 MRZ), `EF.DG2` (ISO 19794-5 facial header + synthetic JPEG), `EF.DG7` (signature image JPEG), `EF.DG11`, `EF.DG13`, and `EF.DG15`.
  - **Active Authentication**: `EF.DG15` RSA-2048 SPKI + `INTERNAL AUTHENTICATE` (`00 88 00 00 08 <challenge> 00`) using ISO/IEC 9796-2 Scheme 1 (SHA-256 trailer `0x34 0xCC`).
- **Live Loopback Revocation Server (`dnie-sim ca-server` & `--ca-server-port`)**: RFC 5280 X.509 v2 CRL (`GET /crls/dnie-test.crl`) and RFC 6960 OCSP (`POST /ocsp`, `GET /ocsp/<base64>`) with real-time `dnie-sim ctl revoke` / `unrevoke` and `id-pkix-ocsp-nonce` echoing.
- **Built-in presets**: `dnie30-rsa2048` (default), `dnie40-rsa3072`, `dnie40-ecdsa-p256`, `dnie40-ecdsa-p384`, `dnie40-pace-nfc`, `expired-sign-cert`, `pin-pad-reader`, `fnmt-ceres`, `dnie30-revoked`, plus persistent TOML/JSON single- or multi-slot configs (`dnie-sim init --seed ...`).
- **Safe protocol tracing**: `--trace`, `--trace-json <path>`, or `DNIE_SIM_TRACE=stderr|json:/path/to/trace.jsonl` (redacts PIN/PUK/SM payloads by default).

## Building Standalone

`tools/dnie-sim/` is an independent Cargo workspace — you can copy the directory anywhere and build with zero Firmica crates:

```bash
cd tools/dnie-sim
cargo build --release --workspace
cargo test --workspace
```

## Quickstart & Ecosystem Recipes

### 1. Direct PKCS#11 (`libdnie_sim_pkcs11.{so,dylib,dll}`)

Works on Linux, macOS, and Windows with OpenSC `pkcs11-tool`, OpenSSL 3, Mozilla NSS (`modutil`), Java `SunPKCS11`, Python `PyKCS11`, and `.NET Pkcs11Interop`:

```bash
cd tools/dnie-sim
cargo build -p dnie-sim-pkcs11
pkcs11-tool --module target/debug/libdnie_sim_pkcs11.so -L -O --login --pin 12345678
```

Environment variables (all optional):
- `DNIE_SIM_CONFIG=/path/to/card.toml` — load a single- or multi-slot (`slots = [...]`) card config
- `DNIE_SIM_SLOTS=dnie30-rsa2048,empty,dnie40-ecdsa-p256` — spin up multiple virtual slots at once
- `DNIE_SIM_PROFILE=dnie40-rsa3072` — select a built-in preset
- `DNIE_SIM_PIN=12345678` — override PIN
- `DNIE_SIM_PIN_PAD=1` — enable `CKF_PROTECTED_AUTHENTICATION_PATH`
- `DNIE_SIM_ALWAYS_AUTH=0` — disable `CKA_ALWAYS_AUTHENTICATE` on `CertFirma`
- `DNIE_SIM_ALLOW_SHA1=1` — opt into legacy `CKM_SHA1_RSA_PKCS`
- `DNIE_SIM_AUTH_DECRYPT=1` — opt into RSA PKCS#1 decryption on `CertAutenticacion`
- `DNIE_SIM_CONTROL_PORT=35999` — expose loopback TCP live control & fault injection
- `DNIE_SIM_TRACE=stderr` or `json:/tmp/dnie-trace.jsonl` — enable redacted PKCS#11 call tracing

**Mozilla NSS / Firefox:**
```bash
modutil -dbdir sql:/tmp/nssdb -add "DNIe Sim" -libfile "$PWD/target/debug/libdnie_sim_pkcs11.so" -force
certutil -L -d sql:/tmp/nssdb -h all
```

**Java `SunPKCS11`:**
```properties
# sunpkcs11.cfg
name = DnieSim
library = /path/to/libdnie_sim_pkcs11.so
slotListIndex = 0
```

**Python (`PyKCS11`):**
```python
import PyKCS11
lib = PyKCS11.PyKCS11Lib()
lib.load("target/debug/libdnie_sim_pkcs11.so")
slot = lib.getSlotList(tokenPresent=True)[0]
session = lib.openSession(slot)
session.login("12345678")
```

### 2. Virtual PC/SC (`vsmartcard` `vpcd` + OpenSC or Direct PC/SC)

```bash
cd tools/dnie-sim
cargo run -p dnie-sim -- init --dir /tmp/test-dnie --profile dnie30-rsa2048 --seed 42
cargo run -p dnie-sim -- vpcd --config /tmp/test-dnie/card.toml --control-port 35999 --ca-server-port 18080 --trace
```

Available `--apdu-profile` modes:
- `isoapplet-pkcs15` *(default)*: Works out of the box with stock unpatched `pcscd` + `vsmartcard-vpcd` + `opensc-pkcs11.so` (`F276A288BCFBA69D34F31001`) with zero `opensc.conf` edits.
- `dnie-cwa14890`: Full contact Spanish DNIe CEN CWA-14890 Secure Messaging responder (synthetic test-CVCA ISO 9796-2 CVCs, 3DES-CBC + Retail MAC, DNIe 8-byte-header zlib-compressed certificates, contact PIN ref `0x00`).
- `dnie-nfc-pace`: Contactless Spanish DNIe 3.0 / 4.0 NFC mode enforcing CAN (`0x02`) or MRZ (`0x01`) BSI TR-03110 PACE before reading eMRTD data groups or signing.
- `dnie-raw`: DNIe 3.0 ATR (`3B:7F:96:...6A:44:4E:49:65...`) with plaintext PKCS#15 + test CVCs for raw APDU inspection.

> **Platform notes**: Linux uses `pcscd` + `vsmartcard-vpcd`. On macOS, `vsmartcard` builds against `PCSC.framework` (`ifd-vpcd`). On Windows, `libdnie_sim_pkcs11.dll` works natively without `vpcd`; virtual PC/SC requires `vsmartcard`'s `BixVReader` UMDF driver.

### 3. Contactless NFC / Virtual `IsoDep` Bridge (PACE + ICAO 9303 Passive & Active Auth)

```bash
cd tools/dnie-sim
cargo run -p dnie-sim -- nfc-bridge --listen 127.0.0.1:35965 --profile dnie40-pace-nfc --framing json --trace
python3 examples/nfc_client.py 127.0.0.1 35965
```

- `--framing length-prefixed` (2-byte BE length + raw APDU, mirroring Android `IsoDep.transceive()` / iOS `NFCISO7816Tag.sendCommand()`) or `--framing json` (`{"apdu":"00A4..."}` ↔ `{"rapdu":"...9000","sw":"9000"}`).
- Export the synthetic CSCA (`CSCA ESPANA TEST`) to verify `EF.SOD` with `openssl cms -verify -inform DER -CAfile csca.pem -purpose any`:
  ```bash
  cargo run -p dnie-sim -- export-ca --csca --out /tmp/csca.pem
  ```

### 4. Live Loopback CRL & OCSP Revocation Server (`dnie-sim ca-server`)

```bash
cd tools/dnie-sim
cargo run -p dnie-sim -- init --dir /tmp/rev-card --profile dnie30-revoked
cargo run -p dnie-sim -- ca-server --config /tmp/rev-card/card.toml --port 18080 --control-port 35999
```

Verify live revocation transitions with standard OpenSSL:
```bash
# Initially revoked under dnie30-revoked:
openssl ocsp -issuer /tmp/rev-card/sub-ca.pem -cert /tmp/rev-card/sign-cert.pem \
  -url http://127.0.0.1:18080/ocsp -CAfile <(curl -s http://127.0.0.1:18080/ca-chain.pem)

# Unrevoke and re-check live:
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 unrevoke sign
curl -s http://127.0.0.1:18080/crls/dnie-test.crl | openssl crl -inform DER -text -noout
```

### 5. Live Fault Injection & Control (`dnie-sim ctl`)

```bash
dnie-sim ctl --addr 127.0.0.1:35999 status
dnie-sim ctl --addr 127.0.0.1:35999 remove
dnie-sim ctl --addr 127.0.0.1:35999 insert
dnie-sim ctl --addr 127.0.0.1:35999 fault corrupt-sig
dnie-sim ctl --addr 127.0.0.1:35999 fault delay:2000
dnie-sim ctl --addr 127.0.0.1:35999 fault none
dnie-sim ctl --addr 127.0.0.1:35999 lock-pin
dnie-sim ctl --addr 127.0.0.1:35999 reset-pin
dnie-sim ctl --addr 127.0.0.1:35999 revoke sign --reason key-compromise
dnie-sim ctl --addr 127.0.0.1:35999 unrevoke sign
dnie-sim ctl --addr 127.0.0.1:35999 switch-profile fnmt-ceres
```

### 6. Turnkey Docker Environment (`pcscd` + `vsmartcard-vpcd` + `opensc` + `ca-server`)

```bash
docker build -f tools/dnie-sim/Dockerfile -t dnie-sim tools/dnie-sim
docker run --rm -p 127.0.0.1:35999:35999 -p 127.0.0.1:18080:18080 dnie-sim
```
