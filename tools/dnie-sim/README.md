# `dnie-sim` — Reusable Multi-Interface Spanish DNIe 3.0 / 4.0 Simulator

`dnie-sim` is a standalone, project-agnostic pure-Rust smart-card simulator for testing Spanish **DNIe 3.0 / 4.0** and **FNMT CERES** integrations without physical hardware. It has **zero dependencies on Firmica** and works with any PKCS#11, PC/SC, NSS, Java `SunPKCS11`, or contactless NFC/PACE client.

> All generated keys and certificates are strictly synthetic test material (`AC RAIZ DNIE TEST` → `AC DNIE 001 TEST`, or `AC RAIZ FNMT-RCM TEST`).

## Simulated Capabilities

- **Dual citizen certificates** matching the official Spanish DGP-FNMT DPC:
  - `CertAutenticacion` (`ID=01`): policy OID `2.16.724.1.2.2.2.4`, `KeyUsage=digitalSignature`, `QCCompliance`
  - `CertFirma` (`ID=02`): policy OID `2.16.724.1.2.2.2.3`, `KeyUsage=nonRepudiation`, `QCCompliance`, `QCQSCD`, `QcType(id-etsi-qct-esign)`, `CKA_ALWAYS_AUTHENTICATE=TRUE` / PKCS#15 `userConsent=1`
  - `AC DNIE 001 TEST` (`ID=03`): intermediate CA certificate stored on-card
- **PIN / PUK & Reader behaviors**: 3-strike PIN retry counter → `CKR_PIN_LOCKED` / `69 83`, PIN change (`C_SetPIN` / `00 24`), PUK unblock (`CKU_SO` + `C_InitPIN` / `00 2C`), `CKU_CONTEXT_SPECIFIC` per-signature re-authentication, PIN-pad protected authentication path (`CKF_PROTECTED_AUTHENTICATION_PATH`), multi-slot topologies, real `C_WaitForSlotEvent`, hot-unplug (`CKR_DEVICE_REMOVED`), and live fault injection.
- **Contactless NFC (DNIe 3.0 / 4.0)**: 6-digit CAN, `EF.CardAccess` (`01 1C`), **BSI TR-03110 / ICAO 9303 PACE-ECDH-GM-AES-CBC-CMAC-128** (`brainpoolP256r1` & `secp256r1`), ISO 7816-4 Secure Messaging (`CLA=0x0C`), synthetic eMRTD files (`EF.COM`, `EF.DG1`, `EF.DG11`, `EF.DG13`, `EF.SOD`), reusable Rust `PaceClient`, and a TCP virtual `IsoDep` bridge (`dnie-sim nfc-bridge`).
- **Built-in presets**: `dnie30-rsa2048` (default), `dnie40-rsa3072`, `dnie40-ecdsa-p256`, `dnie40-ecdsa-p384`, `dnie40-pace-nfc`, `expired-sign-cert`, `pin-pad-reader`, `fnmt-ceres`, `dnie30-revoked`, plus persistent TOML/JSON single- or multi-slot configs (`dnie-sim init --seed ...`).
- **Safe protocol tracing**: `--trace`, `--trace-json <path>`, or `DNIE_SIM_TRACE=stderr|json:/path/to/trace.jsonl` (redacts PIN/PUK/SM payloads by default).

## Quickstart

### 1. Direct PKCS#11 (`libdnie_sim_pkcs11.{so,dylib,dll}`)

```bash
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

### 2. Virtual PC/SC (`vsmartcard` `vpcd` + stock `opensc-pkcs11.so`)

```bash
cargo run -p dnie-sim -- init --dir /tmp/test-dnie --profile dnie30-rsa2048 --seed 42
cargo run -p dnie-sim -- vpcd --config /tmp/test-dnie/card.toml --control-port 35999 --trace
```

With `pcscd` + `vsmartcard-vpcd` running (default TCP port `35963`), stock unpatched OpenSC detects the virtual card automatically via the built-in `IsoApplet` ISO/IEC 7816-4 + PKCS#15 profile (`F276A288BCFBA69D34F31001`) with zero `opensc.conf` changes:

```bash
opensc-tool --list-readers
pkcs15-tool --dump
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so -L -O --login --pin 12345678
```

> **Note on OpenSC `card-dnie.c`**: Stock OpenSC's `cwa-dnie.c` validates CVC chains against the hardcoded Spanish Police CVCA root public key, which no external simulator can forge. `--apdu-profile isoapplet-pkcs15` (default) exercises stock unpatched OpenSC end-to-end with authentic DNIe certificates and `userConsent=1`; `--apdu-profile dnie-raw` exposes the DNIe 3.0 ATR (`3B:7F:96:...`) and `601F`/`6020` slots; `--apdu-profile dnie-nfc-pace` enforces CAN + PACE Secure Messaging.

### 3. Contactless NFC / Virtual `IsoDep` Bridge (CAN + PACE `brainpoolP256r1`)

```bash
cargo run -p dnie-sim -- nfc-bridge --listen 127.0.0.1:35965 --profile dnie40-pace-nfc --framing length-prefixed --trace
```

- Use `--framing length-prefixed` (2-byte BE length + raw APDU, mirroring Android `IsoDep.transceive()` / iOS `NFCISO7816Tag.sendCommand()`) or `--framing json` (`{"apdu":"00A4..."}` ↔ `{"rapdu":"...9000","sw":"9000"}`).
- Pre-PACE, only `EF.CardAccess` (`01 1C`) is readable; all eMRTD (`EF.DG1`, `EF.DG11`, `EF.DG13`, `EF.SOD`) and PKCS#15 signing commands fail closed (`69 82`) until the 4-step BSI TR-03110 PACE handshake completes with the 6-digit CAN (default `123456`).

### 4. Live Fault Injection (`dnie-sim ctl`)

```bash
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 status
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 remove
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 insert
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 fault corrupt-sig
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 fault delay:2000
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 fault none
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 lock-pin
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 reset-pin
cargo run -p dnie-sim -- ctl --addr 127.0.0.1:35999 switch-profile fnmt-ceres
```

### 5. Turnkey Docker Environment (`pcscd` + `vsmartcard-vpcd` + `opensc`)

```bash
docker build -f tools/dnie-sim/Dockerfile -t dnie-sim .
docker run --rm -p 127.0.0.1:35999:35999 dnie-sim
```
