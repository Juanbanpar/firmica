# Firmica

Firmica is a cross-platform Rust electronic-signature client and reusable library family built with [Dioxus](https://dioxuslabs.com/) (`0.7.10`), targeting existing Spanish [AutoFirma](https://firmaelectronica.gob.es/) browser integrations, everyday local/CLI document signing, and classic AdES / [EU eSignature DSS](https://github.com/esig/dss) interoperability.

It signs, upgrades, and validates **CAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A`), **PAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in `adbe.pkcs7.detached`, Unicode TrueType visible marks, pre-existing AcroForm fields, `/DSS`+`/VRI` LTV, and structural/visual Shadow-Attack analysis), **XAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A`, Spanish FacturaE 3.0–3.2.2, XMLDSig `<ds:Manifest>`, bounded XPath Filter 2.0 / 1.0, and RFC 9231 `#rsa-pss`), **ASiC-S / ASiC-E** (`-B`/`-T`/`-LT`/`-LTA`, standalone timestamp and Evidence Record containers, ETSI EN 319 162-1), **JAdES** (`-B`/`-T`/`-LT`/`-LTA` + opt-in `-C`/`-X`, Compact/Flattened/General JSON, `sigD`, `b64: false`, JCS clear-JSON `etsiU`, `cSig`, embedded ERS, ETSI TS 119 182-1 / 182-3), **CB-AdES** (`-B`/`-T`/`-LT`/`-LTA` COSE/CBOR signatures, ETSI TS 119 152-1), **Evidence Records** (**RFC 4998** ASN.1 ERS and **RFC 6283** XMLERS, standalone and embedded, with simple timestamp and hash-tree renewal), and eIDAS 2.0 **EAA / QEAA / PuB-EAA / PID** credentials (**RFC 9901 SD-JWT VC**, **ISO/IEC 18013-5 mdoc**, **IETF JWT/CWT Token Status Lists**, plus pure-Rust **OpenID4VCI / OpenID4VP + DCQL** primitives with offline `x5c` chain/revocation verifier trust and shared UI inspector in `firmica-eaa` / `firmica-engine` / `firmica-net` / `ui`), **1-QWAC / 2-QWAC** website authentication (**ETSI TS 119 411-5**), **Lists of Trusted Entities (LoTE / LoLoTE, ETSI TS 119 602 / 605)**, and **CSC API v2.0.0.2** remote QES signing.

Cryptographic support covers RSA PKCS#1 v1.5 and RSASSA-PSS (2048–8192-bit) with SHA-256/384/512 and SHA3-256/384/512, ECDSA NIST P-256/P-384/P-521 (SHA-2 & SHA-3, plus RFC 5753 decoupled verification), Brainpool P-256r1/P-384r1/P-512r1 and BSI TR-03111 PLAIN-ECDSA, PureEdDSA **Ed25519** and **Ed448** (RFC 8419 `SHAKE256` in CMS), post-quantum **NIST FIPS 204 ML-DSA** (`44`/`65`/`87`) and **NIST FIPS 205 SLH-DSA** (all 12 SHA2/SHAKE parameter sets) with **ETSI TS 119 322** XML/JSON cryptographic suite policy import, and strictly opt-in legacy SHA-1/SHA-224/SHA3-224/RIPEMD-160/DSA. Default offline verification checks cryptographic signature integrity, embedded RFC 3161 timestamps, and leaf-certificate constraints; full ETSI EN 319 102-1 validation (`Shell`/`Chain`/`Hybrid` models, RFC 5280 chain & NameConstraints/PolicyTree, OCSP/CRL revocation, EU DSS `constraint.xml` policy, ETSI TS 119 612 TSL/LOTL, ETSI TS 119 602 LoTE/LoLoTE & eIDAS Art. 14 MRA qualification, standalone certificate/timestamp/ER/EAA/LoTE/QWAC validators, and ETSI TS 119 102-2 + EU DSS XML/JSON reports) runs offline with supplied trust anchors/TSLs/LoTEs or with explicit user authorization for online TSA, OCSP/CRL, AIA `caIssuers`, EU LOTL/LoTE sync, QWAC probing, and Token Status Lists.

## Capabilities

| Platform | Local signing | Offline verification & validation | Browser AutoFirma (`afirma://`) | Key sources |
| --- | --- | --- | --- | --- |
| **Linux** (`.deb`) | Single, batch (up to 20 files), & multi-file ASiC-E; password-protected PDFs; one-step `-B`/`-T`/`-LT`/`-LTA` | CAdES, PAdES, XAdES, ASiC-S/E, JAdES, CB-AdES, ERS, PDF/A, eIDAS 2.0, standalone certs/timestamps + ETSI/DSS reports | Protocol 4 / 4.1 WSS (`sign`, `cosign`, `countersign`, `signandsave`, local JSON & HTTPS remote JSON/XML triphase `batch`, `selectcert`, `save`, `load`) + `forceWSMode` HTTPS | Direct DNIe (PC/SC contact & NFC PACE, no OpenSC), Shared NSS (incl. Flatpak/Snap), Firefox/LibreWolf/Zen, PKCS#11, PKCS#12 (+ 1-click NSS import), Java (JKS/JCEKS), PKCS#8, Remote CSC API v2 |
| **Windows** (x64 ZIP) | Single, batch (up to 20 files), & multi-file ASiC-E; password-protected PDFs; one-step `-B`/`-T`/`-LT`/`-LTA` | CAdES, PAdES, XAdES, ASiC-S/E, JAdES, CB-AdES, ERS, PDF/A, eIDAS 2.0, standalone certs/timestamps + ETSI/DSS reports | Protocol 4 / 4.1 WSS (`sign`, `cosign`, `countersign`, `signandsave`, local JSON & HTTPS remote JSON/XML triphase `batch`, `selectcert`, `save`, `load`) + `forceWSMode` HTTPS | Direct DNIe (PC/SC contact & NFC PACE), Current User & Local Machine stores (+ 1-click `.p12`/`.pfx` import), Firefox, PKCS#11, PKCS#12, Java, PKCS#8, Remote CSC API v2 |
| **macOS** (15+ `.app`) | Single, batch (up to 20 files), & multi-file ASiC-E; password-protected PDFs; one-step `-B`/`-T`/`-LT`/`-LTA` | CAdES, PAdES, XAdES, ASiC-S/E, JAdES, CB-AdES, ERS, PDF/A, eIDAS 2.0, standalone certs/timestamps + ETSI/DSS reports | Protocol 4 / 4.1 WSS (`sign`, `cosign`, `countersign`, `signandsave`, local JSON & HTTPS remote JSON/XML triphase `batch`, `selectcert`, `save`, `load`) + `forceWSMode` HTTPS | Direct DNIe (PC/SC contact & NFC PACE), Keychain, Firefox, PKCS#11, PKCS#12, Java, PKCS#8, Remote CSC API v2 |
| **Android** (API 28+) | Single document (4-step review incl. contactless NFC DNIe 3.0/4.0 via `IsoDep`), optional `-T`/`-LT`/`-LTA` | CAdES, PAdES, XAdES, ASiC-S/E, JAdES, CB-AdES, ERS, PDF/A, eIDAS 2.0 + opt-in CA/TSL, EU LOTL, OCSP/CRL, AIA, QWAC & ETSI/DSS reports | Protocol 4 HTTPS (AutoScript 1.10.1), incl. contactless NFC DNIe | System KeyChain, app-imported PKCS#12 (`BiometricPrompt` on API 30+, device credential on API 28–29), contactless NFC DNIe 3.0/4.0 (`IsoDep`) |
| **iOS** (14+) | Single document (4-step review incl. contactless NFC DNIe 3.0/4.0 via `CoreNFC`), optional `-T`/`-LT`/`-LTA` | CAdES, PAdES, XAdES, ASiC-S/E, JAdES, CB-AdES, ERS, PDF/A, eIDAS 2.0 + opt-in CA/TSL, EU LOTL, OCSP/CRL, AIA, QWAC & ETSI/DSS reports | Protocol 4 HTTPS (AutoScript 1.10.1), incl. contactless NFC DNIe | App-imported PKCS#12 (Keychain/`SecKey`), contactless NFC DNIe 3.0/4.0 (`CoreNFC`) |
| **Web** (WASM) | Zero-upload client-side WASM (single document, `hayro` PDF placement studio, offline B-B) + Firmica/AutoFirma local bridge & Web eID signing | Zero-upload client-side WASM: CAdES, PAdES, XAdES, ASiC-S/E, JAdES, CB-AdES, ERS, PDF/A, eIDAS 2.0 + ETSI/DSS report export | Firmica/AutoFirma local WSS bridge (`selectcert`, `sign`) + European Web eID (`authenticate`, `get-signing-certificate`, `sign`) + `afirma://` URI inspector | Pure-Rust in-memory `.p12`/`.pfx` (PBES2 + legacy FNMT-RCM PBES1), Firmica/AutoFirma local bridge, Web eID bridge (host unit-tested; live extension runtime unverified); experimental WebUSB CCID probe (standard USB class `0x0B` readers are blocked by stock Chromium `kProtectedClasses`) |

All three shells share the unified `AppPreferences` schema v2 (Desktop `config.toml` v2, Mobile `app-preferences.json`, Web `localStorage` + JSON import/export), a 9-language catalog for shared UI chrome (preferences, signing-flow stepper and result actions, verification verdict hero and main headings, diagnostics, and navigation labels across Spanish, English, Galician, Catalan, Basque, French, Portuguese, German, and Italian, with remaining strings falling back to Spanish for `gl`/`ca`/`eu` and English for `fr`/`pt`/`de`/`it`), and **Live Diagnostics** for runtime health.

## Compatibility & Coverage Summary

See [COMPATIBILITY.md](COMPATIBILITY.md) for the complete feature-by-feature comparison against **AutoFirma 1.9** and **EU eSignature DSS 6.5.2**, and [PROVIDER_COMPATIBILITY.md](PROVIDER_COMPATIBILITY.md) for certificate store parity and hardware verification status.

| Dimension | AutoFirma 1.9 | EU DSS 6.5.2 | Firmica |
| --- | --- | --- | --- |
| **Browser `afirma://` v4 / 4.1 & mobile AutoScript** | Native | — | **Supported** (Chromium, Firefox & iOS simulator verified in CI; Android `aarch64` APK built in CI; local JSON & SSRF-hardened HTTPS remote JSON/XML triphase batch supported; DES-only rejected) |
| **Classic AdES (`-B`/`-EPES`/`-T`/`-LT`/`-LTA`)** | CAdES, PAdES, XAdES/FacturaE | CAdES, PAdES, XAdES, JAdES, ASiC-S/E | **All 5 formats** + FacturaE 3.0–3.2.2; **206/206 bidirectional EU DSS 6.5.2 fixtures pass** |
| **Evidence Records (RFC 4998 ASN.1 & RFC 6283 XMLERS)** | — | Standalone + CAdES/XAdES/ASiC embedded | **Standalone + CAdES/XAdES/JAdES/ASiC embedded** + simple TS & hash-tree renewal |
| **Legacy profiles (`-C`/`-X`/`-XL`/`-A`, `adbe.pkcs7.detached`)** | Partial | Verify all; creates XAdES legacy only | **Verify all + strictly opt-in creation** |
| **Validation engine, EU TSL/LOTL & `constraint.xml`** | Basic viewer | Full ETSI EN 319 102-1 + TS 119 612 + `constraint.xml` | **Full ETSI EN 319 102-1** (`Shell`/`Chain`/`Hybrid`, MRA, OJ pivots, official `constraint.xml` tested) |
| **Reports & standalone validators** | — | ETSI XML + DSS XML reports; cert/TS/ER validators | **ETSI TS 119 102-2 (XSD-valid XML + JSON) & DSS reports (XML + JSON)**; cert/TS/ER validators |
| **eIDAS 2.0 (CB-AdES, LoTE/LoLoTE, 1-QWAC/2-QWAC, SD-JWT VC, mdoc, Token Status Lists) & PQC (ML-DSA / SLH-DSA)** | — | Supported in DSS 6.5.2 (excl. PQC) | **Supported** (pure Rust; offline/mock-verified; live QTSP/wallet interop deferred) |
| **OpenID4VCI / OpenID4VP + DCQL** | — | — | **Partial** (`firmica-eaa`, `firmica-engine`, `firmica-net`, shared UI **OID4VC** tab for offline Credential Offer/Issuer Metadata inspection, OpenID4VP `x509_san_dns:`/`x509_hash:` `x5c` RFC 5280 chain & offline OCSP/CRL trust verification, DCQL matching, and `vp_token` verification; mock-server verified; `verifier_attestation:` fails closed and live EUDI Wallet / QTSP interop is deferred) |
| **Remote QES (`CSC API v2.0.0.2` / ETSI TS 119 432)** | — | — | **Supported** (OAuth 2.0 PKCE + PAR + RAR + SCAL2 `RemoteCscSigningKey`; mock-RSSP verified) |
| **Physical smart cards (DNIe / FNMT / PKCS#11 tokens)** | JMulticard / native middleware | PKCS#11 / MSCAPI | **Direct PC/SC DNIe (CWA-14890 & NFC PACE, zero OpenSC), Mobile NFC DNIe (`IsoDep`/`CoreNFC`) & PKCS#11**; SoftHSM2, OS stores & `dnie-sim` (`pcscd`+`vpcd` & `nfc-bridge`) verified in CI; physical cards & physical mobile NFC unverified |

## Quick Start

Install stable Rust, the pinned Dioxus CLI **0.7.10**, and the [Dioxus native prerequisites](https://dioxuslabs.com/learn/0.7/guides/platforms/).

```sh
cargo install dioxus-cli --version 0.7.10 --locked

# Build desktop app and staged companion key worker together:
cargo xtask build
./target/dx/firmica/debug/linux/app/firmica
```

For fast local development with plain `dx serve`, build the companion worker once (`cargo build --locked -p firmica-key-worker`) and run `dx serve --platform desktop` inside `packages/desktop` (debug builds automatically locate `target/debug/firmica-key-worker` under the same ownership and permission checks; release builds resolve strictly beside the `firmica` executable). If an incremental build retains stale assets, remove the app folder under `target/dx` before rebuilding.

### Packaging

- **Linux (Debian/Ubuntu, requires `dpkg-dev`):**
  ```sh
  cargo xtask bundle
  ```
  Produces a `.deb` containing `firmica`, `firmica-key-worker`, the `afirma://` desktop entry, icon, and license. File dialogs use the desktop portal or `zenity`; `libnss3-tools` is recommended for one-click per-user browser trust.

- **Windows (x64 MSVC, WebView2 Runtime, patched shared OpenSSL 3):**
  ```powershell
  $env:OPENSSL_DIR = 'C:\Program Files\OpenSSL'
  $env:OPENSSL_LIB_DIR = "$env:OPENSSL_DIR\lib\VC\x64\MD"
  $env:OPENSSL_STATIC = '0'
  cargo xtask bundle
  ```
  Produces a portable ZIP under `target/dx/firmica/bundle/windows/` with both executables, OpenSSL DLLs, assets, `install.cmd`, and `handler.ps1`. Run `install.cmd` (or `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\handler.ps1 -Action Install`) to initialize the private browser TLS profile, register per-user `afirma://` handling, add a Start Menu shortcut, and register per-user uninstall.

- **macOS (15+, Apple Silicon or Intel, Xcode CLI tools + Homebrew OpenSSL 3):**
  ```sh
  brew install openssl@3
  export OPENSSL_DIR="$(brew --prefix openssl@3)"
  cargo xtask bundle
  ```
  Produces an ad-hoc signed `.app` ZIP under `target/dx/firmica/bundle/macos/` with statically linked OpenSSL and the worker in `Contents/MacOS`. Extract to a trusted directory (e.g., `~/Applications`) and launch once to register `afirma://`. Distribution outside the App Store requires Developer ID signing (worker first, then app) and notarization.

- **Mobile & Web:**
  ```sh
  rustup target add wasm32-unknown-unknown # for Web only
  dx build --package web --platform web
  cd packages/mobile && dx serve --platform android # or --platform ios on macOS
  ```

## Usage

### Local signing & verification

1. **Choose documents**: select or drop one or multiple files (up to 16 MiB each; desktop batches allow up to 20 files / 64 MiB total, either signed individually or combined into a single multi-file **ASiC-E** `.asice` container).
2. **Choose certificate**: pick a native store, Direct PC/SC DNIe, authorized PKCS#11 module, Firefox/LibreWolf/Zen profile, `.p12`/`.pfx` (up to 8 MiB), Java keystore (`JKS`/`CaseExactJKS`/`JCEKS`), encrypted PKCS#8 key + certificate, or configured Remote CSC API v2 QES profile. On mobile, choose Android KeyChain, app-imported PKCS#12 (`BiometricPrompt` on Android API 30+, Keychain/`SecKey` on iOS), or contactless NFC DNIe 3.0/4.0 (`IsoDep`/`CoreNFC`). In the Web app, unlock a `.p12`/`.pfx` strictly in WASM memory (including legacy FNMT-RCM PBES1 exports), or use the **Firmica Desktop / AutoFirma local bridge** or **European Web eID** extension (`authenticate` and consent-bound `get-signing-certificate` + `sign`; host unit-tested, live extension runtime unverified) for browser smart-card access (the experimental WebUSB CCID probe is blocked on standard USB class `0x0B` readers in stock Chromium due to `kProtectedClasses`, applying only to vendor-class `0xFF` interfaces or ChromeOS IWAs via the Web Smart Card API). Open **Certificates** on desktop to install a personal `.p12`/`.pfx` into the native user store in one click (Linux `~/.pki/nssdb` via `pk12util` and Windows `CurrentUser\My`; on macOS, double-click `.p12`/`.pfx` in Finder for Keychain Access) or to inspect public PEM/DER X.509 and PKCS#7 files without starting a signing session.
3. **Configure signature**: formats are auto-detected from file contents (PDF → PAdES, FacturaE XML → FacturaE 3.1, signed XML → XAdES co-sign, existing `.csig`/`.p7s`/`.p7m` → CAdES co-sign):
   - **PAdES (`.pdf`)** — incremental approval or `/DocMDP` certified signature preserving prior revisions, including password-protected PDFs (supply an optional PDF open password in the desktop signing step). Optionally place visible marks on selected pages or all pages with arbitrary `0–359°` rotation (automatically compensating for PDF `/Rotate` pages), optional embedded Unicode TrueType fonts, opacity/border/alignment styling, AutoFirma-style text templates (`$$SUBJECTCN$$`, `$$ISSUERCN$$`, `$$SIGNDATE=...$$`, etc.), hand-drawn marks, rubric images, pre-existing AcroForm field signing, and offline Spanish AGE/custom policies. In multi-PDF batches, switch freely between files or use **Apply placement to all PDFs**.
   - **CAdES (`.csig`)** — attached (default for non-PDFs) or detached CMS, plus attached/detached co-signing, recursive countersigning (`leafs` or `tree`), extended signed properties, and offline AGE/custom policies. Keep the exact original file when using detached mode.
   - **XAdES / FacturaE (`.xsig`)** — enveloped, enveloping, externally detached, and internally detached UTF-8 XML (canonical XML without comments or opt-in C14N with comments; rejects DTDs, duplicate IDs, and `xml:base`), enveloped co-signing and recursive `<xades:CounterSignature>` (`leafs`/`tree`), Spanish FacturaE 3.0–3.2.2 (`emisor`/`receptor`/`tercero` role, FACe-compatible signed `<ds:KeyInfo>` + `<ds:KeyValue>`, FacturaE 3.0 & 3.1 policies, and root/namespace preflight), `<xades:SignatureProductionPlace>`, and offline AGE/custom policies.
   - **ASiC-S / ASiC-E (`.asics` / `.asice`)** — ETSI EN 319 162-1 ZIP containers wrapping one or more payloads with CAdES or XAdES signatures across B-B/T/LT/LTA. On desktop, multi-file queues can be combined into one multi-file **ASiC-E** container covered by a single signature.
   - **JAdES (`.json` / `.jws`)** — ETSI TS 119 182-1 JSON Advanced Electronic Signatures in Flattened JSON, General JSON (multi-signature), or Compact JWS serialization, with optional JAdES-B-T/LT/LTA and `sigD` detached modes.
   - **One-step AdES level (`B-B` / `B-T` / `B-LT` / `B-LTA`) & RFC 3161 timestamping** — defaults to offline `B-B`. On desktop (and optionally on mobile via Settings), select `B-T`, `B-LT`, or `B-LTA` directly to embed an RFC 3161 timestamp, chain certificates + OCSP/CRL revocation material, and an archive timestamp in one step before atomic output publication. Only the configured digest (`SHA-256`, `SHA-384`, or `SHA-512`) of the signature value (or PDF byte range for standalone PDF document timestamps) is sent to the public `https://` TSA URL (never document bytes), optionally routed through an explicit user-configured HTTP/HTTPS proxy, every returned token is cryptographically verified (status, signature, message imprint, and random nonce) before embedding, and the exact TSA URL (and redacted proxy, if active) is confirmed before sending.
   - **Inline smart-card / DNIe PIN retry** — on desktop, an incorrect smart-card or DNIe PIN keeps you on Step 3 with remaining attempts displayed so PDF placements and format edits are preserved while retrying.
4. **Review & save**: inspect the frozen document hash(es), PDF mark previews, certificate details, any authorized TSA URL, and unchecked items, then authorize signing. Existing files and symlinks are never overwritten; outputs are published privately (`0600` on Unix) only after confirmed worker/provider cleanup.

Open **Verify** (or click **Verify file** after signing) to inspect one or up to 20 CAdES, PAdES, XAdES, ASiC-S/ASiC-E, JAdES, CB-AdES, Evidence Record, PDF/A, and eIDAS 2.0 files offline across Desktop, Mobile, and the zero-upload Web app—including automatic pairing of detached signatures with co-selected originals, multi-signature and countersignature trees, embedded RFC 3161 timestamps and Evidence Records, PDF `/DSS` LTV badges and Shadow-Attack incremental-update classification, recognized Spanish AGE and FacturaE 3.0/3.1 policies, claimed roles, production place, PDF `/Reason`/`/Location`/`/ContactInfo`, certificate validity and `QcType` metadata, standalone certificate/timestamp inspection, and private Markdown/JSON/ETSI/EU DSS report export. On both desktop and mobile, the collapsible **Trust (CA / TSL) & LTV upgrade (opt-in)** panel also lets you select a validation model (`Shell`/`Chain`/`Hybrid`), load a custom EU DSS `constraint.xml` policy, verify chains against a local CA bundle or ETSI TS 119 612 eIDAS Trusted List (including EU LOTL sync with local caching and AIA intermediate fetching), explicitly authorize online OCSP/CRL revocation lookups to displayed URLs, probe live 1-QWAC/2-QWAC websites, export ETSI TS 119 102-2 and EU DSS reports (`DiagnosticData`, `DetailedReport`, `SimpleReport`), and upgrade signed PAdES, CAdES, XAdES, ASiC, or JAdES files to **B-LT** / **B-LTA**.

### Headless CLI (`firmica sign`, `sign-cbades`, `verify`, `verify-cert`, `verify-timestamp`, `verify-er`, `verify-pdfa`, `verify-lote`, `verify-qwac`, `create-qwac2-binding`, `verify-eaa`)

Desktop builds expose headless signing and validation subcommands for automation and CI pipelines. Private keys remain isolated in `firmica-key-worker`, passphrases are read only via `--password-env`, `--password-stdin`, or `--empty-password` (never command-line arguments), outputs are written privately (`0600`) without overwriting existing files, and verification runs strictly offline unless `--check-revocation`, `--aia-fetch`, or `--sync-lotl` is explicitly passed:

```sh
# Sign a document using a PKCS#12 keystore (passphrase from environment variable or stdin)
firmica sign document.pdf -o document-signed.pdf --pkcs12 signer.p12 --password-env SIGNER_PIN
firmica sign payload.bin -o payload.asics --format asics --pkcs12 signer.p12 --password-stdin
firmica sign payload.json -o payload.jades.json --format jades --pkcs12 signer.p12 --password-env SIGNER_PIN --tsa https://tsa.example.org

# Verify documents offline, with external Evidence Records, official EU DSS constraint.xml, or opt-in online checks
firmica verify document-signed.pdf
firmica verify payload.csig --original payload.bin --er record.ers --json
firmica verify document-signed.pdf --tsl es-tsl.xml --policy constraint.xml --validation-model hybrid \
  --report-xml etsi-report.xml --report-simple simple.json --report-diagnostic diag.xml
firmica verify document-signed.pdf --trust-anchor ca-bundle.pem --check-revocation --aia-fetch

# Standalone certificate, RFC 3161 timestamp, Evidence Record, and eIDAS 2.0 validation
firmica verify-cert signer.pem --trust-anchor ca.pem --crl ca.crl --report-simple-cert cert-report.xml
firmica verify-timestamp token.tst --data document.pdf --trust-anchor tsa-ca.pem --json
firmica verify-er record.ers --data document.pdf --trust-anchor tsa-ca.pem --json
firmica verify-pdfa document-signed.pdf --profile 2b --json
firmica sign-cbades payload.bin -o payload.cbor --pkcs12 signer.p12 --password-env SIGNER_PIN
firmica verify-lote pid-providers.json --signer ec-lote.pem --json
firmica verify-qwac server-cert.pem --website-url https://bank.example.eu --binding binding.jws --tsl es-tsl.xml
firmica create-qwac2-binding --tls-cert server-cert.pem --pkcs12 qwac2.p12 --password-env QWAC_PIN -o binding.jws
firmica verify-eaa credential.sdjwt --status-list status.jwt --lote pid-providers.json --lote-signer ec-lote.pem --json
```

Desktop **Settings** organizes configuration into four groups (**1. Signing, formats & output**, **2. Certificates, smart cards & cloud QES**, **3. Browser portals**, and **4. Timestamping & diagnostics**) alongside the 9-language selector (System + Spanish, English, Galician, Catalan, Basque, French, Portuguese, German, Italian—translating shared UI chrome, with remaining strings falling back to Spanish for `gl`/`ca`/`eu` and English for `fr`/`pt`/`de`/`it`), theme, saved hand-drawn marks, and saved text templates. **Settings → Signing, trust & `config.toml` preferences** exposes all AutoFirma-compatible and eIDAS 2.0 preferences across seven tabs (**General**, **PAdES (PDF)**, **CAdES**, **XAdES**, **FacturaE**, **Keystores & policies**, and **Trust & eIDAS 2.0**) backed by a unified, commented, manually editable per-user **`config.toml` v2** file (`~/.config/firmica/config.toml` on Linux, `%APPDATA%\Firmica\config.toml` on Windows, `~/Library/Application Support/Firmica/config.toml` on macOS, `0600` permissions on Unix) with transparent automatic v1-to-v2 migration on load. Schema v2 covers `[general]`, `[verification]`, `[crypto]`, `[formats]`, `[pades]`, `[cades]`, `[xades]`, `[facturae]`, `[keystore]`, `[tsa]`, `[network]`, `[eidas2]`, `[csc]` (public endpoint metadata only; tokens/PINs/SADs are never persisted), and `[policies.<id>]`, with reload-from-disk validation, import/export, crypto-agility controls, an offline-hashed custom signature policy catalog (`SHA-256`/`384`/`512` + gated legacy `SHA-1`), persisted CA/TSL trust anchor and OJ LOTL signer paths, certificate-picker filters, and explicit outbound HTTP/HTTPS proxy propagation across TSA, OCSP/CRL, AIA, LOTL, LoTE, QWAC, remote triphase batch, and CSC requests. **Settings → Live diagnostics** inspects the isolated `firmica-key-worker`, `config.toml`, Direct PC/SC DNIe & PKCS#11 modules, Firefox NSS profile, local TLS & browser trust, `afirma://` URI handler, and trust store / EU TSL cache in real time. Mobile persists the same unified `AppPreferences` schema in app-private `app-preferences.json` (`0600` on Unix) and Web persists it in browser `localStorage` with JSON import/export, both with their own live **Diagnostics** views.

### Browser signing (`afirma://`)

Desktop protocol 4 / 4.1 WSS signing uses a per-user loopback TLS profile (`127.0.0.1`) and explicit website origin allowlisting. On startup (and in **Settings → Browser signing**), Firmica automatically provisions a 365-day loopback TLS profile signed by a one-time CA constrained via `critical NameConstraints` to `localhost`/`127.0.0.1` (discarding the CA key immediately), alerts 30 days before expiry with one-click renewal, inspects `afirma://` handler status (with one-click per-user `~/.local/share/applications/firmica.desktop` registration for portable Linux builds), and provides one-click per-user browser trust installation (Linux host/Flatpak/Snap Chromium NSS and Firefox/LibreWolf/Zen profiles via `certutil`, Windows `CurrentUser\ROOT`, macOS login Keychain) plus manual `ca.pem` export. Blocked portals can also be authorized in one click directly from Firmica's prompt. In-memory origin-scoped certificate pre-selection honors AutoScript `sticky=true` and `resetsticky=true`. The same profile can be managed from the CLI:

```sh
firmica tls ensure                     # create profile if missing, or verify existing profile
firmica tls init                       # or: firmica tls init --origin https://example.org
firmica tls renew                      # rotate loopback TLS identity while preserving origins
firmica tls status
firmica tls origins add https://signing.example.org
firmica tls origins remove https://example.org
```

Explicit `--tls-cert`, `--tls-key`, and `--origin` flags override the saved profile.

| Request format | Supported browser properties |
| --- | --- |
| `AUTO` | Resolves deterministically from document bytes (`%PDF-` → PAdES, FacturaE XML → FacturaE, generic UTF-8 XML → XAdES Enveloped, otherwise CAdES) and displays the concrete format before consent. |
| `CAdES` | `mode=explicit` (detached, default) or `mode=implicit` (attached); case-insensitive aliases (`CAdES Detached`, `CAdES Attached`). Supports `cosign` (attached CMS) and RFC 5652 §11.4 recursive `countersign` (`target=leafs\|tree`), offline AGE/EPES policies (`expPolicy=FirmaAGE\|FirmaAGE19\|FirmaAGE18` or explicit `policyIdentifier*`), and `signerClaimedRoles`. |
| `PAdES` | Invisible by default (`PAdES` / `Adobe PDF`); incremental `cosign`, user- or owner-password encrypted PDFs (respecting `/P` form-filling permissions for user passwords), and certified PDFs (`/DocMDP` `/P 2`/`/P 3` with `allowSigningCertifiedPdfs`; `/P 1` always rejected). Optional `/Reason` (`signatureReason`), `/Location` (`signatureProductionCity`), `/ContactInfo` (`contactInfo`), existing empty AcroForm `signatureField`, offline AGE/EPES policies, and `signerClaimedRoles`. Visible marks accept `signaturePage` (1-based, `-N`, `-666`, or `append`), `signaturePages` (`all`, `append`, or comma-separated pages/ranges/negative offsets), `signaturePositionOnPage*` coordinates, `signatureRotation=0\|90\|180\|270` (with automatic PDF `/Rotate` compensation), optional `signatureRubricImage` (PNG/JPEG), `layer2FontFamily`/`Style`/`Size`/`Color`, and `layer2Text` (defaulting to AutoFirma's Spanish template when omitted). |
| `XAdES` / `FacturaE` | `XAdES Enveloped` (including enveloped `cosign`), `XAdES Enveloping` (default), `XAdES Detached` / `XAdES Internally Detached`, recursive `<xades:CounterSignature>` (`countersign`, `target=leafs\|tree`), `<xades:SignatureProductionPlace>` (`signatureProductionCity`/`Province`/`PostalCode`/`Country`), and `FacturaE` / `FacturaE30` / `FacturaE31` / `FacturaE32` / `FacturaE321` / `FacturaE322` (enveloped XAdES-EPES with signed `<ds:KeyInfo>` + `<ds:KeyValue>`, FacturaE 3.0 & 3.1 policies, `role=emisor\|receptor\|tercero`, optional `encoding=UTF-8`, and `<xades:DataObjectFormat>`). Optional `mode=implicit`, offline AGE/EPES policies, and `signerClaimedRoles`. |
| `filter` / `filters` / `filters.1..N` (`sign`, `cosign`, `countersign`, `signandsave`, `batch`, `selectcert`) | Semicolon-separated AND predicates within a clause, OR across numbered clauses: `nonexpired:`, `signingcert:`, `authcert:`, `qualified:` / `qualified:<ca>`, `nonqualified:`, `sscd:`, `subject.contains:`, `issuer.contains:`, `subject.rfc2254:`, `issuer.rfc2254:`, `policyid:`, `keyusage.<bit>:true\|false\|null`, `thumbprint:sha-256:<hex>`, `thumbprint:sha-1:<hex>`, and `encodedcert:<b64>`. Also accepts `keystore=DNIEJAVA` (routed to Direct PC/SC DNIe / PKCS#11 on desktop). Unsupported filters fail closed. |
| Operations (`load`, `batch`, optional `dat`) | `afirma://load` (`multiload=false\|true`, ignoring browser `filePath`), local JSON `afirma://batch` (`jsonbatch=true&localBatchProcess=true`, up to 20 inline documents), remote server-assisted JSON & XML triphase `afirma://batch` (`batchpresignerurl` + `batchpostsignerurl`, up to 50 items, SSRF-hardened public `https://` with explicit proxy support and consent review displaying both URLs and cross-host warnings; non-HTTPS/private-IP endpoints fail closed), and `sign` / `signandsave` without `dat` (prompts for a local file before review). |

Bare `afirma://sign` desktop invocations without a live browser reply support review and cancellation only, except intermediate-server `forceWSMode` (`stservlet` + `jvc=4` + mandatory AES-256 `cipher`) invocations which require explicit HTTPS endpoint authorization before retrieval or AES-256-CBC delivery. Mobile and desktop intermediate-server signing use AutoScript 1.10.1 HTTPS servlets with explicit endpoint authorization, AES-256-CBC responses (with first-request legacy DES-ECB retrieval fallback when paired with mandatory AES-256 `cipher`), and fail-closed rejection of DES-only requests and remote document URLs.

## Workspace Layout

| Path | Responsibility |
| --- | --- |
| `packages/desktop` | Desktop application (`firmica`), headless CLI, native drop/IPC intake, TLS CLI, unified `config.toml` v2, and desktop signing/verification/diagnostics views |
| `packages/mobile` | Android (JNI/KeyChain/`BiometricPrompt`/`IsoDep` NFC) and iOS (Keychain/`SecKey`/`CoreNFC`) application with persisted `AppPreferences`, verification/LTV parity, and live diagnostics |
| `packages/web` | Zero-upload client-side WASM verifier, in-memory `.p12`/`.pfx` signer with `hayro` PDF placement, Firmica/AutoFirma & Web eID bridges, experimental WebUSB CCID probe, `localStorage` preferences, and live diagnostics |
| `packages/ui` | Shared WASM-safe Dioxus components, 9-language shared UI chrome catalog (`es`/`en`/`gl`/`ca`/`eu`/`fr`/`pt`/`de`/`it`, with remaining strings in ES/EN), sidebar, signing flow, PDF placement studio, templates/drawings, verification & report UI, and diagnostics widgets |
| `crates/engine` | Reusable pure-Rust, sans-IO multi-format signing, ETSI validation, Evidence Records, reporting, and offline LTV facade (`firmica-engine`, per-format Cargo features) |
| `crates/net` | Reusable SSRF-hardened RFC 3161 TSA, OCSP (POST/GET) / CRL, AIA `caIssuers`, EU LOTL/TSL `TLValidationJob`, LoTE/LoLoTE loader, 1-QWAC/2-QWAC prober, Token Status List fetcher, OpenID4VCI/OpenID4VP client, CSC API v2.0.0.2 client, AutoFirma remote triphase batch client, and explicit HTTP/HTTPS proxy client (`firmica-net`) |
| `crates/core` | AutoFirma invocation inbox/review, unified cross-platform `AppPreferences` schema v2, and certificate-filter matching, re-exporting `firmica-engine` |
| `crates/dnie` | 100% pure-Rust (zero OpenSSL) Spanish DNIe 2.0/3.0/4.0 and FNMT CERES 4.30+ (`CeresSc`) ISO 7816-4, CEN CWA-14890 contact SM (FIPS 46-3 3DES-CBC / ISO 9797-1 Alg 3 Retail MAC / `crypto-bigint` RSA), BSI TR-03110 PACE-GM NFC SM (`AES-128`/`192`/`256`, `brainpoolP256r1`/`P384r1`, `secp256r1`/`secp384r1`, CAN & library MRZ derivation), and PKCS#15 driver shared by desktop PC/SC and mobile NFC |
| `crates/protocol` & `crates/transport` | AutoFirma URI/WSS/mobile protocol parsing and independent `desktop`/`mobile`/`tsa` transports |
| `crates/signing`, `crates/cades`, `crates/pades`, `crates/xades`, `crates/asic`, `crates/jades`, `crates/cbades`, `crates/eaa` | Shared `SigningKey` trait (+ opt-in pure-Rust `software-key` with PQC ML-DSA/SLH-DSA and pure-Rust `.p12`/`.pfx` reader), crypto-agility & format options, `-B`/`-EPES`/`-T`/`-LT`/`-LTA` (+ opt-in legacy) encoders, CB-AdES, Evidence Records, SD-JWT VC / ISO 18013-5 mdoc / Token Status Lists / OpenID4VCI / OpenID4VP + DCQL, and offline verifiers |
| `crates/certificates`, `crates/validation` | OpenSSL software key wrappers / public inspection, and ETSI EN 319 102-1 / RFC 5280 / OCSP / CRL / TS 119 612 TSL / EU DSS `constraint.xml` / ETSI & DSS XML+JSON reporting |
| `crates/key-worker`, `crates/providers` | Resource-controlled companion key worker and desktop certificate store adapters |
| `crates/pdf-preview` | Pure-Rust offline PDF page renderer (`hayro`) and accessible text extractor (`hayro-interpret`) |
| `tools/xtask`, `tools/dnie-sim` | Companion-worker staging, OS packaging tasks, and standalone DNIe simulator (`dnie-sim` PC/SC, PKCS#11, and `nfc-bridge`) |

## Testing & Verification

```sh
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --all --check
cargo test --locked --workspace --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile,firmica-transport/tsa
cargo clippy --locked --workspace --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile,firmica-transport/tsa --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --exclude desktop --exclude mobile --exclude web --exclude ui --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile,firmica-transport/tsa --no-deps
cargo test --locked --manifest-path fuzz/Cargo.toml --target-dir target --test corpus
```

Additional independent verification suites (run in CI):

```sh
# Poppler (pdfsig) and XMLSec (xmlsec1) verification:
cargo test --locked -p firmica-pades --test encoding poppler_ -- --ignored
cargo test --locked -p firmica-xades --test encoding xmlsec_ -- --ignored

# AutoFirma 1.9.1 reference CAdES comparison (Java 17+):
cargo test --locked -p firmica-cades --test encoding autofirma_reference -- --ignored --test-threads=1

# Bidirectional EU eSignature DSS 6.5.2 cross-validation (classic AdES, eIDAS 2.0 CB-AdES/LoTE/SD-JWT/mdoc/Status Lists/QWAC, and veraPDF PDF/A under official policies; Java 17+ & Maven):
cargo test --locked -p firmica-engine --all-features --test dss_interop -- --ignored --nocapture

# Desktop companion-worker signing, batch export, NSS, SoftHSM2 PKCS#11, and mobile NFC DNIe simulator:
cargo build --locked -p firmica-key-worker --bin firmica-key-worker
FIRMICA_TEST_WORKER="$PWD/target/debug/firmica-key-worker" \
  cargo test --locked -p desktop --test desktop_signing -- --ignored --test-threads=1
cargo build --locked --manifest-path tools/dnie-sim/Cargo.toml -p dnie-sim
cargo test --locked -p mobile --test nfc_dnie_mobile -- --ignored --nocapture

# Headless Chromium & Firefox AutoScript / protocol 4.1 checks (Linux, requires npm ci + Playwright + libnss3-tools):
cargo build --locked -p firmica-transport --features desktop --example probe
npm run test:autoscript
cargo build --locked -p firmica-protocol --features mobile --example mobile_probe
npm run test:autoscript-mobile
cargo test --locked -p firmica-transport --features desktop --test websocket protocol_41_in_chromium_and_firefox -- --ignored --nocapture

# Static Debian package verification:
FIRMICA_DEB="$PWD/target/dx/firmica/bundle/linux/deb/firmica_0.1.0_amd64.deb" \
  cargo test --locked -p xtask --test debian -- --ignored
```

Dedicated mobile workflows in CI run Android `aarch64-linux-android` Clippy and debug APK builds (`.github/workflows/android.yml`) and iOS Simulator Keychain and CAdES/PAdES/XAdES signing checks verified with OpenSSL, `pdfsig`, and `xmlsec1` (`.github/workflows/ios-signing.yml`). CI builds, emulator/simulator runs, and `dnie-sim` tests do not replace verification on physical Android/iOS devices or physical DNIe/smart-card hardware.

### Dependency audits

CI runs `cargo audit --deny unsound` against both lockfiles (`fuzz/Cargo.lock` has zero exceptions; the main workspace retains three explicit Dioxus 0.7 / Wry / Tao transitive exceptions):

- **RUSTSEC-2024-0429 (`glib 0.18.5`)** — required by Dioxus Desktop's GTK 3 / WebKitGTK bindings (`VariantStrIter` is unused by Firmica; fix starts at `glib 0.20`).
- **RUSTSEC-2026-0097 (`rand 0.7.3`)** — pulled at build time by Wry's Android HTML parser (`kuchikiki` → `phf_codegen` using fixed-seed `SmallRng`; fix starts at `rand 0.8.6`).
- **RUSTSEC-2026-0717 (`tao 0.34.8`)** — required by pinned `dioxus-desktop 0.7.10` (null-pointer dereference when no X11 display can be opened; fix starts at `tao 0.37.2`, which is incompatible with Dioxus 0.7).

## Contributing, Security & License

- See [COMPATIBILITY.md](COMPATIBILITY.md) for AutoFirma 1.9 and EU eSignature DSS 6.5.2 coverage and explicit scope boundaries.
- See [PROVIDER_COMPATIBILITY.md](PROVIDER_COMPATIBILITY.md) for certificate store parity and hardware verification notes.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for development and pull-request guidelines.
- See [SECURITY.md](SECURITY.md) for the security model and vulnerability reporting.
- Licensed under [EUPL-1.2](LICENSE). Third-party dependencies and reference assets retain their own licenses.
