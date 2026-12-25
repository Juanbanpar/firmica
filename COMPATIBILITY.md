# Standards, AutoFirma, and EU eSignature DSS Compatibility

This document compares Firmica's implemented capabilities against [AutoFirma 1.9](https://firmaelectronica.gob.es/) (pinned desktop source [`bd9254be`](https://github.com/ctt-gob-es/clienteafirma/commit/bd9254be70004be095b1251b5a4af15b9d392dd9) and AutoScript `1.10.1`) and [EU eSignature DSS 6.5.2](https://github.com/esig/dss).

Legend: **Supported** = implemented and covered by automated tests; **Opt-in** = disabled by default and enabled only by explicit caller/user action; **Partial** = bounded subset or platform-specific; **Out of scope** = not implemented or deferred.

---

## 1. AutoFirma 1.9 Comparison

| Area | AutoFirma 1.9 | Firmica | Notes & Differences |
| --- | --- | --- | --- |
| **Runtime & key isolation** | Java desktop app (JVM + JCA/SunMSCAPI/SunPKCS11/JMulticard) | Pure Rust + Dioxus GUI; isolated `firmica-key-worker` subprocess | No JVM dependency; checked worker cleanup required before output publication. |
| **Desktop browser protocol** | `afirma://` v4 / v4.1 loopback WSS (`127.0.0.1`) + `forceWSMode` HTTPS | **Supported** (Chromium & Firefox tested in CI) | Per-user loopback CA constrained by `critical NameConstraints` to `localhost`/`127.0.0.1` + explicit origin allowlisting. |
| **Mobile browser protocol** | AutoScript 1.10.1 HTTPS intermediate servlets | **Supported** (Android API 35 & iOS simulator tested in CI) | Mandatory AES-256-CBC delivery (with first-request DES-ECB retrieval fallback when paired with AES-256); DES-only requests and remote document URLs fail closed. |
| **Browser operations** | `sign`, `cosign`, `countersign`, `signandsave`, `batch` (local & remote triphase), `selectcert`, `save`, `load` | **Supported** for local operations; remote triphase batch URLs fail closed | Supports local JSON `batch`, optional `dat` file picker, `sticky=true`/`resetsticky=true`. Remote triphase batch servers are intentionally rejected. |
| **Certificate filters** | `filter` / `filters` / `filters.1..N` (`nonexpired`, `signingcert`, `authcert`, `qualified`, `nonqualified`, `sscd`, `subject.*`, `issuer.*`, `policyid`, `keyusage.*`, `thumbprint`, `encodedcert`) | **Supported** | Unsupported filter predicates fail closed rather than broadening selection. |
| **Formats** | CAdES, PAdES, XAdES, FacturaE 3.0–3.2.2, OOXML/ODF via CAdES | **Supported** (CAdES, PAdES, XAdES, FacturaE 3.0–3.2.2) **+ ASiC-S/E, JAdES, Evidence Records** | Auto-detects PDF, FacturaE XML, generic XML, existing CMS/XML signatures, and binary defaults. |
| **PDF visible marks** | Multi-page placement, `$$...$$` templates, rotation, rubric image, font styling, certified PDFs (`/DocMDP`) | **Supported** + Unicode TrueType subsetting, arbitrary `0–359°` rotation, opacity, borders, alignment, hand-drawn marks | Compensates for PDF `/Rotate` pages; rejects `/DocMDP` `/P 1`; offline WASM PDF preview (`hayro`). |
| **Long-term profiles (`-T`/`-LT`/`-LTA`)** | Basic `-T` / external server upgrades | **Supported** offline & opt-in online (`-T`/`-LT`/`-LTA` across all 5 formats) | Explicit-consent HTTPS RFC 3161 TSA and OCSP/CRL fetching; strict SSRF public-IP validation and explicit proxy config. |
| **Preferences & configuration** | 6-tab GUI preferences stored in OS registry/Java preferences | **Supported** (6-tab GUI + editable `config.toml`) | Human-readable, commented per-user `config.toml` (`0600` on Unix) with crypto-agility policy, offline-hashed custom policy catalog, import/export, and disk reload. |
| **Keystores & smart cards** | PKCS#12, Windows CAPI/CNG, macOS Keychain, Linux Shared NSS, Firefox NSS, PKCS#11, JKS/CaseExactJKS/JCEKS, JMulticard (`DNIEJAVA`, `CERES`, `SMARTCAFE`) | **Supported** for software, OS stores, NSS, and PKCS#11 (SoftHSM2 verified); **physical smart cards unverified** | `keystore=DNIEJAVA` routes to authorized PKCS#11 modules on desktop; no JMulticard Java driver. See [PROVIDER_COMPATIBILITY.md](PROVIDER_COMPATIBILITY.md). |
| **Verification & reporting** | Basic signature viewer | **Full ETSI EN 319 102-1 engine + ETSI TS 119 102-2 & EU DSS XML/JSON reports** | Offline cryptographic check by default; opt-in chain trust, CRL/OCSP, EU TSL/LOTL, `constraint.xml`, and standalone cert/timestamp/ER validation. |

---

## 2. EU eSignature DSS 6.5.2 Comparison & Coverage

### 2.1 Cryptographic Algorithms & Policy (ETSI TS 119 312)

| Capability | EU DSS 6.5.2 | Firmica | Notes |
| --- | --- | --- | --- |
| **RSA PKCS#1 v1.5 & RSASSA-PSS** (SHA-256/384/512, SHA3-256/384/512) | Supported | **Supported** | 2048–8192-bit default; 1024-bit verify-only / policy-flagged. Native OS & NSS backends expose the SHA-2 subset only. |
| **ECDSA NIST** (P-256/384/521 with SHA-2 & SHA-3; RFC 5753 decoupled verification) | Supported | **Supported** | P-256/384/521 supported in pure-Rust `SoftwareKey`, OpenSSL worker, and native OS/NSS (SHA-2). |
| **ECDSA Brainpool** (P-256r1/384r1/512r1, RFC 5639) & **BSI TR-03111 PLAIN-ECDSA** | Supported | **Supported** (P-512r1 verify-only in `SoftwareKey`) | P-256r1 and P-384r1 sign & verify in pure Rust; P-512r1 verifies in pure Rust (`SoftwareKey` signing covers P-256r1/384r1); PLAIN-ECDSA verifies across formats. |
| **EdDSA** (Ed25519 & Ed448, RFC 8419 / RFC 9231 / RFC 8037) | Supported | **Supported** | Ed448 uses RFC 8419 §3.1 512-bit `SHAKE256` (`id-shake256`) in CMS/PAdES and accepts both `id-shake256` and RFC 8702 `id-shake256-len` on verification. |
| **Deprecated / legacy algorithms** (SHA-1, SHA-224, SHA3-224, RIPEMD-160, DSA) | Verify + opt-in | **Verify + strictly opt-in creation** | Disabled by default; flagged under `CryptoValidationPolicy` per ETSI TS 119 312 expiration dates. |
| **Post-Quantum Cryptography (PQC)** | — / emerging | **Supported (pure Rust)** | NIST FIPS 204 **ML-DSA** (`44`/`65`/`87`, RFC 9882 / RFC 9964) & NIST FIPS 205 **SLH-DSA** (all 12 SHA2/SHAKE parameter sets, RFC 9814) across CAdES, PAdES, XAdES, ASiC, JAdES, CB-AdES, and `CryptoValidationPolicy`. |
| **ETSI TS 119 312 & TS 119 322 cryptographic suites** | Supported (`constraint.xml` + TS 119 322 XML/JSON) | **Supported** | Evaluates signature, digest, key-size, CA, TSA, and revocation algorithms against validation time / POE `BestSignatureTime`, and imports ETSI TS 119 322 Annex A XML & Annex B JSON `SecuritySuitabilityPolicy` catalogs. |

### 2.2 Classic AdES Signature Formats & Evidence Records

| Format / Feature | EU DSS 6.5.2 | Firmica | Notes |
| --- | --- | --- | --- |
| **CAdES-B / -EPES / -T / -LT / -LTA** (attached & detached, multi-LTA renewal) | Supported | **Supported** | Full RFC 5652 §10.2.1 bare-OID `OtherRevocationInfoFormat` for OCSP, `ATSHashIndexV3` (`v1`/`v2`/`v3` verification), bounded BER-to-DER normalization, digest-only (`DigestDocument`) detached signing. |
| **CAdES extended attributes & multi-signature** | Supported | **Supported** | Commitments, production place, content hints/identifier/MIME type, `SignerAttributesV2`, `SubjectKeyIdentifier`, `SPUserNotice`/`SPDocSpecification`/zero-hash policies, `signature-policy-store`, content timestamps, attached & detached co-sign, targeted & recursive (`leafs`/`tree`) counter-sign, per-signer LTV/ATS. |
| **Legacy CAdES-C / -X / -XL / -A v2** | Verify only (creation throws `UnsupportedOperationException`) | **Verify + strictly opt-in creation** | Never emitted by default. |
| **XAdES-B / -EPES / -T / -LT / -LTA** (enveloped, enveloping, externally & internally detached) | Supported | **Supported** | Exclusive & Inclusive C14N (with/without comments, `InclusiveNamespaces`), `<ds:Manifest>`, bounded XPath Filter 2.0 & XPath 1.0, `AllDataObjectsTimeStamp` & `IndividualDataObjectsTimeStamp`, `SignaturePolicyStore`, `TimeStampValidationData` & `AnyValidationData`, multi-LTA renewals, co-sign & recursive counter-sign, Spanish FacturaE 3.0–3.2.2. |
| **Legacy XAdES-C / -X / -XL / -A v1.3.2** | Verify + creation | **Verify + strictly opt-in creation** | Cross-validated in both directions with EU DSS 6.5.2. |
| **PAdES-B / -EPES / -T / -LT / -LTA & PDF/A-1/2/3/4 Auditing** | Supported (`dss-pades` + `dss-pdfa` / veraPDF) | **Supported** (`firmica-pades`) | Incremental updates, `/DSS` + `/VRI` LTV, multi-`/DocTimeStamp` LTA renewals, `/DocMDP` certification & `/FieldMDP` locks, pre-existing AcroForm field creation/signing, two-step external signing, owner-password-only encrypted PDFs, Unicode TrueType/CIDFont0 subsetting, opacity/border/alignment/0–359° rotation, structural + optional `visual-diff` (`hayro`) modification & Shadow-Attack analysis, opt-in legacy `adbe.pkcs7.detached`, and full pure-Rust ISO 19005-1/-2/-3/-4 PDF/A-1a/1b/2a/2b/2u/3a/3b/3u/4/4e/4f conformance auditing (`audit_pdfa`, CLI `verify-pdfa`, `<PDFAConstraints>` XML policy, UI card) cross-checked against EU DSS 6.5.2 `dss-pdfa` (veraPDF). |
| **JAdES-B / -T / -LT / -LTA** | Supported | **Supported** | Compact, Flattened JSON, and General JSON (multi-signature + per-signature LTV), `sigD` (`ObjectIdByURI`, `ObjectIdByURIHash`, `HttpHeaders`), RFC 7797 `b64: false`, Base64URL and RFC 8785 JCS clear-JSON `etsiU`, `cSig` counter-signatures, `sigPSt`, `tstVD`/`anyValData`, multi-LTA renewals, opt-in legacy JAdES-C/X. |
| **ASiC-S & ASiC-E** (CAdES & XAdES) | Supported | **Supported** | B-B through B-LTA, multi-file ASiC-E, `ASiCArchiveManifest` `Rootfile="true"` chaining, standalone timestamp containers, standalone & embedded Evidence Record containers, co-sign & counter-sign (including mixed containers), per-entry LTV, ZIP comment & `META-INF/` fallback heuristics. |
| **Evidence Records (RFC 4998 ASN.1 ERS & RFC 6283 XMLERS)** | Supported (standalone + CAdES/XAdES/ASiC embedded; JAdES embedded not implemented) | **Supported** (standalone + CAdES, XAdES, JAdES, ASiC embedded) | Creation, verification, simple timestamp renewal (RFC 4998 §5.2), hash-tree renewal (RFC 4998 §5.3), and POE extraction into ETSI EN 319 102-1 validation. |

### 2.3 Validation Engine, Revocation, Trusted Lists & Reporting

| Capability | EU DSS 6.5.2 | Firmica | Notes |
| --- | --- | --- | --- |
| **ETSI EN 319 102-1 building blocks** | Supported | **Supported** | `TOTAL_PASSED`, `TOTAL_FAILED`, `INDETERMINATE` with ETSI sub-indications, POE & `BestSignatureTime`, multi-timestamp & ERS POE chaining. |
| **Validation models & path building** | `Shell` / `Chain` / `Hybrid`, backtracking DFS, RFC 5280 | **Supported** | `Shell`, `Chain`, `Hybrid`; backtracking DFS path builder for bridge/cross-certified CAs; `NameConstraints`, `PolicyConstraints`/`PolicyMappings`/`inhibitAnyPolicy`, critical CA extensions. |
| **OCSP & CRL revocation** | Supported | **Supported** | Embedded & opt-in online (HTTP POST/GET OCSP, HTTP CRL); `OnHold`, `ocsp-nocheck`, OCSP `Nonce`, German `CertHash`, `ArchiveCutoff`, indirect/delta/partitioned CRLs, `ExpiredCertsOnCRL`, revocation freshness & `nextUpdate`, CA & TSA certificate revocation. |
| **EU Trusted Lists (ETSI TS 119 612) & Qualification (ETSI TS 119 172-4)** | Supported | **Supported** | LOTL & Member State TSL parsing & XMLDSig verification, OJ pivot rotation & discovery, `TLValidationJob`, `ServiceHistory` temporal intervals, `ServiceInformationExtensions` (`Qualifications`/`CriteriaList`/`AdditionalServiceInformation`), eIDAS Art. 14 MRA equivalence, `TLFreshness` & TSL-signer revocation, `CertificateQualification`, `SignatureQualification`, `TimestampQualification` (`QTSA`/`TSA`). |
| **AIA `caIssuers` fetching** | Supported | **Opt-in** (`--aia-fetch` / `firmica-net`) | SSRF-hardened DER/PEM/PKCS#7 intermediate fetching; disabled unless explicitly enabled. |
| **XML Validation Policy (`constraint.xml`)** | Native | **Supported** | Parses and enforces EU DSS `constraint.xml` (verified directly against official EU DSS 6.5.2 `/policy/constraint.xml`). |
| **Standalone Validators** | `CertificateValidator`, `TimestampValidator`, `EvidenceRecordValidator` | **Supported** (library + CLI + UI) | `validate_certificate`, `validate_timestamp_token`, `validate_evidence_record_standalone` and CLI `verify-cert`, `verify-timestamp`, `verify-er`. |
| **Standardized & DSS Reports** | ETSI TS 119 102-2 XML + DSS `DiagnosticData`, `DetailedReport`, `SimpleReport`, `SimpleCertificateReport` (XML) | **Supported in both XML and JSON** | ETSI TS 119 102-2 V1.4.1 XML verified XSD-valid by EU DSS 6.5.2 `ValidationReportFacade`; optional enveloped XAdES-B-B report signing (`--sign-report`). |

### 2.4 eIDAS 2.0 Formats, Trust Registries & Remote QES

| Capability | EU DSS 6.5.2 | Firmica | Notes |
| --- | --- | --- | --- |
| **CB-AdES (ETSI TS 119 152-1)** | Supported (`dss-cb-ades`) | **Supported** (`firmica-cbades`) | `COSE_Sign1` / `COSE_Sign` B-B/B-T/B-LT/B-LTA, multi-LTA renewal, detached, `cSig` counter-signatures, `x5chain`/`x5t`, `CWT_CLAIMS` `iat`, integer-keyed `bstr`-wrapped `uHeaders`, and RFC 9964 ML-DSA (`-48`/`-49`/`-50`). Bidirectionally cross-validated against EU DSS 6.5.2 `dss-cb-ades`. |
| **Lists of Trusted Entities (LoTE / LoLoTE — ETSI TS 119 602 / TS 119 605)** | Supported (`dss-lote-validation`) | **Supported** (`firmica-validation::lote` + `firmica-net::lote`) | JSON (JAdES/JWS) & XML (XAdES/XMLDSig) verification, temporal `match_trusted_entity_at_time`, EU DSS `XmlLoTEAnalysis` XML/JSON export, SSRF-hardened HTTPS loader, private `0600` disk cache, and `run_lote_validation_job`. |
| **1-QWAC & 2-QWAC (ETSI TS 119 411-5 V2.1.1)** | Supported (`dss-validation`) | **Supported** (`firmica-jades::qwac` + `firmica-validation::qwac` + `firmica-net::qwac`) | `QWAC_1`, `QWAC_2`, `TLS_BY_QWAC_2`, `NOT_QWAC` classification; `TLS-Certificate-Binding-v1` Compact JAdES creation & verification; RFC 6125/9525 SAN matching; opt-in SSRF-hardened TLS + `Link: rel="tls-certificate-binding"` probing; EU DSS QWAC XML/JSON reports. |
| **EAA / QEAA / PuB-EAA / PID (SD-JWT VC, ISO/IEC 18013-5 mdoc, Token Status Lists)** | Supported (`dss-sd-jwt`, `dss-mdoc`, `dss-attestation-revocation-*`) | **Supported** (`firmica-eaa` + `firmica-validation::eaa` + `firmica-net::status_list`) | RFC 9901 SD-JWT VC (`dc+sd-jwt`, recursive `_sd`/`...`, decoys, `kb+jwt`), ISO/IEC 18013-5 mdoc (`IssuerSigned` Tag-24 MSO digests + `DeviceSigned`), IETF JWT & CWT Token Status Lists (1/2/4/8-bit + 16 MiB zip-bomb cap), opt-in issuance/creation, and EUTL/LoTE `QEAA`/`PUBEAA`/`PID`/`EAA` qualification + XML/JSON reports. |
| **Remote QES Signing (CSC API v2.0.0.2 / ETSI TS 119 432)** | — (external integration) | **Supported** (`firmica-net::csc` + `firmica-providers::csc`) | OAuth 2.0 PKCE (`S256`) + PAR (RFC 9126) + RAR (RFC 9396 `type: "credential"`), `/csc/v2/{info,credentials/*,signatures/*}`, **SCAL2** SAD-to-digest verification, leaf-cert output verification, and `RemoteCscSigningKey` (`SigningKey`). Tested against local mock RSSP; live QTSP testing requires external credentials. |

### 2.5 Bidirectional EU DSS 6.5.2 Interoperability Evidence

The offline cross-validation suite (`crates/engine/tests/dss_interop.rs`, run in CI on `ubuntu-latest`) verifies both classic AdES and eIDAS 2.0 / PDF/A artifacts bidirectionally against official EU eSignature DSS 6.5.2:

- **Classic AdES — Firmica → EU DSS 6.5.2 (155 / 155 passed)**: CAdES, XAdES, PAdES, JAdES, ASiC-S, and ASiC-E across B-B/B-T/B-LT/B-LTA, 2nd LTA archive-timestamp renewals, CRL & OCSP LTV embeds, RSA/RSA-PSS/SHA-3/ECDSA/Brainpool/Ed25519/Ed448, co-sign & counter-sign, multi-file ASiC-E, extended properties, Unicode TTF PAdES stamps, pre-existing AcroForm fields, opt-in `adbe.pkcs7.detached`, XSD-valid ETSI TS 119 102-2 reports, and DSS XML/JSON reports.
- **Classic AdES — EU DSS 6.5.2 → Firmica (51 / 51 passed)**: Signatures authored by official EU DSS 6.5.2 across CAdES, XAdES (including legacy `-C`/`-X`/`-XL`/`-A`, Exclusive C14N, enveloping, externally/internally detached), PAdES (including certified DocMDP & TTF-stamped), JAdES (Compact, Flattened, clear-JSON `etsiU`, detached `sigD`), and ASiC-S/ASiC-E (including multi-file & 2nd LTA renewals), cross-validated under the exact official EU DSS 6.5.2 `/policy/constraint.xml` with matching cryptographic validity, `ValidationIndication`, `ValidationSubIndication`, and `BestSignatureTime` (±5 s).
- **eIDAS 2.0 & PDF/A — Bidirectional (`DssEidas2Interop`)**:
  - **Firmica → EU DSS 6.5.2**: CB-AdES B-B (attached & detached), B-T, B-LT, and B-LTA validated by `COSEDocumentValidator`; SD-JWT VC (`dc+sd-jwt`) validated by `SDJWTCompactDocumentValidator`; ISO/IEC 18013-5 mdoc (`IssuerSigned` & `DeviceResponse`) validated by `MdocIssuerSignedDocumentValidator` / `MdocDeviceResponseDocumentValidator`; JWT & CWT Token Status Lists validated by `JWTTokenStatusListValidator` / `CWTTokenStatusListValidator`; signed JSON & XML LoTE validated & parsed by `JsonLoTEValidationTask` / `JsonLoTEParsingTask` / `XmlLoTEValidationTask` / `XmlLoTEParsingTask`; 2-QWAC `TLS-Certificate-Binding-v1` validated by `QWACValidator`; and PDF/A-1b, PDF/A-2b, PAdES-signed PDF/A-2b, and non-PDF/A documents cross-checked against `PDFAStructureValidator` (veraPDF).
  - **EU DSS 6.5.2 → Firmica**: Official `CBAdESService` (B-B attached/detached, B-T, B-LT, B-LTA), `SDJWTService` (`dc+sd-jwt`), and `MdocService` (`IssuerSigned`) artifacts cross-verified by Firmica with exact `ValidationIndication` agreement, plus official EU DSS 6.5.2 `/policy/qwac-constraint.xml` and `/policy/eaa-constraint.xml` parsed by Firmica's XML policy engine.

---

## 3. Explicitly Out of Scope / Deferred

Firmica does **not** currently implement or claim the following:

- **OpenID4VCI / OpenID4VP wallet issuance & presentation protocols**: Firmica verifies and creates EAA/PID artifacts (`SD-JWT VC`, `mdoc`, Token Status Lists) directly, without implementing wallet OIDC4VCI/OIDC4VP transport flows.
- **Draft composite/hybrid PQC algorithms**: Only finalized NIST FIPS 204 ML-DSA and FIPS 205 SLH-DSA are implemented; unfinalized hybrid/composite IETF drafts are deferred.
- **Remote AutoFirma triphase batch servers & network service wrappers**: Remote AutoFirma triphase batch URLs fail closed, and Firmica does not ship Java DSS `dss-rest` / `dss-soap` microservices (it is a client and embeddable Rust library family).
- **Unrestricted XML transforms**: Arbitrary XSLT or full XPath 2.0 evaluation (Firmica intentionally bounds XML transforms to C14N, enveloped-signature, base64, and bounded XPath Filter 2.0 / XPath 1.0 to prevent DoS/XXE).
- **Physical smart-card & live QTSP runtime verification**: Automated CI uses synthetic PKI, SoftHSM2, NSS, Java keystores, OS stores, mock CSC servers, and official EU DSS 6.5.2 Java harnesses; physical DNIe/FNMT/smart-card readers and live public QTSP/EUDI Wallet endpoints are not verified automatically (see [PROVIDER_COMPATIBILITY.md](PROVIDER_COMPATIBILITY.md)).
