# Certificate provider compatibility

The AutoFirma comparison follows [the pinned desktop source][revision], including its [store identifiers][enum], [factory dispatch][factory], [key entry handling][manager] and [standalone selection][simple]. Firmica’s evidence comes from synthetic fixtures and the native test matrix. Physical-device and smart-card verification are deferred.

## Desktop stores

The [AutoFirma 1.9 installation manual][manual], sections 2 and 9.3, lists Windows 7 through 11 (including 8.1), macOS Big Sur through Ventura, and testing on Ubuntu, Fedora and openSUSE. These are published application-level requirements for 1.9.0. Provider-specific coverage at the pinned source revision depends on the runtime and middleware. The manual also documents missing Windows elliptic-curve identities with older Java builds.

In the algorithm column, **RSA** means RSA PKCS#1 v1.5 and RSASSA-PSS (2048–8192-bit) with SHA-256, SHA-384, or SHA-512 (plus SHA3-256/384/512 in pure-Rust `SoftwareKey` and OpenSSL worker stores; legacy Windows CSP and tokens lacking PSS are restricted to RSA PKCS#1 v1.5). **ECDSA** means NIST P-256/SHA-256, P-384/SHA-384, and P-521/SHA-512 (plus SHA-3, Brainpool P-256r1/P-384r1, Ed25519, Ed448, and strictly opt-in legacy SHA-1/DSA in software stores; Windows CNG, macOS `SecKey`, and NSS Softoken advertise their native SHA-2 subset only). AutoFirma delegates to the selected JCA provider and key. Hardware compatibility depends on the device, middleware and operating system.

| AutoFirma identifier or target | Classification and discovery | Private-key access, authentication and algorithms | Platform and prerequisites | Firmica evidence and required verification |
| --- | --- | --- | --- | --- |
| `PKCS12` / PFX | Signing capable. User opens a file and selects a private-key entry. | Password-protected software key. AutoFirma uses the JCA PKCS#12 store and supports entry password callbacks. Firmica loads the file in its companion worker and supports explicit RSA and P-256 identity selection, with a separate entry password when required. | Desktop Linux, Windows x64, macOS 15+ on Intel or Apple Silicon for Firmica. Linux package compatibility depends on its build distribution. AutoFirma needs a JCA PKCS#12 provider. | Desktop local and browser selection use the loaded snapshot. CI uses synthetic multi-entry PFX files with separate chains and an entry password, and checks review, cleanup and signatures. Android and iOS support import into app-managed stores. See [mobile providers](#mobile-providers). |
| `WINDOWS` | Aggregate. `CAPIUnifiedKeyStoreManager` combines Current User `MY` through SunMSCAPI with available smart-card managers. | Native key handle or delegated card key. Provider-managed authentication or card PIN. Firmica supports RSA through CSP or CNG and P-256 through CNG. | Windows only. AutoFirma needs its Java provider and matching smart-card middleware where applicable. Firmica targets x64 Windows; exact OS/provider floor pending native verification. | Browser requests show Current User and Local Machine personal stores together. Each row retains its owning store and key reference. Windows CI exercises synthetic CSP and CNG signing. Local Machine key use still depends on access to its existing key container. Smart-card support depends on the installed Windows provider and requires device verification. [Windows manager][capi], [key acquisition][cryptacquire], [CNG signing][ncrypt]. |
| `WINADDRESSBOOK`, `WINCA` | AutoFirma exposes public certificates through its auxiliary provider. [Auxiliary store SPI][addressbook]. | Public certificate enumeration. | Windows. | Firmica’s **Certificates** view reads the Current User address book, intermediate and root stores. For Windows system stores, browser signing accepts `WINDOWS` for personal stores. |
| `APPLE` | Aggregate. Apple `KeychainStore` plus preferred smart-card adapters when available. | Keychain identity or delegated card key. Keychain access controls and provider authentication govern access. Firmica target is RSA and P-256 where the native key supports them. | macOS only. AutoFirma needs Apple's JCA provider. Firmica targets macOS 15+ on both architectures, with token requirements tested per configuration. | Apple Silicon CI exercises temporary Keychain identities through desktop selection and signing. Verify each claimed token or hardware-backed combination separately. [Apple manager][apple]. |
| `SHARED_NSS` | Aggregate with a signing-capable internal NSS database and external modules. AutoFirma probes user NSS, Chromium Snap NSS and then system NSS. | SunPKCS11 access to software key or configured module. Database password or module PIN where applicable. Verify RSA and P-256 separately. | Linux only in the factory. Requires compatible NSS/NSPR libraries and profile database; external modules need matching architecture and middleware. Distribution and NSS version coverage varies. | Firmica’s shared NSS locator is Linux-only. Its read-only software provider uses system NSS 3.98 or later. Synthetic NSS fixtures check discovery, signing and cleanup. Authorize external modules independently via Firmica’s PKCS#11 settings. Verify hardware devices separately. [Shared NSS discovery][shared]. |
| `MOZ_UNI` | Aggregate. Firefox profile selection and internal NSS plus profile-configured PKCS#11 modules. | NSS-backed software keys and token handles under their module policy. Firefox Primary Password or token PIN when required. Verify RSA and P-256 separately. | Linux, Windows and macOS source paths. NSS/NSPR and readable profile data required. Firefox installations must provide a matching architecture and a readable SQL database. | Local Firefox software database selection on Linux, Windows and macOS. Choose a detected profile or its directory explicitly. NSS 3.98 or later must be available from a supported installation. The worker opens the software slot read-only and excludes external modules from the profile. Synthetic SQL profiles exercise RSA and P-256 signing, cleanup and unchanged database files on Linux, Windows and macOS. [Mozilla discovery][mozilla], [unified manager][moz-unified]. |
| `MOZ_UNI_WITH_OS` | Aggregate. Firefox/NSS and external modules plus Windows or macOS native store where applicable. No additional OS store is added on Linux. | Inherits key access, authentication, hardware support and algorithms from component stores. | Same platform and runtime dependencies as the component stores. | Both Mozilla browser identifiers combine the selected Firefox profile with authorized PKCS#11 modules. Windows adds the Current User personal store and macOS adds Keychain. Linux adds no separate system store. [Combined manager][moz-os]. |
| `PKCS11` | Signing capable. AutoFirma loads a selected native module through SunPKCS11 and can select a slot. | Module-backed software or non-exportable key. Module login/PIN, including per-operation authentication when required. Firmica RSA and P-256 depend on mechanisms, key attributes and policy. | Desktop with compatible module, architecture and vendor runtime. OS/version coverage is per module. | Firmica loads explicitly authorized modules in the controlled worker. The local configuration records absolute resolved paths and fingerprints, and the worker checks the selected file before loading. Linux SoftHSM tests cover visible certificates, non-exportable RSA and P-256, host and context PINs, checked cleanup and all three signature formats. The controlled worker bounds combined authentication and signing calls to two minutes. Cancellation prevents publication while a device may finish already submitted work. Verify protected reader input, live device removal and module loading from packaged Windows and macOS builds with each claimed device. |
| `JAVA` / JKS and `JAVACE` / CaseExactJKS | Signing capable for private-key entries. File selection followed by JCA alias lookup. CaseExactJKS preserves case distinctions. | Software private key, store and entry passwords. Target RSA and P-256 for supported protections. | Desktop with compatible JCA implementation in AutoFirma. Firmica uses its desktop worker and needs no Java runtime for import. | Uses the controlled desktop worker with separate store and entry passwords. OpenJDK keytool fixtures verify RSA/P-256, case-sensitive alias distinctions, public-only entries, corruption handling and independent signatures. Browser identifiers `JAVA` and `JAVACE` enable local file selection. [File key entry handling][file]. |
| `JCEKS` | Signing capable for private-key entries. File and JCA alias selection. | Software private key with store and entry passwords. Target RSA and P-256; secret-key entries do not sign documents. | Desktop with compatible JCEKS provider and protection algorithms. Firmica uses its desktop worker and needs no Java runtime for import. | Uses the controlled desktop worker for SunJCE private keys protected with PBEWithMD5AndTripleDES (up to 1,000,000 iterations) or the legacy JKS protector. Serialized secret-key entries fail closed. OpenJDK fixtures verify RSA/P-256 and separate passwords. Browser `JCEKS` enables local file selection. [Java dispatch][manager]. |
| `SINGLE` / PKCS#7 or X.509 | Public certificates. AutoFirma file route uses its SingleCert SPI. | No private key, authentication or signing algorithms. | Desktop. AutoFirma bundles a SingleCert provider. Firmica targets its desktop package platforms. | Desktop inspection accepts PEM and DER, lists X.509 and PKCS#7 certificates, and exposes no signing capability. Tests cover OpenSSL-generated collections and rejection when opening a signing session. No physical device needed. [SingleCert SPI][single]. |
| Encrypted PKCS#8 / PEM | Additional Firmica assessment. No separate store identifier in the pinned factory. | Software key plus matching certificate and password. Assess RSA and P-256 with bounded protection parameters. | Desktop local signing with PBES2, PBKDF2 and AES-CBC. Additional certificates may be supplied as PEM or DER. | OpenSSL-generated RSA and P-256 fixtures cover PEM and DER, matching certificates, malformed or unencrypted keys, wrong passwords and cleanup. No physical device needed. |

### Browser store selection

| `ksb64` identifier | Signing sources |
| --- | --- |
| Omitted | Local PKCS#12, Java keystores and native sources available on the platform. |
| `PKCS12`, `JAVA`, `JAVACE`, `JCEKS` | Local file selection for the requested store family. |
| `WINDOWS` | Windows Current User and Local Machine personal stores, with each identity labeled by source. |
| `APPLE` | macOS Keychain. |
| `SHARED_NSS` | Linux shared NSS. |
| `MOZ_UNI`, `MOZ_UNI_WITH_OS` | Selected Firefox profile and authorized PKCS#11 modules. Adds Current User personal on Windows and Keychain on macOS. |
| `PKCS11` | Locally authorized modules on the desktop. |

The browser specifies a store family. The user chooses the locally available identity, and Firmica labels its actual source. A combined store can show usable results alongside an unavailable source. Browser signing rejects other store identifiers, store arguments and supplied credentials.

### NSS runtime

The selected directory must hold an NSS SQL database with `cert9.db` and `key4.db`. Use NSS 3.98 or later with the worker’s architecture. Linux uses system NSS. Windows checks Firefox in Program Files and then `NSS\bin` under Program Files. macOS checks `/Applications/Firefox.app` and the standard Homebrew NSS location for its architecture. The chosen installation and its dependencies must be trusted. Use Firmica’s PKCS#11 settings to authorize tokens separately.

### Review and authentication

Selection fixes the document bytes, certificate, algorithm and options through review. A file container may require separate store and entry passwords. Native stores may prompt after approval. Firmica checks the key and certificate again before signing, verifies signatures against the reviewed leaf and requires worker cleanup before publishing. Cancellation or expiry discards a late result. Dismiss any native authorization prompt that stays open.

The default pre-signing local assessment checks leaf validity, key usage and supported certificate policies without network access. Full RFC 5280 chain validation, OCSP/CRL revocation, ETSI TS 119 612 TSL/LOTL verification and ETSI TS 119 172-4 qualification evaluation are handled separately in Firmica's verification layer when trust anchors, TSLs or explicit online checks are supplied (see [COMPATIBILITY.md](COMPATIBILITY.md)).

### Windows hardware checks

Physical smart cards and hardware KSPs require manual verification. Use a standard user account and record the Windows build, architecture, store, device and card generation, reader, middleware or minidriver version, CSP or KSP, certificate role and algorithm for each result.

- Discover and refresh with the device present and absent. Check that browsing the store and opening review never display a PIN prompt. Confirm that the document-signing identity is distinguishable from any authentication certificate and that the latter cannot be used when its policy prohibits document signing.
- Approve signing and observe provider authorization on each supported path. Verify CAdES, PAdES and XAdES output against the selected certificate with an independent verifier. Check that a machine-store key works only when its existing key permissions allow the current user to use it.
- Cancel review, dismiss provider authorization, and request **Stop** while the provider is prompting. Dismiss the native dialog if it remains open. Remove the device between review and signing and during authorization. Confirm that none of these cases publishes a signature, and that a new selection works after reinsertion and refresh.

### macOS hardware and authorization checks

Use the signed application bundle and record the macOS build and architecture, bundle signing identity, Keychain or device, token or reader model, middleware version, certificate role and signing algorithm.

- Refresh and open review with a locked Keychain or a physical token. Confirm that browsing and review do not trigger authorization. Check the selected identity and certificate fingerprint against Keychain Access or the token middleware.
- Approve signing with the device or ACL-protected key. Record when macOS displays its authorization dialog. Verify the saved CAdES, PAdES and XAdES signatures independently against the selected certificate.
- Deny or dismiss authorization, request **Stop** during the prompt, and remove a token after review or during authorization. Confirm that output is withheld and that a fresh selection works after unlocking or reinserting the device. Check the authorization policy again after relaunching the signed bundle.

## Specialized smart cards

The pinned [AutoFirma dependency file][pom] selects JMulticard 2.1. The [Java driver dispatch][java-card], [preferred adapter registration][preferred-cards] and [known middleware list][known-cards] identify code paths, not a record of successful signing. No physical-card combinations are verified in Firmica at this baseline. For each claim, record the card generation, reader, middleware or driver version, OS and architecture, certificate role, algorithm, and signing result.

| AutoFirma identifier | Classification and discovery | Private-key access and authentication | Platform, prerequisites and verification gaps |
| --- | --- | --- | --- |
| `DNIEJAVA` | Specialized adapter for DNIe and FNMT-TIF. JMulticard `DnieProvider`, also used as a preferred adapter in combined stores. | On-card signing with PIN and card workflow callbacks. Certificate roles differ. Firmica blocks its known DNIe authentication policy and must verify RSA with the document-signing certificate. P-256 requires device evidence. | Desktop with a supported reader, PC/SC and JMulticard for the Java route. Generation and OS coverage pending. Use policy fixtures plus physical DNIe and TIF on every claimed native or middleware path. |
| `CERES` | Specialized adapter for legacy FNMT-RCM CERES via JMulticard `CeresProvider`. | On-card signing with PIN. Verify RSA against the actual card and driver; P-256 requires device evidence. | Desktop with supported reader and PC/SC. Exact generations, OS versions and native replacement path pending. Test a legacy device independently of CERES 4.30. |
| `CERES_430` | Specialized adapter. Factory routes it through configurable JMulticard `DnieProvider` with `allowAnotherCards=true` where available. | On-card signing with smart-card callbacks and PIN. Verify RSA and document-signing certificate selection; P-256 requires device evidence. | Desktop with supported reader and PC/SC. AutoFirma also lists Windows FNMT middleware. Verify CERES 4.30 and later generations individually, including middleware and OS version. |
| `SMARTCAFE` | Specialized adapter for G&D SmartCafe with a PKCS#15 applet via JMulticard `SmartCafeProvider`. | On-card key and PIN. Algorithm and applet coverage pending. | Desktop with reader and PC/SC. Assess supported native middleware or a narrow adapter and verify with a physical card. |
| `KNOWN_SMARTCARDS` | Aggregate used by the Windows manager. The [module list][known-cards] probes FNMT-CERES, Atos CardOS, TUI (UMU/Gemalto) and SafeSign and stops after the first successful card initialization. | Delegates PIN and private-key operations to the loaded PKCS#11 module. Algorithm coverage follows the module and token. | The pinned paths point to Windows vendor libraries. A configured module can use the generic provider where available. Verify each claimed card and middleware version physically. |
| `TEMD` | Unsupported by the pinned factory and base manager. The enum names the Ministry of Defence card with `PKCS11` metadata. | No dedicated key path or algorithm demonstrated by this identifier. | An independently configured module may be viable. Requires documented middleware, supported platform/version and a physical card before any claim. |
| `OTHER` | Unsupported as a standalone factory route. Generic enum value with no provider mapping. | No private-key, authentication or algorithm contract. | No separate Firmica backend planned for this identifier. |

### Existing Firmica provider paths to verify

| Device | First path to check | Evidence still needed |
| --- | --- | --- |
| DNIe 2.0, 3.0 and 4.0 | Windows Current User `MY` with the official Cardmodule. On Linux and macOS, authorize the official DNIe PKCS#11 module. [DNIe technical requirements][dnie-platform] | Test each card generation and reader interface separately. The JMulticard 2.1 factory distinguishes DNIe 2.0 and has a shared 3.0/4.0 driver and a separate NFC path. This describes AutoFirma's dependency, not Firmica's support. [JMulticard factory][jmulticard-factory] |
| FNMT-TIF, legacy CERES and CERES 4.30 or later | Check the FNMT MultiCard module for the exact OS, architecture and card before authorizing it in Firmica. Test a Windows native-store route separately if the middleware exposes the key there. [FNMT distribution][fnmt-middleware] | Record separate results for TIF and each CERES generation. The legacy and 4.30 routes use different JMulticard providers. |
| G&D SmartCafe PKCS#15 | Check whether the issuer supplies a compatible module for the exact applet or whether the OS exposes the signing key through its native store. | The pinned AutoFirma route uses JMulticard's SmartCafe provider. A Firmica middleware path is still unverified. |
| Atos CardOS, TUI and SafeSign | Authorize the issuer's supported module for the exact card and platform. Evaluate OpenSC only for models documented by OpenSC. [OpenSC hardware list][opensc-hardware] | Record the specific card, reader and middleware combination. The OpenSC hardware list treats Spanish eID support as unclear or incomplete. |

macOS Keychain is also a candidate when token middleware exposes a usable identity through the Keychain search list. Test it independently of the PKCS#11 route. Firmica uses the existing providers for these checks.

### Physical acceptance

- Record the card generation, reader model and interface, middleware version, OS and architecture, provider, certificate role and algorithm. Use a synthetic document. Keep PINs, card identifiers and certificate data out of the test record.
- With the card inserted, refresh the source and confirm the signing certificate is selectable. If a DNIe authentication certificate is visible, confirm it cannot enter signing review. The automated SoftHSM fixture checks this policy with the DNIe signing and authentication OIDs.
- Approve and independently verify a signature. Record whether authentication uses the host, a protected reader or a provider prompt, and whether it repeats for each signature. Exercise cancellation without guessing PINs on a real card.
- With two readers attached, confirm each selection identifies the intended card and certificate. Remove the selected card after review, then repeat during authorization where supported. Confirm signing produces no output on removal or cancellation. Reinsert the card and start a fresh review to check recovery and cleanup.

No physical device combination has been verified in Firmica yet. Use the device evidence above before adding a dedicated adapter or claiming support for a specific combination.

## Mobile providers

Firmica uses the platform credential APIs for Android and iOS. This table describes Firmica’s implementation and evidence.

| Target | Discovery, private key and authentication | Platform and prerequisites | Firmica evidence and required verification |
| --- | --- | --- | --- |
| Android system [KeyChain][android] | The system chooser grants access to the selected alias. Firmica reads its certificate chain and uses JCA for RSA or P-256 without exporting the key. | Android API 28+. Install the identity in Android first. | API 35 emulator acceptance used the system alias chooser and Android document pickers to export a CAdES signature independently verified with OpenSSL. Physical-device revocation and hardware behavior remain to be verified. |
| Android application-managed PKCS#12 | Explicit document selection, native password prompt and identity selection. Firmica checks RSA and P-256 keys against the selected leaf, imports them into app-scoped Android Keystore, and requests device-credential authorization after review. | Android API 28+ with a secure screen lock and PKCS#12 protections supported by the device provider. Hardware protection depends on the device. | API 35 emulator tests reopened and deleted both identities from a synthetic container and confirmed that signing required the device credential. Interactive acceptance exercised file import, the credential prompt, and PAdES and XAdES exports independently verified with Poppler and XMLSec. Dismissing the credential prompt returned to the app without creating a signature. Physical-device testing remains pending. |
| iOS application-managed identities | Import RSA (2048 bits or greater) or P-256 from PKCS#12. Firmica stores the selected key in its device-only Keychain, lists its certificate, and requests device-owner authorization before local document signing with `SecKey`. Use the iOS document pickers to import and export. | iOS 14+ with an app-scoped Keychain and a device passcode. [PKCS#12 import][apple-import], [SecKey signing][apple-sign]. | The simulator workflow checks Keychain storage and deletion and verifies CAdES, PAdES and XAdES. A separate iOS 26.2 simulator test reopened a stored RSA identity after restart, approved with simulated Face ID and saved through Files. OpenSSL verified the CAdES result against the selected certificate and original document. [iOS authorization and export evidence][ios-export]. |

### Mobile AutoScript compatibility

The pinned AutoScript 1.10.1 version 4 flow uses an HTTPS intermediate server. Firmica accepts inline documents and AES-256-CBC retrieval with a 16-byte IV. It authorizes the displayed storage URL and optional retrieval URL before communicating. TLS verifies the hostname and connects only to checked public DNS addresses, with redirects and proxies disabled. The URI and AES payload do not establish the website’s identity. The session expires after 60 seconds and accepts one delivery.

Android defaults to the system KeyChain or an app-managed identity, while the `PKCS12` identifier restricts selection to imported identities. iOS resolves both supported store choices to an imported Keychain identity. The user approves the review separately from endpoint authorization. Cancellation before endpoint authorization sends nothing. Declining a request in an active, authorized session can send a cancellation outcome.

The pinned script can send DES on its first indirect request. An inline request completed with AES enables AES retrieval for subsequent requests in the same page. Firmica rejects DES-only requests, non-signing operations, unsupported store families, and options such as sticky certificates or remote document URLs. The pinned script’s Android Chrome route targets the official AutoFirma package.

With synthetic RSA identities, Firefox on an Android API 35 emulator returned valid CAdES from cold and warm inline launches and from indirect AES retrieval. Safari on iOS simulators returned valid CAdES through the browser callback. These fixture tests used an isolated HTTPS server and scoped test trust. [Apple Silicon Safari run][ios-browser-arm] and [Intel Safari run][ios-browser-intel].

[revision]: https://github.com/ctt-gob-es/clienteafirma/commit/bd9254be70004be095b1251b5a4af15b9d392dd9
[ios-export]: https://github.com/Juanbanpar/firmica/actions/runs/46408384031
[ios-browser-arm]: https://github.com/Juanbanpar/firmica/actions/runs/46510130895
[ios-browser-intel]: https://github.com/Juanbanpar/firmica/actions/runs/46512313201
[android]: https://developer.android.com/reference/android/security/KeyChain
[apple-import]: https://developer.apple.com/documentation/security/secpkcs12import(_:_:_:)
[apple-sign]: https://developer.apple.com/documentation/security/seckeycreatesignature(_:_:_:_:)
[cryptacquire]: https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptacquirecertificateprivatekey
[ncrypt]: https://learn.microsoft.com/windows/win32/api/ncrypt/nf-ncrypt-ncryptsignhash
[enum]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/AOKeyStore.java
[factory]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/AOKeyStoreManagerFactory.java
[manager]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/AOKeyStoreManager.java
[simple]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-simple/src/main/java/es/gob/afirma/standalone/SimpleKeyStoreManager.java
[capi]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/CAPIUnifiedKeyStoreManager.java
[addressbook]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-keystores-capiaddressbook/src/main/java/sun/security/mscapi/KeyStoreAddressBook.java
[apple]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/AppleKeyStoreManager.java
[shared]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-keystores-mozilla/src/main/java/es/gob/afirma/keystores/mozilla/shared/SharedNssUtil.java
[mozilla]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-keystores-mozilla/src/main/java/es/gob/afirma/keystores/mozilla/MozillaKeyStoreUtilities.java
[moz-unified]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-keystores-mozilla/src/main/java/es/gob/afirma/keystores/mozilla/MozillaUnifiedKeyStoreManager.java
[moz-os]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-keystores-mozilla/src/main/java/es/gob/afirma/keystores/mozilla/MozillaUnifiedWithOSKeyStoreManager.java
[file]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/FileKeyStoreManager.java
[single]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-keystores-single/src/main/java/es/gob/afirma/keystores/single/SingleCertKeyStore.java
[pom]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/pom.xml
[java-card]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/AOKeyStoreManagerHelperFullJava.java
[preferred-cards]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/KeyStoreUtilities.java
[known-cards]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-core-keystores/src/main/java/es/gob/afirma/keystores/SmartCardUnifiedKeyStoreManager.java
[manual]: https://firmaelectronica.gob.es/content/dam/firmaelectronica/ciudadanos/descargas/pdf/AF-manual-instalacion-usuarios-ES%20v1-9.pdf

[dnie-platform]: https://www.dnielectronico.es/PortalDNIe/PRF1_Cons02.action?pag=REF_1009
[jmulticard-factory]: https://github.com/ctt-gob-es/jmulticard/blob/v2.1/jmulticard/src/main/java/es/gob/jmulticard/card/dnie/DnieFactory.java
[fnmt-middleware]: https://www.sede.fnmt.gob.es/stceres
[opensc-hardware]: https://github.com/OpenSC/OpenSC/wiki/Supported-hardware-(smart-cards-and-USB-tokens)
