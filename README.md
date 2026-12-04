# Firmica

Rust electronic-signature client built with Dioxus 0.7.10 and [Dioxus Components](https://dioxuslabs.com/components/), targeting existing AutoFirma browser integrations.

The Linux, macOS and Windows desktop applications sign local documents and supported AutoScript requests in CAdES, PAdES and XAdES formats with a locally selected certificate. Browser signing requires local TLS setup, browser trust and certificate review. Bare `afirma://sign` invocations support review and cancellation only. Certificate trust, revocation and legal qualification are not validated.

## Build

Use stable Rust, Dioxus CLI **0.7.10**, and the [native platform prerequisites](https://dioxuslabs.com/learn/0.7/guides/platforms/).

```sh
cargo install dioxus-cli --version 0.7.10 --locked
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.129 --locked
cargo xtask preview
cd packages/desktop
dx serve --platform desktop
```

Native applications and shared UI live in `packages/desktop`, `packages/mobile`, `packages/web`, and `packages/ui`. Reusable Rust libraries live in `crates/`.

`firmica-protocol` parses AutoFirma requests and `firmica-transport` supplies the desktop WebSocket and mobile HTTPS paths through separate features. `firmica-core` handles invocation review and, with its `signing` feature, binds consent to a document, certificate and signature format. The three format crates encode signatures through the shared `firmica-signing` key contract. Desktop provider adapters select identities and let `firmica-key-worker` control software and token keys in a companion process where required.

```sh
# From the workspace root:
dx build --package desktop --platform desktop --release
dx build --package web --platform web

# With the corresponding SDKs and native build host:
cd packages/mobile
dx serve --platform android
dx serve --platform ios
```

Desktop, mobile and web bundle the shared UI stylesheet from `packages/ui/assets/firmica.css` through Dioxus. The application UI works offline. The native apps bundle the PDF renderer and render the selected document in a local worker. Run `cargo xtask preview` from the workspace root before a native `dx build` or `dx serve`. The desktop build and bundle tasks generate the renderer automatically.

If an incremental build retains obsolete assets, clear that application's generated output under `target/dx` before packaging.

For Linux document signing, build the application and its companion key worker together from the workspace root:

```sh
cargo xtask build
./target/dx/firmica/debug/linux/app/firmica
# Release application and Debian package (Debian or Ubuntu with dpkg-dev):
cargo xtask bundle
```

The build task stages the worker beside the development executable. Debian packaging uses `dpkg-shlibdeps` from `dpkg-dev` to declare the libraries and minimum versions required by both executables, including WebKitGTK and OpenSSL. Build on the oldest Debian or Ubuntu release you intend to support and use APT to resolve the package dependencies. The `.deb` includes both executables under `/usr/bin`, the `afirma` desktop entry, an icon and the project license notice. File dialogs use a desktop portal with a backend for the current desktop session, or the `zenity` fallback. [Debian shared-library dependencies](https://manpages.debian.org/dpkg-shlibdeps)

On x64 Windows, install the MSVC build tools, WebView2 Runtime, and a patched shared OpenSSL 3 distribution with x64 import libraries. In PowerShell, set its build paths and build from the workspace root:

```powershell
$env:OPENSSL_DIR = 'C:\Program Files\OpenSSL'
$env:OPENSSL_LIB_DIR = "$env:OPENSSL_DIR\lib\VC\x64\MD"
$env:OPENSSL_STATIC = '0'
cargo xtask build
.\target\dx\firmica\debug\windows\app\firmica.exe
# Release portable ZIP:
cargo xtask bundle
```

The ZIP under `target/dx/firmica/bundle/windows/` includes the x64 application and worker, both OpenSSL 3 DLLs, their license, the project license, generated assets and `handler.ps1`. Extract it to a trusted directory and keep its contents together. Install the Evergreen WebView2 Runtime and the x64 Visual C++ Redistributable separately. Rebuild with patched OpenSSL to update the bundled DLLs. [WebView2 Runtime](https://learn.microsoft.com/microsoft-edge/webview2/concepts/distribution), [Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/)

Registration is an explicit per-user step using `handler.ps1`, which resolves the adjacent executable from the script's location. Windows dialogs use `rfd`, and file inputs must be regular files without reparse points.

On macOS 15 or later, install Xcode command-line tools and OpenSSL development libraries, then build natively for Apple Silicon or Intel:

```sh
brew install openssl@3
export OPENSSL_DIR="$(brew --prefix openssl@3)"
cargo xtask build
# Release development bundle:
cargo xtask bundle
```

The macOS packager statically links OpenSSL and places the worker in `Contents/MacOS`. It checks both executables' architecture, deployment target and system library dependencies, then applies ad-hoc signatures. It extracts the architecture-specific ZIP under `target/dx/firmica/bundle/macos/` to verify the relocated app, its resources and its signatures. Extract the whole `.app` into a trusted directory, such as `~/Applications`, and launch it with `open`. The app uses native `rfd` file dialogs. Worker binaries, private TLS entries and new signature files must have no extended ACLs because those grants can bypass POSIX mode restrictions. Rebuild to incorporate OpenSSL security updates.

CI produces ad-hoc signed development bundles. Distribution outside the Mac App Store requires a Developer ID Application certificate, Hardened Runtime and a secure timestamp. Sign the worker before signing the enclosing app, then notarize with Apple's `notarytool` and staple the ticket to the app before creating the final ZIP. [Apple Developer ID](https://developer.apple.com/developer-id/), [Apple notarization workflow](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)

The application declares the `afirma` URL scheme for LaunchServices. Launch the installed application once and select Firmica when the browser asks which application should open `afirma` links. Existing default-handler choices are not changed by Firmica. Cold and warm URL deliveries use the native application event loop. Configure browser TLS using the executable inside the installed bundle:

```sh
"$HOME/Applications/Firmica.app/Contents/MacOS/firmica" tls init --origin https://example.org
"$HOME/Applications/Firmica.app/Contents/MacOS/firmica" tls status
```

## Local signing

Choose English, Spanish or the system language in **Settings**. **Appearance** offers Auto, Light and Dark. Firmica keeps these preferences on this device.

Open **Sign a document** and choose or drop a file up to 16 MiB, then select your certificate before placing the signature. PDFs default to an invisible PAdES signature. Turn on **Visible signature on PDF** to place one or more signature marks on selected pages or all pages, with an AutoFirma-style text template (`$$SUBJECTCN$$`, `$$ISSUERCN$$`, `$$SIGNDATE=...$$`, etc.), optional hand-drawn signature (above or beside the text), and optional border. You can store and manage multiple hand-drawn signatures and text templates—and mark defaults—on this device and under **Settings**. The review previews every signed page before you approve the signature. Other files default to attached CAdES; choose another format under **Format options**.

Open **Verify** to select or drop a signed file, or choose **Verify file** after saving. Firmica checks the integrity of supported PDF, CMS and XAdES signatures offline. For detached CMS, select the exact original file when prompted. PDF results identify signatures over earlier revisions. Certificate trust, revocation and trusted timestamps are reported as unchecked.

The desktop certificate step starts with Windows Current User, macOS Keychain or shared NSS, depending on the platform, and offers direct source switches plus **Other formats** for Java keystores and encrypted PKCS#8. For a `.p12` or `.pfx` file up to 8 MiB, select **.p12 file**, enter its password and choose **Open file**. If the file contains multiple signing identities, choose one from the certificate list, enter a separate entry password if requested, and continue to signature placement. Empty binary documents and PKCS#12 passwords are supported. The desktop entry loader caps each password derivation at one million iterations and applies a cumulative limit during discovery.

Choose **Java keystore** under **Certificate source** to use JKS, CaseExactJKS or JCEKS. Select a file up to 8 MiB, enter the store password and load its entries. Choose a certificate by alias and fingerprint, then enter the entry password and open the review. The worker keeps the authenticated snapshot and unlocks only the selected entry. If opening the entry fails, reload the store to try again. New stores should use a current format such as PKCS#12. JCEKS stores that contain serialized secret-key entries are rejected.

Choose **Encrypted PKCS#8** to pair an encrypted PEM or DER private key with its matching PEM or DER X.509 certificate. An additional certificate file may contain one DER certificate or a PEM bundle. Firmica accepts PBES2 with PBKDF2, up to 1,000,000 iterations, and AES-CBC. The worker rejects a mismatched key before review. Open **Certificates** to view public PEM/DER X.509 and PKCS#7 certificate files without opening a signing session.

On Windows, **Certificate source** also offers **Windows · Current User** and **Windows · Local Machine**. Select a store, then a certificate. Firmica displays its signing algorithm and can refresh the list without opening a private key. Windows may request authorization when you sign after review. Machine-store keys must already be accessible to your account.

On macOS, **Certificate source** also offers **macOS Keychain**. Choose an identity from the current Keychain search list. Refresh and review read certificate metadata. If access is blocked during discovery, unlock the Keychain and refresh. macOS may ask for authorization when you sign.

For Firefox, choose **Firefox profile**, then select a detected profile or pick its directory. The directory must contain `cert9.db` and `key4.db`. Enter the NSS primary password if requested. Firmica opens the software database read-only in the key worker. To use a token configured in Firefox or shared NSS, authorize its module in Firmica’s PKCS#11 settings.

The worker requires NSS 3.98 or later for its own architecture. On Windows it checks the Firefox installation in Program Files, then `NSS\bin` in Program Files. On macOS it checks `/Applications/Firefox.app` and the architecture’s standard Homebrew NSS installation. Linux uses the distribution NSS libraries. **Shared NSS** on Linux selects the first available SQL database in the user NSS, Chromium Snap or system NSS locations.

For a PKCS#11 token, install the compatible module and device driver, then open **PKCS#11 modules** in **Settings**. Choose the library, name the module and explicitly authorize it. Firmica records its resolved path and SHA-256 fingerprint in private application configuration. Configure more modules, enable or disable them, and refresh availability without restarting. After a middleware upgrade changes the library, remove its old entry and authorize the updated module.

Authorize modules from an installation you trust. The fingerprint covers the module file. The operating system resolves its dependent libraries. Keep the module, its parent directories and its dependencies writable only by trusted accounts. The Windows worker holds the verified file open against writes and deletion. On Linux and macOS, the loader opens the path again after verification, so replacing an installation between those operations remains possible. NSS uses the fixed installation paths described above and trusts their dependencies and loader configuration. The worker limits process resources and lifetime.

Under **Certificate source**, choose **PKCS#11 token** and select a certificate. Entries identify their configured module and token. Discovery lists visible certificates without logging in. Enter the token USER PIN, or leave it blank to use a reader with a protected authentication path. Enter the separate signing PIN when the key requires it. Per-signature authentication requires a combined mechanism supported by the token. The worker checks key mechanisms when opening the review and invokes signing only after approval. PINs are never stored in configuration.

Firmica supports RSA PKCS#1 v1.5/SHA-256 with keys of at least 2048 bits and ECDSA P-256/SHA-256. Choose a signature format:

- **CAdES:** attached or detached CMS signatures. Retain the original bytes when choosing detached.
- **PAdES:** incremental PDF approval signatures; earlier revisions remain intact. Choose an invisible signature or place a visible mark on the PDF preview. Encrypted, certified, locked and XFA PDFs are rejected for signing. Signing preserves earlier PDF revisions. Use **Verify** to check signatures in them.
- **XAdES:** enveloped UTF-8 XML, or exact binary content embedded inside the signature (enveloping) or alongside it (internally detached). Enveloped signatures cover canonical XML without comments; this mode rejects DTDs, duplicate/reserved IDs, `xml:base` and existing XML signatures. References and transforms are fixed; no external resources are resolved.

The encoders use baseline B-B building blocks; no conformance assessment, trusted timestamps, long-term validation evidence or signature policies are provided. Output extensions are `.csig`, `.pdf` and `.xsig` respectively.

**Open and review** shows the frozen document's name, size and SHA-256, the certificate's claimed subject/issuer, serial, fingerprint and validity, and the signing choices. The certificate signature, chain trust, revocation and legal qualification remain unchecked. Approval requires acknowledging those unchecked items. **Sign and save** opens a destination dialog. Dismissing it preserves the review. **Cancel** closes the signing session and returns to selection. Reload the PKCS#12 file and enter its password again for a new review. **Stop operation** requests cancellation while Firmica is opening the certificate or signing.

The worker allows up to two minutes for a PKCS#11 opening or signing call that can include middleware authorization. Startup, request transfer, discovery, PKCS#12 work and checked cleanup retain ten-second deadlines. If cancellation requires terminating a worker, Firmica gives termination and reaping a separate ten seconds. Windows and macOS native signing results expire after two minutes. An OS authorization dialog can outlive the operation and may need to be dismissed. Stopping Firmica or its worker prevents publication of a late result. A token may still finish an operation already submitted to the device.

Choose a new destination: existing files and symlinks are never replaced. Output is published only after signing and provider cleanup succeed. Linux and macOS outputs use mode 0600; Windows outputs inherit the destination directory ACL, so choose a private directory. For a detached signature, retain the exact original document alongside the `.csig` file. Firmica previews and signs the snapshot captured when you select the document. Browser requests use the separate browser review flow.

On Windows, **Inspect certificates** can also read the Current User address book, intermediate authorities and roots. These views expose public certificate data only.

## Android local signing

Open **Sign a document**, choose your document, select an identity through Android KeyChain (or an imported certificate), and then configure the signature. Android must already have the identity installed and grant Firmica access. The mobile format options include PAdES, attached and detached CAdES, and enveloped XAdES. Review the document and certificate before you approve. Choose the export location through Android's document picker. Keep the original document for detached CAdES.

Under **Manage certificates**, choose **Import a PKCS#12 file** to keep an identity in Firmica, select a `.p12` or `.pfx` file up to 8 MiB, enter its password, and select the identity to import. The same password must open the file and the selected key entry. Imported keys are stored in the app's Android Keystore namespace. Firmica does not save the password or original container. Set an Android screen lock to import an identity. Firmica prompts for the device credential after you approve each signature. Use **Imported certificate** to reuse a saved identity or **Delete imported identity** to remove its key and certificate from Firmica.

Firmica supports RSA keys of at least 2048 bits and ECDSA P-256. It requests no persistent document grants and exports no private key. Android may deny access if the identity is removed, its grant is revoked or the key needs additional authentication. Activity destruction discards pending approval. Export failures may leave an incomplete file if the chosen document provider denies deletion.


## iOS local signing

After choosing a document, open **Manage certificates** and choose **Import .p12 file** to add an RSA (2048 bits or greater) or ECDSA P-256 identity from a password-protected file up to 8 MiB, then configure the signature. Select the identity to keep in Firmica’s Keychain. Import requires a device passcode. Firmica keeps the key and certificate on the device and discards the container and password. You can select or delete imported identities from the same screen.

Review and approve the document and certificate, then authorize signing with the iOS device-owner prompt. Save the result through the iOS Files picker after the authorization prompt closes. Keep the original document for detached CAdES.

## Mobile browser signing

Firmica supports version 4 signing requests from the pinned AutoScript 1.10.1 on Android and iOS. In Firmica’s home view, approve the exact HTTPS storage destination and the retrieval destination if the document is stored on the intermediate server. Review the document and certificate before approving signing and delivery. A custom URI carries no verified website identity.

Requests can omit the store or request `PKCS12`. On Android, the default offers KeyChain and app-managed identities, while `PKCS12` uses an imported identity. On iOS, both use an identity previously imported into Firmica’s Keychain. Requests cannot supply credentials, aliases or file paths. The review binds the selected certificate, document hash, size, algorithm and format. The session expires 60 seconds after receipt. Cancel before approving to avoid signing, or before authorizing endpoints to avoid any network request.

The transport accepts only HTTPS hostnames with public addresses, validates TLS for the approved host and disables redirects and proxies. Firmica accepts AES-256-CBC with a 16-byte IV. It can read an inline document or retrieve an AES-encrypted request, then return the encrypted certificate and signature through the storage servlet. AES-CBC in this protocol provides no sender authentication. DES-only requests, batch signing, sticky certificates and remote document URLs are unsupported.

The pinned script uses DES for its first indirect request until it processes an AES response. Use an inline request first to establish AES support. Its default Chrome launch on Android targets the official AutoFirma package. The tested Android browser was Firefox. See [provider compatibility](PROVIDER_COMPATIBILITY.md#mobile-autoscript-compatibility) for the simulator and emulator evidence.

## Invocation

On Linux, use the packaged executable with a quoted URI:

```sh
./target/dx/firmica/release/linux/app/firmica 'afirma://sign?ver=4&format=CAdES&algorithm=SHA256withRSA&dat=c3ludGhldGlj'
```

Subsequent invocations are forwarded to the running instance through a private per-user Unix socket. A WSS review expires when its transport stops accepting decisions; asynchronous reconnects preserve the review within the session. Bare URI requests cannot receive a signature: **Reject** cancels, and **Acknowledge review** reports that the operation is unsupported.

On Windows, `firmica.exe "afirma://save?ver=4"` forwards subsequent launches to the running application through a local named pipe restricted to the same logon session. Delivery is acknowledged only after a valid URI enters the bounded application queue; busy or unresponsive instances cause the secondary process to fail. From the extracted Windows bundle, create the private browser TLS profile and register the handler:

```powershell
.\firmica.exe tls init --origin 'https://example.org'
.\firmica.exe tls status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\handler.ps1 -Action Install
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\handler.ps1 -Action Status
# Before removing or moving this bundle:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\handler.ps1 -Action Uninstall
```

Registration adds Firmica to this user's applications and uses the quoted bundle executable for cold launches. Without TLS arguments it first validates the private profile, which the application loads automatically. An existing `afirma` handler and protected Windows default choices are preserved; select Firmica for `afirma` in **Settings > Apps > Default apps** when another application is selected. Uninstall removes only this bundle's registration. Re-register after moving the bundle. Static installation/TLS paths containing percent signs are rejected because Windows uses percent sequences as association placeholders.

Windows stores the profile under the current user's Local AppData known folder in `firmica-config\browser-tls`, separate from WebView2 data. Directories and files have protected ACLs granting access only to that user. Reparse points, public access, mismatched keys, incomplete profiles and invalid or expired identities are rejected. Administrative access remains outside this protection. Browser trust is an explicit import step using the printed CA fingerprint. Registration does not install trust or generate keys. To use an existing TLS identity instead, supply all of `-TlsCertificate`, `-TlsKey` and `-Origin` to `handler.ps1`, or launch with `--tls-cert`, `--tls-key` and `--origin`; its certificate must cover `127.0.0.1` and the requesting browser must trust its issuer.

With an installed Linux package, create the per-user browser TLS profile once, using the exact website origin without a trailing slash:

```sh
firmica tls init --origin https://example.org
firmica tls status
```

The TLS commands work without a graphical session on Linux, macOS and Windows. On Linux, the profile lives in `$XDG_CONFIG_HOME/firmica/browser-tls`, or `$HOME/.config/firmica/browser-tls` when `XDG_CONFIG_HOME` is unset. Its directories are private and its files have mode `0600`. On macOS, the profile lives in `$HOME/Library/Application Support/org.firmica.client/browser-tls`, with the same private directory and file permissions. Setup never replaces an existing profile. It creates a unique CA and a server certificate for `127.0.0.1`, valid for 365 days. The CA includes name constraints for `localhost` and `127.0.0.1`; its signing key is discarded after issuing the server certificate. Only the server key is stored.

Setup prints the public `ca.pem` path and its SHA-256 fingerprint. Check that fingerprint before importing the CA into the intended browser profile for website authentication. In Firefox, use **Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import**. The TLS commands do not install trust entries, change TLS verification or alter URI associations. Keep browser trust scoped to the profile that needs it.

Open **Browser setup** to create the profile, check its status and expiration, and authorize or revoke website origins. This screen shows the public trust certificate path and fingerprint for manual browser import. The packaged `afirma` handler loads the profile automatically, including on a cold browser launch. Origin entries require an exact HTTP(S) origin including any non-default port. Wildcards and paths are rejected. The same list is available from the command line.

```sh
firmica tls origins list
firmica tls origins add https://signing.example.org
firmica tls origins remove https://example.org
```

All origins use the same loopback TLS identity and existing browser trust. Firmica reads the current list for each new listener. Changes take effect on the next listener, after any active listener ends or Firmica quits. Each session stays bound to the origin of its first authenticated message, including when the browser reconnects to retrieve the result. Removing every origin disables new browser sessions.

To renew an expired identity, stop Firmica, move the private `browser-tls` directory aside, and create a new profile. Re-add any other authorized origins. Import the new CA and remove the old browser trust entry, since renewal cannot reuse the discarded CA key. Missing, expired, mismatched or insecure profiles prevent browser signing and can be diagnosed in **Browser setup**.

Explicit TLS settings override the per-user profile. Supply all three options to the first process:

```sh
./target/dx/firmica/release/linux/app/firmica \
  --tls-cert /path/to/test-cert.pem --tls-key /path/to/test-key.pem \
  --origin http://127.0.0.1:8080 \
  'afirma://websocket?v=4&jvc=4&ports=49152,49153,49154&idsession=0123456789abcdef'
```

On Linux, macOS and Windows, protocol 4.x WSS `sign` requests can return a signature after certificate selection and explicit approval. Supported requests contain an inline Base64 document and `algorithm=SHA256withRSA` or `SHA256withECDSA` (P-256 only). WebSocket documents may contain up to 16 MiB of decoded data. The encoded request is bounded by the Base64 size of that document plus 64 KiB of metadata; other parameters together remain limited to 64 KiB. Native OS invocations and control messages retain the 64 KiB limit. A request can omit the store or encode `PKCS12`, `PKCS11`, `WINDOWS`, `APPLE`, `SHARED_NSS`, `MOZ_UNI` or `MOZ_UNI_WITH_OS` in `ksb64`. `JAVA`, `JAVACE` and `JCEKS` enable local Java keystore selection with the corresponding format. Without a store constraint, choose PKCS#12, a Java keystore or a local native source. Requests for the Windows store show Current User and Local Machine identities together, with each certificate labeled by its store. Both Mozilla browser requests show the selected Firefox profile, locally authorized PKCS#11 modules, and the Current User personal store on Windows or Keychain on macOS. Each identity shows its source, and unavailable stores are listed alongside any results found. Configure any needed module or Firefox profile before starting a browser request. Store arguments, including file paths, module names, profile references and credentials, are rejected. Sticky certificate reuse, remote document URLs, precomputed digests, signature policies and unknown options are unsupported. Other operations retain review/cancellation behavior.

AutoScript 1.10.1 advertises `v=4&jvc=4`, which selects asynchronous protocol 4.1 and structured error codes. Older script codes can use synchronous protocol 4 with legacy errors. Signing properties accept UTF-8, comments, and Java property separators such as `mode=explicit` and `mode : explicit`. Escapes, continuations and duplicate keys are rejected. Unsupported sign options return an error before review.

The signing screen shows the browser origin checked by the listener, the requested store, the selected local source and certificate, the document hash and the fixed signing choices. Direct URI invocations do not provide a verified browser origin. **Sign and send to browser** returns the reviewed certificate and signed result to that session after worker cleanup. Navigating away cancels the request. Each bootstrap admits one operation, its result can be retrieved once, and the listener expires after 120 seconds. A new bootstrap can start after the listener ends.

Keep test certificates scoped to the test browser. The headless Chromium test pins an ephemeral public key. The Firefox wire test imports a temporary CA into a disposable profile using `certutil`. The headless tests exercise browser traffic without using the operating-system handler.

Supported format properties are deliberately limited:

| Request format | Extra properties |
| --- | --- |
| `CAdES` | `mode=explicit` (detached, default) or `mode=implicit` (attached) |
| `PAdES` | Invisible by default. A visible appearance requires `signaturePage` (positive, one-based), all four coordinates (`signaturePositionOnPageLowerLeftX`, `signaturePositionOnPageLowerLeftY`, `signaturePositionOnPageUpperRightX`, `signaturePositionOnPageUpperRightY`) and `layer2Text` (printable ASCII, at most 120 characters). The rectangle must fit the page. |
| `XAdES` | `format=XAdES Enveloped`, `XAdES Enveloping` (default) or `XAdES Detached`. These names are also accepted as the request format. Optional `mode=implicit`; explicit/prehashed XML mode is rejected. |

## Verify

Generate the PDF preview assets with `cargo xtask preview`, then use `dx build` to verify asset bundling. The mobile host build checks its host entry point.

```sh
dx build --locked --package desktop --platform desktop
dx build --locked --package mobile --platform desktop --features mobile
cargo fmt --all --check
cargo test --locked -p firmica-core -p xtask -p desktop -p mobile --features firmica-core/signing
cargo test --locked -p firmica-protocol -p firmica-transport --features firmica-transport/desktop
cargo test --locked -p firmica-protocol -p firmica-transport --features firmica-transport/mobile
cargo clippy --locked -p firmica-protocol -p firmica-core -p firmica-transport -p xtask -p ui -p desktop -p mobile --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile --all-targets -- -D warnings
cargo doc --locked -p firmica-protocol -p firmica-core -p firmica-transport --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile --no-deps
```

Rust tests cover signing review, certificate validation, worker cleanup and safe output. Transport tests use the OpenSSL CLI to create ephemeral TLS credentials and exercise authentication, deadlines, replay, message size limits and fragmentation.

On Linux, run the headless browser protocol checks:

```sh
npm ci
npx playwright install --with-deps chromium firefox
cargo build --locked -p firmica-transport --features desktop --example probe
npm run test:autoscript
cargo build --locked -p firmica-protocol --features mobile --example mobile_probe
npm run test:autoscript-mobile
cargo test --locked -p firmica-transport --features desktop --test websocket protocol_41_in_chromium_and_firefox -- --ignored --nocapture
```

The AutoScript test captures the URI emitted by unmodified AutoScript and hands it to a headless Rust peer. The fixture is checksum-verified and cached under `.test-artifacts/`. Set `FIRMICA_AUTOSCRIPT` to an existing copy to use it offline. The Chromium and Firefox wire tests exercise protocol 4.1 outcomes, reconnects and one-time result delivery. Firefox needs `certutil` (NSS tools) for its temporary trust store. Results are saved under `.test-artifacts/protocol41/`.

After building the x86-64 Debian bundle, inspect its dependency metadata, checksums, desktop entry, icon and file permissions with `dpkg-deb`, `md5sum` and `desktop-file-validate`:

```sh
FIRMICA_DEB="$PWD/target/dx/firmica/bundle/linux/deb/firmica_0.1.0_amd64.deb" \
    cargo test --locked -p xtask --test debian -- --ignored
```

Use native acceptance checks for UI and operating-system delivery. The [iOS signing workflow](.github/workflows/ios-signing.yml) exercises synthetic Keychain identities and verifies CAdES, PAdES and XAdES on a simulator. See [provider compatibility](PROVIDER_COMPATIBILITY.md#mobile-providers) for additional Android and iOS acceptance results. Physical-device and smart-card verification are deferred.

### Parser regression corpus and fuzzing

Ordinary CI checks synthetic accepted and rejected inputs for invocation URIs, signing properties, WebSocket messages, worker IPC, PDF and XML preflight, and keystore parsing.

```sh
cargo test --locked --manifest-path fuzz/Cargo.toml --test corpus
```

On Linux, install a C++ compiler and OpenSSL development headers. Use the pinned nightly and `cargo-fuzz` to run a bounded AddressSanitizer session. List the available target names with `cargo +nightly-2026-11-14 fuzz list`.

```sh
rustup toolchain install nightly-2026-11-14 --profile minimal
cargo install cargo-fuzz --locked --version 0.13.2
cargo +nightly-2026-11-14 fetch --locked --manifest-path fuzz/Cargo.toml
target=uri_query
sandbox=$(mktemp -d)
mkdir -p "$sandbox/corpus" "$sandbox/artifacts"
CARGO_NET_OFFLINE=true cargo +nightly-2026-11-14 fuzz run --features libfuzzer "$target" \
  "$sandbox/corpus" "fuzz/corpus/$target" -- \
  -seed=1 -max_len=65536 -runs=20000 -max_total_time=15 -timeout=5 \
  -rss_limit_mb=1024 -malloc_limit_mb=128 -artifact_prefix="$sandbox/artifacts/"
```

The targets parse in memory without spawning workers or opening network connections. Container targets cover JKS, CaseExactJKS, JCEKS, PKCS#12 SafeBags, and encrypted PKCS#8. The PKCS#12 target associates synthetic identities from plaintext safes and checks protection parameters without decrypting them. Keep generated inputs and sanitizer artifacts in the temporary directory. Add a small, synthetic regression to the corpus when it captures a parser behavior worth preserving. To run all targets in GitHub Actions, select **Also run bounded parser fuzzing** when dispatching CI manually.

Dependencies use upstream crates and checked-in lockfiles. CI runs `cargo-audit 0.23.0` with unsoundness denied. The main workspace has two explicit exceptions. The fuzz workspace has none. Run `cargo audit --deny unsound` to see the unfiltered workspace findings and `cargo audit --file fuzz/Cargo.lock --deny unsound` to check the fuzz workspace.

- Dioxus Desktop's Linux GTK 3 and WebKitGTK bindings require `glib 0.18`. The affected `VariantStrIter` API remains present in that dependency, and Firmica has no direct calls to it. The fix starts at `glib 0.20`, outside the GTK 3 bindings' requirement. [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429.html)
- Wry's Android HTML parser, `kuchikiki`, pulls in `rand 0.7.3` through the `selectors` build dependency on `phf_codegen` and `phf_generator`. The generator uses a fixed-seed `SmallRng` for compile-time tables. Its path does not use the affected thread-local RNG. The first patched series starts at `rand 0.8.6`, outside the generator's `0.7` requirement. [RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097.html)

The stable Dioxus 0.7 stack has no compatible lockfile-only fix for either advisory. Recheck the exceptions when upgrading Dioxus or Wry. Run `cargo tree --locked --workspace --target all -i glib@0.18.5` and the same command with `-i rand@0.7.3` to verify the dependency paths. [Dioxus releases](https://github.com/DioxusLabs/dioxus/releases)

The signing libraries can be tested separately from the applications. They require patched OpenSSL development headers and libraries, plus the OpenSSL CLI. Set `OPENSSL_DIR` and, when needed, `OPENSSL_LIB_DIR` for a native installation outside the compiler's search paths. [OpenSSL build requirements](https://docs.rs/openssl/0.10.82/openssl/#building)

```sh
cargo test --locked -p firmica-signing -p firmica-certificates -p firmica-providers -p firmica-cades -p firmica-pades -p firmica-xades -p firmica-key-worker -p firmica-validation
cargo doc --locked -p firmica-signing -p firmica-certificates -p firmica-providers -p firmica-cades -p firmica-pades -p firmica-xades -p firmica-key-worker -p firmica-validation --no-deps
# Java 17+; downloads checksum-pinned, test-only AutoFirma 1.9.1 reference jars:
cargo test --locked -p firmica-cades --test encoding autofirma_reference -- --ignored --test-threads=1
# Poppler and XMLSec (OpenSSL backend) independently verify PDF/XML output:
cargo test --locked -p firmica-pades --test encoding poppler_ -- --ignored
cargo test --locked -p firmica-xades --test encoding xmlsec_ -- --ignored
# With SoftHSM and softhsm2-util installed; use your platform's module path:
FIRMICA_PKCS11_MODULE=/path/to/libsofthsm2.so cargo test --locked -p firmica-key-worker --test pkcs11 -- --include-ignored --test-threads=1
```

PKCS#12 tests cover encrypted containers, multiple identities and chains, distinct entry passwords, malformed input, and message/digest signing. CAdES tests verify attached and detached signatures with the OpenSSL CLI, check certificate binding, and reject modified content. The desktop SoftHSM test exercises signing and verification with synthetic, non-exportable RSA and P-256 keys.

The key-worker library keeps unlocked PKCS#12 keys and PKCS#11 modules in a separate Linux, macOS or Windows process. Linux applies address-space and CPU limits. Windows starts the worker suspended, assigns a job with committed-memory, user CPU and child-process limits, and kills it when the parent loses its job handle. Pipe operations have deadlines, and successful close is required before consuming signatures. The worker library and its provider adapters are available on Linux, macOS and Windows. Windows requests WER no-heap/no-UI reporting; privileged dumps and machine dump policies remain outside that guarantee. API contracts and limits are documented with rustdoc. macOS installs a five-second cumulative CPU limit, disables core files and denies debugger attachment before accepting credentials. Its parent samples physical footprint every 50 ms, terminating and reaping workers above 256 MiB or on accounting failure, including while idle. This is a supervised threshold with possible brief overshoot, rather than a hard allocation cap. Native crash reporting and privileged inspection remain outside this guarantee.

Native worker tests build their process-control fixture through Cargo and locate it from the reported executable path. They check native limit enforcement, blocked pipe deadlines, abandonment, process loss and RSA/P-256 CAdES output independently verified by OpenSSL. The fixture uses synthetic data and never opens a certificate store. After building the desktop application, set `FIRMICA_TEST_WORKER` to the absolute companion executable path and run `cargo test --locked -p desktop --test desktop_signing -- --ignored --test-threads=1` for the desktop signing and cleanup tests. The Linux desktop tests additionally use Poppler `pdfsig` and XMLSec to verify PAdES and XAdES output. On Windows, the ignored test `windows_selection_reviews_and_saves_with_native_keys` adds and removes disposable synthetic identities in the test account's Current User personal store and checks selection, review, signing and publication. On macOS, `keychain_selection_reviews_and_saves_with_native_keys` temporarily adds and then removes a disposable Keychain from the test account's search list.

`firmica-validation` checks local leaf-certificate restrictions for document signing, including validity, key usage, extended key usage, CA usage and private-key usage periods. It accepts the Microsoft Document Signing EKU used by FNMT citizen profiles and blocks certificates declaring the DNIe authentication policy. It rejects unhandled critical extensions and malformed constraints. Issuer signatures, chain trust, revocation and legal qualification remain outside the assessment. [FNMT citizen profiles](https://www.sede.fnmt.gob.es/documents/10445900/10575386/perfiles_certificados_ac_usuarios.pdf), [DNIe certificate profiles](https://www.dnielectronico.es/PDFs/Politicas_de_certificacion_v3.4.pdf)

The `signing` feature of `firmica-core` enables document review and approval. A review binds the selected document bytes, public certificate identity, algorithm and format choices. Signing consumes approval and rechecks the identity, capabilities and certificate restrictions before using the key. The desktop keeps the selected provider and key reference in a `firmica-providers` signing session through review and signing. Checked session cleanup must succeed before publishing output.

Original code targets GPL-3.0-or-later. Third-party dependencies and reference assets retain their own licences.

### CI baseline

CI runs for pull requests and pushes to `main`. The desktop build matrix covers Ubuntu 24.04, x64 Windows, Apple Silicon and Intel macOS. Linux runs independent cryptographic verification, headless browser interoperability and signing against disposable SoftHSM tokens. The separate iOS simulator workflow builds the app and verifies native signing with synthetic keys.

Record the commit SHA, run URLs and attempt numbers when comparing baselines. For a cancelled job, inspect its check annotations and step list. A runner-acquisition error before any steps start has no test logs or artifacts. Retry that job on the same SHA with `gh run rerun RUN_ID --job JOB_ID`. The Linux interoperability job uploads protocol 4.1 evidence as `protocol41-browsers`.

For a ruleset targeting `main`, require a pull request and select GitHub Actions as the expected source of these minimum status checks.

- `audit`, `rust-quality`, `cryptography` and `protocol-interop`
- `build (ubuntu-24.04)`, `build (windows-latest)`, `build (macos-latest)` and `build (macos-15-intel)`

Reserve required checks for jobs that run automatically on every PR. [GitHub required status checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)
