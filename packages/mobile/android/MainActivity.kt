package dev.dioxus.main

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.CancellationSignal
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.Settings
import android.security.KeyChain
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.text.InputFilter
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.webkit.WebView
import androidx.activity.OnBackPressedCallback
import android.util.Log
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.cert.X509Certificate
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

typealias BuildConfig = org.firmica.client.BuildConfig

class MainActivity : WryActivity() {
    override val handleBackNavigation: Boolean = false
    private var signingView: WebView? = null
    @Volatile private var lastSigningExport: Uri? = null
    private val documents = SigningDocuments(this, ::signingRequestActive)
    private val signingKeys = AndroidSigningKeys(this, ::signingRequestActive)
    private var signingSession = 0L
    private var picker: DocumentRequest? = null
    private var abandonedExport = -1
    private var credentialRequest: Pair<Long, Int>? = null
    private var credentialResult: Pair<Long, Int>? = null
    private var resumedForSigning = false
    private var activeDialog: Pair<Long, AlertDialog>? = null
    private val handler = Handler(Looper.getMainLooper())
    private val nfcLock = Any()
    private var activeNfcRequest = 0L
    private var activeIsoDep: Pair<Long, IsoDep>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            private var pending = false

            override fun handleOnBackPressed() {
                if (pending) return
                val view = signingView
                if (view == null) {
                    leave()
                    return
                }
                pending = true
                view.evaluateJavascript("""
                    (() => {
                        const back = document.querySelector('[data-native-back]:not(:disabled)');
                        if (back) { back.click(); return true; }
                        return document.querySelector('.mobile-shell[data-focused="true"]') !== null;
                    })()
                """.trimIndent()) { consumed ->
                    pending = false
                    if (consumed == "true" || isFinishing || isDestroyed) return@evaluateJavascript
                    if (view.canGoBack()) view.goBack() else leave()
                }
            }

            private fun leave() {
                isEnabled = false
                onBackPressedDispatcher.onBackPressed()
                if (!isFinishing && !isDestroyed) isEnabled = true
            }
        })
        signingSession = attachSigningActivity()
        abandonedExport = savedInstanceState?.getInt(EXPORT_REQUEST, -1) ?: -1
        if (abandonedExport >= 0) nextPickerCode.accumulateAndGet(abandonedExport + 1, ::maxOf)

        // Do not replay a launch intent when Android recreates the activity.
        if (savedInstanceState == null) deliver(intent)
    }

    override fun onWebViewCreate(webView: WebView) {
        signingView = webView
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        deliver(intent)
    }

    override fun onPostResume() {
        super.onPostResume()
        resumedForSigning = true
        deliverCredentialResult()
    }

    override fun onPause() {
        resumedForSigning = false
        disableNfcReaderInternal()
        super.onPause()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(EXPORT_REQUEST, picker?.takeIf { it.output != null }?.code ?: abandonedExport)
    }

    override fun onDestroy() {
        disableNfcReaderInternal()
        detachSigningActivity(signingSession)
        picker = null
        credentialRequest = null
        credentialResult = null
        activeDialog?.second?.dismiss()
        super.onDestroy()
    }

    @Suppress("unused")
    private fun openSigningDocument(request: Long, limit: Int) {
        openDocumentPicker(request, Intent.ACTION_OPEN_DOCUMENT, "*/*", null, null, limit = limit)
    }

    @Suppress("unused")
    private fun exportSigningDocument(request: Long, filename: String, mime: String, bytes: ByteArray) {
        if (bytes.isEmpty() || bytes.size > MAX_EXPORT_BYTES) {
            reportSigningResult(request, FAILED, null, null, null)
            return
        }
        openDocumentPicker(request, Intent.ACTION_CREATE_DOCUMENT, mime, filename, bytes)
    }

    private fun openDocumentPicker(
        request: Long,
        action: String,
        mime: String,
        filename: String?,
        output: ByteArray?,
        importSpanish: Boolean? = null,
        limit: Int = MAX_DOCUMENT_BYTES,
    ) = runOnUiThread {
        if (!signingRequestActive(request)) return@runOnUiThread
        if (picker != null) {
            reportSigningResult(request, FAILED, null, null, null)
            return@runOnUiThread
        }
        val intent = Intent(action).addCategory(Intent.CATEGORY_OPENABLE).setType(mime)
        if (filename != null) intent.putExtra(Intent.EXTRA_TITLE, filename)
        val code = nextPickerCode.getAndIncrement()
        picker = DocumentRequest(request, code, output, importSpanish, limit)
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, code)
        } catch (_: RuntimeException) {
            picker = null
            reportSigningResult(request, FAILED, null, null, null)
        }
    }

    @Deprecated("WryActivity uses the platform Activity result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == abandonedExport) {
            abandonedExport = -1
            if (resultCode == Activity.RESULT_OK) {
                documents.writable(data)?.let { uri -> Thread { documents.delete(uri) }.start() }
            }
            return
        }
        credentialRequest?.takeIf { it.second == requestCode }?.let { (request, _) ->
            credentialRequest = null
            credentialResult = request to if (resultCode == Activity.RESULT_OK) AUTHORIZED else CANCELLED
            deliverCredentialResult()
            return
        }
        val selected = picker?.takeIf { it.code == requestCode } ?: return
        picker = null
        if (resultCode != Activity.RESULT_OK) {
            reportSigningResult(selected.request, CANCELLED, null, null, null)
            return
        }
        val uri = if (selected.output == null) {
            data?.data?.takeIf { it.scheme == "content" }
        } else {
            documents.writable(data)
        }
        if (uri == null) {
            reportSigningResult(selected.request, FAILED, null, null, null)
            return
        }
        if (selected.importSpanish != null) {
            askImportPassword(selected.request, uri, selected.importSpanish)
            return
        }
        Thread {
            if (selected.output == null) {
                try {
                    check(signingRequestActive(selected.request))
                    val bytes = documents.read(selected.request, uri, selected.limit)
                    reportSigningResult(selected.request, DOCUMENT, documents.name(uri), bytes, null)
                } catch (_: DocumentTooLarge) {
                    reportSigningResult(selected.request, TOO_LARGE, null, null, null)
                } catch (_: Exception) {
                    reportSigningResult(selected.request, FAILED, null, null, null)
                }
            } else {
                completeExport(selected.request, uri, selected.output)
            }
        }.start()
    }

    private fun deliverCredentialResult() {
        if (!resumedForSigning || credentialResult == null) return
        // Wait for the Wry view to resume before waking the pending Dioxus task.
        window.decorView.postOnAnimation {
            if (!resumedForSigning || isDestroyed) return@postOnAnimation
            val (request, result) = credentialResult ?: return@postOnAnimation
            credentialResult = null
            reportSigningResult(request, result, null, null, null)
        }
    }

    @Suppress("unused")
    private fun showSigningExport(share: Boolean, spanish: Boolean) = runOnUiThread {
        val uri = lastSigningExport ?: return@runOnUiThread
        try {
            val mime = contentResolver.getType(uri) ?: "application/octet-stream"
            val intent = if (share) {
                Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
            } else {
                Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime)
            }
            intent.clipData = android.content.ClipData.newRawUri("Firmica", uri)
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            startActivity(if (share) Intent.createChooser(intent, null) else intent)
        } catch (_: RuntimeException) {
            val text = if (spanish) "No se pudo abrir la copia firmada." else "Could not open the signed copy."
            android.widget.Toast.makeText(this, text, android.widget.Toast.LENGTH_SHORT).show()
        }
    }

    @Suppress("unused")
    private fun openExternalPdfPreview(displayName: String, bytes: ByteArray): Boolean {
        if (bytes.isEmpty() || bytes.size > 21 * 1024 * 1024) return false
        return try {
            val dir = java.io.File(cacheDir, "pdf-preview")
            if (!dir.exists()) dir.mkdirs()
            dir.listFiles()?.forEach { old -> runCatching { old.delete() } }
            val tokenBytes = ByteArray(16)
            SecureRandom().nextBytes(tokenBytes)
            val token = tokenBytes.joinToString("") { "%02x".format(it) }
            val fileName = "$token.pdf"
            val target = java.io.File(dir, fileName)
            target.writeBytes(bytes)
            target.setReadOnly()

            val stem = displayName
                .substringAfterLast('/')
                .substringAfterLast('\\')
                .substringBeforeLast('.')
                .filter { it.isLetterOrDigit() || it == '-' || it == '_' }
                .take(40)
                .ifEmpty { "document" }
            val safeDisplay = "$stem.pdf"
            PdfPreviewProvider.registerDisplayName(fileName, safeDisplay)

            val uri = Uri.Builder()
                .scheme("content")
                .authority("$packageName.pdfpreview")
                .appendPath(fileName)
                .build()
            runOnUiThread {
                try {
                    val intent = Intent(Intent.ACTION_VIEW)
                        .setDataAndType(uri, "application/pdf")
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    intent.clipData = android.content.ClipData.newRawUri(safeDisplay, uri)
                    startActivity(intent)
                } catch (_: RuntimeException) {
                    // No PDF viewer installed or chooser dismissed.
                }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun completeExport(request: Long, uri: Uri, bytes: ByteArray) {
        try {
            val displayName = runCatching { documents.displayName(uri) }.getOrNull()
            documents.write(request, uri, bytes)
            lastSigningExport = uri
            if (reportSigningResult(request, EXPORTED, displayName, null, null)) return
            lastSigningExport = null
        } catch (_: Exception) {
            // Attempt to remove an incomplete file created by the document picker.
        }
        documents.delete(uri)
        reportSigningResult(request, FAILED, null, null, null)
    }

    @Suppress("unused")
    private fun chooseSigningAlias(request: Long) = runOnUiThread {
        if (!signingRequestActive(request)) return@runOnUiThread
        try {
            val callback = android.security.KeyChainAliasCallback { alias ->
                if (alias == null) {
                    reportSigningResult(request, CANCELLED, null, null, null)
                } else {
                    Thread {
                        try {
                            check(signingRequestActive(request))
                            val chain = KeyChain.getCertificateChain(applicationContext, alias)
                                ?: error("Certificate unavailable")
                            check(chain.size in 1..32)
                            reportIdentity(request, SigningEntry(alias, chain, ""), managed = false)
                        } catch (_: Exception) {
                            reportSigningResult(request, FAILED, null, null, null)
                        }
                    }.start()
                }
            }
            KeyChain.choosePrivateKeyAlias(this, callback, arrayOf("RSA", "EC"), null, null as Uri?, null)
        } catch (_: RuntimeException) {
            reportSigningResult(request, FAILED, null, null, null)
        }
    }

    @Suppress("unused")
    private fun importSigningIdentity(request: Long, spanish: Boolean) {
        openDocumentPicker(request, Intent.ACTION_OPEN_DOCUMENT, "*/*", null, null, spanish)
    }

    private fun askImportPassword(request: Long, uri: Uri, spanish: Boolean) {
        if (!signingRequestActive(request)) return
        try {
            check(getSystemService(KeyguardManager::class.java).isDeviceSecure)
        } catch (_: Exception) {
            reportSigningResult(request, SCREEN_LOCK_REQUIRED, null, null, null)
            return
        }
        val field = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            isSaveEnabled = false
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            filters = arrayOf(InputFilter.LengthFilter(4096))
            hint = text(spanish, "Contraseña del archivo", "File password")
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle(text(spanish, "Importar PKCS#12", "Import PKCS#12"))
            .setView(field)
            .setNegativeButton(android.R.string.cancel) { _, _ -> cancelNative(request) }
            .setPositiveButton(text(spanish, "Abrir", "Open")) { _, _ ->
                if (signingRequestActive(request)) {
                    val password = CharArray(field.text.length)
                    field.text.getChars(0, password.size, password, 0)
                    field.text.clear()
                    readImport(request, uri, password, spanish)
                }
            }.create()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        showRequestDialog(request, dialog) { field.text.clear() }
    }

    private fun readImport(request: Long, uri: Uri, password: CharArray, spanish: Boolean) {
        Thread {
            val opened = withImportWorker(request, password) {
                val bytes = documents.read(request, uri, MAX_IMPORT_BYTES)
                val store = try {
                    Pkcs12Import.open(bytes, password)
                } finally {
                    bytes.fill(0)
                }
                val entries = signingEntries(store, managed = false)
                check(entries.isNotEmpty())
                store to entries
            } ?: return@Thread

            val (store, entries) = opened
            runOnUiThread {
                if (!signingRequestActive(request) || isFinishing || isDestroyed) {
                    password.fill('\u0000')
                    return@runOnUiThread
                }
                try {
                    chooseEntry(request, entries, text(spanish, "Identidad para importar", "Identity to import"),
                        onDismiss = { password.fill('\u0000') }) { choice ->
                        saveImport(request, store, choice, password.copyOf())
                    }
                } catch (_: RuntimeException) {
                    password.fill('\u0000')
                    reportSigningResult(request, IMPORT_FAILED, null, null, null)
                }
            }
        }.start()
    }

    private fun <T> withImportWorker(request: Long, password: CharArray, operation: () -> T): T? {
        if (!importWorker.compareAndSet(false, true)) {
            password.fill('\u0000')
            reportSigningResult(request, FAILED, null, null, null)
            return null
        }
        return try {
            check(signingRequestActive(request))
            operation()
        } catch (_: DocumentTooLarge) {
            password.fill('\u0000')
            reportSigningResult(request, TOO_LARGE, null, null, null)
            null
        } catch (_: Exception) {
            password.fill('\u0000')
            reportSigningResult(request, IMPORT_FAILED, null, null, null)
            null
        } finally {
            importWorker.set(false)
        }
    }

    private fun saveImport(request: Long, store: KeyStore, choice: SigningEntry, password: CharArray) {
        Thread {
            withImportWorker(request, password) {
                val chain = choice.chain
                val algorithm = signingKeys.algorithm(chain[0]) ?: error("Unsupported key")
                val entry = try {
                    Pkcs12Import.verifiedEntry(store, choice.alias, password, chain, algorithm)
                } finally {
                    password.fill('\u0000')
                }
                synchronized(managedLock) {
                    val destination = managedStore()
                    check(destination.aliases().asSequence().count { it.startsWith(MANAGED_PREFIX) } < MAX_MANAGED_IDENTITIES)
                    val alias = MANAGED_PREFIX + UUID.randomUUID().toString()
                    check(!destination.containsAlias(alias))
                    check(signingRequestActive(request))
                    var reported = false
                    try {
                        ManagedSigningKeys.install(destination, alias, entry, algorithm)
                        val installed = readEntry(destination, alias) ?: error("Identity unavailable after import")
                        check(installed.chain[0].encoded.contentEquals(chain[0].encoded))
                        reported = reportIdentity(request, installed, managed = true, imported = true)
                    } finally {
                        if (!reported && destination.containsAlias(alias)) destination.deleteEntry(alias)
                    }
                }
            }
        }.start()
    }

    @Suppress("unused")
    private fun chooseManagedIdentity(request: Long, delete: Boolean, spanish: Boolean) {
        Thread {
            try {
                check(signingRequestActive(request))
                val entries = synchronized(managedLock) { signingEntries(managedStore(), managed = true) }
                if (entries.isEmpty()) {
                    reportSigningResult(request, NO_MANAGED_IDENTITIES, null, null, null)
                    return@Thread
                }
                runOnUiThread {
                    if (!signingRequestActive(request)) return@runOnUiThread
                    chooseEntry(request, entries, text(spanish, "Identidades importadas", "Imported identities")) { choice ->
                        if (delete) {
                            confirmDeletion(request, choice, spanish)
                        } else {
                            reportIdentity(request, choice, managed = true)
                        }
                    }
                }
            } catch (_: Exception) {
                reportSigningResult(request, FAILED, null, null, null)
            }
        }.start()
    }

    private fun confirmDeletion(request: Long, choice: SigningEntry, spanish: Boolean) {
        val dialog = AlertDialog.Builder(this)
            .setTitle(text(spanish, "¿Eliminar la identidad?", "Delete this identity?"))
            .setMessage(choice.label)
            .setNegativeButton(android.R.string.cancel) { _, _ -> cancelNative(request) }
            .setPositiveButton(text(spanish, "Eliminar", "Delete")) { _, _ ->
                Thread {
                    try {
                        synchronized(managedLock) {
                            val store = managedStore()
                            check(signingRequestActive(request))
                            ManagedSigningKeys.delete(store, choice.alias, choice.chain[0].encoded)
                        }
                        reportSigningResult(request, DELETED, null, null, null)
                    } catch (_: Exception) {
                        reportSigningResult(request, FAILED, null, null, null)
                    }
                }.start()
            }.create()
        showRequestDialog(request, dialog)
    }

    @Suppress("unused", "DEPRECATION")
    private fun authorizeManagedSigning(request: Long, spanish: Boolean) = runOnUiThread {
        if (!signingRequestActive(request)) return@runOnUiThread
        try {
            val keyguard = getSystemService(KeyguardManager::class.java)
            if (keyguard == null || !keyguard.isDeviceSecure) {
                reportSigningResult(request, SCREEN_LOCK_REQUIRED, null, null, null)
                return@runOnUiThread
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val prompt = BiometricPrompt.Builder(this)
                    .setTitle("Firmica")
                    .setSubtitle(
                        text(
                            spanish,
                            "Autorizar el uso del certificado importado",
                            "Authorize the imported signing certificate",
                        )
                    )
                    .setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    )
                    .build()
                val cancelSignal = CancellationSignal()
                prompt.authenticate(
                    cancelSignal,
                    mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            reportSigningResult(request, AUTHORIZED, null, null, null)
                        }
                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            val cancelled = errorCode == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED ||
                                errorCode == BiometricPrompt.BIOMETRIC_ERROR_CANCELED
                            reportSigningResult(request, if (cancelled) CANCELLED else FAILED, null, null, null)
                        }
                    },
                )
                return@runOnUiThread
            }
            val intent = keyguard.createConfirmDeviceCredentialIntent(
                "Firmica",
                text(spanish, "Autorizar el uso de la identidad importada", "Authorize the imported signing identity"),
            )
            if (intent == null) {
                reportSigningResult(request, SCREEN_LOCK_REQUIRED, null, null, null)
                return@runOnUiThread
            }
            check(credentialRequest == null)
            val code = nextPickerCode.getAndIncrement()
            credentialRequest = request to code
            try {
                startActivityForResult(intent, code)
            } catch (error: RuntimeException) {
                credentialRequest = null
                throw error
            }
        } catch (_: Exception) {
            reportSigningResult(request, FAILED, null, null, null)
        }
    }

    private fun signingEntries(store: KeyStore, managed: Boolean): List<SigningEntry> {
        val aliases = store.aliases().asSequence()
            .filter { !managed || it.startsWith(MANAGED_PREFIX) }
            .take(MAX_MANAGED_IDENTITIES + 1).toList()
        check(aliases.size <= MAX_MANAGED_IDENTITIES)
        return aliases.mapNotNull { readEntry(store, it) }.sortedBy { it.label }
    }

    private fun extractCommonName(dn: String): String {
        val clean = dn.filterNot(Char::isISOControl)
        val match = Regex("(?:^|,)\\s*CN=([^,]+)").find(clean)
        return (match?.groupValues?.getOrNull(1)?.trim() ?: clean).take(120)
    }

    private fun readEntry(store: KeyStore, alias: String): SigningEntry? {
        if (!store.isKeyEntry(alias)) return null
        val chain = store.getCertificateChain(alias) ?: return null
        if (chain.size !in 1..32 || chain.any { it !is X509Certificate || it.encoded.size !in 1..65536 }) return null
        val certificates = Array(chain.size) { chain[it] as X509Certificate }
        val leaf = certificates[0]
        signingKeys.algorithm(leaf) ?: return null
        val holder = extractCommonName(leaf.subjectX500Principal.name)
        val issuer = extractCommonName(leaf.issuerX500Principal.name)
        val expiry = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
            .apply { timeZone = java.util.TimeZone.getTimeZone("UTC") }
            .format(leaf.notAfter)
        val shortFp = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
            .take(4).joinToString("") { "%02X".format(it) }
        return SigningEntry(alias, certificates, "$holder\n$issuer · $expiry · #$shortFp")
    }

    private fun reportIdentity(request: Long, entry: SigningEntry, managed: Boolean, imported: Boolean = false): Boolean {
        val outcome = when (signingKeys.algorithm(entry.chain[0])) {
            RSA_SIGNATURE -> if (imported) IMPORTED_RSA else if (managed) MANAGED_RSA else IDENTITY_RSA
            EC_SIGNATURE -> if (imported) IMPORTED_EC else if (managed) MANAGED_EC else IDENTITY_EC
            EC384_SIGNATURE -> if (imported) IMPORTED_EC384 else if (managed) MANAGED_EC384 else IDENTITY_EC384
            EC521_SIGNATURE -> if (imported) IMPORTED_EC521 else if (managed) MANAGED_EC521 else IDENTITY_EC521
            else -> return reportSigningResult(request, FAILED, null, null, null)
        }
        check(entry.chain.size in 1..32)
        val chain = entry.chain.map { it.encoded.also { encoded -> check(encoded.size in 1..65536) } }.toTypedArray()
        return reportSigningResult(request, outcome, entry.alias, null, chain)
    }

    private fun chooseEntry(
        request: Long,
        entries: List<SigningEntry>,
        title: String,
        onDismiss: () -> Unit = {},
        onSelect: (SigningEntry) -> Unit,
    ) {
        val dialog = AlertDialog.Builder(this)
            .setTitle(title)
            .setItems(entries.map { it.label }.toTypedArray()) { _, index ->
                if (signingRequestActive(request)) onSelect(entries[index])
            }
            .setNegativeButton(android.R.string.cancel) { _, _ -> cancelNative(request) }
            .create()
        showRequestDialog(request, dialog, onDismiss)
    }

    private fun showRequestDialog(request: Long, dialog: AlertDialog, onDismiss: () -> Unit = {}) {
        if (!signingRequestActive(request) || isFinishing || isDestroyed) {
            onDismiss()
            return
        }
        activeDialog?.second?.dismiss()
        activeDialog = request to dialog
        val expire = object : Runnable {
            override fun run() {
                if (signingRequestActive(request)) handler.postDelayed(this, 500)
                else dialog.dismiss()
            }
        }
        dialog.setOnCancelListener { cancelNative(request) }
        dialog.setOnDismissListener {
            handler.removeCallbacks(expire)
            if (activeDialog?.second === dialog) activeDialog = null
            onDismiss()
        }
        try {
            dialog.show()
            handler.postDelayed(expire, 500)
        } catch (_: RuntimeException) {
            if (activeDialog?.second === dialog) activeDialog = null
            onDismiss()
            reportSigningResult(request, FAILED, null, null, null)
        }
    }

    private fun cancelNative(request: Long) {
        reportSigningResult(request, CANCELLED, null, null, null)
    }

    private fun managedStore(): KeyStore = ManagedSigningKeys.open()

    private fun text(spanish: Boolean, es: String, en: String): String = if (spanish) es else en

    private data class SigningEntry(val alias: String, val chain: Array<X509Certificate>, val label: String)

    @Suppress("unused")
    private fun signWithAndroidKey(
        request: Long,
        managed: Boolean,
        alias: String,
        algorithm: String,
        expectedLeaf: ByteArray,
        message: ByteArray,
    ): ByteArray? = signingKeys.sign(request, managed, alias, algorithm, expectedLeaf, message)

    @Suppress("unused")
    private fun isNfcAvailable(): Boolean {
        val adapter = NfcAdapter.getDefaultAdapter(this) ?: return false
        return adapter.isEnabled
    }

    @Suppress("unused")
    private fun nfcHardwareState(): Int {
        val adapter = NfcAdapter.getDefaultAdapter(this) ?: return 0
        return if (adapter.isEnabled) 2 else 1
    }

    @Suppress("unused")
    private fun openNfcSettings() = runOnUiThread {
        try {
            startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
        } catch (_: RuntimeException) {
            runCatching { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
        }
    }

    @Suppress("unused")
    private fun appFilesDir(): String = filesDir.absolutePath

    @Suppress("unused")
    private fun isDeviceSecure(): Boolean =
        runCatching { getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true }.getOrDefault(false)

    @Suppress("unused")
    private fun managedIdentityCount(): Int = runCatching {
        synchronized(managedLock) {
            managedStore().aliases().asSequence().count { it.startsWith(MANAGED_PREFIX) }
        }
    }.getOrDefault(0)

    @Suppress("unused")
    private fun returnToBrowser() = runOnUiThread {
        moveTaskToBack(true)
    }

    @Suppress("unused")
    private fun beginNfcReader(request: Long): Boolean {
        val adapter = NfcAdapter.getDefaultAdapter(this) ?: return false
        if (!adapter.isEnabled) return false
        synchronized(nfcLock) {
            closeActiveIsoDepLocked()
            activeNfcRequest = request
        }
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
        val extras = Bundle().apply {
            putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 5000)
        }
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            try {
                adapter.enableReaderMode(this, { tag: Tag -> onNfcTagDetected(request, tag) }, flags, extras)
            } catch (_: RuntimeException) {
                reportNfcTagStatus(request, 0L)
            }
        }
        return true
    }

    @Suppress("unused")
    private fun cancelNfcReader(request: Long) {
        synchronized(nfcLock) {
            if (activeNfcRequest == request) {
                activeNfcRequest = 0L
                closeActiveIsoDepLocked()
            }
        }
        runOnUiThread {
            try {
                NfcAdapter.getDefaultAdapter(this)?.disableReaderMode(this)
            } catch (_: RuntimeException) {
            }
        }
    }

    private fun onNfcTagDetected(request: Long, tag: Tag) {
        val isoDep = IsoDep.get(tag) ?: return
        try {
            isoDep.connect()
            // RSA-2048 signing over PACE SM on physical DNIe 3.0/4.0 can take 2-4 seconds.
            isoDep.timeout = 8000
            val sessionId = nextNfcSession.getAndIncrement()
            synchronized(nfcLock) {
                if (activeNfcRequest != request) {
                    runCatching { isoDep.close() }
                    return
                }
                closeActiveIsoDepLocked()
                activeIsoDep = sessionId to isoDep
            }
            reportNfcTagStatus(request, sessionId)
        } catch (_: Exception) {
            runCatching { isoDep.close() }
        }
    }

    @Suppress("unused")
    private fun transceiveNfcApdu(sessionId: Long, apdu: ByteArray): ByteArray? {
        val isoDep = synchronized(nfcLock) {
            activeIsoDep?.takeIf { it.first == sessionId }?.second
        } ?: return null
        return try {
            isoDep.transceive(apdu)
        } catch (_: Exception) {
            synchronized(nfcLock) {
                if (activeIsoDep?.first == sessionId) closeActiveIsoDepLocked()
            }
            null
        }
    }

    @Suppress("unused")
    private fun closeNfcTag(sessionId: Long) {
        synchronized(nfcLock) {
            if (activeIsoDep?.first == sessionId) {
                closeActiveIsoDepLocked()
            }
        }
        runOnUiThread {
            try {
                NfcAdapter.getDefaultAdapter(this)?.disableReaderMode(this)
            } catch (_: RuntimeException) {
            }
        }
    }

    private fun disableNfcReaderInternal() {
        val cancelled = synchronized(nfcLock) {
            val prev = activeNfcRequest
            activeNfcRequest = 0L
            closeActiveIsoDepLocked()
            prev
        }
        if (cancelled != 0L) reportNfcTagStatus(cancelled, 0L)
        runCatching { NfcAdapter.getDefaultAdapter(this)?.disableReaderMode(this) }
    }

    private fun closeActiveIsoDepLocked() {
        activeIsoDep?.second?.let { runCatching { it.close() } }
        activeIsoDep = null
    }

    private data class DocumentRequest(val request: Long, val code: Int, val output: ByteArray?, val importSpanish: Boolean?, val limit: Int)

    private companion object {
        val nextPickerCode = AtomicInteger(33937)
        val nextNfcSession = java.util.concurrent.atomic.AtomicLong(1L)
        const val EXPORT_REQUEST = "firmica.export_request"
        const val MAX_MANAGED_IDENTITIES = 64
        const val MAX_IMPORT_BYTES = 8 * 1024 * 1024
        val importWorker = AtomicBoolean()
        const val MAX_EXPORT_BYTES = 32 * 1024 * 1024
        const val FAILED = 0
        const val CANCELLED = 1
        const val TOO_LARGE = 2
        const val DOCUMENT = 3
        const val EXPORTED = 4
        const val IDENTITY_RSA = 5
        const val IDENTITY_EC = 6
        const val MANAGED_RSA = 7
        const val MANAGED_EC = 8
        const val IMPORTED_RSA = 9
        const val IMPORTED_EC = 10
        const val DELETED = 11
        const val AUTHORIZED = 12
        const val IMPORT_FAILED = 13
        const val NO_MANAGED_IDENTITIES = 14
        const val SCREEN_LOCK_REQUIRED = 15
        const val IDENTITY_EC384 = 16
        const val MANAGED_EC384 = 17
        const val IMPORTED_EC384 = 18
        const val IDENTITY_EC521 = 19
        const val MANAGED_EC521 = 20
        const val IMPORTED_EC521 = 21
    }

    private external fun attachSigningActivity(): Long
    private external fun detachSigningActivity(session: Long)
    private external fun signingRequestActive(request: Long): Boolean
    private external fun reportSigningResult(
        request: Long,
        outcome: Int,
        label: String?,
        bytes: ByteArray?,
        certificates: Array<ByteArray>?,
    ): Boolean

    private fun deliver(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val uri = intent.data ?: return
        if (uri.scheme != "afirma") return
        val encoded = uri.toString()
        if (encoded.length > 65536 || !receiveInvocation(encoded)) {
            Log.w("Firmica", "External invocation rejected")
        }
    }

    private external fun receiveInvocation(uri: String): Boolean
    private external fun reportNfcTagStatus(request: Long, sessionId: Long)
}

// Dioxus 0.7.10 stages one MainActivity override, so its support classes live here.
private const val MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
private const val MANAGED_PREFIX = "firmica.pkcs12."
private const val RSA_SIGNATURE = "SHA256withRSA"
private const val EC_SIGNATURE = "SHA256withECDSA"
private const val EC384_SIGNATURE = "SHA384withECDSA"
private const val EC521_SIGNATURE = "SHA512withECDSA"
private val managedLock = Any()
private class DocumentTooLarge : Exception()

private class SigningDocuments(
    private val context: Context,
    private val signingRequestActive: (Long) -> Boolean,
) {
    private val contentResolver get() = context.contentResolver

    fun read(request: Long, uri: Uri, limit: Int = MAX_DOCUMENT_BYTES): ByteArray {
        val input = contentResolver.openInputStream(uri) ?: error("Document unavailable")
        return input.use {
            val bytes = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            while (true) {
                check(signingRequestActive(request))
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) error("Document stream made no progress")
                if (count > limit - bytes.size()) throw DocumentTooLarge()
                bytes.write(buffer, 0, count)
            }
            bytes.toByteArray()
        }
    }

    fun name(uri: Uri): String = displayName(uri) ?: "Document"

    fun displayName(uri: Uri): String? {
        val column = OpenableColumns.DISPLAY_NAME
        return contentResolver.query(uri, arrayOf(column), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(cursor.getColumnIndexOrThrow(column)) else null
        }?.filterNot(Char::isISOControl)?.trim()?.take(512)?.takeIf(String::isNotEmpty)
    }

    fun write(request: Long, uri: Uri, bytes: ByteArray) {
        check(signingRequestActive(request))
        val stream = contentResolver.openOutputStream(uri, "w") ?: error("Export unavailable")
        stream.use { output ->
            for (offset in bytes.indices step 64 * 1024) {
                check(signingRequestActive(request))
                output.write(bytes, offset, minOf(64 * 1024, bytes.size - offset))
            }
        }
    }

    fun writable(data: Intent?): Uri? {
        if (data == null || data.flags and Intent.FLAG_GRANT_WRITE_URI_PERMISSION == 0) return null
        val uri = data.data?.takeIf { it.scheme == "content" } ?: return null
        return try {
            uri.takeIf { DocumentsContract.isDocumentUri(context, it) }
        } catch (_: RuntimeException) {
            null
        }
    }

    fun delete(uri: Uri) {
        try {
            DocumentsContract.deleteDocument(contentResolver, uri)
        } catch (_: Exception) {
            // Providers can reject deletion. The export is reported as failed.
        }
    }
}

private class AndroidSigningKeys(
    private val activity: Activity,
    private val signingRequestActive: (Long) -> Boolean,
) {
    private val context get() = activity.applicationContext

    fun algorithm(certificate: X509Certificate): String? = when (val key = certificate.publicKey) {
        is RSAPublicKey -> RSA_SIGNATURE.takeIf { key.modulus.bitLength() in 2048..8192 }
        is ECPublicKey -> when {
            isCurve(key.params, "secp256r1") -> EC_SIGNATURE
            isCurve(key.params, "secp384r1") -> EC384_SIGNATURE
            isCurve(key.params, "secp521r1") -> EC521_SIGNATURE
            else -> null
        }
        else -> null
    }

    private fun supports(certificate: X509Certificate, requested: String): Boolean {
        val default = algorithm(certificate) ?: return false
        return if (default == RSA_SIGNATURE) {
            requested in setOf(
                "SHA256withRSA",
                "SHA384withRSA",
                "SHA512withRSA",
                "SHA256withRSA/PSS",
                "SHA384withRSA/PSS",
                "SHA512withRSA/PSS",
            )
        } else {
            default == requested
        }
    }

    private fun isCurve(parameters: ECParameterSpec, name: String): Boolean {
        val standard = AlgorithmParameters.getInstance("EC")
        standard.init(ECGenParameterSpec(name))
        val expected = standard.getParameterSpec(ECParameterSpec::class.java)
        return parameters.curve == expected.curve &&
            parameters.generator == expected.generator &&
            parameters.order == expected.order &&
            parameters.cofactor == expected.cofactor
    }

    fun sign(
        request: Long,
        managed: Boolean,
        alias: String,
        algorithm: String,
        expectedLeaf: ByteArray,
        message: ByteArray,
    ): ByteArray? = try {
        if (managed) {
            check(alias.startsWith(MANAGED_PREFIX))
            synchronized(managedLock) { signWithIdentity(request, ManagedSigningKeys.open(), alias, algorithm, expectedLeaf, message) }
        } else {
            signWithIdentity(request, null, alias, algorithm, expectedLeaf, message)
        }
    } catch (_: Exception) {
        null
    }

    private fun signWithIdentity(
        request: Long,
        store: KeyStore?,
        alias: String,
        algorithm: String,
        expectedLeaf: ByteArray,
        message: ByteArray,
    ): ByteArray {
        check(signingRequestActive(request))
        fun leafCertificate(): X509Certificate = if (store == null) {
            KeyChain.getCertificateChain(context, alias)?.firstOrNull() ?: error("Certificate unavailable")
        } else {
            store.getCertificate(alias) as? X509Certificate ?: error("Certificate unavailable")
        }
        val leaf = leafCertificate()
        check(leaf.encoded.contentEquals(expectedLeaf) && this.supports(leaf, algorithm))
        val key = if (store == null) KeyChain.getPrivateKey(context, alias) else store.getKey(alias, null) as? PrivateKey
        checkNotNull(key)
        val signing = Signature.getInstance(algorithm)
        signing.initSign(key)
        signing.update(message)
        check(signingRequestActive(request))
        val signature = signing.sign()
        check(signingRequestActive(request))

        // A changed or revoked grant, or a mismatched provider key, yields no signature.
        check(leafCertificate().encoded.contentEquals(expectedLeaf))
        check(Pkcs12Import.verifies(algorithm, leaf, message, signature))
        return signature
    }
}

internal object Pkcs12Import {
    fun open(bytes: ByteArray, password: CharArray): KeyStore {
        // AOSP's PKCS#12 implementations consult these limits when deriving keys.
        // File size and the single background import operation also bound work on vendor providers.
        System.setProperty("com.android.org.bouncycastle.pkcs12.max_it_count", "1000000")
        System.setProperty("com.android.internal.org.bouncycastle.pkcs12.max_it_count", "1000000")
        return KeyStore.getInstance("PKCS12").apply {
            ByteArrayInputStream(bytes).use { load(it, password) }
        }
    }

    fun verifiedEntry(
        store: KeyStore,
        alias: String,
        password: CharArray,
        chain: Array<X509Certificate>,
        algorithm: String,
    ): KeyStore.PrivateKeyEntry {
        val key = store.getKey(alias, password) as? PrivateKey ?: error("Invalid key")
        // Verify possession against the selected leaf before installing the key.
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val proof = Signature.getInstance(algorithm).run {
            initSign(key)
            update(challenge)
            sign()
        }
        check(verifies(algorithm, chain[0], challenge, proof))
        return KeyStore.PrivateKeyEntry(key, chain)
    }

    fun verifies(algorithm: String, leaf: X509Certificate, message: ByteArray, signature: ByteArray): Boolean =
        Signature.getInstance(algorithm).run {
            initVerify(leaf.publicKey)
            update(message)
            verify(signature)
        }
}

internal object ManagedSigningKeys {
    private const val AUTH_SECONDS = 60

    fun open(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun install(store: KeyStore, alias: String, entry: KeyStore.PrivateKeyEntry, algorithm: String) {
        check(!store.containsAlias(alias))
        val protection = KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
            .setDigests(
                KeyProperties.DIGEST_SHA256,
                KeyProperties.DIGEST_SHA384,
                KeyProperties.DIGEST_SHA512,
            )
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            protection.setUserAuthenticationParameters(
                AUTH_SECONDS,
                KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG,
            )
        } else {
            @Suppress("DEPRECATION")
            protection.setUserAuthenticationValidityDurationSeconds(AUTH_SECONDS)
        }
        if (algorithm == "SHA256withRSA") {
            protection.setSignaturePaddings(
                KeyProperties.SIGNATURE_PADDING_RSA_PKCS1,
                KeyProperties.SIGNATURE_PADDING_RSA_PSS,
            )
        }
        store.setEntry(alias, entry, protection.build())
        val key = store.getKey(alias, null) as? PrivateKey ?: error("Key unavailable after import")
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
        check(info.isUserAuthenticationRequired)
    }

    fun delete(store: KeyStore, alias: String, expectedLeaf: ByteArray) {
        val current = store.getCertificate(alias) ?: error("Identity unavailable")
        check(current.encoded.contentEquals(expectedLeaf))
        store.deleteEntry(alias)
        check(!store.containsAlias(alias))
    }
}

/**
 * Strictly read-only ContentProvider serving temporary in-memory PDF previews to
 * external Android PDF viewers via `FLAG_GRANT_READ_URI_PERMISSION`.
 */
class PdfPreviewProvider : android.content.ContentProvider() {
    companion object {
        private val FILE_PATTERN = Regex("^[0-9a-f]{32}\\.pdf$")
        private val displayNames = java.util.concurrent.ConcurrentHashMap<String, String>()

        fun registerDisplayName(fileName: String, displayName: String) {
            displayNames.clear()
            displayNames[fileName] = displayName
        }
    }

    override fun onCreate(): Boolean = true

    private fun resolveFile(uri: Uri): java.io.File? {
        val ctx = context ?: return null
        val segments = uri.pathSegments
        if (segments.size != 1) return null
        val name = segments[0]
        if (!FILE_PATTERN.matches(name)) return null
        val dir = java.io.File(ctx.cacheDir, "pdf-preview")
        val file = java.io.File(dir, name)
        return if (file.isFile) file else null
    }

    override fun getType(uri: Uri): String? =
        if (resolveFile(uri) != null) "application/pdf" else null

    override fun openFile(uri: Uri, mode: String): android.os.ParcelFileDescriptor {
        if (mode != "r") throw SecurityException("Read-only preview provider")
        val file = resolveFile(uri) ?: throw java.io.FileNotFoundException("Preview not found")
        return android.os.ParcelFileDescriptor.open(
            file,
            android.os.ParcelFileDescriptor.MODE_READ_ONLY
        )
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): android.database.Cursor? {
        val file = resolveFile(uri) ?: return null
        val cols = projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        val cursor = android.database.MatrixCursor(cols, 1)
        val displayName = displayNames[file.name] ?: "document.pdf"
        val row = Array<Any?>(cols.size) { idx ->
            when (cols[idx]) {
                OpenableColumns.DISPLAY_NAME -> displayName
                OpenableColumns.SIZE -> file.length()
                else -> null
            }
        }
        cursor.addRow(row)
        return cursor
    }

    override fun insert(uri: Uri, values: android.content.ContentValues?): Uri? =
        throw UnsupportedOperationException("Read-only preview provider")

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("Read-only preview provider")

    override fun update(
        uri: Uri,
        values: android.content.ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?
    ): Int = throw UnsupportedOperationException("Read-only preview provider")
}
