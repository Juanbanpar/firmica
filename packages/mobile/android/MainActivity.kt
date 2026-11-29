package dev.dioxus.main

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.security.KeyChain
import android.os.Bundle
import android.util.Log
import java.io.ByteArrayOutputStream
import java.security.AlgorithmParameters
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.util.concurrent.atomic.AtomicInteger

typealias BuildConfig = org.firmica.client.BuildConfig

class MainActivity : WryActivity() {
    private var signingSession = 0L
    private var picker: DocumentRequest? = null
    private var abandonedExport = -1

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        signingSession = attachSigningActivity()
        abandonedExport = savedInstanceState?.getInt(EXPORT_REQUEST, -1) ?: -1
        if (abandonedExport >= 0) nextPickerCode.accumulateAndGet(abandonedExport + 1, ::maxOf)

        // Do not replay a launch intent when Android recreates the activity.
        if (savedInstanceState == null) deliver(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        deliver(intent)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(EXPORT_REQUEST, picker?.takeIf { it.output != null }?.code ?: abandonedExport)
    }

    override fun onDestroy() {
        detachSigningActivity(signingSession)
        picker = null
        super.onDestroy()
    }

    @Suppress("unused")
    private fun openSigningDocument(request: Long) {
        openDocumentPicker(request, Intent.ACTION_OPEN_DOCUMENT, "*/*", null, null)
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
    ) = runOnUiThread {
        if (!signingRequestActive(request)) return@runOnUiThread
        if (picker != null) {
            reportSigningResult(request, FAILED, null, null, null)
            return@runOnUiThread
        }
        val intent = Intent(action).addCategory(Intent.CATEGORY_OPENABLE).setType(mime)
        if (filename != null) intent.putExtra(Intent.EXTRA_TITLE, filename)
        val code = nextPickerCode.getAndIncrement()
        picker = DocumentRequest(request, code, output)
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
                writableDocument(data)?.let { uri -> Thread { deleteExport(uri) }.start() }
            }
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
            writableDocument(data)
        }
        if (uri == null) {
            reportSigningResult(selected.request, FAILED, null, null, null)
            return
        }
        Thread {
            if (selected.output == null) {
                try {
                    check(signingRequestActive(selected.request))
                    val bytes = readSigningDocument(selected.request, uri)
                    reportSigningResult(selected.request, DOCUMENT, documentName(uri), bytes, null)
                } catch (_: DocumentTooLarge) {
                    reportSigningResult(selected.request, TOO_LARGE, null, null, null)
                } catch (_: Exception) {
                    reportSigningResult(selected.request, FAILED, null, null, null)
                }
            } else {
                writeSigningDocument(selected.request, uri, selected.output)
            }
        }.start()
    }

    private fun readSigningDocument(request: Long, uri: Uri): ByteArray {
        val input = contentResolver.openInputStream(uri) ?: error("Document unavailable")
        return input.use {
            val bytes = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            while (true) {
                check(signingRequestActive(request))
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) error("Document stream made no progress")
                if (count > MAX_DOCUMENT_BYTES - bytes.size()) throw DocumentTooLarge()
                bytes.write(buffer, 0, count)
            }
            bytes.toByteArray()
        }
    }

    private fun documentName(uri: Uri): String {
        val column = OpenableColumns.DISPLAY_NAME
        return contentResolver.query(uri, arrayOf(column), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(cursor.getColumnIndexOrThrow(column)) else null
        }?.filterNot(Char::isISOControl)?.trim()?.take(512)?.takeIf(String::isNotEmpty) ?: "Document"
    }

    private fun writeSigningDocument(request: Long, uri: Uri, bytes: ByteArray) {
        try {
            check(signingRequestActive(request))
            val stream = contentResolver.openOutputStream(uri, "w") ?: error("Export unavailable")
            stream.use { output ->
                for (offset in bytes.indices step 64 * 1024) {
                    check(signingRequestActive(request))
                    output.write(bytes, offset, minOf(64 * 1024, bytes.size - offset))
                }
            }
            if (reportSigningResult(request, EXPORTED, null, null, null)) return
        } catch (_: Exception) {
            // Attempt to remove an incomplete file created by the document picker.
        }
        deleteExport(uri)
        reportSigningResult(request, FAILED, null, null, null)
    }

    private fun writableDocument(data: Intent?): Uri? {
        if (data == null || data.flags and Intent.FLAG_GRANT_WRITE_URI_PERMISSION == 0) return null
        val uri = data.data?.takeIf { it.scheme == "content" } ?: return null
        return try {
            uri.takeIf { DocumentsContract.isDocumentUri(this, it) }
        } catch (_: RuntimeException) {
            null
        }
    }

    private fun deleteExport(uri: Uri) {
        try {
            DocumentsContract.deleteDocument(contentResolver, uri)
        } catch (_: Exception) {
            // Providers can reject deletion. The export is reported as failed.
        }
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
                            val certificates = chain.map { certificate ->
                                certificate.encoded.also { check(it.size in 1..65536) }
                            }.toTypedArray()
                            val result = when (val key = chain[0].publicKey) {
                                is RSAPublicKey -> if (key.modulus.bitLength() >= 2048) IDENTITY_RSA else FAILED
                                is ECPublicKey -> if (isP256(key.params)) IDENTITY_EC else FAILED
                                else -> FAILED
                            }
                            reportSigningResult(request, result, alias, null, certificates)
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

    private fun isP256(parameters: ECParameterSpec): Boolean {
        val standard = AlgorithmParameters.getInstance("EC")
        standard.init(ECGenParameterSpec("secp256r1"))
        val expected = standard.getParameterSpec(ECParameterSpec::class.java)
        return parameters.curve == expected.curve &&
            parameters.generator == expected.generator &&
            parameters.order == expected.order &&
            parameters.cofactor == expected.cofactor
    }

    @Suppress("unused")
    private fun signWithKeyChain(
        request: Long,
        alias: String,
        algorithm: String,
        expectedLeaf: ByteArray,
        message: ByteArray,
    ): ByteArray? = try {
        check(signingRequestActive(request))
        val context = applicationContext
        val leaf = KeyChain.getCertificateChain(context, alias)?.firstOrNull()
            ?: error("Certificate unavailable")
        check(leaf.encoded.contentEquals(expectedLeaf))
        val key = KeyChain.getPrivateKey(context, alias) ?: error("Private key unavailable")
        val signing = Signature.getInstance(algorithm)
        signing.initSign(key)
        signing.update(message)
        check(signingRequestActive(request))
        val signature = signing.sign()
        check(signingRequestActive(request))

        // A changed or revoked grant, or a mismatched provider key, yields no signature.
        val currentLeaf = KeyChain.getCertificateChain(context, alias)?.firstOrNull()
            ?: error("Certificate unavailable")
        check(currentLeaf.encoded.contentEquals(expectedLeaf))
        val verification = Signature.getInstance(algorithm)
        verification.initVerify(leaf.publicKey)
        verification.update(message)
        check(verification.verify(signature))
        signature
    } catch (_: Exception) {
        null
    }

    private data class DocumentRequest(val request: Long, val code: Int, val output: ByteArray?)
    private class DocumentTooLarge : Exception()

    private companion object {
        val nextPickerCode = AtomicInteger(33937)
        const val EXPORT_REQUEST = "firmica.export_request"
        const val MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
        const val MAX_EXPORT_BYTES = 32 * 1024 * 1024
        const val FAILED = 0
        const val CANCELLED = 1
        const val TOO_LARGE = 2
        const val DOCUMENT = 3
        const val EXPORTED = 4
        const val IDENTITY_RSA = 5
        const val IDENTITY_EC = 6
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
}
