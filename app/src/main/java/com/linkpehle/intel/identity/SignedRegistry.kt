package com.linkpehle.intel.identity

import com.linkpehle.intel.PublicSuffixList
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.PrivateKey
import java.security.PublicKey
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Signed registry packages (Phase 2.1).
 *
 * Package layout (text header, then the exact payload bytes):
 *
 *     LP-REGISTRY-PACKAGE/1
 *     VERSION:<registry version>
 *     SIGNATURE:<base64 DER ECDSA signature>
 *     ---PAYLOAD---
 *     <lp-registry/1 text>
 *
 * The signature covers "LP-REGISTRY-SIG/1 / VERSION / LENGTH / payload bytes", so it is bound to the exact
 * payload AND the declared version. Changing either one invalidates it.
 *
 * Trust rules:
 *  - Only public keys in [EMBEDDED_TRUSTED_KEYS] are accepted. The app never holds a private key.
 *  - With no embedded key, every signed update is refused (fail closed). This is the state of this build.
 *  - Unsigned, malformed, badly signed, older or rolled-back packages are refused.
 *  - A refused update never changes the current registry. The caller keeps the previous valid data.
 */
object SignedRegistry {

    const val PACKAGE_MAGIC = "LP-REGISTRY-PACKAGE/1"
    const val SIG_MAGIC = "LP-REGISTRY-SIG/1"
    const val ALGORITHM = "SHA256withECDSA"
    private const val PAYLOAD_MARK = "---PAYLOAD---"
    private val VERSION_FORMAT = Regex("^[0-9]{4}\\.[0-9]{2}\\.[0-9]{2}-[0-9]{1,4}$")

    /**
     * Trusted publisher public keys. Empty in this build because no production signing key exists yet.
     * To add one later: paste the base64 X.509 SubjectPublicKeyInfo of the public key here through review.
     */
    val EMBEDDED_TRUSTED_KEYS: List<PublicKey> = emptyList()

    data class SignedPackage(val version: String, val payload: ByteArray, val signatureBase64: String?)

    sealed class Parsed {
        data class Ok(val pkg: SignedPackage) : Parsed()
        data class Error(val message: String) : Parsed()
    }

    sealed class Result {
        data class Accepted(val data: RegistryData) : Result()
        data class Rejected(val errors: List<String>) : Result()
        /** Same version as the current registry. Nothing changes. */
        data class Unchanged(val reason: String) : Result()
    }

    fun parseEnvelope(bytes: ByteArray): Parsed {
        val marker = "\n$PAYLOAD_MARK\n".toByteArray(Charsets.UTF_8)
        val at = indexOf(bytes, marker)
        if (at < 0) return Parsed.Error("payload marker missing")
        val headerText = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, 0, at)).toString()
        } catch (e: Exception) {
            return Parsed.Error("header is not valid UTF-8")
        }
        val lines = headerText.split('\n')
        if (lines.firstOrNull() != PACKAGE_MAGIC) return Parsed.Error("unknown package format")
        val fields = lines.drop(1).filter { it.isNotBlank() }.associate { line ->
            val idx = line.indexOf(':')
            if (idx < 0) "" to "" else line.substring(0, idx) to line.substring(idx + 1)
        }
        val version = fields["VERSION"] ?: return Parsed.Error("VERSION missing")
        val signature = fields["SIGNATURE"]
        val payload = bytes.copyOfRange(at + marker.size, bytes.size)
        return Parsed.Ok(SignedPackage(version, payload, signature))
    }

    /** The exact bytes that are signed. */
    fun signedMessage(version: String, payload: ByteArray): ByteArray {
        val header = "$SIG_MAGIC\nVERSION:$version\nLENGTH:${payload.size}\n".toByteArray(Charsets.UTF_8)
        return header + payload
    }

    /** Publisher-side signing. The app itself never calls this and never holds a private key. */
    fun sign(privateKey: PrivateKey, version: String, payload: ByteArray): String {
        val s = Signature.getInstance(ALGORITHM)
        s.initSign(privateKey)
        s.update(signedMessage(version, payload))
        return Base64.getEncoder().encodeToString(s.sign())
    }

    fun parsePublicKey(base64X509: String): PublicKey =
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(base64X509.trim())))

    fun verifySignature(pkg: SignedPackage, keys: List<PublicKey>): Boolean {
        val sigB64 = pkg.signatureBase64?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        val sig = try { Base64.getDecoder().decode(sigB64) } catch (e: IllegalArgumentException) { return false }
        val message = signedMessage(pkg.version, pkg.payload)
        return keys.any { key ->
            try {
                val s = Signature.getInstance(ALGORITHM)
                s.initVerify(key)
                s.update(message)
                s.verify(sig)
            } catch (e: Exception) {
                false
            }
        }
    }

    /**
     * Applies a signed package to [current]. Order: format and version checks, then signature, then
     * the full registry parser, then the no-rollback and no-silent-removal rules of [RegistryUpdater].
     */
    fun apply(
        current: RegistryData,
        pkg: SignedPackage,
        keys: List<PublicKey> = EMBEDDED_TRUSTED_KEYS,
        psl: PublicSuffixList
    ): Result {
        if (keys.isEmpty()) {
            return Result.Rejected(listOf("no trusted publisher key is embedded in this build; signed updates are refused"))
        }
        if (pkg.signatureBase64.isNullOrBlank()) return Result.Rejected(listOf("unsigned update refused"))
        if (!VERSION_FORMAT.matches(pkg.version)) return Result.Rejected(listOf("version format is invalid"))
        if (!verifySignature(pkg, keys)) {
            return Result.Rejected(listOf("invalid signature: payload, version or key does not match"))
        }
        val text = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(pkg.payload)).toString()
        } catch (e: Exception) {
            return Result.Rejected(listOf("payload is not valid UTF-8"))
        }
        val parsed = when (val r = RegistryParser.parse(text, psl)) {
            is RegistryParser.Result.Ok -> r.data
            is RegistryParser.Result.Rejected -> return Result.Rejected(r.errors)
        }
        if (parsed.version != pkg.version) {
            return Result.Rejected(listOf("signed VERSION does not match the registry REGISTRY_VERSION"))
        }
        val cmp = compareVersions(pkg.version, current.version)
            ?: return Result.Rejected(listOf("current registry version '${current.version}' has an unknown format; update refused"))
        if (cmp < 0) return Result.Rejected(listOf("older registry version refused (rollback): ${pkg.version} < ${current.version}"))
        if (cmp == 0) return Result.Unchanged("same registry version ${current.version}; nothing changed")

        return when (val u = RegistryUpdater.apply(current, text, RegistryParser.sha256(text), psl)) {
            is RegistryUpdater.Result.Applied -> Result.Accepted(u.data)
            is RegistryUpdater.Result.Rejected -> Result.Rejected(u.errors)
        }
    }

    /** Numeric comparison of "YYYY.MM.DD-N" style versions. Null when either side is not numeric. */
    internal fun compareVersions(a: String, b: String): Int? {
        val pa = a.split('.', '-').map { it.toIntOrNull() ?: return null }
        val pb = b.split('.', '-').map { it.toIntOrNull() ?: return null }
        for (i in 0 until maxOf(pa.size, pb.size)) {
            val x = pa.getOrElse(i) { 0 }
            val y = pb.getOrElse(i) { 0 }
            if (x != y) return x.compareTo(y)
        }
        return 0
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
