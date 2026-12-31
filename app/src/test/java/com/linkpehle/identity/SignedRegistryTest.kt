package com.linkpehle.identity

import com.linkpehle.intel.identity.ProductionRegistry
import com.linkpehle.intel.identity.RegistryData
import com.linkpehle.intel.identity.SignedRegistry
import com.linkpehle.intel.identity.SignedRegistry.Parsed
import com.linkpehle.intel.identity.SignedRegistry.Result
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/**
 * Signed registry tests. Keys are generated INSIDE the test run. No private key is stored in the repo
 * or in the app. The test packages below are FIXTURE packages built from the production text with a
 * new version number, so they are for verification logic only and are not new production data.
 */
class SignedRegistryTest {

    private val psl = IdentityFixtures.psl

    private fun newKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private val publisher = newKeyPair()
    private val attacker = newKeyPair()

    private val prodText: String =
        javaClass.getResourceAsStream(ProductionRegistry.RESOURCE_PATH)!!.use { it.readBytes().toString(Charsets.UTF_8) }

    /** Current registry for the device: production data with an OLDER version than the candidate. */
    private val current: RegistryData = ProductionRegistry.data.copy(version = "2026.12.29-1")

    private fun textWithVersion(version: String, generated: String): String = prodText
        .replace("REGISTRY_VERSION: 2026.12.29-1", "REGISTRY_VERSION: $version")
        .replace("GENERATED_ON: 2026-12-29", "GENERATED_ON: $generated")

    private fun pkg(version: String, payload: ByteArray, key: KeyPair = publisher, signed: Boolean = true) =
        SignedRegistry.SignedPackage(
            version, payload,
            if (signed) SignedRegistry.sign(key.private, version, payload) else null
        )

    private val newer = textWithVersion("2027.01.15-1", "2027-01-15").toByteArray(Charsets.UTF_8)

    private fun trusted() = listOf(publisher.public)

    private fun assertRejected(r: Result) {
        assertTrue("expected Rejected but was $r", r is Result.Rejected)
    }

    // ---- Trust anchor state of this build

    @Test
    fun thisBuildEmbedsNoTrustedKeyAndSoRefusesSignedUpdates() {
        assertTrue(SignedRegistry.EMBEDDED_TRUSTED_KEYS.isEmpty())
        val r = SignedRegistry.apply(current, pkg("2027.01.15-1", newer), keys = SignedRegistry.EMBEDDED_TRUSTED_KEYS, psl = psl)
        assertRejected(r)
        assertTrue((r as Result.Rejected).errors.single().contains("no trusted publisher key"))
    }

    // ---- Valid package

    @Test
    fun validSignedNewerPackageIsAccepted() {
        val r = SignedRegistry.apply(current, pkg("2027.01.15-1", newer), keys = trusted(), psl = psl)
        assertTrue("expected Accepted but was $r", r is Result.Accepted)
        assertEquals("2027.01.15-1", (r as Result.Accepted).data.version)
    }

    @Test
    fun sameVersionIsUnchangedNotReplaced() {
        val same = prodText.toByteArray(Charsets.UTF_8)
        val r = SignedRegistry.apply(current, pkg("2026.12.29-1", same), keys = trusted(), psl = psl)
        assertTrue(r is Result.Unchanged)
    }

    // ---- Rejected packages

    @Test
    fun unsignedPackageIsRejected() {
        assertRejected(SignedRegistry.apply(current, pkg("2027.01.15-1", newer, signed = false), keys = trusted(), psl = psl))
    }

    @Test
    fun modifiedPayloadIsRejected() {
        val tampered = newer + "\n# injected line\n".toByteArray()
        val p = SignedRegistry.SignedPackage("2027.01.15-1", tampered, SignedRegistry.sign(publisher.private, "2027.01.15-1", newer))
        val r = SignedRegistry.apply(current, p, keys = trusted(), psl = psl)
        assertRejected(r)
        assertTrue((r as Result.Rejected).errors.single().contains("invalid signature"))
    }

    @Test
    fun modifiedVersionIsRejectedBecauseSignatureIsBoundToVersion() {
        // Signed as 2027.01.15-1, but the package now claims 2027.01.16-1.
        val sig = SignedRegistry.sign(publisher.private, "2027.01.15-1", newer)
        val p = SignedRegistry.SignedPackage("2027.01.16-1", newer, sig)
        assertRejected(SignedRegistry.apply(current, p, keys = trusted(), psl = psl))
    }

    @Test
    fun signatureFromUntrustedKeyIsRejected() {
        assertRejected(SignedRegistry.apply(current, pkg("2027.01.15-1", newer, key = attacker), keys = trusted(), psl = psl))
    }

    @Test
    fun corruptSignatureTextIsRejected() {
        val p = SignedRegistry.SignedPackage("2027.01.15-1", newer, "not-base64!!")
        assertRejected(SignedRegistry.apply(current, p, keys = trusted(), psl = psl))
        val p2 = SignedRegistry.SignedPackage("2027.01.15-1", newer, "AAAA")
        assertRejected(SignedRegistry.apply(current, p2, keys = trusted(), psl = psl))
    }

    @Test
    fun olderVersionIsRefusedAsRollbackEvenWhenSignedCorrectly() {
        val newerCurrent = current.copy(version = "2027.06.01-1")
        val olderPayload = prodText.toByteArray(Charsets.UTF_8) // version 2026.12.29-1
        val r = SignedRegistry.apply(newerCurrent, pkg("2026.12.29-1", olderPayload), keys = trusted(), psl = psl)
        assertRejected(r)
        assertTrue((r as Result.Rejected).errors.single().contains("rollback"))
    }

    @Test
    fun malformedPayloadWithValidSignatureIsRejected() {
        val garbage = "FORMAT: lp-registry/9\nthis is not a registry".toByteArray()
        assertRejected(SignedRegistry.apply(current, pkg("2027.01.15-1", garbage), keys = trusted(), psl = psl))
    }

    @Test
    fun payloadVersionMustMatchSignedVersion() {
        // Signed under 2027.01.15-1 but the registry text says 2027.02.01-1.
        val text = textWithVersion("2027.02.01-1", "2027-02-01").toByteArray()
        val p = pkg("2027.01.15-1", text)
        assertRejected(SignedRegistry.apply(current, p, keys = trusted(), psl = psl))
    }

    @Test
    fun invalidVersionFormatIsRejected() {
        assertRejected(SignedRegistry.apply(current, pkg("v3", newer), keys = trusted(), psl = psl))
    }

    @Test
    fun failedUpdateLeavesCurrentRegistryUntouched() {
        val before = current.copy()
        val r = SignedRegistry.apply(current, pkg("2027.01.15-1", newer, key = attacker), keys = trusted(), psl = psl)
        assertRejected(r)
        assertEquals(before, current)
        assertEquals("2026.12.29-1", current.version)
    }

    // ---- Envelope parsing

    @Test
    fun envelopeRoundTripParses() {
        val sig = SignedRegistry.sign(publisher.private, "2027.01.15-1", newer)
        val envelope = "LP-REGISTRY-PACKAGE/1\nVERSION:2027.01.15-1\nSIGNATURE:$sig\n---PAYLOAD---\n".toByteArray() + newer
        val parsed = SignedRegistry.parseEnvelope(envelope)
        assertTrue(parsed is Parsed.Ok)
        val pkg = (parsed as Parsed.Ok).pkg
        assertEquals("2027.01.15-1", pkg.version)
        assertTrue(SignedRegistry.verifySignature(pkg, trusted()))
        assertTrue(SignedRegistry.apply(current, pkg, keys = trusted(), psl = psl) is Result.Accepted)
    }

    @Test
    fun envelopeWithoutMagicOrMarkerIsRejected() {
        assertTrue(SignedRegistry.parseEnvelope("VERSION:1\n---PAYLOAD---\nx".toByteArray()) is Parsed.Error)
        assertTrue(SignedRegistry.parseEnvelope("LP-REGISTRY-PACKAGE/1\nVERSION:1\nno marker".toByteArray()) is Parsed.Error)
        assertTrue(SignedRegistry.parseEnvelope(byteArrayOf(0xFF.toByte(), 0x0A, 0x00)) is Parsed.Error)
    }

    @Test
    fun envelopeWithoutSignatureParsesButIsRefusedByApply() {
        val envelope = "LP-REGISTRY-PACKAGE/1\nVERSION:2027.01.15-1\n---PAYLOAD---\n".toByteArray() + newer
        val pkg = (SignedRegistry.parseEnvelope(envelope) as Parsed.Ok).pkg
        assertEquals(null, pkg.signatureBase64)
        assertRejected(SignedRegistry.apply(current, pkg, keys = trusted(), psl = psl))
    }

    // ---- Version ordering

    @Test
    fun versionOrderingIsNumeric() {
        assertTrue((SignedRegistry.compareVersions("2027.01.15-1", "2026.12.29-1") ?: 0) > 0)
        assertTrue((SignedRegistry.compareVersions("2026.12.29-10", "2026.12.29-9") ?: 0) > 0)
        assertEquals(0, SignedRegistry.compareVersions("2026.12.29-1", "2026.12.29-1"))
        assertEquals(null, SignedRegistry.compareVersions("fixture-1", "2026.12.29-1"))
        assertFalse((SignedRegistry.compareVersions("2026.01.01-1", "2026.12.29-1") ?: 1) > 0)
    }
}
