package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement B: PSL-aware registrable domain extraction. Uses the bundled list. */
class PublicSuffixListTest {

    private val psl = PublicSuffixList.loadBundled()

    @Test
    fun bundledListHasVersionAndRules() {
        assertNotNull(psl.version)
        assertTrue(psl.ruleCount > 5000)
    }

    @Test
    fun multiLevelIndianSuffixIsKept() {
        assertEquals("sbi.co.in", psl.lookup("retail.sbi.co.in").registrableDomain)
        assertEquals("co.in", psl.lookup("retail.sbi.co.in").publicSuffix)
    }

    @Test
    fun brandNameInSubdomainDoesNotChangeRegistrableDomain() {
        val lookup = psl.lookup("irctc.co.in.example.com")
        assertEquals("example.com", lookup.registrableDomain)
        assertEquals("com", lookup.publicSuffix)
    }

    @Test
    fun deepSubdomainsResolveToTheRegisteredName() {
        assertEquals("example.com", psl.lookup("a.b.c.d.example.com").registrableDomain)
    }

    @Test
    fun hostThatIsItselfASuffixHasNoRegistrableDomain() {
        val lookup = psl.lookup("co.in")
        assertNull(lookup.registrableDomain)
        assertEquals("co.in", lookup.publicSuffix)
    }

    @Test
    fun privateSectionSuffixMakesUserSitesSeparate() {
        // github.io is a PRIVATE-section suffix: each user gets their own registrable domain.
        assertEquals("alice.github.io", psl.lookup("alice.github.io").registrableDomain)
        assertEquals("alice.github.io", psl.lookup("pages.alice.github.io").registrableDomain)
    }

    @Test
    fun unknownTopLevelDomainUsesDefaultRule() {
        val lookup = psl.lookup("shop.example.zzzzz")
        assertEquals("example.zzzzz", lookup.registrableDomain)
        assertEquals("zzzzz", lookup.publicSuffix)
    }

    @Test
    fun wildcardAndExceptionRulesFromTheRealList() {
        // *.ck is a wildcard rule, and !www.ck is its exception.
        assertEquals("a.foo.ck", psl.lookup("a.foo.ck").registrableDomain)
        assertEquals("www.ck", psl.lookup("www.ck").registrableDomain)
        assertEquals("ck", psl.lookup("www.ck").publicSuffix)
    }

    @Test
    fun internationalisedSuffixRuleIsMatchedInPunycodeForm() {
        // .рф is stored in the list in Unicode form; hosts are ASCII (punycode).
        assertEquals("example.xn--p1ai", psl.lookup("example.xn--p1ai").registrableDomain)
    }

    @Test
    fun parserHandlesWildcardsExceptionsAndComments() {
        val custom = PublicSuffixList.parse(
            """
            // VERSION: test-1
            com
            *.wild.test
            !exc.wild.test
            """.trimIndent()
        )
        assertEquals("test-1", custom.version)
        assertEquals("b.com", custom.lookup("a.b.com").registrableDomain)
        assertEquals("x.y.wild.test", custom.lookup("x.y.wild.test").registrableDomain)
        assertEquals("exc.wild.test", custom.lookup("exc.wild.test").registrableDomain)
        assertEquals("wild.test", custom.lookup("exc.wild.test").publicSuffix)
    }
}
