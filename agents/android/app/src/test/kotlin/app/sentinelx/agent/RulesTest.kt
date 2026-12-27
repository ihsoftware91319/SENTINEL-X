package app.sentinelx.agent

import java.time.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

val TODAY: LocalDate = LocalDate.of(2026, 12, 23)

/** Harmless by itself: from outside a store, visible, and without any sensitive permission. */
val APP = InstalledApp("com.example.game", "Game", "1.0", Origin.OUTSIDE, null, true, emptyList(), emptySet(), setOf("aa"), setOf("aa"))
val PHONE = Snapshot(emptyList(), 200, true, false, "2026-12-01", emptyList(), emptyList())

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RulesTest {
    private fun judge(phone: Snapshot, known: Map<String, Set<String>>? = null) = Rules.judge(phone, known, TODAY)
    private fun rules(app: InstalledApp, known: Map<String, Set<String>>? = null) = judge(PHONE.copy(apps = listOf(app)), known).map { it.rule }

    @Test
    fun ordinaryPhonesStayQuiet() {
        assertEquals(emptyList<Finding>(), judge(PHONE))
        assertEquals(emptyList<String>(), rules(APP))
        // From a store, special access is the owner's business. Watch and password apps need it.
        val store = APP.copy(origin = Origin.STORE, powers = Power.entries.toSet() - Power.ADMIN, granted = listOf("SMS", "camera", "location", "contacts"))
        assertEquals(emptyList<String>(), rules(store.copy(visible = false, name = "Settings"), emptyMap()))
    }

    @Test
    fun whatCouldNotBeReadIsNotJudged() =
        assertEquals(emptyList<Finding>(), judge(Snapshot(null, 0, null, null, null, null, listOf("x")), emptyMap()))

    @Test
    fun specialAccessFromOutsideAStore() {
        val expected = mapOf(
            Power.ACCESSIBILITY to "app.accessibility", Power.NOTIFICATIONS to "app.notifications",
            Power.KEYBOARD to "app.keyboard", Power.SMS_APP to "app.sms_app", Power.ADMIN to "app.admin",
        )
        assertEquals(Power.entries.toSet(), expected.keys)
        expected.forEach { (power, rule) -> assertEquals(listOf(rule), rules(APP.copy(powers = setOf(power)))) }
        val fromStore = judge(PHONE.copy(apps = listOf(APP.copy(origin = Origin.STORE, powers = setOf(Power.ADMIN))))).single()
        assertEquals(Level.UNUSUAL, fromStore.level)
    }

    @Test
    fun hiddenAndGreedyApps() {
        assertEquals(emptyList<String>(), rules(APP.copy(visible = false)))
        assertEquals(listOf("app.hidden"), rules(APP.copy(visible = false, granted = listOf("location"))))
        val greedy = listOf("SMS", "microphone", "camera", "location")
        assertEquals(listOf("app.many_permissions"), rules(APP.copy(granted = greedy)))
        assertEquals(emptyList<String>(), rules(APP.copy(granted = greedy.drop(1) + "contacts")))
        assertEquals(listOf("app.imitation"), rules(APP.copy(name = "Google Play Store")))
    }

    @Test
    fun newAppsAreNewOnlyAfterTheFirstCheck() {
        assertEquals(emptyList<String>(), rules(APP, null))
        assertEquals(listOf("app.new_outside"), rules(APP, emptyMap()))
        assertEquals(emptyList<String>(), rules(APP, mapOf(APP.id to setOf("aa"))))
    }

    @Test
    fun anotherMakerIsNoticedButAProperKeyChangeIsNot() {
        val before = mapOf(APP.id to setOf("aa"))
        val other = APP.copy(signers = setOf("bb"), lineage = setOf("bb"))
        assertEquals(listOf("app.signer_changed"), rules(other, before))
        assertEquals(listOf("app.signer_changed"), rules(other.copy(origin = Origin.STORE), before))
        assertEquals(emptyList<String>(), rules(other.copy(lineage = setOf("aa", "bb")), before))
        assertEquals("unreadable is not changed", emptyList<String>(), rules(other.copy(signers = emptySet(), lineage = emptySet()), before))
    }

    @Test
    fun phoneSettings() {
        assertEquals(listOf("phone.no_lock"), judge(PHONE.copy(screenLock = false)).map { it.rule })
        assertEquals(listOf("phone.usb_debugging"), judge(PHONE.copy(usbDebugging = true)).map { it.rule })
        assertEquals(listOf("phone.certificate"), judge(PHONE.copy(certificates = listOf(UserCertificate("CN=x", "ff")))).map { it.rule })
        assertEquals(listOf("phone.old_patch"), judge(PHONE.copy(securityPatch = "2020-06-05")).map { it.rule })
        assertEquals(emptyList<Finding>(), judge(PHONE.copy(securityPatch = "2026-06-24")))
        assertEquals("a wrong clock accuses nobody", emptyList<Finding>(), judge(PHONE.copy(securityPatch = "2030-01-01")))
        assertEquals(emptyList<Finding>(), judge(PHONE.copy(securityPatch = "unknown")))
    }

    @Test
    fun everyRuleHasANameAndFitsTheBackend() {
        val everything = APP.copy(name = "Settings", powers = Power.entries.toSet(), visible = false, granted = listOf("SMS"), signers = setOf("bb"), lineage = setOf("bb"))
        val phone = PHONE.copy(
            apps = listOf(everything, APP.copy(id = "b", granted = listOf("SMS", "camera", "location", "contacts"))),
            screenLock = false, usbDebugging = true, securityPatch = "2020-01-01", certificates = listOf(UserCertificate("CN=x", "ff")),
        )
        val theft = listOf(movedFinding(1, Cause.UNCOVERED, 2), restartFinding(1, 2), simFinding("A SIM card was taken out", 3))
        val found = judge(phone, mapOf(APP.id to setOf("aa"))) + theft + lookout()
        assertEquals(Rules.NAMES.keys, found.map { it.rule }.toSet())
        found.forEach { assertTrue(it.rule, it.rule.matches(Regex("[a-z0-9_.]{1,48}")) && it.reason.length <= 1000 && it.fingerprint.length == 64) }
        assertEquals(found.size, found.map { it.fingerprint }.toSet().size)
    }

    /** One of each kind that the lookout can say, with the longest names that Android allows. */
    private fun lookout(): List<Finding> {
        val name = "W".repeat(48)
        val router = Neighbour("192.168.1.1", "a4:11:22:33:44:01")
        val home = Memory().met(name, "d", router, listOf(router), emptyMap(), 0).first
        val joining = listOf(Memory().joins(name, Lock.OPEN, false), Memory().joins(name, Lock.OPEN, true), Memory().joins(name, Lock.WEAK, false))
        var memory = Memory()
        val tag = bluetooth(Advert("AA:BB", -60, services = setOf(0xFEED)))
        val following = (0..2).flatMap { i -> memory.arrive((1..5).map { "$i:$it" }, i * 1_000_000L).heard(listOf(tag), i * 1_000_000L).also { memory = it.first }.second }
        return home.met(name, "d", router.copy(mac = "a6:11:22:33:44:02"), listOf(router.copy(ip = "192.168.1.9", mac = "a6:11:22:33:44:03")), emptyMap(), 2 * Memory.DAY_MS).second +
            joining.flatMap { it.second } + following
    }

    @Test
    fun theSameThingKeepsItsFingerprint() {
        val risky = APP.copy(powers = setOf(Power.ACCESSIBILITY))
        fun print(app: InstalledApp) = judge(PHONE.copy(apps = listOf(app))).first().fingerprint
        assertEquals(print(risky), print(risky.copy(version = "2.0", granted = listOf("SMS"))))
        assertNotEquals(print(risky), print(risky.copy(id = "com.example.other")))
        assertFalse(Rules.ONCE.any { it !in Rules.NAMES })
    }
}
