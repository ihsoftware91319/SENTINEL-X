package app.sentinelx.agent

import android.Manifest
import android.app.Activity
import android.app.AppOpsManager
import android.app.Application
import android.app.KeyguardManager
import android.app.NotificationManager
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.ClipData
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.database.MatrixCursor
import android.graphics.Bitmap
import android.hardware.Sensor
import android.hardware.SensorManager
import android.location.LocationManager
import android.net.Uri
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.provider.OpenableColumns
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.work.testing.WorkManagerTestInitHelper
import java.io.File
import java.time.Duration
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowSensor

/**
 * Launches the real activity. Android Keystore does not exist here, so enrollment is not covered.
 * One test per class, and one process per class: simulated Android leaks UI state between tests.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [28, 34], qualifiers = "w360dp-h780dp-xhdpi")
abstract class ScreenTest {
    @get:Rule val compose = createEmptyComposeRule()

    @Before
    fun prepare() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        // The simulation starts no content providers, which is how it is set up on a phone.
        WorkManagerTestInitHelper.initializeTestWorkManager(app)
        shadowOf(app).grantPermissions(Manifest.permission.QUERY_ALL_PACKAGES)
    }

    /** The app works on real threads, while waitUntil() counts simulated time and gives up early. */
    protected fun waitFor(text: String) {
        val deadline = System.nanoTime() + 15_000_000_000
        while (compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isEmpty()) {
            check(System.nanoTime() < deadline) { "\"$text\" never appeared" }
            Thread.sleep(25)
        }
    }
}

private fun ScreenTest.shot(name: String) {
    System.getenv("SCREENSHOT_DIR")?.let { dir ->
        Thread.sleep(500) // The pictures of the island are read on another thread.
        File(dir, "$name.png").outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }
}

class ConnectScreenTest : ScreenTest() {
    @Test
    fun opensListsCapabilitiesAndRefusesPlainHttp() {
        ActivityScenario.launch(MainActivity::class.java)
        compose.onNodeWithText("Phone").performClick()
        waitFor("Motion sensors: Needs hardware")
        compose.onNodeWithText("Laptop").performClick()
        compose.onNodeWithText("Connect to your laptop").assertIsDisplayed()
        compose.onNodeWithText("Connect").assertIsNotEnabled()
        shot("android-laptop")
        compose.onNodeWithText("Address").performTextInput("http://192.168.1.10:8765")
        compose.onNodeWithText("Connect").performClick()
        waitFor("must use https")
    }
}

/** A phone that never met a computer still checks itself, says what it found and can be answered. */
class SafetyScreenTest : ScreenTest() {
    @Test
    fun checksItselfWithoutALaptop() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        install(app, "com.example.torch", "Torch", Manifest.permission.READ_SMS, launcher = false)
        ActivityScenario.launch(MainActivity::class.java)
        // The scan is the first screen, and what the check found must not hide behind it.
        waitFor("On this phone: 3 things to look at")
        compose.onNodeWithText("Island").performClick()
        waitFor("Torch has no icon but may use sensitive data")
        waitFor("No screen lock is set")
        waitFor("Last check just now")
        // What is still open was not reviewed.
        compose.onAllNodesWithText("reviewed, but still true", substring = true).assertCountEquals(0)
        waitFor("The anti-theft guard is off")
        shot("android-island")
        compose.onNodeWithText("Safety").performClick()
        waitFor("Looked at: ")
        shot("android-safety")
        val shown = shadowOf(app.getSystemService(NotificationManager::class.java)).allNotifications
        assertEquals(1, shown.size)
        val before = compose.onAllNodesWithText("I know this").fetchSemanticsNodes().size
        compose.onAllNodesWithText("I know this")[0].performScrollTo().performClick()
        waitFor("Show what you reviewed (1)")
        compose.onAllNodesWithText("I know this").assertCountEquals(before - 1)
        // With everything reviewed, what is still true stays in sight.
        repeat(before - 1) { left ->
            compose.onAllNodesWithText("I know this")[0].performScrollTo().performClick()
            waitFor("Show what you reviewed (${left + 2})")
        }
        waitFor("Nothing new")
        waitFor("Reviewed, but still true: ")
        compose.onNodeWithText("Reviewed, but still true: ", substring = true).performScrollTo()
            .assertTextContains("No screen lock is set", substring = true)
        compose.onAllNodesWithText("Nothing found").assertCountEquals(0)
        shot("android-reviewed")
        compose.onNodeWithText("Island").performClick()
        waitFor("The anti-theft guard is off")
        waitFor("3 reviewed, but still true")
        shot("android-island-calm")
        compose.onNodeWithText("Apps").performClick()
        waitFor("1 app, 1 not from a known store")
        waitFor("SENTINEL X does not judge or count itself. It did not come from a known store either")
        shot("android-apps")
    }
}

/** The first screen: it asks once, then looks around by itself each time, and touches the home network only after a yes. */
class AroundScreenTest : ScreenTest() {
    @Test
    fun asksThenLooksAround() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val radio = app.getSystemService(WifiManager::class.java)
        shadowOf(app.getSystemService(LocationManager::class.java)).setLocationEnabled(true)
        @Suppress("DEPRECATION")
        radio.isWifiEnabled = true
        fun beacon(name: String, id: String, security: String) = ScanResult().apply {
            @Suppress("DEPRECATION")
            SSID = name
            BSSID = id
            capabilities = security
            level = -55
            frequency = 2437
            timestamp = SystemClock.elapsedRealtime() * 1000
        }
        shadowOf(radio).setScanResults(listOf(beacon("Maple", "02:00:00:00:00:01", "[WPA2-PSK-CCMP][ESS]"), beacon("IPC-4F2A", "02:00:00:00:00:02", "[ESS]")))
        @Suppress("DEPRECATION")
        val connection = radio.connectionInfo
        shadowOf(connection).setSSID("Maple")
        shadowOf(connection).setBSSID("02:00:00:00:00:01")

        val first = ActivityScenario.launch(MainActivity::class.java)
        waitFor("Allow and look around")
        compose.onNodeWithText("Allow and look around").assertIsDisplayed()
        compose.onAllNodesWithText("IPC-4F2A").assertCountEquals(0)
        shot("android-around-ask")
        first.close()

        shadowOf(app).grantPermissions(*Scanner.PERMISSIONS.toTypedArray())
        ActivityScenario.launch(MainActivity::class.java)
        waitFor("IPC-4F2A")
        waitFor("1 possible camera")
        waitFor("There may be more. A camera")
        waitFor("Bluetooth is off, so no Bluetooth devices or tags were searched")
        waitFor("Is \"Maple\" your own Wi-Fi?")
        assertFalse(Scanner(app).net()!!.mine)
        // The reasons are a tap away.
        compose.onNodeWithText("IPC-4F2A").performScrollTo().performClick()
        waitFor("Its Wi-Fi name looks like one that cameras use")
        waitFor("signals around you")
        compose.onNodeWithText("Yes, it is mine").performScrollTo().performClick()
        waitFor("on your Wi-Fi")
        waitFor("Maple is not mine")
        assertTrue(Scanner(app).net()!!.mine)
    }
}

/** The picture and the search, with made-up devices. */
class AroundPictureTest : ScreenTest() {
    @Test
    fun showsAFullPlace() {
        val owner = ActivityScenario.launch(ComponentActivity::class.java)
        val things = networks(
            listOf(
                Beacon("Maple", "02:00:00:00:00:01", "[WPA2-PSK-CCMP]", -48, 5180), Beacon("Corner Cafe", "02:00:00:00:00:02", "[ESS]", -74, 2437),
                Beacon("IPC-4F2A", "02:00:00:00:00:03", "[ESS]", -63, 2437), Beacon("Birch 2", "02:00:00:00:00:04", "[WPA2-PSK-CCMP]", -86, 2437),
                Beacon(null, "02:00:00:00:00:05", "[WPA2-PSK-CCMP]", -80, 2437),
            ),
            "02:00:00:00:00:01",
        ) + listOf(
            Advert("T", -58, makers = mapOf(0x004C to byteArrayOf(0x12, 0x19, 0x10))), Advert("H", -52, "Desk headphones", major = 0x0400, type = 0x0404),
            Advert("W", -70, "Fit band", services = setOf(0x180D)), Advert("P", -77, makers = mapOf(0x0075 to byteArrayOf())), Advert("U", -90), Advert("V", -84), Advert("L", -66, "Study laptop", major = 0x0100),
        ).map { bluetooth(it) } + listOf(
            Host("192.168.1.1", setOf(80, 443), gateway = true), Host("192.168.1.5", setOf(445), laptop = true),
            Host("192.168.1.23", setOf(554, 80), setOf("Front door"), model = "C200", streams = true, onvif = true), Host("192.168.1.40", setOf(8009), setOf("Living room TV"), setOf("_googlecast")),
            Host("192.168.1.61", setOf(23, 80)),
        ).map(::home)
        var view by mutableStateOf(AroundView(Senses(true, true, true, true), true, setOf(Via.WIFI), things, 0, HomeNet("Maple", "02:00:00:00:00:01", true)))
        var chosen by mutableStateOf<String?>(null)
        val searched = mutableListOf<Thing>()
        owner.onActivity { activity ->
            activity.setContent {
                Look {
                    Surface {
                        Column(Modifier.verticalScroll(rememberScrollState())) {
                            if (view.search == null) Sea(view.things, view.scanning, chosen) { chosen = it.id }
                            Column(Modifier.padding(22.dp, 4.dp), Arrangement.spacedBy(16.dp)) { Around(view, chosen, 0, AroundActions(search = { searched += it })) {} }
                        }
                    }
                }
            }
        }
        waitFor("Looking around… 17 found")
        shot("android-around-scanning")
        view = view.copy(scanning = false, done = Via.entries.toSet(), at = 1)
        waitFor("17 signals around you")
        waitFor("2 possible cameras")
        compose.onNodeWithText("Front door").performScrollTo()
        shot("android-around-cameras")
        compose.onNodeWithText("AirTag").performScrollTo().performClick()
        waitFor("away from its owner")
        compose.onNodeWithText("Find it").performScrollTo().performClick()
        assertEquals("AirTag", searched.single().name)
        shot("android-around-tag")
        waitFor("4 devices on your Wi-Fi")
        compose.onNodeWithText("4 devices on your Wi-Fi").performScrollTo()
        shot("android-around-home")
        // A stranger's headphones are listed, but cannot be searched for.
        compose.onNodeWithText("Desk headphones").performScrollTo().performClick()
        compose.onAllNodesWithText("Find it").assertCountEquals(1)
        chosen = "wifi:02:00:00:00:00:03"
        waitFor("Its Wi-Fi name looks like one that cameras use")
        view = view.copy(search = Search(searched.single(), -60, -57, System.currentTimeMillis()))
        waitFor("Hot. It is close by")
        shot("android-around-search")
    }
}

/** Off at first, then on, estimating and offering the guard. */
class GuardScreenTest : ScreenTest() {
    @Test
    fun startsOffAndExplainsItself() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        shadowOf(app.getSystemService(KeyguardManager::class.java)).setIsDeviceSecure(true)
        shadowOf(app.getSystemService(SensorManager::class.java)).addSensor(ShadowSensor.newInstance(Sensor.TYPE_ACCELEROMETER))
        ActivityScenario.launch(MainActivity::class.java)
        compose.onNodeWithText("Island").performClick()
        // The name on the picture is only for touch, so it is tapped by its place.
        waitFor("The anti-theft guard is off")
        compose.onRoot().performTouchInput {
            val spot = Turntable.place(Stop.GUARD, Stop.GUARD.top, Turntable.HOME)
            click(Offset(spot.x * width, spot.y * width * Turntable.RATIO - 12.dp.toPx()))
        }
        waitFor("Anti-theft is off")
        shot("android-guard-off")
        assertFalse(WatchState(app).on)
        compose.onNodeWithText("Turn on").performScrollTo().performClick()
        waitFor("You probably have it")
        waitFor("80 of 100")
        waitFor("no detector for being carried")
        compose.onNodeWithText("Show the signs").performScrollTo().performClick()
        waitFor("+40  Unlocked less than a minute ago")
        waitFor("Start guarding")
        shot("android-guard")
        compose.onNodeWithText("Loud sound").performScrollTo().performClick()
        waitFor("It only vibrates")
        shot("android-guard-more")
        compose.onNodeWithText("Phone").performClick()
        compose.onNodeWithText("Test the sensors").performScrollTo().performClick()
        waitFor("Accelerometer: no answer")
        waitFor("Gyroscope: not in this phone")
    }
}

class RevokedScreenTest : ScreenTest() {
    @Test
    fun revokedPhoneSaysSo() {
        val state = LocalState(ApplicationProvider.getApplicationContext<Application>())
        state.enrollment = Enrollment("https://192.168.1.10:8765", "0".repeat(64), "id", "Test phone")
        state.revoked = true
        ActivityScenario.launch(MainActivity::class.java)
        compose.onNodeWithText("Laptop").performClick()
        waitFor("This phone was revoked")
        compose.onNodeWithText("Forget the laptop").performScrollTo().performClick()
        compose.onNodeWithText("Delete key and forget").performScrollTo().performClick()
        waitFor("Connect to your laptop")
        assertNull(state.enrollment)
    }
}

/** The lookout with made-up days: off, learning, quiet, and with something of each kind. */
class LookoutScreenTest : ScreenTest() {
    @Test
    fun showsWhatItKeepsAnEyeOn() {
        val owner = ActivityScenario.launch(ComponentActivity::class.java)
        val now = System.currentTimeMillis()
        val hour = 3_600_000L
        fun device(n: Int, name: String, kind: Kind, from: Long) = Known("a4:11:22:33:44:%02x".format(n), "192.168.1.$n", name, kind, from, now - hour / 6)
        val old = now - 9 * Memory.DAY_MS
        val home = HomeBook("Maple", old, mapOf("d" to "a4:11:22:33:44:01"), listOf(device(1, "Your router", Kind.ROUTER, old), device(20, "Living room TV", Kind.SCREEN, old), device(21, "", Kind.PHONE, old), device(22, "Study laptop", Kind.COMPUTER, old), device(23, "Printer", Kind.PRINTER, old)))
        val calm = Memory(listOf(home), trails = listOf(Trail("T", "Tile tag", now - 2 * hour, now, setOf(1))), joined = Joined("Maple", Lock.GOOD))
        var view by mutableStateOf(LookoutView())
        val asked = mutableListOf<String>()
        owner.onActivity { activity ->
            activity.setContent {
                Look { Surface { Column(Modifier.verticalScroll(rememberScrollState()).padding(22.dp, 24.dp)) { LookoutPart(view, HomeNet("Maple", "d", true), LookoutActions({ asked += "on" }, { asked += "off" }, { asked += "look" })) } } }
            }
        }
        compose.onNodeWithText("Turn the lookout on").performClick()
        shot("android-lookout-off")
        view = LookoutView(true, LookoutLive(true), LookInfo(now - 4 * 60_000, emptyList()), calm.copy(homes = listOf(home.copy(since = now - hour)), trails = emptyList()))
        waitFor("Learning who belongs there until")
        waitFor("No unknown tag away from its owner was heard today")
        view = view.copy(memory = calm)
        waitFor("5 devices known on Maple")
        waitFor("Nobody new in the last two days")
        waitFor("1 heard today, at most in 1 of the 3 different places")
        waitFor("Password protected.")
        shot("android-lookout-calm")
        compose.onNodeWithText("Show who they are").performClick()
        waitFor("Gives no name")
        waitFor("Living room TV")
        compose.onNodeWithText("Hide the devices").performClick()
        view = view.copy(
            last = LookInfo(now - 2 * hour, listOf("Bluetooth is off, so tags cannot be heard.")),
            memory = Memory(listOf(home.copy(devices = home.devices + device(30, "Back yard", Kind.CAMERA, now - hour))), trails = listOf(Trail("T", "AirTag", now - hour, now, setOf(1, 2, 3))), joined = Joined("Corner Cafe", Lock.OPEN)),
        )
        waitFor("New in the last two days: 1.")
        waitFor("AirTag seems to move with you")
        waitFor("You are on Corner Cafe")
        waitFor("Android holds it back")
        waitFor("Bluetooth is off")
        shot("android-lookout-warning")
        compose.onNodeWithText("Look now").performScrollTo().performClick()
        assertEquals(listOf("on", "look"), asked)
    }
}

/** From a warning about a tag straight to the search for it. */
class LookoutFindingScreenTest : ScreenTest() {
    @Test
    fun leadsFromTheWarningToTheSearch() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        shadowOf(app).grantPermissions(*Scanner.PERMISSIONS.toTypedArray())
        shadowOf(app.getSystemService(BluetoothManager::class.java).adapter).setState(BluetoothAdapter.STATE_ON)
        val tag = bluetooth(Advert("AA:BB:CC:DD:EE:FF", -60, makers = mapOf(0x004C to byteArrayOf(0x12, 0x19, 0x10))))
        var memory = Memory()
        val now = System.currentTimeMillis()
        val found = (0..2).flatMap { i ->
            val at = now - (2 - i) * 20 * 60_000
            memory.arrive((1..5).map { "$i:$it" }, at).heard(listOf(tag), at).also { memory = it.first }.second
        }
        thread { History.of(app).found(found.single(), now) }.join()
        ActivityScenario.launch(MainActivity::class.java)
        compose.onNodeWithText("Safety").performClick()
        waitFor("A tracking tag seems to move with you: AirTag")
        waitFor("3 different places within 40 minutes")
        shot("android-lookout-finding")
        compose.onNodeWithText("Find it").performScrollTo().performClick()
        waitFor("Listening for AirTag")
    }
}

/** The drill from the start to its result, on a phone where nothing is turned on yet. */
class DrillScreenTest : ScreenTest() {
    @Test
    fun showsWhatGetsPast() {
        ActivityScenario.launch(MainActivity::class.java)
        compose.onNodeWithText("Island").performClick()
        waitFor("See what this phone would notice, and what not")
        compose.onNodeWithText("Attack drill").performScrollTo().performClick()
        waitFor("Nothing is installed, sent or changed")
        shot("android-drill-start")
        compose.onNodeWithText("Start the drill").performScrollTo().performClick()
        waitFor("An app that pretends to be a part of Android")
        shot("android-drill-running")
        waitFor("Run it again")
        waitFor("Missed for now")
        waitFor("Missed in any case")
        waitFor("A bad app that came from Google Play")
        waitFor("The lookout is off, so nothing looks for this")
        shot("android-drill")
        compose.onNodeWithText("Missed in any case").performScrollTo()
        shot("android-drill-missed")
        compose.onNodeWithText("Noticed (5), show").performScrollTo().performClick()
        waitFor("It said: the made-up one has no icon but may use sensitive data")
        // One explanation and one button for everything that the same switch would change.
        compose.onAllNodesWithText("Open Guard").assertCountEquals(1)
        compose.onNodeWithText("Open Guard").performScrollTo().performClick()
        waitFor("Anti-theft is off")
        compose.onNodeWithText("Safety").performClick()
        waitFor("Last drill just now: 5 of 21 imitated attacks noticed, 16 missed.")
    }
}

/** The ring on a phone where everything is on, with made-up days behind it. */
class DrillPictureTest : ScreenTest() {
    @Test
    fun showsAFullRing() {
        val owner = ActivityScenario.launch(ComponentActivity::class.java)
        val now = System.currentTimeMillis()
        val report = DrillReport(now, drill(DrillTest.eyes(now), now), emptyList())
        val asked = mutableListOf<Stop>()
        owner.onActivity { activity ->
            activity.setContent {
                Look { Surface { Column(Modifier.verticalScroll(rememberScrollState()).padding(22.dp, 24.dp), Arrangement.spacedBy(16.dp)) { DrillPage(DrillView(last = report), {}) { asked += it } } } }
            }
        }
        waitFor("15 of 21")
        compose.onAllNodesWithText("Missed for now").assertCountEquals(0)
        shot("android-drill-full")
    }
}

/** Nothing of the app can be read or pressed before Android has said yes. */
class LockScreenTest : ScreenTest() {
    @Test
    fun opensOnlyAfterAndroidSaidYes() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        shadowOf(app.getSystemService(KeyguardManager::class.java)).setIsDeviceSecure(true)
        app.getSharedPreferences("lock", Context.MODE_PRIVATE).edit().putBoolean("on", true).commit()
        val screen = ActivityScenario.launch(MainActivity::class.java)
        fun answer(code: Int) = screen.onActivity { shadowOf(it).run { receiveResult(nextStartedActivityForResult.intent, code, null) } }
        waitFor("SENTINEL X is locked")
        compose.waitForIdle()
        compose.onAllNodesWithText("Island").assertCountEquals(0)
        screen.onActivity { assertTrue("not in the list of recent apps", it.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0) }
        answer(Activity.RESULT_CANCELED)
        compose.waitForIdle()
        compose.onNodeWithText("SENTINEL X is locked").assertIsDisplayed()
        shot("android-locked")
        compose.onNodeWithText("Unlock").performClick()
        compose.waitForIdle()
        answer(Activity.RESULT_OK)
        waitFor("Island")
        compose.onAllNodesWithText("SENTINEL X is locked").assertCountEquals(0)

        screen.onActivity { activity ->
            val lock = ViewModelProvider(activity)[AppLock::class.java]
            lock.left(1_000)
            lock.returned(1_000 + AppLock.GRACE - 1)
            assertFalse("a moment away", lock.view.value.locked)
            lock.left(1_000)
            lock.returned(1_000 + AppLock.GRACE)
            assertTrue(lock.view.value.locked)
        }
    }
}

class NamesScreenTest : ScreenTest() {
    @Test
    fun showsTheNamesAndBlocksOne() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        shadowOf(app.getSystemService(AppOpsManager::class.java)).setMode(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), app.packageName, AppOpsManager.MODE_IGNORED)
        val now = System.currentTimeMillis()
        var book = NameBook()
        repeat(6) { book = book.heard("com.example.torch", "ads.tracker.example", now - 60_000, false) }
        book = book.heard("com.example.torch", "api.torch.example", now - 120_000, false).heard("com.example.mail", "mail.example", now - 240_000, false)
        NamesState(app).write(book)
        install(app, "com.example.torch", "Torch", Manifest.permission.READ_SMS, launcher = true)
        ActivityScenario.launch(MainActivity::class.java)
        compose.onNodeWithText("Island").performClick()
        waitFor("What your apps talk to")
        compose.onNodeWithText("What your apps talk to").performScrollTo().performClick()
        waitFor("Android will ask whether")
        shot("android-names")
        waitFor("2 names, asked 7 times")
        compose.onNodeWithText("Torch").performScrollTo().performClick()
        waitFor("ads.tracker.example")
        compose.onNodeWithText("Delete this list").performScrollTo()
        shot("android-names-app")
        compose.onAllNodesWithText("Block")[0].performScrollTo().performClick()
        waitFor("Allow again")
        assertEquals(setOf("ads.tracker.example"), NamesState(app).read().blocked)
        compose.onNodeWithText("Name to block").performScrollTo().performTextInput("com")
        compose.onNodeWithText("Block it").performScrollTo().assertIsNotEnabled()
        compose.onNodeWithText("Delete this list").performScrollTo().performClick()
        waitFor("Nothing noted yet.")
        assertEquals("what is blocked stays", 1, NamesState(app).read().blocked.size)
        compose.onNodeWithText("Data used by each app").performScrollTo()
        waitFor("Open usage access")
        shot("android-names-data")
    }
}

/** Files that another app offers, as the file chooser of Android hands them over. */
class Files : ContentProvider() {
    override fun onCreate() = true
    override fun query(uri: Uri, columns: Array<String>?, what: String?, args: Array<String>?, order: String?) =
        MatrixCursor(arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)).apply { addRow(arrayOf<Any?>(uri.lastPathSegment, file(uri).length())) }
    override fun getType(uri: Uri) = if (uri.path!!.endsWith(".png")) "image/png" else "text/plain"
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor = ParcelFileDescriptor.open(file(uri), ParcelFileDescriptor.parseMode(mode))
    override fun insert(uri: Uri, values: ContentValues?) = null
    override fun delete(uri: Uri, what: String?, args: Array<String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, what: String?, args: Array<String>?) = 0

    companion object {
        lateinit var place: File
        fun uri(name: String): Uri = Uri.parse("content://files/$name")
        fun file(uri: Uri) = File(place, uri.lastPathSegment!!)
    }
}

/** From making the vault to bringing back its copy, with the real activity. */
class VaultScreenTest : ScreenTest() {
    private lateinit var activity: MainActivity

    /** What Android's file chooser would answer. */
    private fun choose(vararg names: String) {
        val asked = shadowOf(activity).nextStartedActivityForResult
        val answer = if (names.size == 1) Intent().setData(Files.uri(names[0]))
        else Intent().apply { clipData = ClipData.newRawUri("", Files.uri(names[0])).apply { names.drop(1).forEach { addItem(ClipData.Item(Files.uri(it))) } } }
        activity.runOnUiThread { shadowOf(activity).receiveResult(asked.intent, Activity.RESULT_OK, answer) }
    }

    private fun tap(text: String) = compose.onNodeWithText(text).performScrollTo().performClick()
    private fun type(label: String, text: String) = compose.onNodeWithText(label).performScrollTo().performTextInput(text)
    private fun gone(text: String) {
        val deadline = System.nanoTime() + 15_000_000_000
        while (compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty()) check(System.nanoTime() < deadline) { "\"$text\" stayed" }.also { Thread.sleep(25) }
    }
    private val secure get() = activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    @Test
    fun keepsWhatNobodyElseShouldSee() {
        VaultModel.cost = Cost(64, 1, 4)
        var clock = 0L
        VaultModel.now = { clock }
        Robolectric.setupContentProvider(Files::class.java, "files")
        Files.place = File.createTempFile("files", "").apply { delete(); mkdirs() }
        File(Files.place, "Passport.png").outputStream().use {
            Bitmap.createBitmap(3_000, 2_000, Bitmap.Config.ARGB_8888).apply { eraseColor(0xFF7C3D2B.toInt()) }.compress(Bitmap.CompressFormat.PNG, 100, it)
        }
        File(Files.place, "Rent contract.txt").writeText("PLAINTEXT")
        val screen = ActivityScenario.launch(MainActivity::class.java)
        screen.onActivity { activity = it }

        compose.onNodeWithText("Island").performClick()
        waitFor("Encrypted, for photos and documents")
        tap("Secure Vault")
        waitFor("It has a password of its own")
        shot("android-vault-make")
        type("Password for the vault", "correct horse battery")
        type("Repeat it", "correct horse")
        waitFor("The two are not the same yet")
        compose.onNodeWithText("Make the vault").assertIsNotEnabled()
        type("Repeat it", " battery")
        tap("Make the vault")
        waitFor("Your recovery code")
        assertTrue("no screenshot of the code", secure)
        shot("android-vault-code")
        val code = compose.onAllNodes(hasText("   ", substring = true)).fetchSemanticsNodes().single().config[SemanticsProperties.Text].joinToString(" ") { it.text }
        assertEquals(32, code.count { it.isLetterOrDigit() })
        compose.onNodeWithText("Go to the vault").assertIsNotEnabled()
        tap("I wrote all eight groups on paper")
        tap("Go to the vault")
        waitFor("Nothing in it yet")

        tap("Add files")
        choose("Passport.png", "Rent contract.txt")
        waitFor("2 stored, encrypted")
        waitFor("Rent contract.txt")
        waitFor("There is no copy yet")
        shot("android-vault-open")
        tap("Passport.png")
        tap("Look at it")
        waitFor("Decrypted in memory only")
        shot("android-vault-picture")
        tap("Close it")
        waitFor("Lock it now")
        tap("Rent contract.txt")
        tap("Take out")
        choose("out.txt")
        waitFor("Saved outside the vault")
        assertEquals("PLAINTEXT", File(Files.place, "out.txt").readText())
        tap("Save a copy")
        choose("copy.zip")
        waitFor("Copy saved, with 2 files")

        // Three minutes without use, then leaving the app.
        clock += VaultModel.IDLE_MS
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        waitFor("The vault is locked")
        compose.onAllNodesWithText("Passport.png").assertCountEquals(0)
        assertFalse(secure)
        shot("android-vault-locked")
        type("Vault password", "wrong password")
        tap("Open")
        waitFor("That vault password is not correct")
        type("Vault password", "correct horse battery")
        tap("Open")
        waitFor("The vault is open")
        screen.moveToState(Lifecycle.State.CREATED)
        screen.moveToState(Lifecycle.State.RESUMED)
        waitFor("The vault is locked")

        // The password is forgotten, but the paper is there.
        tap("I forgot the password")
        type("Recovery code", code)
        type("New password for the vault", "another good password")
        type("Repeat it", "another good password")
        tap("Set the new password")
        waitFor("Your recovery code")
        // Left before it was written down. That must not go unnoticed, and there is a way to a new one.
        screen.moveToState(Lifecycle.State.CREATED)
        screen.moveToState(Lifecycle.State.RESUMED)
        waitFor("You left before the recovery code was on paper")
        type("Vault password", "another good password")
        tap("Open")
        waitFor("The vault is open")
        tap("Change the password")
        type("Vault password now", "another good password")
        type("New password for the vault", "a third good password")
        type("Repeat it", "a third good password")
        tap("Set the new password")
        waitFor("Your recovery code")
        tap("I wrote all eight groups on paper")
        tap("Go to the vault")
        gone("You left before")
        waitFor("Rent contract.txt")
        tap("Rent contract.txt")
        tap("Delete")
        tap("Delete for good")
        gone("Rent contract.txt")
        waitFor("The vault has changed since")
        // Leaving the page locks it too.
        compose.onNodeWithText("Island").performClick()
        waitFor("Locked. It has changed since the last copy")

        // Everything is lost, and the copy brings it back with its old password.
        tap("Secure Vault")
        tap("I forgot the password")
        tap("Delete the vault")
        tap("Delete it for good")
        waitFor("Do you have a copy?")
        tap("Bring a copy back")
        choose("copy.zip")
        waitFor("The vault is back, with 2 files")
        type("Vault password", "correct horse battery")
        tap("Open")
        waitFor("Rent contract.txt")
        assertTrue(activity.noBackupFilesDir.walk().filter { it.isFile }.none { "PLAINTEXT" in it.readBytes().toString(Charsets.ISO_8859_1) })
    }
}
