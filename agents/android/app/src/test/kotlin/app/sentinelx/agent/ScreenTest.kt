package app.sentinelx.agent

import android.Manifest
import android.app.Application
import android.app.KeyguardManager
import android.app.NotificationManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.graphics.Bitmap
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.click
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.work.testing.WorkManagerTestInitHelper
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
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
        waitFor("Torch has no icon but may use sensitive data")
        waitFor("No screen lock is set")
        waitFor("Last check just now")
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

/** Off at first, then on, estimating and offering the guard. */
class GuardScreenTest : ScreenTest() {
    @Test
    fun startsOffAndExplainsItself() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        shadowOf(app.getSystemService(KeyguardManager::class.java)).setIsDeviceSecure(true)
        shadowOf(app.getSystemService(SensorManager::class.java)).addSensor(ShadowSensor.newInstance(Sensor.TYPE_ACCELEROMETER))
        ActivityScenario.launch(MainActivity::class.java)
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
