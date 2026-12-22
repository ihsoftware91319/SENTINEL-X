package app.sentinelx.agent

import android.app.Application
import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import java.io.File
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Launches the real activity. Android Keystore does not exist here, so enrollment is not covered.
 * One test per class, and one process per class: simulated Android leaks UI state between tests.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [28, 34], qualifiers = "w360dp-h780dp-xhdpi")
abstract class ScreenTest {
    @get:Rule val compose = createEmptyComposeRule()

    /** The app works on real threads, while waitUntil() counts simulated time and gives up early. */
    protected fun waitFor(text: String) {
        val deadline = System.nanoTime() + 15_000_000_000
        while (compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isEmpty()) {
            check(System.nanoTime() < deadline) { "\"$text\" never appeared" }
            Thread.sleep(25)
        }
    }
}

class ConnectScreenTest : ScreenTest() {
    @Test
    fun opensListsCapabilitiesAndRefusesPlainHttp() {
        ActivityScenario.launch(MainActivity::class.java)
        compose.onNodeWithText("Connect to your backend").assertIsDisplayed()
        compose.onNodeWithText("Connect").assertIsNotEnabled()
        waitFor("Motion sensors: Needs hardware")
        System.getenv("SCREENSHOT_DIR")?.let { dir ->
            File(dir, "android-connect.png").outputStream().use {
                compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
            }
        }
        compose.onNodeWithText("Address").performTextInput("http://192.168.1.10:8765")
        compose.onNodeWithText("Connect").performClick()
        waitFor("must use https")
    }
}

class RevokedScreenTest : ScreenTest() {
    @Test
    fun revokedPhoneSaysSo() {
        val state = LocalState(ApplicationProvider.getApplicationContext<Application>())
        state.enrollment = Enrollment("https://192.168.1.10:8765", "0".repeat(64), "id", "Test phone")
        state.revoked = true
        ActivityScenario.launch(MainActivity::class.java)
        waitFor("This phone was revoked")
        compose.onNodeWithText("Forget this phone").performClick()
        compose.onNodeWithText("Delete key and forget").performClick()
        waitFor("Connect to your backend")
        assertNull(state.enrollment)
    }
}
