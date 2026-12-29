package app.sentinelx.agent

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.content.Context
import android.os.SystemClock
import android.view.Window
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.withResumed
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

data class LockView(val on: Boolean, val locked: Boolean)

/**
 * Asks for the fingerprint or the screen lock of the phone before the app shows anything. Off until the owner turns it on.
 * Android does the asking and says only yes or no, so the app never learns whose finger it was.
 */
class AppLock(app: Application) : AndroidViewModel(app) {
    private val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val state = MutableStateFlow(wanted(app).let { LockView(it, it) })
    val view = state.asStateFlow()
    private var leftAt: Long? = null

    fun left(at: Long = SystemClock.elapsedRealtime()) { leftAt = at }

    /** A moment in another app, such as choosing a file, does not lock. */
    fun returned(at: Long = SystemClock.elapsedRealtime()) {
        val away = leftAt?.let { at - it } ?: return
        if (state.value.on && away >= GRACE) state.value = LockView(on = true, locked = true)
        leftAt = null
    }

    fun opened() { state.value = state.value.copy(locked = false) }

    fun turn(on: Boolean) {
        prefs.edit().putBoolean(ON, on).apply()
        state.value = LockView(on, false)
    }

    companion object {
        const val GRACE = 60_000L
        private const val PREFS = "lock"
        private const val ON = "on"
        fun wanted(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(ON, false)
    }
}

/** Keeps the window out of screenshots and the list of recent apps for as long as anybody needs that. */
@Composable
internal fun Unseen(wanted: Boolean) {
    val window = LocalActivity.current?.window
    DisposableEffect(wanted, window) {
        if (wanted && window != null) hide(window, 1)
        onDispose { if (wanted && window != null) hide(window, -1) }
    }
}

private val hiders = java.util.WeakHashMap<Window, Int>()

private fun hide(window: Window, more: Int) {
    val count = (hiders[window] ?: 0) + more
    hiders[window] = count
    if (count > 0) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
}

/** Shows [content], or a door in front of it. What is behind the door goes on, so a file being encrypted is not cut off. */
@Composable
fun Guarded(lock: AppLock = viewModel(), content: @Composable () -> Unit) {
    val view by lock.view.collectAsStateWithLifecycle()
    val activity = LocalActivity.current
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { if (activity?.isChangingConfigurations != true) lock.left() }
    LifecycleEventEffect(Lifecycle.Event.ON_START) { lock.returned() }
    Unseen(view.on)
    Box(Modifier.fillMaxSize()) {
        Box(if (view.locked) Modifier.clearAndSetSemantics {} else Modifier) { content() }
        if (view.locked) Door(lock::opened)
    }
}

@Composable
private fun Door(open: () -> Unit) {
    val activity = LocalActivity.current
    val focus = LocalFocusManager.current
    val ask = rememberOwner("Open SENTINEL X", open)
    var asked by rememberSaveable { mutableStateOf(false) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(Unit) {
        focus.clearFocus(force = true)
        // Once by itself. After a refusal the button asks again.
        lifecycle.withResumed { if (!asked) { asked = true; ask() } }
    }
    BackHandler { activity?.moveTaskToBack(true) }
    // A surface takes every touch, so nothing behind it can be pressed.
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.safeDrawingPadding().padding(28.dp), Arrangement.spacedBy(16.dp, Alignment.CenterVertically)) {
            Text("SENTINEL X is locked", style = MaterialTheme.typography.headlineLarge)
            Soft("Open it with your fingerprint or the screen lock of this phone. Checks and warnings go on behind this door.")
            Button(ask) { Text("Unlock") }
        }
    }
}

/** Asks for the screen lock of the phone, which includes the fingerprint where one is set up, and then acts. */
@Composable
internal fun rememberOwner(label: String, act: () -> Unit): () -> Unit {
    val keyguard = LocalContext.current.getSystemService(KeyguardManager::class.java)
    val confirm = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { answer ->
        if (answer.resultCode == Activity.RESULT_OK) act()
    }
    return {
        @Suppress("DEPRECATION") // Works on every version. The replacement needs another kind of screen.
        val question = keyguard.createConfirmDeviceCredentialIntent(label, "Confirm that it is you.")
        // Without a screen lock there is nothing to ask for.
        if (question == null) act() else confirm.launch(question)
    }
}

/** The switch, among the facts about the phone. */
@Composable
fun LockPart(lock: AppLock = viewModel()) = Part {
    val view by lock.view.collectAsStateWithLifecycle()
    val secure = LocalContext.current.getSystemService(KeyguardManager::class.java).isDeviceSecure
    Text("Lock for this app", style = MaterialTheme.typography.titleMedium)
    Soft(
        when {
            !secure -> "Set a PIN, pattern or fingerprint in the phone's settings first. This lock uses it."
            view.on -> "On. The app asks for your fingerprint or the screen lock when it was closed for a minute. Screenshots of it are not possible meanwhile."
            else -> "Off. Whoever holds the open phone can read what the app found. With the lock, it asks for your fingerprint or the screen lock first."
        },
    )
    if (view.on) OwnerOnly("Turn the lock off") { lock.turn(false) }
    // Turning it on asks too, so that nobody locks you out of an app that you left open.
    else if (secure) OwnerOnly("Turn the lock on") { lock.turn(true) }
    Soft("Notifications still show what was found. The app learns only yes or no, never whose finger it was. Anybody who knows your PIN can open it.")
}
