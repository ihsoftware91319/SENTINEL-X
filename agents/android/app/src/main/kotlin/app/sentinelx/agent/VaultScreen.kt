package app.sentinelx.agent

import android.content.ActivityNotFoundException
import android.text.format.Formatter
import android.view.WindowManager
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.InputTransformation
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.maxLength
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect

private const val COPY_NAME = "sentinel-phone-vault.zip"

@Composable
fun VaultPage(view: VaultView, model: VaultModel) {
    val activity = LocalActivity.current
    val screen = LocalView.current
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { if (activity?.isChangingConfigurations != true) model.left() }
    LifecycleEventEffect(Lifecycle.Event.ON_START) { model.returned() }
    DisposableEffect(Unit) { onDispose { if (activity?.isChangingConfigurations != true) model.lock() } }
    // No screenshot, and no picture of it in the list of recent apps. The locked door shows nothing, so it may be photographed.
    val private = view.door == Door.OPEN || view.code != null
    DisposableEffect(private) {
        if (private) activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
    DisposableEffect(view.doing != null) {
        screen.keepScreenOn = view.doing != null
        onDispose { screen.keepScreenOn = false }
    }
    val add = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments(), model::add)

    if (view.picture != null) {
        Heading(view.picture.name)
        Image(view.picture.image.asImageBitmap(), "The picture ${view.picture.name}", Modifier.fillMaxWidth().aspectRatio(view.picture.image.run { width.toFloat() / height }), contentScale = ContentScale.Fit)
        Soft("Decrypted in memory only. It is not saved outside the vault.")
        Button(model::closePicture) { Text("Close it") }
        return
    }
    Text(
        when {
            view.code != null -> "Your recovery code"
            view.door == Door.OPEN -> "The vault is open"
            view.door == Door.LOCKED -> "The vault is locked"
            else -> "Secure Vault"
        },
        Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineLarge,
    )
    if (view.code != null) {
        RecoveryCode(view.code, model::written)
        return
    }
    VaultDoor(view.door == Door.OPEN, view.items, view.doing == null) { model.launch(add, arrayOf("*/*")) }
    view.doing?.let {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(it.text, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            if (it.part == null) LinearProgressIndicator(Modifier.fillMaxWidth()) else LinearProgressIndicator({ it.part }, Modifier.fillMaxWidth())
        }
    }
    view.error?.let { Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.error) }
    view.note?.let { Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.secondary) }
    if (view.codeMissed) Text("You left before the recovery code was on paper, and it is shown only once. Open the vault and choose \"Change the password\" to get a new code.", color = MaterialTheme.colorScheme.tertiary)
    val idle = view.doing == null
    when (view.door) {
        Door.UNKNOWN -> {}
        Door.NONE -> Make(idle, model)
        Door.LOCKED -> Unlock(view, idle, model)
        Door.OPEN -> Opened(view, idle, model)
    }
}

/** Some phones come without the part of Android that chooses files. */
private fun <T> VaultModel.launch(launcher: ActivityResultLauncher<T>, input: T) {
    choosing()
    try {
        launcher.launch(input)
    } catch (_: ActivityNotFoundException) {
        noChooser()
    }
}

/** Never kept beyond this screen, not even when Android saves the state of the app. */
@Composable
private fun secret() = remember { TextFieldState() }

private val TextFieldState.value get() = text.toString()

@Composable
private fun Secret(label: String, state: TextFieldState, hint: String? = null) = OutlinedSecureTextField(
    state, Modifier.fillMaxWidth(), label = { Text(label) }, supportingText = hint?.let { { Text(it) } }, inputTransformation = InputTransformation.maxLength(256),
)

/** Two equal passwords, and the button that uses them. */
@Composable
private fun NewPassword(label: String, button: String, ready: Boolean, use: (String) -> Unit) {
    val first = secret()
    val again = secret()
    val same = first.value == again.value
    Secret(label, first, "At least 12 characters. A few random words are easy to type.")
    Secret("Repeat it", again, if (again.value.isNotEmpty() && !same) "The two are not the same yet." else null)
    Button({ use(first.value) }, enabled = ready && first.value.length >= 12 && same) { Text(button) }
}

@Composable
private fun Make(idle: Boolean, model: VaultModel) {
    Text("A place for passport scans, contracts, cards and photos that nobody else should see.")
    Soft("Files in it are encrypted on this phone, with their names. Nothing is sent anywhere, and your laptop does not learn that the vault exists. It has a password of its own, which nobody can reset, not even SENTINEL X.")
    NewPassword("Password for the vault", "Make the vault", idle, model::make)
    val back = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument(), model::bringBack)
    Part {
        Text("Do you have a copy?", style = MaterialTheme.typography.titleMedium)
        Soft("If you saved a copy of a vault, from this phone or an earlier one, you can bring it back.")
        FilledTonalButton({ model.launch(back, arrayOf("application/zip", "application/octet-stream")) }, enabled = idle) { Text("Bring a copy back") }
    }
    Protects()
}

@Composable
private fun RecoveryCode(code: String, done: () -> Unit) {
    var written by remember { mutableStateOf(false) }
    Text("It is the only way back in if you forget the vault password. It is shown once and stored nowhere.")
    Column(Modifier.semantics(mergeDescendants = true) {}, Arrangement.spacedBy(6.dp)) {
        code.split("-").chunked(2).forEach { Text(it.joinToString("   "), color = MaterialTheme.colorScheme.primary, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleLarge) }
    }
    Soft("Write it on paper, and keep the paper away from this phone. A screenshot is blocked on purpose.")
    Row(
        Modifier.fillMaxWidth().toggleable(written, role = Role.Checkbox) { written = it }.padding(vertical = 8.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically,
    ) {
        Checkbox(written, null)
        Text("I wrote all eight groups on paper")
    }
    Button(done, enabled = written) { Text("Go to the vault") }
}

@Composable
private fun Unlock(view: VaultView, idle: Boolean, model: VaultModel) {
    var lost by rememberSaveable { mutableStateOf(false) }
    val secret = secret()
    if (!lost) {
        Secret("Vault password", secret)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button({ model.open(secret.value); secret.clearText() }, enabled = idle && secret.value.isNotEmpty()) { Text("Open") }
            TextButton({ lost = true; secret.clearText() }, enabled = idle) { Text("I forgot the password") }
        }
    } else {
        Soft("The recovery code opens it. You then choose a new password and get a new code, and the old ones stop working.")
        OutlinedTextField(
            secret, Modifier.fillMaxWidth(), label = { Text("Recovery code") }, inputTransformation = InputTransformation.maxLength(64),
            supportingText = { Text("Eight groups of four. Capital letters and lines do not matter.") },
            keyboardOptions = KeyboardOptions(KeyboardCapitalization.Characters, autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
        )
        NewPassword("New password for the vault", "Set the new password", idle && secret.value.isNotBlank()) { model.replacePassword(secret.value, true, it) }
        TextButton({ lost = false; secret.clearText() }, enabled = idle) { Text("Back") }
        StartOver(idle, model)
    }
    if (!lost) Copy(view, idle, model)
}

@Composable
private fun StartOver(idle: Boolean, model: VaultModel) {
    var asked by remember { mutableStateOf(false) }
    Part {
        Text("Lost the code too?", style = MaterialTheme.typography.titleMedium)
        Soft("Then nobody can open these files. You can delete this vault and make a new, empty one.")
        if (!asked) FilledTonalButton({ asked = true }, enabled = idle) { Text("Delete the vault") }
        else {
            Text("Every file in it is lost for good. If the paper with the code might turn up, go back and save a copy first.", color = MaterialTheme.colorScheme.error)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(model::startOver, enabled = idle) { Text("Delete it for good") }
                TextButton({ asked = false }) { Text("Keep it") }
            }
        }
    }
}

@Composable
private fun Opened(view: VaultView, idle: Boolean, model: VaultModel) {
    var changing by rememberSaveable { mutableStateOf(false) }
    if (changing) {
        val secret = secret()
        Heading("Change the password")
        Soft("You also get a new recovery code, and the old one stops working. Copies that you saved before still open with the old ones.")
        Secret("Vault password now", secret)
        NewPassword("New password for the vault", "Set the new password", idle && secret.value.isNotEmpty()) { model.replacePassword(secret.value, false, it) }
        TextButton({ changing = false }, enabled = idle) { Text("Back") }
        return
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(model::lock) { Text("Lock it now") }
        TextButton({ changing = true }, enabled = idle) { Text("Change the password") }
    }
    Soft("It locks by itself when you leave this page or the app, when the screen goes dark, and after three minutes without use.")
    if (view.items.isEmpty()) Soft("Nothing in it yet. Tap the lit door to add photos or documents.")
    view.items.forEach { Stored(it, idle, model) }
    Copy(view, idle, model)
    Protects()
}

@Composable
private fun Stored(item: VaultItem, idle: Boolean, model: VaultModel) {
    val context = LocalContext.current
    var shown by remember(item.id) { mutableStateOf(false) }
    var deleting by remember(item.id) { mutableStateOf(false) }
    val out = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument(item.type ?: "application/octet-stream")) { model.takeOut(item, it) }
    Part {
        Column(Modifier.fillMaxWidth().clickable(role = Role.Button, onClickLabel = if (shown) "Close" else "Show what you can do with it") { shown = !shown; deleting = false }) {
            Text(item.name ?: "A file whose name cannot be read", style = MaterialTheme.typography.titleMedium)
            Soft(listOfNotNull(item.size?.let { Formatter.formatShortFileSize(context, it) }, item.addedAt?.let { "stored ${ago(it)}" }).joinToString())
            if (item.damaged) Text("Damaged. It cannot be decrypted. Look for it in a copy of the vault.", color = MaterialTheme.colorScheme.error)
        }
        if (deleting) {
            Text("It is not moved to a bin. Without another copy, it is lost.", color = MaterialTheme.colorScheme.error)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({ model.delete(item) }, enabled = idle) { Text("Delete for good") }
                TextButton({ deleting = false }) { Text("Keep it") }
            }
        } else if (shown) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!item.damaged) {
                if (item.type?.startsWith("image/") == true) Button({ model.look(item) }, enabled = idle) { Text("Look at it") }
                FilledTonalButton({ model.launch(out, item.name ?: "file") }, enabled = idle) { Text("Take out") }
            }
            TextButton({ deleting = true }, enabled = idle) { Text("Delete") }
        }
    }
}

@Composable
private fun Copy(view: VaultView, idle: Boolean, model: VaultModel) {
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip"), model::saveCopy)
    Part {
        Text("Keep a copy", style = MaterialTheme.typography.titleMedium)
        val at = view.copiedAt
        when {
            at == null -> Text("There is no copy yet. If the phone breaks or you remove the app, the vault is gone.", color = MaterialTheme.colorScheme.tertiary)
            view.changed -> Text("Last copy saved ${ago(at)}. The vault has changed since.", color = MaterialTheme.colorScheme.tertiary)
            else -> Soft("Last copy saved ${ago(at)}. Nothing has changed since.")
        }
        Soft("The copy is one file, as encrypted as the vault. It opens here again, and on your laptop with the same password.")
        FilledTonalButton({ model.launch(save, COPY_NAME) }, enabled = idle) { Text("Save a copy") }
    }
}

@Composable
private fun Protects() = Part {
    Text("What it protects against", style = MaterialTheme.typography.titleMedium)
    Soft("Someone who has your unlocked phone, or its storage, sees neither the files nor their names. A file that was changed is noticed and not shown.")
    Soft("It does not protect against an app that controls the screen or the keyboard while the vault is open. Others can see how many files there are, and about how large. Anyone who can use the phone can delete the vault, so keep a copy.")
}

// --- Door ---------------------------------------------------------------------------------

/** The same door as in the dashboard. It shows one fact, whether the vault is open, and the words beside it say the same. */
@Composable
private fun VaultDoor(open: Boolean, items: List<VaultItem>, idle: Boolean, add: () -> Unit) {
    val context = LocalContext.current
    val wheel by animateFloatAsState(if (open) 1f else 0f, tween(500, if (open) 0 else 500), label = "wheel")
    val leaf by animateFloatAsState(if (open) 1f else 0f, tween(700, if (open) 450 else 0), label = "leaf")
    Box(Modifier.fillMaxWidth(), Alignment.Center) {
        Box(Modifier.widthIn(max = 300.dp).fillMaxWidth(0.82f).aspectRatio(1f), Alignment.Center) {
            Canvas(Modifier.fillMaxSize().clearAndSetSemantics {}) { room(leaf) }
            if (open) Column(
                Modifier.fillMaxSize(0.74f).clip(CircleShape).clickable(idle, role = Role.Button, onClick = add), Arrangement.Center, Alignment.CenterHorizontally,
            ) {
                Text("Add files", color = INK, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
                Text(
                    if (items.isEmpty()) "Empty" else "${items.size} ${if (items.size == 1) "file" else "files"}, ${Formatter.formatShortFileSize(context, items.sumOf { it.size ?: 0 })}",
                    color = INK, style = MaterialTheme.typography.labelLarge,
                )
            }
            Canvas(
                Modifier.fillMaxSize().clearAndSetSemantics {}.graphicsLayer {
                    transformOrigin = TransformOrigin(0.06f, 0.5f)
                    cameraDistance = 14f
                    rotationY = -84f * leaf
                },
            ) { leaf(wheel) }
        }
    }
}

private val INK = Color(0xFF2C1A04)
private val CREAM = Color(0xFFFFF3E2)
private val RIM = Color(0xFF5E2C20)

private fun DrawScope.room(light: Float) {
    val r = size.minDimension / 2
    drawCircle(Brush.linearGradient(listOf(Color(0xFF2C7480), Color(0xFF0A3440))), r * 0.98f)
    drawCircle(Color(0xFF052530), r * 0.84f)
    drawCircle(Brush.radialGradient(0f to Color(0xFFFFDDA3), 0.5f to Color(0xFFC9803F), 1f to Color(0xFF3A2417), radius = r * 0.78f), r * 0.78f, alpha = 0.25f + 0.75f * light)
}

private fun DrawScope.leaf(turned: Float) {
    val r = size.minDimension / 2
    val bolt = Size(r * 0.09f, r * 0.2f)
    repeat(12) { rotate(it * 30f) { drawRoundRect(Color(0xFFFFE9C9), Offset(center.x - bolt.width / 2, r * (0.11f + 0.13f * turned)), bolt, CornerRadius(r * 0.03f)) } }
    drawCircle(Brush.linearGradient(0f to Color(0xFFE9B27C), 0.5f to Color(0xFFC2744A), 1f to Color(0xFF7C3D2B)), r * 0.78f)
    drawCircle(Brush.linearGradient(listOf(Color(0xFF8F4A33), Color(0xFFD99A66))), r * 0.61f)
    drawCircle(RIM, r * 0.61f, style = Stroke(r * 0.015f), alpha = 0.5f)
    repeat(12) { rotate(it * 30f + 15) { drawCircle(RIM, r * 0.025f, Offset(center.x, r * 0.305f), alpha = 0.55f) } }
    rotate(210f * turned) {
        val spoke = Size(r * 0.07f, r * 0.88f)
        repeat(3) { rotate(it * 60f) { drawRoundRect(CREAM, Offset(center.x - spoke.width / 2, center.y - spoke.height / 2), spoke, CornerRadius(r * 0.035f)) } }
        drawCircle(CREAM, r * 0.33f, style = Stroke(r * 0.06f))
        drawCircle(Color(0xFF062F3C), r * 0.125f)
        drawCircle(CREAM, r * 0.125f, style = Stroke(r * 0.04f))
    }
}
