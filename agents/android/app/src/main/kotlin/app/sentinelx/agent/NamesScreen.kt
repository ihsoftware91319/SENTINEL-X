package app.sentinelx.agent

import android.app.Activity
import android.content.Context
import android.net.VpnService
import android.provider.Settings
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The names of one app, newest first. */
data class AppNames(val app: String?, val title: String, val names: List<Asked>) {
    val count get() = names.sumOf { it.count }
}

fun byApp(book: NameBook, search: String, title: (String?) -> String): List<AppNames> =
    book.asked.values.groupBy { it.app }.map { (app, all) -> AppNames(app, title(app), all.sortedByDescending { it.lastAt }) }.mapNotNull { row ->
        // Looking for an app shows all its names, looking for a name shows only that.
        if (search.isBlank() || search.trim().lowercase() in row.title.lowercase()) row
        else row.copy(names = row.names.filter { search.trim().lowercase() in it.name }).takeIf { it.names.isNotEmpty() }
    }.sortedWith(compareBy({ -it.count }, { it.title.lowercase() }))

@Composable
fun NamesPage() {
    val context = LocalContext.current
    val live by NamesService.now.collectAsStateWithLifecycle()
    var looked by remember { mutableIntStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { looked++ }
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { NamesService.load(context) } }
    val state = remember { NamesState(context) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { if (it.resultCode == Activity.RESULT_OK) NamesService.turnOn(context); looked++ }

    Text("What your apps talk to", style = MaterialTheme.typography.headlineLarge)
    Soft("Before an app reaches a server, it asks for the address of its name. This list shows those names, not what was said.")
    if (live.running) {
        Text("On", color = MaterialTheme.colorScheme.primary)
        if (live.hidden) Text("Private DNS with a fixed server is set in Android's network settings. The names then go there encrypted, past this app.", color = MaterialTheme.colorScheme.tertiary)
        FilledTonalButton({ NamesService.turnOff(context) }) { Text("Turn it off") }
    } else {
        if (looked > 0 && state.ended > 0) Text("It ended ${ago(state.ended)}. Another VPN took over, or it was switched off in Android's settings.", color = MaterialTheme.colorScheme.tertiary)
        Soft("Android will ask whether SENTINEL X may set up a VPN. It is one only in name: nothing goes to another computer, and only the questions for names pass through the app. While it is on, no other VPN can run.")
        Button({
            val question = VpnService.prepare(context)
            if (question == null) NamesService.turnOn(context) else ask.launch(question)
        }) { Text("Turn it on") }
    }
    Blocking(live.book, context)
    ByApp(live.book, context)
    DataUsed(context, looked)
    Soft("Some apps encrypt these questions themselves, such as browsers with \"secure DNS\". Those do not appear here. On Android 9 the list cannot say which app asked. Names go after 3 days and are never sent to the laptop.")
}

@Composable
private fun Blocking(book: NameBook, context: Context) = Part {
    var typed by rememberSaveable { mutableStateOf("") }
    val name = plainName(typed)
    Text("Blocked names", style = MaterialTheme.typography.titleMedium)
    Soft(if (book.blocked.isEmpty()) "None. A blocked name cannot be found by any app, and neither can the names that end with it." else "No app finds these, or names that end with them, while this is on.")
    book.blocked.sorted().forEach {
        Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
            Text(it, Modifier.weight(1f))
            TextButton({ NamesService.block(context, it, false) }) { Text("Allow again") }
        }
    }
    OutlinedTextField(
        typed, { typed = it }, Modifier.fillMaxWidth(), label = { Text("Name to block") }, placeholder = { Text("ads.example.com") }, singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
    )
    FilledTonalButton({ name?.let { NamesService.block(context, it, true) }; typed = "" }, enabled = name != null && name !in book.blocked) { Text("Block it") }
}

@Composable
private fun ByApp(book: NameBook, context: Context) = Part {
    Text("Names by app", style = MaterialTheme.typography.titleMedium)
    if (book.asked.isEmpty()) {
        Soft("Nothing noted yet.")
        return@Part
    }
    var search by rememberSaveable { mutableStateOf("") }
    var open by rememberSaveable { mutableStateOf<String?>(null) }
    val titles = remember { HashMap<String, String>() }
    val rows = byApp(book, search) { id -> if (id == null) "App not known" else titles.getOrPut(id) { appName(context, id) } }
    OutlinedTextField(search, { search = it }, Modifier.fillMaxWidth(), label = { Text("Search for an app or a name") }, singleLine = true)
    if (rows.isEmpty()) Soft("Nothing fits.")
    rows.forEach { row ->
        val key = row.app.orEmpty()
        val shown = open == key || search.isNotBlank()
        HorizontalDivider()
        Column(Modifier.fillMaxWidth().clickable(role = Role.Button) { open = if (open == key) null else key }.padding(vertical = 8.dp)) {
            Text(row.title, style = MaterialTheme.typography.titleSmall)
            Soft("${row.names.size} ${if (row.names.size == 1) "name" else "names"}, asked ${row.count} ${if (row.count == 1) "time" else "times"}, last ${ago(row.names.first().lastAt)}")
        }
        if (shown) {
            row.names.take(SHOWN).forEach { asked ->
                Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(8.dp), Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(asked.name)
                        Soft("${asked.count} ${if (asked.count == 1) "time" else "times"}, last ${ago(asked.lastAt)}${if (asked.blocked > 0) ", refused ${asked.blocked}" else ""}")
                    }
                    if (book.isBlocked(asked.name)) Text("Blocked", color = MaterialTheme.colorScheme.tertiary)
                    else if (plainName(asked.name) != null) TextButton({ NamesService.block(context, asked.name, true) }) { Text("Block") }
                }
            }
            if (row.names.size > SHOWN) Soft("${row.names.size - SHOWN} more. Search for a name to see it.")
        }
    }
    TextButton({ NamesService.forget(context) }) { Text("Delete this list") }
}

private const val SHOWN = 40
private const val DAY = 24 * 3_600_000L

@Composable
private fun DataUsed(context: Context, looked: Int) = Part {
    var days by rememberSaveable { mutableIntStateOf(1) }
    var rows by remember { mutableStateOf<List<Used>?>(null) }
    var allowed by remember { mutableStateOf(true) }
    LaunchedEffect(looked, days) {
        withContext(Dispatchers.IO) {
            allowed = mayReadUsage(context)
            rows = System.currentTimeMillis().let { dataUsed(context, it - days * DAY, it) }
        }
    }
    Text("Data used by each app", style = MaterialTheme.typography.titleMedium)
    if (!allowed) {
        Soft("Android counts this, and shows it only with \"usage access\". Choose SENTINEL X in the next screen. The app reads only the amounts of data with it.")
        FilledTonalButton({ context.openSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) }) { Text("Open usage access") }
        return@Part
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(1 to "Last day", 7 to "Last 7 days").forEach { (n, label) -> if (n == days) Button({}) { Text(label) } else FilledTonalButton({ days = n }) { Text(label) } }
    }
    val found = rows
    if (found == null) Soft("Android gave no numbers.")
    else if (found.isEmpty()) Soft("No app used the network in this time.")
    else {
        found.take(20).forEach {
            Column {
                Text(it.app)
                Soft("${Formatter.formatShortFileSize(context, it.received)} received, ${Formatter.formatShortFileSize(context, it.sent)} sent")
            }
        }
        if (found.size > 20) Soft("${found.size - 20} more used less.")
        Soft("Counted by Android in blocks of about two hours, so the edges are rough.")
    }
}
