package app.sentinelx.agent

import android.provider.Settings
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun DrillPage(view: DrillView, start: () -> Unit, go: (Stop) -> Unit) {
    val report = view.last.takeUnless { view.running }
    Text("Attack drill", Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineLarge)
    if (!view.running && report == null) {
        Text("It imitates attacks on this phone and shows what is noticed, and what would get past.")
        Soft("Nothing is installed, sent or changed, and no alarm sounds. Made-up attacks are added to a copy of what the phone knows, and the same rules as always judge them. At the end you get one notification.")
    }
    if (view.running || report != null) {
        val tried = report?.results?.filter { it.outcome != Outcome.UNTRIED } ?: view.shown
        Ring(tried, if (view.running) maxOf(view.total, 1) else tried.size, view.running)
    }
    view.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    if (view.running) Text(
        view.shown.lastOrNull()?.name ?: "Looking at what this phone can notice…", Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        textAlign = TextAlign.Center, minLines = 2,
    )
    else Button(start) { Text(if (report == null) "Start the drill" else "Run it again") }
    if (report == null) return

    Soft("${ago(report.at).replaceFirstChar(Char::uppercase)}. Imitated attacks, not real ones.")
    report.warnings.forEach { Text(it, color = MaterialTheme.colorScheme.tertiary) }
    val missed = report.results.filter { it.outcome == Outcome.MISSED }
    val (now, always) = missed.partition { it.fix != null }
    if (now.isNotEmpty()) Part {
        Heading("Missed for now")
        // One switch often stands behind several of them, so it is explained once.
        now.groupBy { it.detail to it.fix!! }.forEach { (why, group) -> Mend(group, why.first, why.second, go) }
    }
    if (always.isNotEmpty()) Part {
        Heading("Missed in any case")
        always.forEach { Told(it, MaterialTheme.colorScheme.error) }
    }
    Folded("Noticed", report.results.filter { it.outcome == Outcome.CAUGHT }, MaterialTheme.colorScheme.secondary)
    Folded("Not tried", report.results.filter { it.outcome == Outcome.UNTRIED }, MaterialTheme.colorScheme.onSurfaceVariant)
    Soft("Being noticed here is no promise, and the number is no score. Real attacks come in more forms than these. The drill tests how the phone judges, not whether its radio hears every device.")
}

@Composable
private fun Mend(group: List<Imitation>, why: String, fix: Fix, go: (Stop) -> Unit) = Column(Modifier.padding(bottom = 14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
    val context = LocalContext.current
    group.forEach { Text(it.name, style = MaterialTheme.typography.titleMedium) }
    Text(why, color = MaterialTheme.colorScheme.tertiary)
    fix.label?.let { label -> FilledTonalButton({ if (fix.stop != null) go(fix.stop) else context.openSettings(Settings.ACTION_BLUETOOTH_SETTINGS) }) { Text(label) } }
}

@Composable
private fun Told(it: Imitation, tone: Color) = Column(Modifier.padding(bottom = 8.dp), Arrangement.spacedBy(2.dp)) {
    Text(it.name, color = tone, style = MaterialTheme.typography.titleMedium)
    Soft(it.detail)
}

@Composable
private fun Folded(title: String, rows: List<Imitation>, tone: Color) {
    if (rows.isEmpty()) return
    var shown by rememberSaveable(title) { mutableStateOf(false) }
    Part {
        TextButton({ shown = !shown }) { Text("$title (${rows.size}), ${if (shown) "hide" else "show"}") }
        if (shown) rows.forEach { Told(it, tone) }
    }
}

/**
 * The phone's protection as a ring, with one piece for each attack. A noticed one stops at its piece and lights it. A missed one flies
 * through, and its piece stays open.
 */
@Composable
private fun Ring(results: List<Imitation>, total: Int, running: Boolean) {
    val arrived by animateFloatAsState(results.size.toFloat(), tween(if (running) 350 else 0, easing = LinearEasing), label = "attacks")
    val calm = MaterialTheme.colorScheme.secondary
    val soon = MaterialTheme.colorScheme.tertiary
    val past = MaterialTheme.colorScheme.error
    val faint = MaterialTheme.colorScheme.outlineVariant
    val caught = results.count { it.outcome == Outcome.CAUGHT }
    Box(Modifier.fillMaxWidth(), Alignment.Center) {
        Box(Modifier.widthIn(max = 340.dp).fillMaxWidth().aspectRatio(1f), Alignment.Center) {
            // Decoration, because the words say the same.
            Canvas(Modifier.fillMaxSize().clearAndSetSemantics {}) {
                repeat(total) { i -> piece(i, total, results.getOrNull(i), (arrived - i).coerceIn(0f, 1f), calm, soon, past, faint) }
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("$caught of ${if (running) results.size else total}", style = MaterialTheme.typography.headlineLarge)
                Text("noticed", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

private fun DrawScope.piece(i: Int, total: Int, result: Imitation?, way: Float, calm: Color, soon: Color, past: Color, faint: Color) {
    val outer = size.minDimension / 2
    val ring = outer * 0.74f
    val turn = 360f / total
    val from = -90f + i * turn
    val angle = (from + turn / 2) * PI.toFloat() / 180
    fun at(r: Float) = center + Offset(cos(angle), sin(angle)) * r
    fun arc(tone: Color, width: Float) = drawArc(tone, from + turn * 0.14f, turn * 0.72f, false, center - Offset(ring, ring), Size(ring * 2, ring * 2), style = Stroke(width, cap = StrokeCap.Round))
    val dot = outer * 0.035f
    val start = outer * 0.97f
    when (result?.outcome) {
        Outcome.CAUGHT -> {
            arc(if (way >= 1f) calm else faint, outer * if (way >= 1f) 0.05f else 0.025f)
            drawCircle(calm.copy(alpha = 0.75f), dot * 0.8f, at(start + (ring + outer * 0.09f - start) * way))
        }
        Outcome.MISSED -> {
            val tone = if (result.fix != null) soon else past
            val end = start + (outer * 0.52f - start) * way
            if (way < 1f) arc(faint, outer * 0.025f)
            drawLine(tone.copy(alpha = 0.45f), at(start), at(end), outer * 0.012f)
            drawCircle(tone, dot * 1.25f, at(end))
        }
        else -> arc(faint, outer * 0.025f)
    }
}
