package app.sentinelx.agent

import android.content.Context
import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.min
import androidx.compose.ui.zIndex
import java.io.IOException
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.tan
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The parts of the app. Those with a height are landmarks on the island. Top is how high one stands, for its name. */
enum class Stop(val label: String, val top: Float) {
    AROUND("Around", 0f), ISLAND("Island", 0f), SAFETY("Safety", 6.8f), GUARD("Guard", 6.8f), APPS("Apps", 4.4f), LAPTOP("Laptop", 7.6f), PHONE("Phone", 4.4f);

    companion object {
        val landmarks = entries.filter { it.top > 0 }
    }
}

/** What the shield shows. No shield is drawn before the first check, because nothing is known then. */
enum class Shield(val file: String) { WHOLE("whole"), CRACKED("cracked"), BROKEN("broken") }

/**
 * The island is a turntable of 48 pictures, drawn beforehand by dashboard/pictures. An Infinix Hot 9 Play is too weak to draw it live.
 * The numbers are the ones that the pictures were taken with, so a name lands on its landmark.
 */
internal object Turntable {
    const val FRAMES = 48
    const val STEP = 360f / FRAMES
    const val WIDTH = 840f
    const val RATIO = 1092f / WIDTH
    const val HOME = 7.5f
    private const val DISTANCE = 70f
    private const val ELEVATION = 0.27f
    private const val HEIGHT = 6f
    private const val SPOT = 9.8f
    private val half = tan(17 * PI / 180).toFloat()

    fun frame(turn: Float) = Math.floorMod((turn / STEP).roundToInt(), FRAMES)

    /** Degrees around the island at which a landmark stands. */
    fun angle(stop: Stop) = Stop.landmarks.indexOf(stop) * 360f / Stop.landmarks.size
    fun facing(stop: Stop) = if (stop == Stop.ISLAND) HOME else angle(stop) + 17f

    /** The same direction, by the shorter way round. */
    fun nearest(from: Float, to: Float): Float {
        val apart = (to - from) % 360
        return from + if (apart > 180) apart - 360 else if (apart < -180) apart + 360 else apart
    }

    /** Where a point of the city is on the picture, both from 0 to 1, for the picture that is shown at this turn. */
    fun place(stop: Stop, high: Float, turn: Float): Offset {
        val a = frame(turn) * STEP * PI.toFloat() / 180
        val b = angle(stop) * PI.toFloat() / 180
        val x = cos(b) * SPOT
        val y = high - HEIGHT
        val z = sin(b) * SPOT
        val deep = DISTANCE - (x * cos(a) + z * sin(a)) * cos(ELEVATION) - y * sin(ELEVATION)
        val right = x * sin(a) - z * cos(a)
        val up = -(x * cos(a) + z * sin(a)) * sin(ELEVATION) + y * cos(ELEVATION)
        return Offset(0.5f + right * RATIO / (deep * half * 2), 0.5f - up / (deep * half * 2))
    }

    fun inFront(stop: Stop, turn: Float) = cos((angle(stop) - frame(turn) * STEP) * PI / 180) > -0.35
}

private object Pictures {
    private val kept = LruCache<String, ImageBitmap>(8)
    fun load(context: Context, name: String): ImageBitmap? = kept.get(name) ?: try {
        context.assets.open("island/$name.webp").use(BitmapFactory::decodeStream)?.asImageBitmap()?.also { kept.put(name, it) }
    } catch (_: IOException) {
        null
    } catch (_: OutOfMemoryError) {
        kept.evictAll()
        null
    }
}

/** The newest picture that is ready. While it turns fast, pictures in between are left out. */
@Composable
private fun picture(name: () -> String?): ImageBitmap? {
    val context = LocalContext.current.applicationContext
    val wanted by rememberUpdatedState(name)
    var shown by remember { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(Unit) {
        snapshotFlow { wanted() }.conflate().collect { next -> shown = next?.let { withContext(Dispatchers.IO) { Pictures.load(context, it) } } }
    }
    return shown
}

private const val MOVE_MS = 900

/** The picture at the top. The names on it repeat the line at the bottom, which is the one for screen readers. */
@Composable
fun Island(at: Stop, shield: Shield?, waiting: Int, go: (Stop) -> Unit) {
    val turn = remember { Animatable(Turntable.HOME - 60) }
    val scope = rememberCoroutineScope()
    val alarm = shield == Shield.BROKEN
    val near by animateFloatAsState(if (at == Stop.ISLAND) 0f else 1f, tween(MOVE_MS, easing = FastOutSlowInEasing), label = "near")
    // Leaving a landmark, the camera still looks at it on the way out.
    var last by remember { mutableStateOf(at) }
    LaunchedEffect(at) {
        if (at != Stop.ISLAND) last = at
        turn.animateTo(Turntable.nearest(turn.value, Turntable.facing(at)), tween(MOVE_MS, easing = FastOutSlowInEasing))
    }
    val view = picture { "${if (alarm) "alarm" else "evening"}-${Turntable.frame(turn.value).toString().padStart(2, '0')}" }
    val dome = picture { shield?.file }
    val base = MaterialTheme.colorScheme.background
    val screen = LocalWindowInfo.current.containerDpSize.height

    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val wide = maxWidth
        val far = min(wide * 1.12f, screen * 0.6f)
        val close = min(wide * 0.7f, screen * 0.36f)
        Box(
            Modifier.fillMaxWidth().height(far + (close - far) * near).clipToBounds().background(base).clearAndSetSemantics {}
                .pointerInput(at) {
                    if (at == Stop.ISLAND) detectHorizontalDragGestures { change, by ->
                        change.consume()
                        scope.launch { turn.snapTo(turn.value + by / density * 0.35f) }
                    }
                },
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val image = view ?: return@Canvas
                val high = size.width * Turntable.RATIO
                val zoom = 1 + 0.8f * near
                val spot = if (last == Stop.ISLAND) Offset(0.5f, 0.6f) else Turntable.place(last, last.top * 0.6f, turn.value)
                val x = (size.width * 0.5f - spot.x * size.width * zoom).coerceIn(size.width * (1 - zoom), 0f) * near
                val y = (size.height * 0.56f - spot.y * high * zoom).coerceIn(size.height - high * zoom, 0f) * near + minOf(0f, size.height - size.width * 1.12f) * (1 - near)
                withTransform({ translate(x, y); scale(zoom, zoom, Offset.Zero) }) {
                    val whole = IntSize(size.width.roundToInt(), high.roundToInt())
                    drawImage(image, dstSize = whole)
                    dome?.let { drawImage(it, dstSize = whole, blendMode = BlendMode.Plus) }
                    if (waiting > 0) {
                        // A pillar of light over the watchtower, as on the dashboard.
                        val foot = Turntable.place(Stop.SAFETY, Stop.SAFETY.top - 1, turn.value)
                        val from = Offset(foot.x * size.width, foot.y * high)
                        val thick = size.width * 0.022f
                        val tall = high * 0.34f
                        drawRect(
                            Brush.verticalGradient(listOf(Color.Transparent, if (alarm) Color(0xFFFF4A32) else Color(0xFFFFB050)), from.y - tall, from.y),
                            Offset(from.x - thick / 2, from.y - tall), Size(thick, tall), blendMode = BlendMode.Plus,
                        )
                    }
                }
            }
            Box(Modifier.fillMaxSize().background(Brush.verticalGradient(0f to base.copy(alpha = 0.55f), 0.2f to Color.Transparent, 0.72f to Color.Transparent, 1f to base)))
            if (near < 0.5f) Stop.landmarks.forEach { stop ->
                val hot = stop == Stop.SAFETY && waiting > 0
                Text(
                    if (hot) "${stop.label}: $waiting" else stop.label,
                    Modifier.zIndex(if (hot) 1f else 0f).layout { measurable, constraints ->
                        val text = measurable.measure(constraints.copy(minWidth = 0, minHeight = 0))
                        layout(constraints.maxWidth, constraints.maxHeight) {
                            val spot = Turntable.place(stop, stop.top, turn.value)
                            val lift = minOf(0f, constraints.maxHeight - constraints.maxWidth * 1.12f)
                            // Out of sight behind the city. The one that needs the owner always shows.
                            if (hot || Turntable.inFront(stop, turn.value)) text.place(
                                (spot.x * constraints.maxWidth - text.width / 2).roundToInt().coerceIn(0, maxOf(0, constraints.maxWidth - text.width)),
                                (spot.y * constraints.maxWidth * Turntable.RATIO + lift - text.height).roundToInt(),
                            )
                        }
                    }.graphicsLayer { alpha = 1 - near * 2 }
                        .background(if (!hot) MaterialTheme.colorScheme.onBackground else if (alarm) Color(0xFFC92A1D) else MaterialTheme.colorScheme.tertiary, CircleShape)
                        .pointerInput(stop) { detectTapGestures { go(stop) } }.padding(12.dp, 5.dp),
                    color = if (hot && alarm) Color.White else base, style = MaterialTheme.typography.labelMedium, maxLines = 1,
                )
            }
        }
    }
}
