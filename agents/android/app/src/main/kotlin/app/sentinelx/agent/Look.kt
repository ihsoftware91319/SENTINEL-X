package app.sentinelx.agent

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** The same colours and fonts as the dashboard. See docs/DESIGN_SYSTEM.md. */
private val Colors = darkColorScheme(
    primary = Color(0xFFFFC978), onPrimary = Color(0xFF2C1A04), background = Color(0xFF062F3C), surface = Color(0xFF062F3C),
    onSurface = Color(0xFFFFF3E2), onBackground = Color(0xFFFFF3E2), surfaceContainer = Color(0xFF0B3D4A),
    secondaryContainer = Color(0xFF14525F), onSecondaryContainer = Color(0xFFFFF3E2),
    surfaceContainerHighest = Color(0xFF14525F), surfaceVariant = Color(0xFF14525F),
    onSurfaceVariant = Color(0xFFE0D6C6), outline = Color(0xFF83A9AD), outlineVariant = Color(0xFF2B5C67),
    error = Color(0xFFFF8A7A), tertiary = Color(0xFFFF9F55), secondary = Color(0xFF7FE3C0),
)

private val Outfit = FontFamily(
    Font(R.font.outfit_regular, FontWeight.Normal), Font(R.font.outfit_medium, FontWeight.Medium), Font(R.font.outfit_semibold, FontWeight.SemiBold),
)
private val Unbounded = FontFamily(Font(R.font.unbounded_semibold, FontWeight.SemiBold))

private val Type = Typography().run {
    fun TextStyle.text(size: Int, line: Int, weight: FontWeight = FontWeight.Normal) = copy(fontFamily = Outfit, fontSize = size.sp, lineHeight = line.sp, fontWeight = weight, letterSpacing = 0.sp)
    fun TextStyle.head(size: Int, line: Int) = copy(fontFamily = Unbounded, fontSize = size.sp, lineHeight = line.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.sp)
    copy(
        headlineLarge = headlineLarge.head(27, 33), titleLarge = titleLarge.head(23, 29), titleMedium = titleMedium.text(19, 25, FontWeight.Medium), titleSmall = titleSmall.head(13, 18),
        bodyLarge = bodyLarge.text(17, 24), bodyMedium = bodyMedium.text(16, 22), bodySmall = bodySmall.text(14, 19),
        labelLarge = labelLarge.text(16, 20, FontWeight.Medium), labelMedium = labelMedium.text(14, 18, FontWeight.Medium),
    )
}

@Composable
fun Look(content: @Composable () -> Unit) = MaterialTheme(Colors, typography = Type, content = content)
