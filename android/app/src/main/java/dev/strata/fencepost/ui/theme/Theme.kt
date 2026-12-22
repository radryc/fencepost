package dev.strata.fencepost.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object FencepostColors {
    val Background = Color(0xFF060D18)
    val Surface = Color(0xFF0E1A2B)
    val SurfaceElevated = Color(0xFF14243A)
    val Border = Color(0xFF1E344E)
    val Cyan = Color(0xFF22D3EE)
    val CyanSoft = Color(0xFF9AF6FF)
    val TextPrimary = Color(0xFFE6EDF3)
    val TextMuted = Color(0xFF8CA3BA)
    val Connected = Color(0xFF22C55E)
    val Warning = Color(0xFFF59E0B)
    val Danger = Color(0xFFEF4444)
    val Offline = Color(0xFF64748B)
}

private val FencepostDarkScheme = darkColorScheme(
    primary = FencepostColors.Cyan,
    onPrimary = Color(0xFF04131E),
    primaryContainer = Color(0xFF0C3B4D),
    onPrimaryContainer = FencepostColors.CyanSoft,
    secondary = Color(0xFF38BDF8),
    onSecondary = Color(0xFF04131E),
    background = FencepostColors.Background,
    onBackground = FencepostColors.TextPrimary,
    surface = FencepostColors.Surface,
    onSurface = FencepostColors.TextPrimary,
    surfaceVariant = FencepostColors.SurfaceElevated,
    onSurfaceVariant = FencepostColors.TextMuted,
    outline = FencepostColors.Border,
    error = FencepostColors.Danger,
    onError = Color(0xFF1D0404)
)

@Composable
fun FencepostTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = FencepostDarkScheme,
        content = content
    )
}
