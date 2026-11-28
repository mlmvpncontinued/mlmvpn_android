package com.mlmvpn.scanner.ui.theme

import android.os.Build
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.material3.surfaceColorAtElevation
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mlmvpn.scanner.ui.home.Appearance

// =================================================================================================
// The app-wide palette, now on Material 3.
//
// The names below are the old ones. There are well over a thousand uses of them, so they stay; what
// changed is what they resolve to. Each one is now a role of the current Material colour scheme, so
// a screen written for the old design picks up the new theme without an edit to its own file.
//
//  - On Android 12+ the scheme is the user's wallpaper-derived dynamic colour (the Pixel look).
//  - Everywhere else, and when dynamic colour is switched off, it is the fixed blue scheme below.
//  - Light and dark follow the app's own Appearance setting, as before.
//
// Surfaces are opaque tonal surfaces, not translucent glass. Text colour now follows the scheme
// (dark on light, light on dark) instead of being white in both.
// =================================================================================================

private val isDarkScheme: Boolean
    @Composable get() = MaterialTheme.colorScheme.background.luminance() < 0.5f

/** Page and inner-panel backgrounds. */
val BgDark: Color
    @Composable get() = MaterialTheme.colorScheme.background

/** Cards and raised panels: one tonal step above the page. */
val SurfaceDark: Color
    @Composable get() = MaterialTheme.colorScheme.surfaceColorAtElevation(3.dp)

/** Dialogs and modal sheets: one step above a card. */
val DialogSurface: Color
    @Composable get() = MaterialTheme.colorScheme.surfaceColorAtElevation(6.dp)

/** Hairlines and outlines. */
val BorderDark: Color
    @Composable get() = MaterialTheme.colorScheme.outlineVariant

val Primary: Color
    @Composable get() = MaterialTheme.colorScheme.primary

/** A lighter tint of the primary, for accent text on a tinted container. */
val PrimaryLight: Color
    @Composable get() = MaterialTheme.colorScheme.onPrimaryContainer

val TextPrimary: Color
    @Composable get() = MaterialTheme.colorScheme.onSurface

val TextMuted: Color
    @Composable get() = MaterialTheme.colorScheme.onSurfaceVariant

/** The faintest readable tier: timestamps, hints, disabled captions. */
val TextDim: Color
    @Composable get() = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f)

// Material 3 has no "success" or "warning" roles, so these two are fixed colours, picked per
// brightness so they keep contrast on both a light and a dark surface.
val GreenOk: Color
    @Composable get() = if (isDarkScheme) Color(0xFF7ED9A0) else Color(0xFF1B7A3E)

val YellowWarn: Color
    @Composable get() = if (isDarkScheme) Color(0xFFF2C46D) else Color(0xFF8A5A00)

val RedError: Color
    @Composable get() = MaterialTheme.colorScheme.error

val ConnectedRed: Color
    @Composable get() = MaterialTheme.colorScheme.error

// Fallback schemes, used before Android 12 or with dynamic colour off.
private val LightColorScheme = lightColorScheme(
    primary = Color(0xFF1F5FA8),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD5E3FF),
    onPrimaryContainer = Color(0xFF001B3C),
    secondary = Color(0xFF545F71),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFD8E3F8),
    onSecondaryContainer = Color(0xFF111C2B),
    tertiary = Color(0xFF00696B),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFF9CF1F2),
    onTertiaryContainer = Color(0xFF002020),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
    background = Color(0xFFF9F9FF),
    onBackground = Color(0xFF191C20),
    surface = Color(0xFFF9F9FF),
    onSurface = Color(0xFF191C20),
    surfaceVariant = Color(0xFFDFE2EB),
    onSurfaceVariant = Color(0xFF43474E),
    outline = Color(0xFF73777F),
    outlineVariant = Color(0xFFC3C6CF),
    inverseSurface = Color(0xFF2E3135),
    inverseOnSurface = Color(0xFFF0F0F7),
    inversePrimary = Color(0xFFA6C8FF),
)

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFFA6C8FF),
    onPrimary = Color(0xFF00315E),
    primaryContainer = Color(0xFF004785),
    onPrimaryContainer = Color(0xFFD5E3FF),
    secondary = Color(0xFFBCC7DB),
    onSecondary = Color(0xFF263141),
    secondaryContainer = Color(0xFF3C4858),
    onSecondaryContainer = Color(0xFFD8E3F8),
    tertiary = Color(0xFF80D5D6),
    onTertiary = Color(0xFF003737),
    tertiaryContainer = Color(0xFF004F50),
    onTertiaryContainer = Color(0xFF9CF1F2),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    background = Color(0xFF111318),
    onBackground = Color(0xFFE2E2E9),
    surface = Color(0xFF111318),
    onSurface = Color(0xFFE2E2E9),
    surfaceVariant = Color(0xFF43474E),
    onSurfaceVariant = Color(0xFFC3C6CF),
    outline = Color(0xFF8D9199),
    outlineVariant = Color(0xFF43474E),
    inverseSurface = Color(0xFFE2E2E9),
    inverseOnSurface = Color(0xFF2E3135),
    inversePrimary = Color(0xFF1F5FA8),
)

@Composable
fun MlmVpnTheme(
    useDynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val dark = Appearance.isDark()
    val context = LocalContext.current
    val scheme = when {
        useDynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        dark -> DarkColorScheme
        else -> LightColorScheme
    }
    MaterialTheme(
        colorScheme = scheme,
        typography = iranSansTypography(Typography()),
        shapes = AppShapes,
        content = content,
    )
}
