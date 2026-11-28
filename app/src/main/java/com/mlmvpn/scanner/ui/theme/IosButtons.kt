package com.mlmvpn.scanner.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.TextFieldColors
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.unit.dp

// The names in this file (iosButtonColors, iosFieldColors, iosMenu ...) are kept so no call site
// changes. What they return is now plain Material 3.

/** Black or white, whichever reads on [accent]. */
private fun onAccent(accent: Color): Color =
    if (accent.luminance() > 0.5f) Color.Black else Color.White

/**
 * The one button treatment the app uses for an action: a Material 3 filled button.
 *
 * Pass the accent that means something on that screen -- [Primary] for a normal action,
 * [RedError] to disconnect or delete, [GreenOk] to confirm.
 */
@Composable
fun iosButtonColors(accent: Color = Primary): ButtonColors {
    val cs = MaterialTheme.colorScheme
    return ButtonDefaults.buttonColors(
        containerColor = accent,
        contentColor = onAccent(accent),
        disabledContainerColor = cs.onSurface.copy(alpha = 0.12f),
        disabledContentColor = cs.onSurface.copy(alpha = 0.38f),
    )
}

/**
 * Kept so existing `border = iosButtonBorder(...)` calls still compile. A Material 3 filled button
 * has no rim, so this draws nothing (a zero-width, transparent stroke).
 */
@Composable
fun iosButtonBorder(accent: Color = Primary, enabled: Boolean = true): BorderStroke =
    BorderStroke(width = 0.dp, color = Color.Transparent)

/**
 * For a button that is deliberately not the primary action on its screen -- the "cancel" half of a
 * pair. A Material 3 outlined button: no fill, primary label, outline rim from [iosNeutralBorder].
 */
@Composable
fun iosNeutralButtonColors(): ButtonColors {
    val cs = MaterialTheme.colorScheme
    return ButtonDefaults.buttonColors(
        containerColor = Color.Transparent,
        contentColor = cs.primary,
        disabledContainerColor = Color.Transparent,
        disabledContentColor = cs.onSurface.copy(alpha = 0.38f),
    )
}

/** The rim that goes with [iosNeutralButtonColors]. */
@Composable
fun iosNeutralBorder(): BorderStroke =
    BorderStroke(width = 1.dp, color = MaterialTheme.colorScheme.outline)

/**
 * The one text-field treatment the app uses: a Material 3 filled field.
 *
 * DO NOT let a bulk rewrite of `TextFieldDefaults.colors` reach the call below: this function IS
 * the replacement, so rewriting its own body makes it call itself (a StackOverflowError the moment
 * any screen with a text field composed).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun iosFieldColors(): TextFieldColors {
    val cs = MaterialTheme.colorScheme
    return TextFieldDefaults.colors(
        focusedContainerColor = cs.surfaceVariant,
        unfocusedContainerColor = cs.surfaceVariant,
        disabledContainerColor = cs.onSurface.copy(alpha = 0.04f),
        focusedTextColor = cs.onSurface,
        unfocusedTextColor = cs.onSurface,
        disabledTextColor = cs.onSurface.copy(alpha = 0.38f),
        cursorColor = cs.primary,
        focusedIndicatorColor = cs.primary,
        unfocusedIndicatorColor = cs.onSurfaceVariant,
        disabledIndicatorColor = cs.onSurface.copy(alpha = 0.12f),
        focusedLabelColor = cs.primary,
        unfocusedLabelColor = cs.onSurfaceVariant,
        disabledLabelColor = cs.onSurface.copy(alpha = 0.38f),
        focusedPlaceholderColor = cs.onSurfaceVariant,
        unfocusedPlaceholderColor = cs.onSurfaceVariant,
    )
}

/**
 * The look of a pop-up menu. Material 3's own menu surface already paints the background, so this
 * only adds breathing room; painting a second, differently-rounded fill inside it is what used to
 * leave a seam at the corners.
 */
@Composable
fun Modifier.iosMenu(): Modifier = this.padding(vertical = 4.dp)

/** For `DropdownMenu(shape = MenuShape)`; Material 3's expressive menu radius. */
val MenuShape = RoundedCornerShape(12.dp)
