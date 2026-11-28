package com.mlmvpn.scanner.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Shapes
import androidx.compose.ui.unit.dp

/**
 * The app's corner radii: four values, on the Material 3 shape scale.
 *
 * The tiers are chosen by the ROLE of the thing, not by its size, and each lines up with a
 * Material 3 shape step:
 *
 *  - [badge]   small, incidental shapes: status pips, count bubbles, inline tags  (M3 small, 8dp)
 *  - [control] things you press or type into: buttons, text fields, chips         (M3 medium, 12dp)
 *  - [panel]   mid-weight containers: a row's card, a section inside a screen     (M3 large, 16dp)
 *  - [card]    the top-level grouped surfaces: settings groups, dialogs, sheets   (M3 extra large, 28dp)
 *
 * The dock keeps its own 30dp, because it is a bubble rather than a card, and the home icon tiles
 * keep their percentage-based squircle.
 */
object IosRadius {
    val badge = 8.dp
    val control = 12.dp
    val panel = 16.dp
    val card = 28.dp
}

val BadgeShape = RoundedCornerShape(IosRadius.badge)
val ControlShape = RoundedCornerShape(IosRadius.control)
val PanelShape = RoundedCornerShape(IosRadius.panel)
val CardShape = RoundedCornerShape(IosRadius.card)

/** Handed to MaterialTheme so Material's own components use the same scale as the hand-built ones. */
val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = BadgeShape,
    medium = ControlShape,
    large = PanelShape,
    extraLarge = CardShape,
)
