package org.miga.android

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Test

class BrandColorsTest {
    @Test fun brandColorsFollowTheResolvedThemeAndKeepSystemSurfaces() {
        val lightBase = lightColorScheme(surface = Color(0xFFFFFAF5), onSurface = Color(0xFF28201A))
        val darkBase = darkColorScheme(surface = Color(0xFF23201A), onSurface = Color(0xFFFFE7CD))
        val light = lightBase.withMigaBrand(dark = false)
        val dark = darkBase.withMigaBrand(dark = true)

        assertEquals(Color(0xFF1674C5), light.primary)
        assertEquals(Color.White, light.onPrimary)
        assertEquals(Color(0xFFADD4F3), light.secondaryContainer)
        assertEquals(lightBase.onSurface, light.onSecondaryContainer)
        assertEquals(lightBase.surface, light.surface)
        assertEquals(lightBase.surfaceVariant, light.surfaceVariant)
        assertEquals(Color(0xFF008CFF), dark.primary)
        assertEquals(dark.primary, dark.secondaryContainer)
        assertEquals(dark.onPrimary, dark.onSecondaryContainer)
        assertEquals(darkBase.surface, dark.surface)
        assertEquals(darkBase.surfaceContainer, dark.surfaceVariant)
    }
}
