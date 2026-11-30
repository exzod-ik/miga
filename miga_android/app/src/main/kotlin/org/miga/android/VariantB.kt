package org.miga.android

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

internal val variantLight = lightColorScheme(
    background = Color(0xFFF8FCFB), surface = Color(0xFFF8FCFB), surfaceVariant = Color(0xFFEDF5F3),
    primary = Color(0xFF0A625A), onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEEE9), onPrimaryContainer = Color(0xFF162D2B),
    secondary = Color(0xFF0A625A), onSecondary = Color.White,
    secondaryContainer = Color(0xFFDBEEE9), onSecondaryContainer = Color(0xFF162D2B),
    onBackground = Color(0xFF162D2B), onSurface = Color(0xFF162D2B), onSurfaceVariant = Color(0xFF3F5C58),
    outline = Color(0xFF567771), outlineVariant = Color(0xFFA9C4BF), surfaceTint = Color.Transparent,
    surfaceContainer = Color(0xFFEDF5F3), surfaceContainerHigh = Color(0xFFEDF5F3),
    error = Color(0xFFA62222),
)

internal val variantDark = darkColorScheme(
    background = Color(0xFF101515), surface = Color(0xFF101515), surfaceVariant = Color(0xFF192122),
    primary = Color(0xFF8DE3DC), onPrimary = Color(0xFF102C2A),
    primaryContainer = Color(0xFF193434), onPrimaryContainer = Color(0xFFD5F5F1),
    secondary = Color(0xFF8DE3DC), onSecondary = Color(0xFF102C2A),
    secondaryContainer = Color(0xFF193434), onSecondaryContainer = Color(0xFFD5F5F1),
    onBackground = Color(0xFFF6F4F7), onSurface = Color(0xFFF6F4F7), onSurfaceVariant = Color(0xFFBDCCCC),
    outline = Color(0xFF7C9595), outlineVariant = Color(0xFF354647), surfaceTint = Color.Transparent,
    surfaceContainer = Color(0xFF192122), surfaceContainerHigh = Color(0xFF192122),
    error = Color(0xFFFFB4AE),
)

@Composable
internal fun VariantPrimaryButton(label: String, onClick: () -> Unit,
                                  enabled: Boolean = true, modifier: Modifier = Modifier.fillMaxWidth()) {
    val colors = MaterialTheme.colorScheme
    OutlinedButton(onClick = onClick, enabled = enabled, modifier = modifier.heightIn(min = 48.dp),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, if (enabled) colors.primary else colors.outlineVariant),
        colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.primaryContainer, contentColor = colors.onSurface)) {
        Text(label, textAlign = androidx.compose.ui.text.style.TextAlign.Center, fontWeight = FontWeight.Bold)
    }
}

@Composable
internal fun VariantPanel(content: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
        Column(content = content)
    }
}

@Composable
internal fun VariantRow(
    label: String,
    detail: String? = null,
    symbol: String? = null,
    enabled: Boolean = true,
    destructive: Boolean = false,
    labelStyle: TextStyle? = null,
    onClick: (() -> Unit)? = null,
) {
    val colors = MaterialTheme.colorScheme
    val click = if (onClick == null) Modifier else Modifier.clickable(enabled, role = Role.Button, onClick = onClick)
    Row(Modifier.fillMaxWidth().then(click).heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 9.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        if (symbol != null && LocalDensity.current.fontScale < 1.75f) Text(symbol, color = colors.primary, style = MaterialTheme.typography.titleLarge)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            val tint = when {
                !enabled -> colors.onSurface.copy(alpha = .48f)
                destructive -> colors.error
                else -> colors.onSurface
            }
            Text(label, color = tint, style = labelStyle ?: MaterialTheme.typography.bodyLarge)
            if (detail != null) Text(detail, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
        if (onClick != null) Text("›", color = colors.primary, style = MaterialTheme.typography.titleLarge)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun VariantIdentity(name: String, address: String, state: String? = null,
                             details: List<Pair<String, String>> = emptyList()) {
    val statusArrangement = if (LocalDensity.current.fontScale < 1.4f) Arrangement.SpaceBetween
        else Arrangement.spacedBy(8.dp)
    VariantPanel {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text(address, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            if (state != null) Text(state, style = MaterialTheme.typography.bodyMedium)
            for ((label, value) in details) {
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = statusArrangement) {
                    Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
                    Text(value, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}


@Composable
internal fun RuleTransferDialog(description: String, onConfirm: () -> Unit, onCancel: () -> Unit) {
    AlertDialog(onDismissRequest = onCancel, title = { Text("Перенести назначения?") },
        text = { Text(description, Modifier.heightIn(max = 280.dp).verticalScroll(rememberScrollState())) },
        confirmButton = { TextButton(onClick = onConfirm) { Text("Перенести") } },
        dismissButton = { TextButton(onClick = onCancel) { Text("Отмена") } })
}
