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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

internal fun ColorScheme.withMigaBrand(dark: Boolean): ColorScheme {
    val accent = if (dark) Color(0xFF008CFF) else Color(0xFF1674C5)
    val onAccent = if (dark) Color.Black else Color.White
    return copy(
        primary = accent,
        onPrimary = onAccent,
        secondaryContainer = if (dark) accent else Color(0xFFADD4F3),
        onSecondaryContainer = if (dark) onAccent else onSurface,
        surfaceVariant = if (dark) surfaceContainer else surfaceVariant,
    )
}

@Composable
internal fun VariantPrimaryButton(label: String, onClick: () -> Unit,
                                  enabled: Boolean = true, modifier: Modifier = Modifier.fillMaxWidth()) {
    val colors = MaterialTheme.colorScheme
    OutlinedButton(onClick = onClick, enabled = enabled, modifier = modifier.heightIn(min = 48.dp),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, if (enabled) colors.primary else colors.outlineVariant),
        colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.primaryContainer, contentColor = colors.onPrimaryContainer)) {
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
    leadingIcon: Int? = null,
    onClick: (() -> Unit)? = null,
) {
    val colors = MaterialTheme.colorScheme
    val click = if (onClick == null) Modifier else Modifier.clickable(enabled, role = Role.Button, onClick = onClick)
    Row(Modifier.fillMaxWidth().then(click).heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 9.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        if (symbol != null && LocalDensity.current.fontScale < 1.75f) Text(symbol, color = colors.primary, style = MaterialTheme.typography.titleLarge)
        if (leadingIcon != null) Icon(painterResource(leadingIcon), contentDescription = null,
            tint = if (enabled) colors.primary else colors.onSurfaceVariant, modifier = Modifier.size(20.dp))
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
