package org.miga.android

import android.content.Context
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import kotlinx.coroutines.CoroutineScope

internal fun Context.cancelUpdateResume() = Unit

@Suppress("UNUSED_PARAMETER")
internal class UpdateView(context: Context, scope: CoroutineScope) {
    val busy = false
    fun resetSource() = Unit

    @Composable
    fun Panel() = Unit

    @Composable
    fun Observe(snack: SnackbarHostState, applyLabel: String?, canInstall: () -> Boolean, apply: () -> Unit) = Unit
}
