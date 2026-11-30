package org.miga.android

import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.widget.ImageView
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun RouteAppIcon(packageName: String, modifier: Modifier = Modifier.size(32.dp)) {
    val packages = LocalContext.current.applicationContext.packageManager
    var drawable by remember(packages, packageName) { mutableStateOf<Drawable?>(null) }
    LaunchedEffect(packages, packageName) {
        drawable = withContext(Dispatchers.IO) {
            try {
                packages.getApplicationIcon(packageName)
            } catch (_: PackageManager.NameNotFoundException) {
                null
            } catch (_: SecurityException) {
                null
            }
        }
    }
    AndroidView(
        factory = { context ->
            ImageView(context).apply {
                scaleType = ImageView.ScaleType.FIT_CENTER
                importantForAccessibility = ImageView.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
        },
        update = { view -> view.setImageDrawable(drawable ?: view.context.packageManager.defaultActivityIcon) },
        modifier = modifier,
    )
}
