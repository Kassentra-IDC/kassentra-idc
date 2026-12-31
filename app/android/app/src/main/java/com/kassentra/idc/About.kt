package com.kassentra.idc

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.kassentra.idc.app.BuildConfig
import com.kassentra.idc.core.design.R

/** About (C192): version, build, author and the open components the app is built on. */
@Composable
fun About() {
    val p = LocalPalette.current
    val c = LocalContext.current
    val build = "${BuildConfig.VERSION_CODE}.${BuildConfig.GIT_HASH} ${BuildConfig.CHANNEL}"
    var copied by remember { mutableStateOf(false) }
    var showKey by remember { mutableStateOf(false) }
    val line = tr(R.string.common_about_version_line, BuildConfig.VERSION_NAME, build, BuildConfig.BUILD_DATE)
    Column(Modifier.fillMaxWidth().padding(top = 12.dp, bottom = 4.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Image(painterResource(com.kassentra.idc.app.R.drawable.brand_mark), null, Modifier.height(56.dp))
        Spacer(Modifier.height(6.dp))
        Txt("Kassentra IDC", 28, display = true, bold = true)
        Caption("Intelligent Device Control", p.accent)
    }
    Panel {
        Fact(tr(R.string.common_about_version), BuildConfig.VERSION_NAME)
        Fact(tr(R.string.common_about_build), build, onLongClick = { showKey = true })
        Fact(tr(R.string.common_about_build_date), BuildConfig.BUILD_DATE)
        Action(if (copied) tr(R.string.common_about_copied) else tr(R.string.common_about_copy_version), Modifier.fillMaxWidth()) {
            val cm = c.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Kassentra IDC", line))
            copied = true
        }
    }
    UpdateAbout()
    Section(tr(R.string.common_about_project_title))
    Panel {
        Txt(tr(R.string.common_about_project_lead), 15)
        Txt(tr(R.string.common_about_project_body), 15, p.muted)
        Txt(tr(R.string.common_about_project_tail), 15, p.muted)
    }
    Section(tr(R.string.common_about_components_title))
    Panel {
        Fact("sshj", "Apache 2.0")
        Fact("Bouncy Castle", "MIT")
        Fact("SLF4J", "MIT")
        Fact("Jetpack Compose, AndroidX", "Apache 2.0")
        Fact(tr(R.string.common_about_exo_font), "SIL OFL 1.1")
    }
    Column(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Txt("Developed by Dr.Creos", 16, p.accent, display = true, bold = true)
        Ltr { Caption("© 2026") }
    }
    if (showKey) AuthorKeyDialog { showKey = false }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun Fact(label: String, value: String, onLongClick: (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().then(
        if (onLongClick != null) Modifier.combinedClickable(onClick = {}, onLongClick = onLongClick) else Modifier
    ), verticalAlignment = Alignment.CenterVertically) {
        Txt(label, 14, LocalPalette.current.muted, modifier = Modifier.weight(1f))
        Spacer(Modifier.width(12.dp))
        Ltr { Txt(value, 14, bold = true) }
    }
}
