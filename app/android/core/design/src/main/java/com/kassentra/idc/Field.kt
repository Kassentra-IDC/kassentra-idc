package com.kassentra.idc

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun Field(value: String, change: (String) -> Unit, label: String, singleLine: Boolean,
    modifier: Modifier = Modifier, mono: Boolean = false, secret: Boolean = false,
    hint: String = label, showLabel: Boolean = singleLine, ltr: Boolean = false) {
    val p = LocalPalette.current
    val direction = LocalLayoutDirection.current
    // A path, an address, a key or a command in the field stays left to right, whatever the language is.
    CompositionLocalProvider(LocalLayoutDirection provides if (ltr) LayoutDirection.Ltr else direction) {
        BasicTextField(
            value, change, modifier.fillMaxWidth().heightIn(min = 48.dp).semantics { contentDescription = label }
                .background(p.console, RoundedCornerShape(6.dp)).padding(10.dp),
            singleLine = singleLine, cursorBrush = SolidColor(p.accent),
            visualTransformation = if (secret) androidx.compose.ui.text.input.PasswordVisualTransformation()
                else androidx.compose.ui.text.input.VisualTransformation.None,
            textStyle = TextStyle(color = p.ink, fontSize = (if (mono) LocalMonoSize.current else 15).sp,
                lineHeight = (if (mono) LocalMonoSize.current + 7 else 21).sp,
                fontFamily = if (mono) MonoFamily else SansFamily),
            decorationBox = { inner ->
                Column {
                    if (value.isNotEmpty() && showLabel) Txt(label, 11, p.muted)
                    Box {
                        if (value.isEmpty()) Txt(hint, if (mono) LocalMonoSize.current else 15, p.muted, mono = mono)
                        inner()
                    }
                }
            }
        )
    }
}
