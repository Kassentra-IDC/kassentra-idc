package com.kassentra.idc

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import com.kassentra.idc.app.BuildConfig

/**
 * C354: donations to the author. The addresses are fixed here and checked by DonateTest; a build that changes
 * them is not an official build (LICENSE-ADDENDUM.md). QR codes are stored as module matrices made from these
 * exact addresses and read back before they were added, so the app needs no QR library.
 */
class QrData(val size: Int, val bits: String)

data class Wallet(val id: String, val name: String, val coins: String, val networkRes: Int, val address: String)

object Donate {
    const val EMAIL = "kassentra.idc@gmail.com"
    const val EVM = "0xf7e5957980616df925a4336734Dc4e4486F90586"
    val wallets = listOf(
        Wallet("tron", "Tron", "USDT (TRC-20) · TRX", R.string.donate_net_tron, "TQyzgvuudWgpaBSTs1wQWbvh4dPbNtZUCf"),
        Wallet("btc", "Bitcoin", "BTC", R.string.donate_net_btc, "bc1qpg54wpr4mu6udmd74gsmapsqte0zcapnwkuu8x"),
        Wallet("eth", "Ethereum", "ETH · USDT · USDC (ERC-20)", R.string.donate_net_eth, EVM),
        Wallet("bnb", "BNB Chain", "BNB · USDT (BEP-20)", R.string.donate_net_bnb, EVM),
        Wallet("ton", "TON", "TON · USDT (TON)", R.string.donate_net_ton, "UQDl67XEu2zIG0YuMZGaYdDwQsVG8kKUGh3WQDZCHg7TDVup"),
    )
    /** The same QR serves Ethereum and BNB Chain: one address in both networks. */
    val qr = mapOf(
        "btc" to QrData(29, "1111111000001001000100111111110000010100100110001101000001101110100001100100010010111011011101001000010001100101110110111010111011110111001011101100000100001100101110010000011111111010101010101010111111100000000010011110111100000000101010100110010001000000100100001100101010110110001100100111010011101000000010010011111011010001101011101101000000001101101010111100110001110100100010101001101101110001101001100011101001100000101110001011010010110101110010110010000111111010001111101100101100001010011011010101011101010000111011011100100010111001101101101001000000011000111111101011100100100011010101011111110010000000011100010111110001001111111110001000101011101011111100000100001110101101000110111011101010001010010011111100010111010011010000111000010011101110101000011000011101101011000001001001011110110001001011111110111111101101111111011"),
        "tron" to QrData(29, "1111111010101000000000111111110000010010000001101101000001101110100101110111010010111011011101011100011101000101110110111010111001101110001011101100000101010111100110010000011111111010101010101010111111100000000110010100101100000000100010111101111101110111110010001000101000000000100111101111001010100101111110111100101011110010110110001000011010011110101110010100010101010100101111000110101111011000110111110100111111100101101110111010010000100000010110111000100100000011011101100001010000000101001010011000010000101101100000001100110111010011101010100001101000111010100000001011110111111101110011011111100100000000011110110101010001011011111110100010011001101011001100000100101101011001000110101011101010011111100111111000010111010001011001110010110101101110100100111110100010010111000001001100101010110110101111111110100010101100100111010"),
        "eth" to QrData(29, "1111111001000001100100111111110000010010101110110001000001101110101100000010001010111011011101011101101111010101110110111010110011100001001011101100000101010000101101010000011111111010101010101010111111100000000100010110000000000000101111100001010011100011111000111110001100010000110101100110000111110000010100100011110001101001010000110101110110111111111011111101111011010010001000101010100100001001011011110101101101101101000100110000001100000000011100100000001000110110111111011110110101111111010010001011000010010110011011011000101001111010011100010101101101010011000011000010100001101001110101111111111100000000011001010100110001010111111110000111110001101011010100000101011100110101000100111011101010000001100011111111110111010101001000010100101011101110101011110110010110110101000001000001000001010010001011111110101011110101010111100"),
        "ton" to QrData(33, "111111100101010011111111101111111100000100111011101001110001000001101110101101010101100101001011101101110101110101010011110101011101101110101000110100100110001011101100000101101010110001100101000001111111101010101010101010101111111000000001111001100100100000000000101111100101001110001110101111100011100000010000000101110000000101101001101001100110101010001101110010100011010101010000100101111111010000101101100100100011010000110000000000110001110001010000000010111110101010000000010100010100110011101000100010010111111010000110011011110110111001010010110001010000010010111010111011110011001100000011111101101101001110100010110101011000001100011111111111001110010111101010010110001011010100010100100001100101100100111100000110100111110110010111001110010001010100100010011010100000111010101100100011101100001110000110111111100000000001101011110001101100011010111111100010001110100101101010110100000101101001000010101100010111101110101000110100110100111111001101110101001101110001000000011111101110101010000000110110111101000100000100000100010011110001111100111111101110100011011111100001110"),
    )
    fun qrFor(w: Wallet): QrData? = qr[if (w.id == "bnb") "eth" else w.id]

    fun copy(c: Context, text: String) {
        c.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("address", text))
    }

    /** Opens the mail app with a letter to the author; the app version and phone are added at the end. */
    fun writeAuthor(c: Context) {
        val tail = "\n\n—\nKassentra IDC ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})\n${Build.MANUFACTURER} ${Build.MODEL} · Android ${Build.VERSION.RELEASE}"
        val i = Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:")).putExtra(Intent.EXTRA_EMAIL, arrayOf(EMAIL))
            .putExtra(Intent.EXTRA_SUBJECT, "Kassentra IDC").putExtra(Intent.EXTRA_TEXT, tail)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { c.startActivity(i) }.onFailure { copy(c, EMAIL) }
    }
}

@Composable
fun DonateScreen() {
    val p = LocalPalette.current
    val c = LocalContext.current
    var open by remember { mutableStateOf<Wallet?>(null) }
    Txt(tr(R.string.donate_intro), 15, p.muted)
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.ok.copy(alpha = .10f))
        .border(1.dp, p.ok.copy(alpha = .35f), RoundedCornerShape(14.dp)).padding(12.dp)) {
        Txt(tr(R.string.donate_network_warning), 13, p.ink)
    }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(p.round.dp)).background(p.surface)
        .border(1.dp, p.line, RoundedCornerShape(p.round.dp))) {
        Donate.wallets.forEachIndexed { i, w ->
            if (i > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { open = w }.heightIn(min = 64.dp)
                .padding(horizontal = 14.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Txt(w.name, 16, bold = true)
                    Caption(w.coins)
                    Ltr { Txt(w.address.take(8) + "…" + w.address.takeLast(6), 12, p.muted, mono = true, maxLines = 1) }
                }
                Spacer(Modifier.width(10.dp))
                Txt("QR", 13, p.accent, bold = true)
            }
        }
    }
    Caption(tr(R.string.donate_official_note))
    Action(tr(R.string.donate_write_author), Modifier.fillMaxWidth(), icon = Glyph.Help) { Donate.writeAuthor(c) }
    open?.let { w -> WalletDialog(w) { open = null } }
}

@Composable
private fun WalletDialog(w: Wallet, close: () -> Unit) {
    val p = LocalPalette.current
    val c = LocalContext.current
    var copied by remember { mutableStateOf(false) }
    AppDialog(close) {
        Panel {
            Txt(w.name, 20, display = true, bold = true)
            Caption(w.coins)
            Donate.qrFor(w)?.let { q ->
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    Box(Modifier.clip(RoundedCornerShape(18.dp)).background(Color.White).padding(28.dp)) {
                        Canvas(Modifier.size(200.dp).semantics { contentDescription = w.name + " QR" }) {
                            val cell = size.width / q.size
                            for (i in q.bits.indices) if (q.bits[i] == '1') {
                                val x = i % q.size; val y = i / q.size
                                drawRect(Color(0xff0e1014), Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
                            }
                        }
                    }
                }
            }
            Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.raised).padding(12.dp)) {
                Ltr { Txt(w.address, 14, p.ink, mono = true) }
            }
            Caption(tr(R.string.donate_compare_hint))
            Txt(tr(w.networkRes), 13, p.ok)
            Action(if (copied) tr(R.string.donate_copied) else tr(R.string.donate_copy), Modifier.fillMaxWidth(), kind = Kind.Primary) {
                Donate.copy(c, w.address); copied = true
            }
            Action(tr(R.string.common_action_close), Modifier.fillMaxWidth()) { close() }
        }
    }
}
