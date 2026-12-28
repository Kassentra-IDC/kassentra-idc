/*
 * Modified by Nova Development (2026) from Android-Terminal-Emulator
 * (https://github.com/jackpal/Android-Terminal-Emulator, commit 35188f8a8b57):
 * package renamed; class, constants and decoders made public for the Compose renderer.
 */

package com.kassentra.idc.core.terminal.emulator;

public final class TextStyle {
    // Effect bitmasks:
    public final static int fxNormal = 0;
    public final static int fxBold = 1; // Originally Bright
    //final static int fxFaint = 2;
    public final static int fxItalic = 1 << 1;
    public final static int fxUnderline = 1 << 2;
    public final static int fxBlink = 1 << 3;
    public final static int fxInverse = 1 << 4;
    public final static int fxInvisible = 1 << 5;

    // Special color indices
    public final static int ciForeground = 256; // VT100 text foreground color
    public final static int ciBackground = 257; // VT100 text background color
    public final static int ciCursorForeground = 258;     // VT100 text cursor foreground color
    public final static int ciCursorBackground = 259;     // VT100 text cursor background color

    public final static int ciColorLength = ciCursorBackground + 1;

    public final static int kNormalTextStyle = encode(ciForeground, ciBackground, fxNormal);

    public static int encode(int foreColor, int backColor, int effect) {
        return ((effect & 0x3f) << 18) | ((foreColor & 0x1ff) << 9) | (backColor & 0x1ff);
    }

    public static int decodeForeColor(int encodedColor) {
        return (encodedColor >> 9) & 0x1ff;
    }

    public static int decodeBackColor(int encodedColor) {
        return encodedColor & 0x1ff;
    }

    public static int decodeEffect(int encodedColor) {
        return (encodedColor >> 18) & 0x3f;
    }

    private TextStyle() {
        // Prevent instantiation
        throw new UnsupportedOperationException();
    }
}
