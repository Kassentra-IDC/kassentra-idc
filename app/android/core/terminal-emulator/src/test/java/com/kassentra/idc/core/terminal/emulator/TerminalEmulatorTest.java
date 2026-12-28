package com.kassentra.idc.core.terminal.emulator;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.stream.Stream;
import org.junit.Test;

public class TerminalEmulatorTest {
    static final class Out implements TerminalOutput {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        String title;
        public void write(byte[] d, int o, int c) { bytes.write(d, o, c); }
        public void setTitle(String t) { title = t; }
        String text() { return new String(bytes.toByteArray(), StandardCharsets.UTF_8); }
    }

    static final class T {
        final Out out = new Out();
        final TerminalEmulator emu;
        T(int cols, int rows) {
            ColorScheme cs = new ColorScheme(0xffffffff, 0xff000000);
            emu = new TerminalEmulator(out, new TranscriptScreen(cols, 1000, rows, cs), cols, rows, cs);
            emu.setDefaultUTF8Mode(true);
        }
        T feed(String s) { byte[] b = s.getBytes(StandardCharsets.UTF_8); emu.append(b, 0, b.length); return this; }
        String line(int row) {
            char[] c = emu.getScreen().getRowChars(row);
            if (c == null) return "";
            StringBuilder sb = new StringBuilder();
            for (char ch : c) { if (ch == 0) break; sb.append(ch); }
            return sb.toString().replaceAll("\\s+$", "");
        }
        int style(int row, int col) { return emu.getScreen().getStyleAt(row, col); }
        int fg(int row, int col) { return TextStyle.decodeForeColor(style(row, col)); }
        int bg(int row, int col) { return TextStyle.decodeBackColor(style(row, col)); }
        String cursor() { return emu.getCursorRow() + "," + emu.getCursorCol(); }
    }

    @Test public void printsText() {
        T t = new T(80, 24).feed("hello");
        assertEquals("hello", t.line(0));
        assertEquals("0,5", t.cursor());
    }

    @Test public void crLfBsTab() {
        T t = new T(80, 24).feed("a\r\nb\r\nabc\bX\r\na\tb");
        assertEquals("a", t.line(0));
        assertEquals("b", t.line(1));
        assertEquals("abX", t.line(2));
        assertEquals("a       b", t.line(3));
        assertEquals("3,9", t.cursor());
    }

    @Test public void autowrap() {
        T t = new T(10, 5).feed("0123456789AB");
        assertEquals("0123456789", t.line(0));
        assertEquals("AB", t.line(1));
        assertEquals("1,2", t.cursor());
    }

    @Test public void cursorMovement() {
        T t = new T(20, 5).feed("\033[3;5HX\033[AY\033[2DZ\033[HQ");
        assertEquals("Q", t.line(0));
        assertEquals("    ZY", t.line(1));
        assertEquals("    X", t.line(2));
    }

    @Test public void erase() {
        T t = new T(20, 5).feed("hello\r\nworld\033[1;3H\033[K");
        assertEquals("he", t.line(0));
        assertEquals("world", t.line(1));
        t.feed("\033[2J");
        assertEquals("", t.line(0));
        assertEquals("", t.line(1));
        t.feed("\033[1;1Habcdef\033[1;3H\033[2X");
        assertEquals("ab  ef", t.line(0));
    }

    @Test public void scrollRegion() {
        T t = new T(10, 5).feed("1\r\n2\r\n3\r\n4\r\n5\033[2;4r\033[4;1H\n");
        assertEquals("1", t.line(0));
        assertEquals("3", t.line(1));
        assertEquals("4", t.line(2));
        assertEquals("", t.line(3));
        assertEquals("5", t.line(4));
    }

    @Test public void sgrColors() {
        T t = new T(20, 5).feed("\033[31mR\033[0mN\033[38;5;200mX\033[48;5;17mY\033[1;32mB\033[0mZ");
        assertEquals(1, t.fg(0, 0));
        assertEquals(TextStyle.ciForeground, t.fg(0, 1));
        assertEquals(200, t.fg(0, 2));
        assertEquals(17, t.bg(0, 3));
        assertNotEquals(0, TextStyle.decodeEffect(t.style(0, 4)) & TextStyle.fxBold);
        assertEquals(TextStyle.ciBackground, t.bg(0, 5));
    }

    @Test public void alternateScreen() {
        T t = new T(20, 5).feed("main\033[?1049h\033[H\033[2Jalt");
        assertEquals("alt", t.line(0));
        t.feed("\033[?1049l");
        assertEquals("main", t.line(0));
    }

    @Test public void utf8CyrillicWideEmoji() {
        T t = new T(20, 5).feed("Привет\r\n日本\r\n😀x");
        assertEquals("Привет", t.line(0));
        assertEquals("日本", t.line(1));
        assertEquals("😀x", t.line(2));
        assertEquals("2,3", t.cursor());
        t.feed("\r\nё");  // e + combining diaeresis = 1 column
        assertEquals("3,1", t.cursor());
    }

    @Test public void utf8SplitAcrossChunks() {
        T t = new T(20, 5);
        byte[] b = "Ж".getBytes(StandardCharsets.UTF_8);
        t.emu.append(b, 0, 1);
        t.emu.append(b, 1, 1);
        assertEquals("Ж", t.line(0));
    }

    @Test public void resizeKeepsContent() {
        T t = new T(80, 24).feed("first\r\nsecond\r\nПривет");
        t.emu.updateSize(40, 10);
        t.emu.updateSize(100, 30);
        String all = t.emu.getScreen().getTranscriptText();
        assertTrue(all, all.contains("first") && all.contains("second") && all.contains("Привет"));
        t.feed("\r\nok");
    }

    @Test public void scrollback() {
        T t = new T(10, 3).feed("1\r\n2\r\n3\r\n4\r\n5");
        assertEquals("3", t.line(0));
        assertEquals("5", t.line(2));
        assertEquals("2", t.line(-1));
        assertEquals("1", t.line(-2));
    }

    @Test public void repliesAndModes() {
        T t = new T(20, 5).feed("ab\033[6n\033[c\033]0;nova\007\033[?1h");
        assertTrue(t.out.text(), t.out.text().startsWith("\033[1;3R"));
        assertTrue(t.out.text().length() > 6);
        assertEquals("nova", t.out.title);
        assertTrue(t.emu.getCursorKeysApplicationMode());
        t.feed("\033[?1l");
        assertFalse(t.emu.getCursorKeysApplicationMode());
    }

    @Test public void bigOutput100kLines() {
        T t = new T(80, 24);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 100_000; i++) sb.append("line ").append(i).append(" \033[32mok\033[0m Привет\r\n");
        byte[] b = sb.toString().getBytes(StandardCharsets.UTF_8);
        long t0 = System.nanoTime();
        for (int o = 0; o < b.length; o += 4096) t.emu.append(b, o, Math.min(4096, b.length - o));
        long ms = (System.nanoTime() - t0) / 1_000_000;
        System.out.println("100k lines, " + b.length + " bytes: " + ms + " ms");
        assertEquals("line 99999 ok Привет", t.line(22));
        assertTrue("too slow: " + ms, ms < 10_000);
    }

    @Test public void unsupportedSequencesSwallowed() {
        T t = new T(40, 5).feed("A\033[>4;2mB\033[?12$pC\033[2 qD\033P+q436f\033\\E\033[>cF\033[22;0;0tG");
        assertEquals("ABCDEFG", t.line(0));
    }

    @Test public void altScreen1049RestoresCursor() {
        T t = new T(20, 5).feed("$ vi\r\n$ \033[?1049hjunk\033[3;3Hxx\033[?1049l");
        assertEquals("1,2", t.cursor());
        assertEquals("$", t.line(1));
        t.feed("\033[?1049h");
        assertEquals("", t.line(2));
    }

    @Test public void noAndroidImports() throws Exception {
        try (Stream<Path> files = Files.walk(Paths.get("src/main/java"))) {
            files.filter(p -> p.toString().endsWith(".java")).forEach(p -> {
                try {
                    for (String l : Files.readAllLines(p))
                        assertFalse(p + ": " + l, l.startsWith("import android") || l.startsWith("import jackpal"));
                } catch (java.io.IOException e) { throw new RuntimeException(e); }
            });
        }
    }

    @Test public void truecolorMapsTo256() {
        T t = new T(80, 24).feed("\u001b[38;2;255;0;0mR\u001b[48;2;128;128;128mG\u001b[0m");
        assertEquals("RG", t.line(0));
        assertEquals(196, t.fg(0, 0));
        assertEquals(244, t.bg(0, 1));
        assertEquals(16, TerminalEmulator.nearest256(0, 0, 0));
        assertEquals(231, TerminalEmulator.nearest256(255, 255, 255));
    }

    @Test public void publicAccessorsForRenderer() {
        T t = new T(80, 24).feed("\u001b[1;4;7mX\u001b[0m\u4e2d");
        int st = t.style(0, 0);
        int fx = TextStyle.decodeEffect(st);
        assertTrue((fx & TextStyle.fxBold) != 0 && (fx & TextStyle.fxUnderline) != 0 && (fx & TextStyle.fxInverse) != 0);
        assertEquals(2, TranscriptScreen.charWidth(0x4e2d));
        assertEquals(0, TranscriptScreen.charWidth(0x301));
        assertFalse(t.emu.isAlternateScreen());
        t.feed("\u001b[?1049h");
        assertTrue(t.emu.isAlternateScreen());
        t.feed("\u001b[?1049l");
        assertFalse(t.emu.isAlternateScreen());
    }
}
