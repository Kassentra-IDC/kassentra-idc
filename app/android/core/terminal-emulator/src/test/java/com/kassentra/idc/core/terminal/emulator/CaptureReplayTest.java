package com.kassentra.idc.core.terminal.emulator;

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.junit.Test;

/**
 * Replays raw program output recorded from a real server (tools/claude/p110-capture.sh, tmux pipe-pane)
 * and compares the emulated 80x24 screen with tmux's own rendering of the same bytes.
 */
public class CaptureReplayTest {
    static final Path DIR = Paths.get("src/test/resources/captures");

    @Test public void replayMatchesTmux() throws Exception {
        assertTrue("no fixtures: run tools/claude/p110-capture.sh", Files.isDirectory(DIR));
        List<String> failures = new ArrayList<>();
        int cases = 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(DIR, "*.raw")) {
            for (Path raw : ds) {
                String name = raw.getFileName().toString().replace(".raw", "");
                TerminalEmulatorTest.T t = new TerminalEmulatorTest.T(80, 24);
                byte[] b = Files.readAllBytes(raw);
                for (int o = 0; o < b.length; o += 777) t.emu.append(b, o, Math.min(777, b.length - o));
                List<String> want = Files.readAllLines(DIR.resolve(name + ".screen"), StandardCharsets.UTF_8);
                int bad = 0;
                StringBuilder diff = new StringBuilder();
                for (int r = 0; r < 24; r++) {
                    String w = r < want.size() ? want.get(r).replaceAll("\\s+$", "") : "";
                    String g = t.line(r);
                    if (!w.equals(g)) {
                        bad++;
                        if (bad <= 3) diff.append("\n  row ").append(r).append("\n   want:").append(w).append("\n   got :").append(g);
                    }
                }
                String cur = new String(Files.readAllBytes(DIR.resolve(name + ".cursor")), StandardCharsets.UTF_8).trim();
                String gotCur = t.cursor();
                if (cur.endsWith(",80")) cur = cur.replace(",80", ",79"); // tmux reports pending wrap as x=80
                System.out.println(name + ": " + (24 - bad) + "/24 rows, cursor want " + cur + " got " + gotCur);
                if (bad > 0 || !cur.equals(gotCur)) failures.add(name + " rows bad=" + bad + " cursor " + cur + "/" + gotCur + diff);
                cases++;
            }
        }
        assertTrue("too few fixtures", cases >= 5);
        assertTrue(String.join("\n", failures), failures.isEmpty());
    }
}
