/*
 * Copyright (C) 2026 Nova Development
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.kassentra.idc.core.terminal.emulator;

/** Minimal replacement for android.util.Log so the emulator stays pure JVM. */
final class Log {
    static volatile boolean enabled = false;
    private Log() {}
    static int d(String tag, String msg) { return p("D", tag, msg); }
    static int i(String tag, String msg) { return p("I", tag, msg); }
    static int w(String tag, String msg) { return p("W", tag, msg); }
    static int e(String tag, String msg) { return p("E", tag, msg); }
    static int e(String tag, String msg, Throwable t) { return p("E", tag, msg + ": " + t); }
    private static int p(String l, String tag, String msg) {
        if (enabled) System.err.println(l + "/" + tag + ": " + msg);
        return 0;
    }
}
