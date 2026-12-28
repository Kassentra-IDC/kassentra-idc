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

/** Sink for bytes the emulator sends back to the host (DSR/CPR/DA replies) and title changes. */
public interface TerminalOutput {
    void write(byte[] data, int offset, int count);
    void setTitle(String title);
}
