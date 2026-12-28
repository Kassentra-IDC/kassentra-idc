package com.kassentra.idc

/**
 * Live view of a machine's screen over the existing SSH channel: a script on the machine takes a screenshot
 * about once a second, shrinks it to JPEG and prints one line per frame ("F <millis> <base64>") or one
 * error line ("E <code>"). View only: nothing is ever sent to the machine's keyboard or mouse.
 */
object ScreenCast {
    enum class Os { Linux, Windows, Unsupported }

    sealed class Line {
        data class Frame(val takenAt: Long, val jpegBase64: String) : Line()
        data class Error(val code: String) : Line()
    }

    /** Errors the app explains in words; anything else is shown with its code. */
    val KNOWN_ERRORS = setOf("no_desktop", "no_tool", "no_ffmpeg", "capture_failed", "convert_failed", "windows_session", "timeout")

    /** The command that tells the system apart: Linux and SteamOS answer "Linux"; cmd and PowerShell on Windows fail. */
    const val PROBE = "uname -s"

    fun osOf(probe: String): Os {
        val first = probe.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }.orEmpty()
        return when {
            first.equals("Linux", ignoreCase = true) -> Os.Linux
            first.equals("Darwin", ignoreCase = true) || first.contains("BSD", ignoreCase = true) -> Os.Unsupported
            else -> Os.Windows
        }
    }

    fun parse(line: String): Line? {
        val t = line.trimEnd()
        return when {
            t.startsWith("F ") -> {
                val parts = t.split(' ', limit = 3)
                val at = parts.getOrNull(1)?.toLongOrNull() ?: return null
                val data = parts.getOrNull(2)?.takeIf { it.isNotEmpty() } ?: return null
                Line.Frame(at, data)
            }
            t.startsWith("E ") -> Line.Error(t.substring(2).trim().ifEmpty { "unknown" }.take(40))
            else -> null
        }
    }

    /** Frame width: the phone's width, never wider than 1280 and never narrower than 320 pixels. */
    fun width(phonePx: Int): Int = phonePx.coerceIn(320, 1280)

    /** Pause between frames: at least half a second, so a slow network or machine is not flooded. */
    fun interval(ms: Int): Int = ms.coerceIn(500, 5000)

    /** Frames per second over the last frames (arrival times in millis), or null until there are two. */
    fun fps(arrivals: List<Long>): Double? {
        if (arrivals.size < 2) return null
        val span = arrivals.last() - arrivals.first()
        return if (span <= 0) null else (arrivals.size - 1) * 1000.0 / span
    }

    fun linuxScript(width: Int, intervalMs: Int): String = """
export LC_ALL=C
W=${width(width)}; I=${interval(intervalMs)}
T=§(mktemp -d) || { echo "E capture_failed"; exit 0; }
trap 'rm -rf "§T"' EXIT
# kwin_wayland is often unreadable (it holds extra capabilities) and has no WAYLAND_DISPLAY of its own,
# so try every candidate until one gives a display.
for n in plasmashell Xwayland gnome-shell kwin_x11 kwin_wayland sway Hyprland Xorg; do
  [ -n "§WAYLAND_DISPLAY§DISPLAY" ] && break
  for p in §(pgrep -u "§(id -u)" -x "§n" 2>/dev/null); do
    tr '\0' '\n' < "/proc/§p/environ" > "§T/env" 2>/dev/null || continue
    while IFS= read -r kv; do
      case "§kv" in WAYLAND_DISPLAY=*|DISPLAY=*|XDG_RUNTIME_DIR=*|DBUS_SESSION_BUS_ADDRESS=*|XAUTHORITY=*) export "§kv";; esac
    done < "§T/env"
    [ -n "§WAYLAND_DISPLAY§DISPLAY" ] && break
  done
done
[ -n "§WAYLAND_DISPLAY§DISPLAY" ] || { echo "E no_desktop"; exit 0; }
command -v ffmpeg >/dev/null 2>&1 || { echo "E no_ffmpeg"; exit 0; }
cap() {
  if command -v spectacle >/dev/null 2>&1; then spectacle -b -n -f -o "§T/s.png" >/dev/null 2>&1
  elif [ -n "§WAYLAND_DISPLAY" ] && command -v grim >/dev/null 2>&1; then grim "§T/s.png" >/dev/null 2>&1
  elif command -v gnome-screenshot >/dev/null 2>&1; then gnome-screenshot -f "§T/s.png" >/dev/null 2>&1
  elif [ -n "§DISPLAY" ] && command -v import >/dev/null 2>&1; then import -silent -window root "§T/s.png" >/dev/null 2>&1
  elif [ -n "§DISPLAY" ]; then ffmpeg -loglevel error -y -f x11grab -i "§DISPLAY" -frames:v 1 "§T/s.png" </dev/null >/dev/null 2>&1
  else return 2; fi
}
end=§((§(date +%s) + 600)); bad=0
while [ "§(date +%s)" -lt "§end" ]; do
  t0=§(date +%s%3N)
  rm -f "§T/s.png" "§T/s.jpg"
  cap; [ §? = 2 ] && { echo "E no_tool"; exit 0; }
  if [ -s "§T/s.png" ] && ffmpeg -loglevel error -y -i "§T/s.png" -vf "scale='min(§W,iw)':-2" -q:v 7 "§T/s.jpg" </dev/null >/dev/null 2>&1; then
    bad=0; echo "F §t0 §(base64 -w0 "§T/s.jpg")"
  else
    bad=§((bad + 1)); [ §bad -ge 3 ] && { echo "E capture_failed"; exit 0; }
  fi
  dt=§((§(date +%s%3N) - t0))
  [ §dt -lt §I ] && sleep "§(awk "BEGIN{print (§I-§dt)/1000}")"
done
echo "E timeout"
""".trimStart().replace('§', '$')

    /**
     * PowerShell for Windows, sent as -EncodedCommand. An SSH session runs outside the desktop, so it cannot
     * capture the screen itself: it starts a hidden helper in the signed-in user's session through a one-time
     * scheduled task (no window, no focus change), reads the frames it leaves in %LOCALAPPDATA%\KassentraIDC\cast,
     * and removes the task at the end. The helper stops by itself 15 s after the phone stops watching.
     */
    fun windowsScript(width: Int, intervalMs: Int): String = """
§ErrorActionPreference='Stop'
§W=${width(width)}; §I=${interval(intervalMs)}
§d=Join-Path §env:LOCALAPPDATA 'KassentraIDC\cast'
New-Item -ItemType Directory -Force §d | Out-Null
Remove-Item (Join-Path §d '*') -Force -ErrorAction SilentlyContinue
§alive=Join-Path §d 'alive'; §frame=Join-Path §d 'frame.jpg'
§cap=@'
param([int]§W,[int]§I)
§ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing,System.Windows.Forms
§d=Split-Path -Parent §MyInvocation.MyCommand.Path
§alive=Join-Path §d 'alive'; §tmp=Join-Path §d 'frame.tmp'; §frame=Join-Path §d 'frame.jpg'
§codec=[System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { §_.MimeType -eq 'image/jpeg' }
§ep=New-Object System.Drawing.Imaging.EncoderParameters 1
§ep.Param[0]=New-Object System.Drawing.Imaging.EncoderParameter([System.Drawing.Imaging.Encoder]::Quality,[long]60)
§end=(Get-Date).AddMinutes(11)
while ((Get-Date) -lt §end) {
  if (-not (Test-Path §alive)) { break }
  if (((Get-Date) - (Get-Item §alive).LastWriteTime).TotalSeconds -gt 15) { break }
  §t0=[DateTimeOffset]::Now.ToUnixTimeMilliseconds()
  try {
    §b=[System.Windows.Forms.SystemInformation]::VirtualScreen
    §bmp=New-Object System.Drawing.Bitmap §b.Width,§b.Height
    §g=[System.Drawing.Graphics]::FromImage(§bmp); §g.CopyFromScreen(§b.Left,§b.Top,0,0,§bmp.Size); §g.Dispose()
    §k=[math]::Min(1.0, §W / §b.Width)
    §sm=New-Object System.Drawing.Bitmap §bmp,([int](§b.Width*§k)),([int](§b.Height*§k)); §bmp.Dispose()
    §sm.Save(§tmp,§codec,§ep); §sm.Dispose()
    Move-Item -Force §tmp §frame
  } catch { }
  §dt=[DateTimeOffset]::Now.ToUnixTimeMilliseconds() - §t0
  if (§dt -lt §I) { Start-Sleep -Milliseconds (§I - §dt) }
}
Remove-Item §frame,§tmp -Force -ErrorAction SilentlyContinue
'@
[IO.File]::WriteAllText((Join-Path §d 'cap.ps1'), §cap, (New-Object Text.UTF8Encoding §true))
§ps='powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""' + (Join-Path §d 'cap.ps1') + '"" ' + §W + ' ' + §I
[IO.File]::WriteAllText((Join-Path §d 'run.vbs'), 'CreateObject("WScript.Shell").Run "' + §ps + '", 0, False')
[IO.File]::WriteAllText(§alive, '1')
§task='KassentraIDC-Cast'
try {
  §a=New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ('"' + (Join-Path §d 'run.vbs') + '"')
  §p=New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive
  §s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 12)
  Register-ScheduledTask -TaskName §task -Action §a -Principal §p -Settings §s -Force | Out-Null
  Start-ScheduledTask -TaskName §task
  # Windows OpenSSH does not stop this script when the phone disconnects, so watch the ssh session above us.
  §up=@(); §q=§PID; foreach (§k in 1,2) { §q=(Get-CimInstance Win32_Process -Filter "ProcessId=§q" -ErrorAction SilentlyContinue).ParentProcessId; if (§q) { §up+=§q } }
  §last=§null; §start=Get-Date; §n=0; §end=§start.AddMinutes(10)
  while ((Get-Date) -lt §end) {
    foreach (§q in §up) { if (-not (Get-Process -Id §q -ErrorAction SilentlyContinue)) { return } }
    (Get-Item §alive).LastWriteTime=Get-Date
    if (Test-Path §frame) {
      §f=Get-Item §frame
      if (§f.LastWriteTimeUtc -ne §last) {
        §last=§f.LastWriteTimeUtc
        §bytes=§null; try { §bytes=[IO.File]::ReadAllBytes(§frame) } catch { }
        # Outside the try: when the phone stops watching, the write fails and the finally block cleans up.
        if (§bytes) { [Console]::Out.WriteLine('F ' + [DateTimeOffset]::Now.ToUnixTimeMilliseconds() + ' ' + [Convert]::ToBase64String(§bytes)); [Console]::Out.Flush(); §n++ }
      }
    } elseif (§n -eq 0 -and ((Get-Date) - §start).TotalSeconds -gt 15) { [Console]::Out.WriteLine('E windows_session'); break }
    Start-Sleep -Milliseconds 250
  }
} finally {
  Remove-Item §alive -Force -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName §task -Confirm:§false -ErrorAction SilentlyContinue
}
if ((Get-Date) -ge §end) { [Console]::Out.WriteLine('E timeout') }
""".trimStart().replace('§', '$')

    /**
     * The script is gzipped inside a short loader, so the whole command stays under cmd.exe's 8191-character
     * limit when cmd is the computer's SSH shell.
     */
    fun windowsCommand(width: Int, intervalMs: Int): String {
        val buf = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(buf).use { it.write(windowsScript(width, intervalMs).toByteArray(Charsets.UTF_8)) }
        val packed = java.util.Base64.getEncoder().encodeToString(buf.toByteArray())
        val loader = "\$m=New-Object IO.MemoryStream(,[Convert]::FromBase64String('$packed'));" +
            "\$z=New-Object IO.Compression.GZipStream(\$m,[IO.Compression.CompressionMode]::Decompress);" +
            "\$r=New-Object IO.StreamReader(\$z,[Text.Encoding]::UTF8);iex \$r.ReadToEnd()"
        val bytes = loader.toByteArray(Charsets.UTF_16LE)
        return "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
            java.util.Base64.getEncoder().encodeToString(bytes)
    }
}
