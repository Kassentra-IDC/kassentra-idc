package com.nova

/** C326: health checks of the owner's computers without any AI: full disks, heat, failed services. */
object MachineAlerts {
    /**
     * One short POSIX sh script for Linux and SteamOS; prints DISK/UNMOUNTED/TEMP/FAILED/UNITS lines.
     * C349: only disks of 8 GB and more: the small system parts (SteamOS "/" 5 GB, /var, /efi, /esp, /boot)
     * say nothing to the owner. A data disk that is not mounted (a games disk) is listed with its size.
     */
    const val SCRIPT = """df -P -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | awk 'NR>1 && $2>=8388608{gsub("%","",$5); print "DISK",$5,$6}'
lsblk -bnP -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT 2>/dev/null | awk '{s=$0; sub(/.*SIZE="/,"",s); sub(/".*/,"",s); f=$0; sub(/.*FSTYPE="/,"",f); sub(/".*/,"",f); l=$0; sub(/.*LABEL="/,"",l); sub(/".*/,"",l); m=$0; sub(/.*MOUNTPOINT="/,"",m); sub(/".*/,"",m); n=$0; sub(/^NAME="/,"",n); sub(/".*/,"",n); if(m=="" && s+0>=8589934592 && f~/^(ext[234]|btrfs|xfs|ntfs|ntfs3|exfat|f2fs)$/) print "UNMOUNTED",int(s/1073741824),(l==""?n:l)}'
t=0; for f in /sys/class/thermal/thermal_zone*/temp /sys/class/hwmon/hwmon*/temp*_input; do [ -r "${'$'}f" ] || continue; v=${'$'}(cat "${'$'}f" 2>/dev/null); case "${'$'}v" in ''|*[!0-9]*) continue;; esac; [ "${'$'}v" -gt "${'$'}t" ] && t=${'$'}v; done; echo TEMP ${'$'}((t/1000))
echo FAILED ${'$'}( (systemctl --failed --no-legend --plain 2>/dev/null; systemctl --user --failed --no-legend --plain 2>/dev/null) | grep -c . )
echo UNITS ${'$'}( (systemctl --failed --no-legend --plain 2>/dev/null; systemctl --user --failed --no-legend --plain 2>/dev/null) | awk '{print $1}' | head -n 3 )"""

    /** C348: [units] = the names of up to 3 failed services. C349: [unmounted] = data disks not mounted, name to GB. */
    data class Health(
        val disks: List<Pair<String, Int>>, val temp: Int?, val failed: Int?,
        val units: List<String> = emptyList(), val unmounted: List<Pair<String, Int>> = emptyList(),
    )
    data class Alert(val kind: String, val detail: String)

    fun parse(out: String): Health {
        val disks = mutableListOf<Pair<String, Int>>(); var temp: Int? = null; var failed: Int? = null; var units = emptyList<String>()
        val unmounted = mutableListOf<Pair<String, Int>>()
        for (line in out.lineSequence()) {
            val p = line.trim().split(Regex("\\s+"))
            when (p.firstOrNull()) {
                "DISK" -> if (p.size >= 3) p[1].toIntOrNull()?.let { disks += p.drop(2).joinToString(" ") to it }
                "UNMOUNTED" -> if (p.size >= 3) p[1].toIntOrNull()?.let { unmounted += p.drop(2).joinToString(" ").take(40) to it }
                "TEMP" -> temp = p.getOrNull(1)?.toIntOrNull()?.takeIf { it in 1..150 }
                "FAILED" -> failed = p.getOrNull(1)?.toIntOrNull()
                "UNITS" -> units = p.drop(1).filter { Regex("""^[A-Za-z0-9@._:-]{1,80}$""").matches(it) }.take(3)
            }
        }
        return Health(disks, temp, failed, units, unmounted)
    }

    /** "1 (shadow.service)": the count and the names the owner can look up. */
    fun failedText(h: Health): String = (h.failed ?: 0).toString() + if ((h.failed ?: 0) > 0 && h.units.isNotEmpty()) " (" + h.units.joinToString(", ") + ")" else ""

    /** C349: every data disk, the fullest first: "/srv/books 69%, / 33%"; [notMounted] words one not mounted (name, GB). */
    fun disksText(h: Health, notMounted: (String, Int) -> String): String =
        (h.disks.sortedByDescending { it.second }.map { "${it.first} ${it.second}%" } + h.unmounted.map { notMounted(it.first, it.second) })
            .joinToString(", ").ifEmpty { "—" }

    fun alerts(h: Health, diskLimit: Int = 90, tempLimit: Int = 85): List<Alert> = buildList {
        h.disks.filter { it.second >= diskLimit }.forEach { add(Alert("disk:" + it.first, it.first + " " + it.second + "%")) }
        h.temp?.takeIf { it >= tempLimit }?.let { add(Alert("temp", "$it °C")) }
        h.failed?.takeIf { it > 0 }?.let { add(Alert("failed", failedText(h))) }
    }
}
