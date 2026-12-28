package com.kassentra.idc

fun machineNameKey(name: String) = name.filterNot(Char::isWhitespace).lowercase()

/**
 * The SSH profile of a machine: the names are compared without spaces and without capital letters, so
 * "Windows PC" and "windows pc" are the same machine. Only the first matching profile is taken; the other
 * profiles are not touched.
 */
fun sshProfileFor(label: String, devices: List<Device>): Device? {
    val key = machineNameKey(label)
    if (key.isEmpty()) return null
    return devices.firstOrNull { machineNameKey(it.name) == key }
}

/** Join server copies by ID first. All aliases participate in matching SSH and other IDs. */
fun <T> mergeMachines(sshNames: List<String>, remote: List<T>, id: (T) -> String,
                      label: (T) -> String, priority: (T) -> Int = { 0 }): List<T> {
    val ssh = sshNames.mapTo(mutableSetOf(), ::machineNameKey)
    val groups = mutableListOf<MutableList<T>>()
    for (copies in remote.groupBy(id).values) {
        val names = copies.mapTo(mutableSetOf()) { machineNameKey(label(it)) }
        val matches = groups.filter { group -> group.any { machineNameKey(label(it)) in names } }
        val group = matches.firstOrNull() ?: mutableListOf<T>().also { groups.add(it) }
        for (other in matches.drop(1)) {
            group.addAll(other)
            groups.remove(other)
        }
        group.addAll(copies)
    }
    return groups.filter { group -> group.none { machineNameKey(label(it)) in ssh } }.map { it.maxBy(priority) }
}
