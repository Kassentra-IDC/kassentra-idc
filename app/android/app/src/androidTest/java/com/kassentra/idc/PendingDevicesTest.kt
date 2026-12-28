package com.kassentra.idc

import org.json.JSONObject

class PendingDevicesTest : android.test.AndroidTestCase() {
    fun testPendingDevices() {
        assertTrue(parsePendingDevices(JSONObject()).isEmpty())
        val state = JSONObject("""{"pending_devices":[{"device_id":"pc","short_code":"E7JN-YEX9","expires":123}]}""")
        assertEquals(listOf(PendingDevice("pc", "E7JN-YEX9", 123L)), parsePendingDevices(state))
    }
}
