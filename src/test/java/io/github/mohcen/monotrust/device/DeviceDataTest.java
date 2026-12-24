package io.github.mohcen.monotrust.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import org.junit.jupiter.api.Test;

class DeviceDataTest {

    private static final long DAY = 86_400_000;
    private static final long NOW = 1_000 * DAY;
    private static final DeviceData FRESH = new DeviceData("Firefox", "Linux", NOW, NOW, "10.0.0.0/24", "", 0, 0, 0);

    @Test
    void trustEnds() {
        DeviceData device = FRESH.trust(NOW, 30);
        assertFalse(FRESH.trusted(NOW, 30, 0));
        assertTrue(device.trusted(NOW + 29 * DAY, 90, 0));
        assertFalse(device.trusted(NOW + 30 * DAY, 90, 0));
        assertFalse(device.distrust().trusted(NOW, 30, 0));
    }

    @Test
    void appsCanAcceptLess() {
        DeviceData device = FRESH.trust(NOW, 30);
        assertTrue(device.trusted(NOW + 6 * DAY, 7, 0));
        assertFalse(device.trusted(NOW + 7 * DAY, 7, 0));
        assertFalse(device.trusted(NOW, 0, 0));
    }

    @Test
    void passwordChangeEndsTrust() {
        DeviceData device = FRESH.trust(NOW, 30);
        assertTrue(device.trusted(NOW + 10, 30, NOW - 1));
        assertFalse(device.trusted(NOW + 10, 30, NOW));
        assertFalse(device.trusted(NOW + 10, 30, NOW + 5));
    }

    @Test
    void declineIsRemembered() {
        DeviceData device = FRESH.decline(NOW);
        assertTrue(device.declinedWithin(NOW + 6 * DAY, 7));
        assertFalse(device.declinedWithin(NOW + 7 * DAY, 7));
        assertFalse(device.trust(NOW, 30).declinedWithin(NOW, 7));
        assertFalse(FRESH.declinedWithin(NOW, 7));
    }

    @Test
    void readsCookies() {
        assertEquals(new DeviceCookie("id", "token"), DeviceCookie.parse("id.token"));
        for (String value : new String[] {null, "", "id", "id.", ".token", "a.b.c"}) {
            assertNull(DeviceCookie.parse(value));
        }
    }

    @Test
    void appsDoNotChangeEachOther() {
        DeviceData old = FRESH.trust(NOW, 30);
        long later = NOW + 8 * DAY;
        assertFalse(old.trusted(later, 7, 0));
        assertTrue(old.decline(later).trusted(later, 30, 0));
        assertTrue(old.trust(later, 7).trusted(NOW + 29 * DAY, 30, 0));
        assertFalse(old.trust(later, 7).trusted(later + 7 * DAY, 7, 0));
    }

    @Test
    void namesAreUnique() {
        assertEquals("Firefox", Devices.free("Firefox", Set.of("Chrome")));
        assertEquals("Firefox (3)", Devices.free("Firefox", Set.of("firefox", "Firefox (2)")));
    }

    @Test
    void survivesBrokenRecords() {
        Device device = Device.create("Firefox / Linux", "abc", FRESH.trust(NOW, 30));
        assertEquals("abc", Device.of(device).hash());
        assertEquals(device.data(), Device.of(device).data());
        device.setCredentialData("{");
        device.setSecretData(null);
        assertFalse(Device.of(device).data().trusted(NOW, 30, 0));
        assertNull(Device.of(device).hash());
    }
}
