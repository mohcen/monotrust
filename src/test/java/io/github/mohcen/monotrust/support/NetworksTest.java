package io.github.mohcen.monotrust.support;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class NetworksTest {

    @Test
    void matchesRanges() {
        Networks networks = Networks.parse("10.0.0.0/8, 192.168.1.7 2001:db8::/33");
        assertTrue(networks.contain("10.200.3.4"));
        assertTrue(networks.contain("192.168.1.7"));
        assertFalse(networks.contain("192.168.1.8"));
        assertTrue(networks.contain("2001:db8:7fff::1"));
        assertFalse(networks.contain("2001:db8:8000::1"));
        assertFalse(networks.contain("localhost"));
        assertFalse(networks.contain(null));
        assertTrue(Networks.parse("0.0.0.0/0").contain("8.8.8.8"));
        assertFalse(Networks.parse("").contain("8.8.8.8"));
    }

    @Test
    void rejectsBrokenRanges() {
        for (String text : new String[] {"10.0.0.0/33", "office", "10.0.0.0/x", "300.1.1.1/8", "10.0.0.0/-1"}) {
            assertThrows(IllegalArgumentException.class, () -> Networks.parse(text), text);
        }
    }

    @Test
    void groupsAddresses() {
        assertEquals("10.1.2.0/24", Networks.around("10.1.2.3"));
        assertEquals(Networks.around("2001:db8:1:2::1"), Networks.around("2001:db8:1:2:ffff::9"));
        assertEquals("", Networks.around("unknown"));
    }
}
