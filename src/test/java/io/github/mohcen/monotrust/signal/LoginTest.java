package io.github.mohcen.monotrust.signal;

import static io.github.mohcen.monotrust.signal.Signal.FAILED_LOGINS;
import static io.github.mohcen.monotrust.signal.Signal.LISTED_NETWORK;
import static io.github.mohcen.monotrust.signal.Signal.NEW_BROWSER;
import static io.github.mohcen.monotrust.signal.Signal.NEW_COUNTRY;
import static io.github.mohcen.monotrust.signal.Signal.NEW_NETWORK;
import static io.github.mohcen.monotrust.signal.Signal.UNTRUSTED_BROWSER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.mohcen.monotrust.device.DeviceData;
import io.github.mohcen.monotrust.support.Networks;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class LoginTest {

    private static final List<DeviceData> HOME = List.of(new DeviceData("", "", 1, 1, "10.0.0.0/24", "AT", 0, 0, 0));
    private static final Login.Policy PLAIN = policy("", "");

    @Test
    void trustedBrowserIsQuiet() {
        assertEquals(Set.of(), new Login(true, true, HOME, "10.0.0.9", "AT", 0).signals(PLAIN));
    }

    @Test
    void firstLogin() {
        assertEquals(Set.of(UNTRUSTED_BROWSER, NEW_BROWSER), new Login(false, false, List.of(), "10.0.0.9", "AT", 0).signals(PLAIN));
    }

    @Test
    void movedAway() {
        assertEquals(Set.of(NEW_NETWORK, NEW_COUNTRY), new Login(true, true, HOME, "10.0.1.9", "DE", 0).signals(PLAIN));
        assertEquals(Set.of(NEW_NETWORK), new Login(true, true, HOME, "10.0.1.9", "", 0).signals(PLAIN));
    }

    @Test
    void failures() {
        assertEquals(Set.of(), new Login(true, true, HOME, "10.0.0.9", "", 2).signals(PLAIN));
        assertEquals(Set.of(FAILED_LOGINS), new Login(true, true, HOME, "10.0.0.9", "", 3).signals(PLAIN));
        assertEquals(Set.of(), new Login(true, true, HOME, "10.0.0.9", "", 9)
                .signals(new Login.Policy(0, Networks.parse(""), Networks.parse(""))));
    }

    @Test
    void networks() {
        assertEquals(Set.of(), new Login(false, false, HOME, "172.16.0.1", "", 0).signals(policy("", "172.16.0.0/12")));
        assertEquals(Set.of(FAILED_LOGINS, LISTED_NETWORK),
                new Login(false, false, HOME, "172.16.0.1", "", 5).signals(policy("172.16.0.1", "172.16.0.0/12")));
    }

    @Test
    void names() {
        assertEquals(Set.of(UNTRUSTED_BROWSER, FAILED_LOGINS), Signal.parse(SignalCondition.DEFAULT_SIGNALS));
        assertThrows(IllegalArgumentException.class, () -> Signal.parse("untrusted"));
        assertEquals("DE", Countries.clean(" de "));
        assertEquals("", Countries.clean("unknown"));
    }

    private static Login.Policy policy(String listed, String safe) {
        return new Login.Policy(3, Networks.parse(listed), Networks.parse(safe));
    }
}
