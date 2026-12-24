package io.github.mohcen.monotrust.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;

class TrustGuardTest {

    @Test
    void userEvents() {
        check(true, EventType.UPDATE_PASSWORD, null);
        check(true, EventType.UPDATE_CREDENTIAL, "password");
        check(true, EventType.REMOVE_CREDENTIAL, "otp");
        check(false, EventType.UPDATE_CREDENTIAL, "otp");
        check(false, EventType.UPDATE_CREDENTIAL, Device.TYPE);
        check(false, EventType.REMOVE_CREDENTIAL, Device.TYPE);
        check(false, EventType.LOGIN, null);
    }

    @Test
    void adminEvents() {
        assertEquals("42", TrustGuard.user("users/42/reset-password"));
        assertEquals("42", TrustGuard.user("users/42/credentials/7"));
        assertNull(TrustGuard.user("users/42/credentials/7/userLabel"));
        assertNull(TrustGuard.user("users/42"));
        assertNull(TrustGuard.user(null));
    }

    private static void check(boolean expected, EventType type, String credential) {
        Event event = new Event();
        event.setType(type);
        event.setDetails(credential == null ? null : Map.of("credential_type", credential));
        assertEquals(expected, TrustGuard.voids(event), type + " " + credential);
    }
}
