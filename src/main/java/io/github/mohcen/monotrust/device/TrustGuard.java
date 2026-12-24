package io.github.mohcen.monotrust.device;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.keycloak.events.Details;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class TrustGuard implements EventListenerProvider {

    private static final Set<EventType> TYPES = Set.of(EventType.UPDATE_CREDENTIAL, EventType.REMOVE_CREDENTIAL,
            EventType.UPDATE_PASSWORD, EventType.RESET_PASSWORD, EventType.REMOVE_TOTP);
    private static final Pattern CHANGE = Pattern.compile(
            "users/([^/]+)/(reset-password|disable-credential-types|credentials/[^/]+)");

    private final KeycloakSession session;

    TrustGuard(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void onEvent(Event event) {
        if (event.getUserId() != null && voids(event)) {
            distrust(event.getRealmId(), event.getUserId());
        }
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        boolean browser = event.getDetails() != null && Device.TYPE.equals(event.getDetails().get(Details.CREDENTIAL_TYPE));
        String user = event.getError() == null && !browser ? user(event.getResourcePath()) : null;
        if (user != null) {
            distrust(event.getRealmId(), user);
        }
    }

    static boolean voids(Event event) {
        if (!TYPES.contains(event.getType())) {
            return false;
        }
        String credential = event.getDetails() == null ? null : event.getDetails().get(Details.CREDENTIAL_TYPE);
        return switch (event.getType()) {
            case UPDATE_CREDENTIAL -> "password".equals(credential);
            case REMOVE_CREDENTIAL -> !Device.TYPE.equals(credential);
            default -> true;
        };
    }

    static String user(String path) {
        if (path == null) {
            return null;
        }
        Matcher change = CHANGE.matcher(path);
        return change.matches() ? change.group(1) : null;
    }

    private void distrust(String realmId, String userId) {
        RealmModel realm = session.realms().getRealm(realmId);
        UserModel user = realm == null ? null : session.users().getUserById(realm, userId);
        if (user != null) {
            new Devices(session, realm, user).distrustAll();
        }
    }

    @Override
    public void close() {
    }
}
