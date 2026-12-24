package io.github.mohcen.monotrust.device;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public class TrustGuardFactory implements EventListenerProviderFactory {

    @Override
    public String getId() {
        return "monotrust";
    }

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new TrustGuard(session);
    }

    @Override
    public boolean isGlobal() {
        return true;
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
