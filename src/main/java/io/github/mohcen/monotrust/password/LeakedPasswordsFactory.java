package io.github.mohcen.monotrust.password;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.policy.PasswordPolicyProvider;
import org.keycloak.policy.PasswordPolicyProviderFactory;

public class LeakedPasswordsFactory implements PasswordPolicyProviderFactory {

    static final String ID = "monotrust-leaked";

    private LeakedPasswords.Server server;

    @Override
    public void init(Config.Scope config) {
        String url = config.get("url", "https://api.pwnedpasswords.com/range/");
        server = new LeakedPasswords.Server(url.endsWith("/") ? url : url + "/", config.getInt("timeoutMs", 2000),
                config.getBoolean("failClosed", false));
    }

    @Override
    public PasswordPolicyProvider create(KeycloakSession session) {
        return new LeakedPasswords(session, server);
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getDisplayName() {
        return "Not in a known leak";
    }

    @Override
    public String getConfigType() {
        return PasswordPolicyProvider.INT_CONFIG_TYPE;
    }

    @Override
    public String getDefaultConfigValue() {
        return "1";
    }

    @Override
    public boolean isMultiplSupported() {
        return false;
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
