package io.github.mohcen.monotrust.support;

import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;

public final class Settings {

    private static final Logger LOG = Logger.getLogger("io.github.mohcen.monotrust");

    private final Map<String, String> config;
    private final ClientModel client;

    public Settings(AuthenticatorConfigModel model, ClientModel client) {
        this.config = model == null || model.getConfig() == null ? Map.of() : model.getConfig();
        this.client = client;
    }

    public String text(String key, String fallback) {
        String value = config.get(key);
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    public boolean flag(String key, boolean fallback) {
        return Boolean.parseBoolean(text(key, String.valueOf(fallback)));
    }

    public int number(String key, int fallback) {
        return number(key, text(key, null), fallback, 0);
    }

    public int perApp(String key, int fallback) {
        int general = number(key, fallback);
        String own = client == null ? null : client.getAttribute("monotrust." + key);
        return own == null || own.isBlank() ? general : number("monotrust." + key, own.trim(), general, 0);
    }

    private static int number(String key, String value, int fallback, int broken) {
        if (value == null) {
            return fallback;
        }
        try {
            return Math.max(0, Integer.parseInt(value));
        } catch (NumberFormatException e) {
            LOG.errorf("%s is not a number: %s", key, value);
            return broken;
        }
    }
}
