package io.github.mohcen.monotrust.signal;

import io.github.mohcen.monotrust.support.Settings;
import java.util.Locale;
import org.keycloak.authentication.AuthenticationFlowContext;

public final class Countries {

    private Countries() {
    }

    public static String of(AuthenticationFlowContext context, Settings settings) {
        String header = settings.text("countryHeader", null);
        return header == null ? "" : clean(context.getHttpRequest().getHttpHeaders().getHeaderString(header));
    }

    static String clean(String value) {
        return value != null && value.trim().matches("[A-Za-z]{2}") ? value.trim().toUpperCase(Locale.ROOT) : "";
    }
}
