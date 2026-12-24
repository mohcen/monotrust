package io.github.mohcen.monotrust.device;

import io.github.mohcen.monotrust.support.Hashes;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.NewCookie;
import java.net.URI;
import java.util.Map;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

record DeviceCookie(String id, String token) {

    private static final String PREFIX = "MONOTRUST_";
    private static final int YEAR = 365 * 86400;
    private static final int PER_BROWSER = 6;

    static DeviceCookie read(KeycloakSession session, UserModel user) {
        Cookie cookie = cookies(session).get(name(user));
        return cookie == null ? null : parse(cookie.getValue());
    }

    static DeviceCookie parse(String value) {
        String[] parts = value == null ? new String[0] : value.split("\\.");
        return parts.length == 2 && !parts[0].isEmpty() && !parts[1].isEmpty() ? new DeviceCookie(parts[0], parts[1]) : null;
    }

    void write(KeycloakSession session, RealmModel realm, UserModel user) {
        set(session, realm, name(user), id + "." + token, YEAR);
        cookies(session).keySet().stream().filter(name -> name.startsWith(PREFIX) && !name.equals(name(user)))
                .sorted().skip(PER_BROWSER - 1L).forEach(name -> set(session, realm, name, "", 0));
    }

    static String name(UserModel user) {
        return PREFIX + Hashes.sha256(user.getId()).substring(0, 12);
    }

    private static Map<String, Cookie> cookies(KeycloakSession session) {
        return session.getContext().getRequestHeaders().getCookies();
    }

    private static void set(KeycloakSession session, RealmModel realm, String name, String value, int age) {
        URI base = session.getContext().getUri().getBaseUri();
        session.getContext().getHttpResponse().setCookieIfAbsent(new NewCookie.Builder(name).value(value)
                .path(base.getRawPath() + "realms/" + realm.getName() + "/").maxAge(age).httpOnly(true)
                .secure("https".equals(base.getScheme())).sameSite(NewCookie.SameSite.LAX).build());
    }
}
