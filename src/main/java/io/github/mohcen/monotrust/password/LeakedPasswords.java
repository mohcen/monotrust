package io.github.mohcen.monotrust.password;

import io.github.mohcen.monotrust.support.Hashes;
import io.github.mohcen.monotrust.support.Meters;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.util.EntityUtils;
import org.jboss.logging.Logger;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.policy.PasswordPolicyProvider;
import org.keycloak.policy.PolicyError;

public class LeakedPasswords implements PasswordPolicyProvider {

    record Server(String url, int timeoutMs, boolean failClosed) {
    }

    private static final Logger LOG = Logger.getLogger("io.github.mohcen.monotrust");

    private final KeycloakSession session;
    private final Server server;

    LeakedPasswords(KeycloakSession session, Server server) {
        this.session = session;
        this.server = server;
    }

    @Override
    public PolicyError validate(RealmModel realm, UserModel user, String password) {
        return validate(user == null ? null : user.getUsername(), password);
    }

    @Override
    public PolicyError validate(String user, String password) {
        if (password == null || password.isEmpty()) {
            return null;
        }
        Integer least = session.getContext().getRealm().getPasswordPolicy().getPolicyConfig(LeakedPasswordsFactory.ID);
        String hash = Hashes.sha1(password).toUpperCase(Locale.ROOT);
        try {
            boolean leaked = count(ask(hash.substring(0, 5)), hash.substring(5)) >= Math.max(1, least == null ? 1 : least);
            Meters.count("passwords", "result", leaked ? "leaked" : "ok");
            return leaked ? new PolicyError("monotrustPasswordLeaked") : null;
        } catch (IOException e) {
            LOG.warnf("leaked password check failed: %s", e.getMessage());
            Meters.count("passwords", "result", "failed");
            return server.failClosed() ? new PolicyError("monotrustPasswordUnchecked") : null;
        }
    }

    static long count(String body, String suffix) {
        return body.lines().map(line -> line.trim().split(":", 2))
                .filter(parts -> parts.length == 2 && parts[0].equalsIgnoreCase(suffix))
                .mapToLong(parts -> number(parts[1])).findFirst().orElse(0);
    }

    private static long number(String text) {
        try {
            return Long.parseLong(text.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private String ask(String prefix) throws IOException {
        HttpGet request = new HttpGet(server.url() + prefix);
        request.setHeader("Add-Padding", "true");
        request.setHeader("User-Agent", "monotrust");
        request.setConfig(RequestConfig.custom().setConnectTimeout(server.timeoutMs()).setSocketTimeout(server.timeoutMs())
                .setConnectionRequestTimeout(server.timeoutMs()).setRedirectsEnabled(false).build());
        try (CloseableHttpResponse response = session.getProvider(HttpClientProvider.class).getHttpClient().execute(request)) {
            int status = response.getStatusLine().getStatusCode();
            String body = response.getEntity() == null ? "" : EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
            if (status != 200) {
                throw new IOException("status " + status);
            }
            return body;
        }
    }

    @Override
    public Object parseConfig(String value) {
        return parseInteger(value, 1);
    }

    @Override
    public void close() {
    }
}
