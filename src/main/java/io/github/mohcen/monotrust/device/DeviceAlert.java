package io.github.mohcen.monotrust.device;

import io.github.mohcen.monotrust.support.Meters;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;

final class DeviceAlert {

    private static final Logger LOG = Logger.getLogger("io.github.mohcen.monotrust");

    private DeviceAlert() {
    }

    static void send(AuthenticationFlowContext context, Device device) {
        KeycloakSession session = context.getSession();
        UserModel user = context.getUser();
        RealmModel realm = context.getRealm();
        if (user.getEmail() == null || user.getEmail().isBlank()) {
            return;
        }
        KeycloakSessionFactory factory = session.getKeycloakSessionFactory();
        String realmId = realm.getId();
        String userId = user.getId();
        String clientId = context.getAuthenticationSession().getClient().getId();
        Locale locale = session.getContext().resolveLocale(user);
        Map<String, Object> facts = new HashMap<>();
        facts.put("device", device.getUserLabel());
        facts.put("ip", session.getContext().getConnection().getRemoteAddr());
        facts.put("time", DateTimeFormatter.ofLocalizedDateTime(FormatStyle.LONG, FormatStyle.SHORT).withLocale(locale)
                .format(Instant.ofEpochSecond(device.data().firstSeen()).atOffset(ZoneOffset.UTC)) + " UTC");
        facts.put("link", session.getContext().getUri().getBaseUriBuilder().path("realms").path(realm.getName())
                .path("account").path("account-security").path("signing-in").build().toString());
        ExecutorService executor = session.getProvider(ExecutorsProvider.class).getExecutor("monotrust-mail");
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override
            protected void commitImpl() {
                executor.execute(() -> mail(factory, realmId, userId, clientId, facts));
            }

            @Override
            protected void rollbackImpl() {
            }
        });
    }

    private static void mail(KeycloakSessionFactory factory, String realmId, String userId, String clientId, Map<String, Object> facts) {
        try {
            KeycloakModelUtils.runJobInTransaction(factory, session -> {
                RealmModel realm = session.realms().getRealm(realmId);
                session.getContext().setRealm(realm);
                ClientModel client = session.clients().getClientById(realm, clientId);
                session.getContext().setClient(client);
                UserModel user = session.users().getUserById(realm, userId);
                if (user == null) {
                    return;
                }
                facts.put("app", name(client));
                try {
                    session.getProvider(EmailTemplateProvider.class).setRealm(realm).setUser(user)
                            .send("monotrustAlertSubject", List.of(title(realm)), "monotrust-alert.ftl", facts);
                } catch (EmailException e) {
                    throw new IllegalStateException(e);
                }
            });
            Meters.count("alerts", "result", "sent");
        } catch (RuntimeException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            LOG.warnf("mail about a new browser not sent to user %s: %s", userId, cause.getMessage());
            LOG.debug("mail about a new browser", e);
            Meters.count("alerts", "result", "failed");
        }
    }

    private static String title(RealmModel realm) {
        return realm.getDisplayName() == null || realm.getDisplayName().isBlank() ? realm.getName() : realm.getDisplayName();
    }

    private static String name(ClientModel client) {
        if (client == null) {
            return "";
        }
        String name = client.getName();
        return name == null || name.isBlank() || name.startsWith("${") ? client.getClientId() : name;
    }
}
