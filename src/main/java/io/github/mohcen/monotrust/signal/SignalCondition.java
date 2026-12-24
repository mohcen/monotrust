package io.github.mohcen.monotrust.signal;

import io.github.mohcen.monotrust.device.Device;
import io.github.mohcen.monotrust.device.Devices;
import io.github.mohcen.monotrust.device.SecondFactor;
import io.github.mohcen.monotrust.support.Networks;
import io.github.mohcen.monotrust.support.Settings;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserLoginFailureModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

public class SignalCondition implements ConditionalAuthenticator {

    public static final String SIGNALS = "monotrust.signals";

    static final SignalCondition INSTANCE = new SignalCondition();
    static final String DEFAULT_SIGNALS = "untrusted-browser##failed-logins";
    static final int FAILURES = 3;

    private static final Logger LOG = Logger.getLogger("io.github.mohcen.monotrust");

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticationSessionModel login = context.getAuthenticationSession();
        String note = "monotrust.check." + context.getExecution().getId();
        String user = context.getUser().getId();
        String cached = login.getAuthNote(note);
        if (cached != null && cached.startsWith(user + ":")) {
            return cached.endsWith(":true");
        }
        boolean match = decide(context);
        login.setAuthNote(note, user + ":" + match);
        return match;
    }

    private static boolean decide(AuthenticationFlowContext context) {
        Settings settings = new Settings(context.getAuthenticatorConfig(), context.getAuthenticationSession().getClient());
        if (settings.flag("skipAfterSecondFactor", false) && SecondFactor.done(context)) {
            return false;
        }
        boolean negate = settings.flag("negate", false);
        try {
            Set<Signal> wanted = Signal.parse(settings.text("signals", DEFAULT_SIGNALS));
            Set<Signal> found = EnumSet.noneOf(Signal.class);
            found.addAll(login(context, settings).signals(new Login.Policy(settings.number("failures", FAILURES),
                    Networks.parse(settings.text("listedNetworks", "")), Networks.parse(settings.text("safeNetworks", "")))));
            context.getAuthenticationSession().setAuthNote(SIGNALS,
                    found.stream().map(Signal::id).collect(Collectors.joining(",")));
            found.retainAll(wanted);
            return found.isEmpty() == negate;
        } catch (IllegalArgumentException e) {
            LOG.errorf("realm %s, monotrust-check: %s", context.getRealm().getName(), e.getMessage());
            return !negate;
        }
    }

    private static Login login(AuthenticationFlowContext context, Settings settings) {
        Devices devices = new Devices(context.getSession(), context.getRealm(), context.getUser());
        Optional<Device> current = devices.current();
        UserLoginFailureModel failures = context.getSession().loginFailures()
                .getUserLoginFailure(context.getRealm(), context.getUser().getId());
        return new Login(current.isPresent(),
                current.filter(device -> devices.trusted(device, settings.perApp("days", 365))).isPresent(),
                devices.all().stream().map(Device::data).toList(), context.getConnection().getRemoteAddr(),
                Countries.of(context, settings), failures == null ? 0 : failures.getNumFailures());
    }

    static List<String> options() {
        return Signal.ids();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
