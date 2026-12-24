package io.github.mohcen.monotrust.device;

import io.github.mohcen.monotrust.signal.Countries;
import io.github.mohcen.monotrust.signal.SignalCondition;
import io.github.mohcen.monotrust.support.Meters;
import io.github.mohcen.monotrust.support.Settings;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.light.LightweightUserAdapter;
import org.keycloak.sessions.AuthenticationSessionModel;

public class DeviceStep implements Authenticator {

    static final DeviceStep INSTANCE = new DeviceStep();

    static final int DAYS = 30;
    static final int MAX_DEVICES = 10;
    static final int ASK_AGAIN_DAYS = 7;

    private static final String DEVICE = "monotrust.device";
    private static final String STATE = "monotrust.state";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        if (LightweightUserAdapter.isLightweightUser(context.getUser())) {
            context.success();
            return;
        }
        Settings settings = settings(context);
        Devices devices = new Devices(context.getSession(), context.getRealm(), context.getUser());
        Device device = record(context, devices, settings);
        int days = settings.perApp("days", DAYS);
        if (days > 0 && settings.flag("offer", true) && SecondFactor.done(context) && !devices.trusted(device, days)
                && !device.data().declinedWithin(Time.currentTimeMillis(), settings.number("askAgainDays", ASK_AGAIN_DAYS))) {
            context.challenge(context.form().setAttribute("monotrustDays", days)
                    .setAttribute("monotrustDevice", device.getUserLabel()).createForm("monotrust-device.ftl"));
        } else {
            finish(context, devices.trusted(device, days));
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        Settings settings = settings(context);
        Devices devices = new Devices(context.getSession(), context.getRealm(), context.getUser());
        String answer = context.getHttpRequest().getDecodedFormParameters().getFirst("trust");
        Device device = record(context, devices, settings);
        int days = settings.perApp("days", DAYS);
        boolean trust = "yes".equals(answer) && days > 0 && settings.flag("offer", true) && SecondFactor.done(context);
        if (!trust && !"no".equals(answer)) {
            authenticate(context);
            return;
        }
        if (trust) {
            devices.save(device, device.data().trust(Time.currentTimeMillis(), days));
            tell(context, device, "monotrust_trusted", "true");
        } else {
            devices.save(device, device.data().decline(Time.currentTimeMillis()));
        }
        Meters.count("offers", "answer", trust ? "yes" : "no");
        finish(context, trust);
    }

    private Device record(AuthenticationFlowContext context, Devices devices, Settings settings) {
        AuthenticationSessionModel login = context.getAuthenticationSession();
        String known = login.getAuthNote(DEVICE);
        if (known != null) {
            Device device = devices.all().stream().filter(each -> known.equals(each.getId())).findFirst().orElse(null);
            if (device != null) {
                return device;
            }
        }
        String country = Countries.of(context, settings);
        boolean first = devices.all().isEmpty();
        Device device = devices.current().orElse(null);
        String state = device != null ? "known" : first ? "first" : "new";
        if (device != null) {
            devices.seen(device, country);
        } else {
            boolean familiar = devices.all().stream().anyMatch(each -> devices.network().equals(each.data().network()));
            device = devices.add(country, settings.number("maxDevices", MAX_DEVICES));
            tell(context, device, "monotrust_device", state);
            if (!first && settings.flag("alert", true) && !(familiar && settings.flag("quietOnKnownNetwork", false))) {
                DeviceAlert.send(context, device);
            }
        }
        login.setAuthNote(DEVICE, device.getId());
        login.setAuthNote(STATE, state);
        Meters.count("logins", "device", state);
        return device;
    }

    private static void tell(AuthenticationFlowContext context, Device device, String detail, String value) {
        context.getEvent().clone().event(EventType.UPDATE_CREDENTIAL).user(context.getUser())
                .detail(Details.CREDENTIAL_TYPE, Device.TYPE).detail(Details.CREDENTIAL_USER_LABEL, device.getUserLabel())
                .detail(detail, value).success();
    }

    private static void finish(AuthenticationFlowContext context, boolean trusted) {
        AuthenticationSessionModel login = context.getAuthenticationSession();
        EventBuilder event = context.getEvent();
        event.detail("monotrust_device", login.getAuthNote(STATE)).detail("monotrust_trusted", String.valueOf(trusted));
        String signals = login.getAuthNote(SignalCondition.SIGNALS);
        if (signals != null && !signals.isEmpty()) {
            event.detail("monotrust_signals", signals);
        }
        context.success();
    }

    private static Settings settings(AuthenticationFlowContext context) {
        return new Settings(context.getAuthenticatorConfig(), context.getAuthenticationSession().getClient());
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
