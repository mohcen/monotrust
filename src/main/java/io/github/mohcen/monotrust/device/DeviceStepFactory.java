package io.github.mohcen.monotrust.device;

import io.github.mohcen.monotrust.support.Props;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public class DeviceStepFactory implements AuthenticatorFactory {

    private static final Requirement[] CHOICES = {Requirement.REQUIRED, Requirement.DISABLED};

    private static final List<ProviderConfigProperty> PROPERTIES = new Props()
            .flag("offer", "Offer to trust the browser", "Shown after a second factor only.", true)
            .text("days", "Days of trust", "How long a browser stays trusted. 0 turns it off. A client can override it with the attribute monotrust.days.", "30")
            .text("askAgainDays", "Ask again after", "Days until a user who said no is asked again.", "7")
            .text("maxDevices", "Browsers per user", "The least useful one is dropped when there are more.", "10")
            .flag("alert", "Mail on a new browser", "Not sent for the first browser of a user.", true)
            .flag("quietOnKnownNetwork", "No mail from a known network", "Skips the mail when the user signed in from the same network before.", false)
            .text("countryHeader", "Country header", "Header with the country code. Only use it if your proxy always sets or removes it.", null)
            .list();

    @Override
    public String getId() {
        return "monotrust-device";
    }

    @Override
    public String getDisplayType() {
        return "monotrust: browser";
    }

    @Override
    public String getHelpText() {
        return "Remembers the browser, offers to trust it and tells the user about new ones. Put it last in the flow.";
    }

    @Override
    public String getReferenceCategory() {
        return Device.TYPE;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return DeviceStep.INSTANCE;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return PROPERTIES;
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
