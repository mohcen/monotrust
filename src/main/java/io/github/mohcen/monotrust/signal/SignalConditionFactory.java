package io.github.mohcen.monotrust.signal;

import io.github.mohcen.monotrust.support.Props;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public class SignalConditionFactory implements ConditionalAuthenticatorFactory {

    private static final Requirement[] CHOICES = {Requirement.REQUIRED, Requirement.DISABLED};

    private static final List<ProviderConfigProperty> PROPERTIES = new Props()
            .choices("signals", "Signals", "True when at least one of these is found.", SignalCondition.options(), SignalCondition.DEFAULT_SIGNALS)
            .text("days", "Days of trust", "Older trust is not accepted here. A client can override it with the attribute monotrust.days.", "365")
            .text("failures", "Failed logins", "failed-logins is found from this number on. Needs brute force detection.", "3")
            .text("safeNetworks", "Safe networks", "Addresses or CIDR ranges, comma separated. Only failed-logins and listed-network are looked at from there.", null)
            .text("listedNetworks", "Listed networks", "Addresses or CIDR ranges for the signal listed-network.", null)
            .text("countryHeader", "Country header", "Header with the country code, for new-country. Only use it if your proxy always sets or removes it.", null)
            .flag("skipAfterSecondFactor", "False after a second factor", "False when the user already passed a second factor in this login.", false)
            .flag("negate", "Negate", "True when none of the signals is found.", false)
            .list();

    @Override
    public String getId() {
        return "monotrust-check";
    }

    @Override
    public String getDisplayType() {
        return "Condition - monotrust signals";
    }

    @Override
    public String getHelpText() {
        return "Looks at the browser, the network and failed logins to decide if the subflow runs.";
    }

    @Override
    public ConditionalAuthenticator getSingleton() {
        return SignalCondition.INSTANCE;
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
