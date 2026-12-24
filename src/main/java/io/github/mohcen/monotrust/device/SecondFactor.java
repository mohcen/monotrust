package io.github.mohcen.monotrust.device;

import java.util.Map;
import java.util.Set;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorUtil;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.sessions.CommonClientSessionModel.ExecutionStatus;

public final class SecondFactor {

    private static final Set<String> CATEGORIES = Set.of("otp", "webauthn", "webauthn-passwordless",
            "recovery-authn-codes", "email-otp", "sms-otp", "monotify-otp");
    private static final Set<String> MAY_SKIP = Set.of("auth-conditional-otp-form");

    private SecondFactor() {
    }

    public static boolean done(AuthenticationFlowContext context) {
        if (AuthenticatorUtil.getAuthnCredentials(context.getAuthenticationSession()).stream().anyMatch(CATEGORIES::contains)) {
            return true;
        }
        Map<String, ExecutionStatus> statuses = context.getAuthenticationSession().getExecutionStatus();
        return statuses.entrySet().stream().filter(entry -> entry.getValue() == ExecutionStatus.SUCCESS)
                .map(entry -> context.getRealm().getAuthenticationExecutionById(entry.getKey()))
                .anyMatch(execution -> counts(context, execution));
    }

    private static boolean counts(AuthenticationFlowContext context, AuthenticationExecutionModel execution) {
        if (execution == null || execution.getAuthenticator() == null || MAY_SKIP.contains(execution.getAuthenticator())) {
            return false;
        }
        AuthenticatorFactory factory = (AuthenticatorFactory) context.getSession().getKeycloakSessionFactory()
                .getProviderFactory(Authenticator.class, execution.getAuthenticator());
        return factory != null && factory.getReferenceCategory() != null && CATEGORIES.contains(factory.getReferenceCategory());
    }
}
