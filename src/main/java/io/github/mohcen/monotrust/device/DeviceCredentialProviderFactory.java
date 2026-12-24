package io.github.mohcen.monotrust.device;

import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialProviderFactory;
import org.keycloak.models.KeycloakSession;

public class DeviceCredentialProviderFactory implements CredentialProviderFactory<DeviceCredentialProvider> {

    @Override
    public String getId() {
        return "monotrust-device";
    }

    @Override
    public CredentialProvider<Device> create(KeycloakSession session) {
        return new DeviceCredentialProvider(session);
    }
}
