package io.github.mohcen.monotrust.device;

import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialTypeMetadata;
import org.keycloak.credential.CredentialTypeMetadataContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class DeviceCredentialProvider implements CredentialProvider<Device> {

    private final KeycloakSession session;

    DeviceCredentialProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String getType() {
        return Device.TYPE;
    }

    @Override
    public CredentialModel createCredential(RealmModel realm, UserModel user, Device device) {
        return user.credentialManager().createStoredCredential(device);
    }

    @Override
    public boolean deleteCredential(RealmModel realm, UserModel user, String id) {
        return user.credentialManager().removeStoredCredentialById(id);
    }

    @Override
    public Device getCredentialFromModel(CredentialModel model) {
        return Device.of(model);
    }

    @Override
    public CredentialTypeMetadata getCredentialTypeMetadata(CredentialTypeMetadataContext context) {
        return CredentialTypeMetadata.builder().type(Device.TYPE).category(CredentialTypeMetadata.Category.TWO_FACTOR)
                .displayName("monotrustDevices").helpText("monotrustDevicesHelp")
                .iconCssClass("kcAuthenticatorDefaultClass").removeable(true).build(session);
    }
}
