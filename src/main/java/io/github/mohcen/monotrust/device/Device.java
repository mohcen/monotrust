package io.github.mohcen.monotrust.device;

import java.io.IOException;
import java.util.Map;
import org.keycloak.credential.CredentialModel;
import org.keycloak.util.JsonSerialization;

public final class Device extends CredentialModel {

    public static final String TYPE = "trusted-device";

    private DeviceData data;

    static Device of(CredentialModel model) {
        Device device = new Device();
        device.setId(model.getId());
        device.setType(TYPE);
        device.setUserLabel(model.getUserLabel());
        device.setCreatedDate(model.getCreatedDate());
        device.setSecretData(model.getSecretData());
        device.setCredentialData(model.getCredentialData());
        try {
            device.data = JsonSerialization.readValue(model.getCredentialData(), DeviceData.class);
        } catch (IOException | RuntimeException e) {
            device.data = new DeviceData("", "", 0, 0, "", "", 0, 0, 0);
        }
        return device;
    }

    static Device create(String label, String hash, DeviceData data) {
        Device device = new Device();
        device.setType(TYPE);
        device.setUserLabel(label);
        device.setCreatedDate(data.firstSeen() * 1000);
        device.setSecretData(json(Map.of("hash", hash)));
        device.data(data);
        return device;
    }

    public DeviceData data() {
        return data;
    }

    void data(DeviceData data) {
        this.data = data;
        setCredentialData(json(data));
    }

    String hash() {
        try {
            return String.valueOf(JsonSerialization.readValue(getSecretData(), Map.class).get("hash"));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static String json(Object value) {
        try {
            return JsonSerialization.writeValueAsString(value);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
