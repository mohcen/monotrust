package io.github.mohcen.monotrust.device;

import io.github.mohcen.monotrust.support.Hashes;
import io.github.mohcen.monotrust.support.Networks;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialModel;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;

public final class Devices {

    private static final Comparator<Device> LEAST_USEFUL = Comparator
            .comparing((Device device) -> device.data().trustedUntil() > Time.currentTimeMillis())
            .thenComparing(device -> device.data().lastSeen());

    private final KeycloakSession session;
    private final RealmModel realm;
    private final UserModel user;

    public Devices(KeycloakSession session, RealmModel realm, UserModel user) {
        this.session = session;
        this.realm = realm;
        this.user = user;
    }

    public List<Device> all() {
        return stored(Device.TYPE).map(Device::of).toList();
    }

    public Optional<Device> current() {
        DeviceCookie cookie = DeviceCookie.read(session, user);
        if (cookie == null) {
            return Optional.empty();
        }
        String hash = Hashes.sha256(cookie.token());
        return all().stream().filter(device -> cookie.id().equals(device.getId()) && Hashes.same(hash, device.hash())).findFirst();
    }

    public Device add(String country, int max) {
        List<Device> known = all();
        known.stream().sorted(LEAST_USEFUL).limit(Math.max(0, known.size() - Math.max(1, max) + 1L)).forEach(this::remove);
        DeviceRepresentation client = client();
        long now = Time.currentTimeMillis();
        DeviceData data = new DeviceData(browser(client), os(client), now, now, network(), country, 0, 0, 0);
        String token = SecretGenerator.getInstance().randomBytesHex(32);
        CredentialModel saved = store(label(data), Hashes.sha256(token), data);
        new DeviceCookie(saved.getId(), token).write(session, realm, user);
        return Device.of(saved);
    }

    public void seen(Device device, String country) {
        if (!device.data().sameAs(Time.currentTimeMillis(), network(), country)) {
            save(device, device.data().seen(Time.currentTimeMillis(), network(), country));
        }
        DeviceCookie.read(session, user).write(session, realm, user);
    }

    public void save(Device device, DeviceData data) {
        device.data(data);
        user.credentialManager().updateStoredCredential(device);
    }

    public boolean trusted(Device device, int days) {
        return device.data().trusted(Time.currentTimeMillis(), days, voidBefore());
    }

    public void distrustAll() {
        all().stream().filter(device -> device.data().trustedUntil() > 0).forEach(device -> save(device, device.data().distrust()));
    }

    public String network() {
        return Networks.around(session.getContext().getConnection().getRemoteAddr());
    }

    private long voidBefore() {
        long password = stored(CredentialModel.PASSWORD).map(CredentialModel::getCreatedDate)
                .mapToLong(created -> created == null ? 0 : created).max().orElse(0);
        return Math.max(password, 999 + 1000L * Math.max(realm.getNotBefore(), session.users().getNotBeforeOfUser(realm, user)));
    }

    private Stream<CredentialModel> stored(String type) {
        return user.credentialManager().getStoredCredentialsByTypeStream(type);
    }

    private CredentialModel store(String name, String hash, DeviceData data) {
        Set<String> taken = user.credentialManager().getStoredCredentialsStream().map(CredentialModel::getUserLabel)
                .filter(Objects::nonNull).collect(Collectors.toSet());
        try {
            return user.credentialManager().createStoredCredential(Device.create(free(name, taken), hash, data));
        } catch (ModelDuplicateException e) {
            String other = name + " " + SecretGenerator.getInstance().randomBytesHex(3);
            return user.credentialManager().createStoredCredential(Device.create(other, hash, data));
        }
    }

    static String free(String name, Set<String> taken) {
        return Stream.iterate(1, number -> number + 1).map(number -> number == 1 ? name : name + " (" + number + ")")
                .filter(label -> taken.stream().noneMatch(label::equalsIgnoreCase)).findFirst().orElseThrow();
    }

    private void remove(Device device) {
        user.credentialManager().removeStoredCredentialById(device.getId());
    }

    private DeviceRepresentation client() {
        DeviceRepresentationProvider provider = session.getProvider(DeviceRepresentationProvider.class);
        DeviceRepresentation found = provider == null ? null : provider.deviceRepresentation();
        return found == null ? DeviceRepresentation.unknown() : found;
    }

    private static String browser(DeviceRepresentation client) {
        String name = client.getBrowser() == null ? "" : client.getBrowser().split("/")[0];
        return clean(name);
    }

    private static String os(DeviceRepresentation client) {
        return clean(client.getOs());
    }

    private static String clean(String name) {
        return name == null || name.equalsIgnoreCase(DeviceRepresentation.UNKNOWN) || name.equalsIgnoreCase("Other") ? "" : name;
    }

    private static String label(DeviceData data) {
        return Stream.of(data.browser(), data.os()).filter(part -> !part.isEmpty())
                .reduce((browser, os) -> browser + " / " + os).orElse("Browser");
    }
}
