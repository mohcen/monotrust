package io.github.mohcen.monotrust.device;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

@JsonIgnoreProperties(ignoreUnknown = true)
public record DeviceData(String browser, String os, long firstSeen, long lastSeen, String network, String country,
                         long trustedAt, long trustedUntil, long declinedAt) {

    public boolean trusted(long now, int days, long voidBefore) {
        return trustedAt > voidBefore && now < trustedUntil && now < trustedAt + millis(days);
    }

    public DeviceData seen(long now, String network, String country) {
        return new DeviceData(browser, os, firstSeen, now, network, country, trustedAt, trustedUntil, declinedAt);
    }

    public DeviceData trust(long now, int days) {
        return new DeviceData(browser, os, firstSeen, lastSeen, network, country, now,
                Math.max(trustedUntil, now + millis(days)), 0);
    }

    public DeviceData distrust() {
        return new DeviceData(browser, os, firstSeen, lastSeen, network, country, 0, 0, 0);
    }

    public DeviceData decline(long now) {
        return new DeviceData(browser, os, firstSeen, lastSeen, network, country, trustedAt, trustedUntil, now);
    }

    public boolean declinedWithin(long now, int days) {
        return declinedAt > 0 && now < declinedAt + millis(days);
    }

    public boolean sameAs(long now, String network, String country) {
        return now < lastSeen + 3_600_000 && network.equals(this.network) && country.equals(this.country);
    }

    private static long millis(int days) {
        return days * 86_400_000L;
    }
}
