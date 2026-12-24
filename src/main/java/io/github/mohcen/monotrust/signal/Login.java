package io.github.mohcen.monotrust.signal;

import io.github.mohcen.monotrust.device.DeviceData;
import io.github.mohcen.monotrust.support.Networks;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

record Login(boolean known, boolean trusted, List<DeviceData> before, String ip, String country, int failures) {

    record Policy(int maxFailures, Networks listed, Networks safe) {
    }

    Set<Signal> signals(Policy policy) {
        Set<Signal> found = EnumSet.noneOf(Signal.class);
        if (policy.listed().contain(ip)) {
            found.add(Signal.LISTED_NETWORK);
        }
        if (policy.maxFailures() > 0 && failures >= policy.maxFailures()) {
            found.add(Signal.FAILED_LOGINS);
        }
        if (policy.safe().contain(ip)) {
            return found;
        }
        if (!trusted) {
            found.add(Signal.UNTRUSTED_BROWSER);
        }
        if (!known) {
            found.add(Signal.NEW_BROWSER);
        }
        if (before.stream().anyMatch(device -> filled(device.network()))
                && before.stream().noneMatch(device -> Networks.around(ip).equals(device.network()))) {
            found.add(Signal.NEW_NETWORK);
        }
        if (filled(country) && before.stream().anyMatch(device -> filled(device.country()))
                && before.stream().noneMatch(device -> country.equals(device.country()))) {
            found.add(Signal.NEW_COUNTRY);
        }
        return found;
    }

    private static boolean filled(String value) {
        return value != null && !value.isEmpty();
    }
}
