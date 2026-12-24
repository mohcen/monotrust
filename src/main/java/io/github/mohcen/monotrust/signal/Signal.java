package io.github.mohcen.monotrust.signal;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

public enum Signal {

    UNTRUSTED_BROWSER("untrusted-browser"),
    NEW_BROWSER("new-browser"),
    NEW_NETWORK("new-network"),
    NEW_COUNTRY("new-country"),
    FAILED_LOGINS("failed-logins"),
    LISTED_NETWORK("listed-network");

    private final String id;

    Signal(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    static List<String> ids() {
        return Arrays.stream(values()).map(Signal::id).toList();
    }

    static Set<Signal> parse(String text) {
        Set<Signal> found = EnumSet.noneOf(Signal.class);
        for (String part : text.split("##|,")) {
            if (!part.isBlank()) {
                found.add(Arrays.stream(values()).filter(signal -> signal.id.equals(part.trim())).findFirst()
                        .orElseThrow(() -> new IllegalArgumentException("unknown signal: " + part.trim())));
            }
        }
        return found;
    }
}
