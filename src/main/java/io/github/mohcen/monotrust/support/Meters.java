package io.github.mohcen.monotrust.support;

import io.micrometer.core.instrument.Metrics;

public final class Meters {

    private Meters() {
    }

    public static void count(String name, String tag, String value) {
        try {
            Metrics.counter("monotrust." + name, tag, value).increment();
        } catch (LinkageError ignored) {
            return;
        }
    }
}
