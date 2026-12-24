package io.github.mohcen.monotrust.support;

import java.util.ArrayList;
import java.util.List;
import org.keycloak.provider.ProviderConfigProperty;

public final class Props {

    private final List<ProviderConfigProperty> list = new ArrayList<>();

    public Props text(String name, String label, String help, String fallback) {
        return add(name, label, help, ProviderConfigProperty.STRING_TYPE, fallback);
    }

    public Props flag(String name, String label, String help, boolean fallback) {
        return add(name, label, help, ProviderConfigProperty.BOOLEAN_TYPE, String.valueOf(fallback));
    }

    public Props choices(String name, String label, String help, List<String> options, String fallback) {
        add(name, label, help, ProviderConfigProperty.MULTIVALUED_LIST_TYPE, fallback);
        list.get(list.size() - 1).setOptions(options);
        return this;
    }

    public List<ProviderConfigProperty> list() {
        return List.copyOf(list);
    }

    private Props add(String name, String label, String help, String type, String fallback) {
        list.add(new ProviderConfigProperty(name, label, help, type, fallback));
        return this;
    }
}
