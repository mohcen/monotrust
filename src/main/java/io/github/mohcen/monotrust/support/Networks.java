package io.github.mohcen.monotrust.support;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

public final class Networks {

    private record Range(byte[] address, int bits) {

        boolean contains(byte[] other) {
            return other.length == address.length && prefix(address, bits).equals(prefix(other, bits));
        }
    }

    private final List<Range> ranges;

    private Networks(List<Range> ranges) {
        this.ranges = ranges;
    }

    public static Networks parse(String text) {
        List<Range> ranges = new ArrayList<>();
        for (String entry : text == null ? new String[0] : text.split("[,\\s]+|##")) {
            if (!entry.isBlank()) {
                ranges.add(range(entry));
            }
        }
        return new Networks(ranges);
    }

    public boolean contain(String ip) {
        byte[] address = bytes(ip);
        return address != null && ranges.stream().anyMatch(range -> range.contains(address));
    }

    public static String around(String ip) {
        byte[] address = bytes(ip);
        if (address == null) {
            return "";
        }
        int bits = address.length == 4 ? 24 : 64;
        return prefix(address, bits) + "/" + bits;
    }

    private static Range range(String entry) {
        String[] parts = entry.split("/", 2);
        byte[] address = bytes(parts[0]);
        if (address == null) {
            throw new IllegalArgumentException("not a network: " + entry);
        }
        int max = address.length * 8;
        try {
            int bits = parts.length == 1 ? max : Integer.parseInt(parts[1]);
            if (bits >= 0 && bits <= max) {
                return new Range(address, bits);
            }
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("not a network: " + entry, e);
        }
        throw new IllegalArgumentException("not a network: " + entry);
    }

    private static byte[] bytes(String ip) {
        if (ip == null) {
            return null;
        }
        String plain = ip.replaceAll("^\\[|]$|%.*$", "");
        boolean v4 = plain.matches("\\d{1,3}(\\.\\d{1,3}){3}");
        if (!v4 && !(plain.contains(":") && plain.matches("[0-9a-fA-F:.]+"))) {
            return null;
        }
        try {
            return InetAddress.getByName(plain).getAddress();
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static String prefix(byte[] address, int bits) {
        byte[] masked = new byte[address.length];
        for (int i = 0; i < address.length; i++) {
            int keep = Math.max(0, Math.min(8, bits - i * 8));
            masked[i] = (byte) (address[i] & (0xff << (8 - keep)));
        }
        try {
            return InetAddress.getByAddress(masked).getHostAddress();
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }
}
