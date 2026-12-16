package org.sentinelhitl;

import java.util.Locale;
import java.util.regex.Pattern;

/** Canonical bidirectional flow: microseconds, packets/second, bytes/second. No label. */
public record NetworkFlow(String sourceIp, String destinationIp, Integer sourcePort,
                          Integer destinationPort, String protocol, long durationMicros,
                          double packetsPerSecond, double bytesPerSecond) {
    private static final Pattern IPV4 = Pattern.compile("(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}");
    public NetworkFlow {
        sourceIp = ip(sourceIp); destinationIp = ip(destinationIp);
        if ((sourcePort != null && (sourcePort < 0 || sourcePort > 65535)) ||
                (destinationPort != null && (destinationPort < 0 || destinationPort > 65535)))
            throw new IllegalArgumentException("Port must be 0-65535");
        protocol = protocol == null || protocol.isBlank() ? "N/A" : protocol.trim().toUpperCase(Locale.ROOT);
        if (!protocol.equals("N/A") && !protocol.matches("[A-Z0-9/_-]{1,16}")) throw new IllegalArgumentException("Invalid protocol");
        if (durationMicros < 0 || !Double.isFinite(packetsPerSecond) || packetsPerSecond < 0 ||
                !Double.isFinite(bytesPerSecond) || bytesPerSecond < 0)
            throw new IllegalArgumentException("Metrics must be finite and nonnegative");
        if (packetsPerSecond == 0) packetsPerSecond = 0; // canonicalize negative zero
        if (bytesPerSecond == 0) bytesPerSecond = 0;
    }
    private static String ip(String value) {
        if (value == null || value.isBlank() || value.equalsIgnoreCase("N/A")) return "N/A";
        value = value.trim();
        if (!IPV4.matcher(value).matches()) throw new IllegalArgumentException("Invalid IPv4 address");
        return value;
    }
    public static Integer port(String value) {
        if (value == null || value.isBlank() || value.equalsIgnoreCase("N/A")) return null;
        if (!value.trim().matches("[0-9]{1,5}")) throw new IllegalArgumentException("Invalid port format");
        Integer port = Integer.valueOf(value.trim());
        if (port > 65535) throw new IllegalArgumentException("Port must be 0-65535");
        return port;
    }
    public double[] features() {
        return new double[]{Math.log1p(durationMicros), Math.log1p(packetsPerSecond), Math.log1p(bytesPerSecond)};
    }
}
