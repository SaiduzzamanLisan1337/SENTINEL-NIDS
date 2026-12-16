package org.sentinelhitl;

import java.util.Locale;

/** Immutable, validated dataset record. N/A is explicitly different from an observed zero. */
public record NetworkFlowRecord(String sourceFile, long row, String sourceIp, String destinationIp,
                                Integer sourcePort, Integer destinationPort, String protocol,
                                long durationMicros, double packetsPerSecond, double bytesPerSecond,
                                String datasetLabel) {
    public String display() {
        return String.format(Locale.ROOT, "%-18s %7d %-15s %-15s %6s %6s %-8s %12.2f %12.2f %-20s",
                sourceFile.length() > 18 ? sourceFile.substring(sourceFile.length()-18) : sourceFile,
                row, sourceIp, destinationIp, sourcePort == null ? "N/A" : sourcePort,
                destinationPort == null ? "N/A" : destinationPort, protocol,
                packetsPerSecond, bytesPerSecond, datasetLabel);
    }
}
