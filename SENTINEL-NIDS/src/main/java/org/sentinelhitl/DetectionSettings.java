package org.sentinelhitl;

/** Persisted administrator-configurable rule and statistical settings. */
public record DetectionSettings(double maxPacketsPerSecond, double maxBytesPerSecond,
                                int distinctPorts, double standardDeviations) {
    public DetectionSettings {
        if (!Double.isFinite(maxPacketsPerSecond) || maxPacketsPerSecond <= 0 ||
            !Double.isFinite(maxBytesPerSecond) || maxBytesPerSecond <= 0 ||
            distinctPorts < 2 || distinctPorts > 256 ||
            !Double.isFinite(standardDeviations) || standardDeviations < 1 || standardDeviations > 10)
            throw new IllegalArgumentException("Positive finite rates; ports 2-256; deviation multiplier 1-10 required.");
    }
    public static DetectionSettings defaults() { return new DetectionSettings(10000, 10000000, 20, 3); }
}
