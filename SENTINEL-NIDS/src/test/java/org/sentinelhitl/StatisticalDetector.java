package org.sentinelhitl;

/** Welford streaming statistics on log1p rates; flags unusually high values, not probabilities. */
public final class StatisticalDetector implements DetectionStrategy {
    static final class Moments {
        private long count;
        private double mean, m2;
        void add(double rate) {
            double v = Math.log1p(rate);
            count++;
            double delta = v - mean;
            mean += delta / count;
            m2 += delta * (v - mean);
        }
        boolean unusual(double rate, double z) {
            return count >= 2 && m2 > 0 && Math.log1p(rate) > mean + z * Math.sqrt(m2 / (count - 1));
        }
    }
    private final Moments packets, bytes;
    private final double z;
    StatisticalDetector(Moments packets, Moments bytes, double z) { this.packets=packets; this.bytes=bytes; this.z=z; }
    @Override public String detect(NetworkFlowRecord f) {
        boolean p=packets.unusual(f.packetsPerSecond(), z), b=bytes.unusual(f.bytesPerSecond(),z);
        return p && b ? "STAT_PACKET+STAT_BYTE" : p ? "STAT_PACKET" : b ? "STAT_BYTE" : "";
    }
}
