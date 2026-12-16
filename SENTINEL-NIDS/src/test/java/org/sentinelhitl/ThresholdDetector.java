package org.sentinelhitl;

import java.util.ArrayList;
import java.util.Map;
import java.util.Set;

/** Rate thresholds plus source-IP distinct-destination-port count over the selected dataset. */
public final class ThresholdDetector implements DetectionStrategy {
    private final DetectionSettings settings;
    private final Map<String, Set<Integer>> ports;
    public ThresholdDetector(DetectionSettings settings, Map<String, Set<Integer>> ports) {
        this.settings = settings; this.ports = ports;
    }
    @Override public String detect(NetworkFlowRecord f) {
        var reasons = new ArrayList<String>();
        if (f.packetsPerSecond() > settings.maxPacketsPerSecond()) reasons.add("PACKET_RATE");
        if (f.bytesPerSecond() > settings.maxBytesPerSecond()) reasons.add("BYTE_RATE");
        if (!f.sourceIp().equals("N/A") && ports.getOrDefault(f.sourceIp(), Set.of()).size() >= settings.distinctPorts())
            reasons.add("DISTINCT_PORTS");
        return String.join("+", reasons);
    }
}
