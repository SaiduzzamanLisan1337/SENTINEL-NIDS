package org.sentinelhitl;

/** Interchangeable detectors. Neither strategy consumes the benchmark label. */
public interface DetectionStrategy {
    String detect(NetworkFlowRecord flow);
}
