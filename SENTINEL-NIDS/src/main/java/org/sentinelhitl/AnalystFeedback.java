package org.sentinelhitl;

import java.time.Instant;

public record AnalystFeedback(String feedbackId, String alertId, String analyst,
                              String verdict, int confidence, String rationale, Instant submittedAt)
        implements Auditable {
    @Override public String canonicalForm() {
        return String.join("|", feedbackId, alertId, analyst, verdict,
                Integer.toString(confidence), submittedAt.toString(), rationale.replace("|", "/"));
    }
}
