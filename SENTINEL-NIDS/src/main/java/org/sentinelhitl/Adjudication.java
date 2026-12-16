package org.sentinelhitl;

import java.time.Instant;

public record Adjudication(String alertId, String administrator, String verdict,
                           String rationale, Instant adjudicatedAt) implements Auditable {
    @Override public String canonicalForm() {
        return String.join("|", alertId, administrator, verdict, adjudicatedAt.toString(),
                rationale.replace("|", "/"));
    }
}
