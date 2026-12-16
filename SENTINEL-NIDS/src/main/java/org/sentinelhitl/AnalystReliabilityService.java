package org.sentinelhitl;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

/** Class-aware, smoothed agreement with independent adjudication (not IDS accuracy). */
public final class AnalystReliabilityService {
    public record Score(String analyst, long adjudicatedCases, long attackCases, long benignCases,
                        double attackAgreement, double benignAgreement, double reliability) {}

    public List<Score> calculate(List<AnalystFeedback> feedback, Map<String, Adjudication> adjudications) {
        Map<String, double[]> totals = new TreeMap<>();
        Instant now = Instant.now();
        for (AnalystFeedback f : feedback) {
            Adjudication a = adjudications.get(f.alertId());
            if (a == null || "INCONCLUSIVE".equals(a.verdict()) || "UNSURE".equals(f.verdict())) continue;
            if (!Set.of("ATTACK", "BENIGN").contains(a.verdict())) continue;
            double days = Math.max(0, Duration.between(f.submittedAt(), now).toSeconds() / 86400.0);
            double weight = Math.pow(0.5, days / 180.0); // actual 180-day half-life
            double[] v = totals.computeIfAbsent(f.analyst(), k -> new double[6]);
            int i = "ATTACK".equals(a.verdict()) ? 0 : 3;
            if (f.verdict().equals(a.verdict())) v[i] += weight;
            v[i + 1] += weight;
            v[i + 2]++;
        }
        List<Score> result = new ArrayList<>();
        totals.forEach((name, v) -> {
            double attack = (v[0] + 1) / (v[1] + 2);
            double benign = (v[3] + 1) / (v[4] + 2);
            result.add(new Score(name, (long)(v[2] + v[5]), (long)v[2], (long)v[5],
                    attack, benign, (attack + benign) / 2));
        });
        result.sort(Comparator.comparing(Score::analyst));
        return result;
    }
}
