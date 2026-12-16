package org.sentinelhitl;

import java.io.IOException;
import java.time.Instant;
import java.util.*;

public final class FeedbackManager {
    private final FilePersistenceManager persistence;
    private final AuditLedger ledger;
    private final List<AnalystFeedback> feedback = new ArrayList<>();
    private final Map<String, Adjudication> adjudications = new HashMap<>();

    public FeedbackManager(FilePersistenceManager persistence, AuditLedger ledger) throws IOException {
        this.persistence = persistence; this.ledger = ledger;
        feedback.addAll(persistence.loadFeedback());
        for (Adjudication a : persistence.loadAdjudications()) adjudications.put(a.alertId(), a);
    }

    public void submit(User actor, NetworkAlert alert, String verdict, int confidence, String rationale)
            throws UnauthorizedRoleException, IOException {
        if (!(actor instanceof SocAnalyst)) throw new UnauthorizedRoleException("Only analysts may submit analyst feedback.");
        if (alert == null) throw new IllegalArgumentException("Alert not found.");
        if (alert.getRisk() != NetworkAlert.Risk.MEDIUM || !"IN_REVIEW".equals(alert.getStatus())
                || !actor.getUsername().equalsIgnoreCase(alert.getAssignedAnalyst()))
            throw new IllegalArgumentException("Open an assigned medium-risk alert before submitting feedback.");
        if (adjudications.containsKey(alert.getId()) || hasReviewed(alert.getId(), actor.getUsername())
                || feedbackFor(alert.getId()).size() >= 2)
            throw new IllegalArgumentException("This alert cannot accept another review from this analyst.");
        if (!Set.of("ATTACK", "BENIGN", "UNSURE").contains(verdict)) throw new IllegalArgumentException("Invalid verdict.");
        if (confidence < 0 || confidence > 100) throw new IllegalArgumentException("Confidence must be 0-100.");
        if (rationale == null || rationale.isBlank() || rationale.length() > 500) throw new IllegalArgumentException("Rationale is required (maximum 500 characters).");
        AnalystFeedback f = new AnalystFeedback("FDB-" + UUID.randomUUID().toString().substring(0,8),
                alert.getId(), actor.getUsername(), verdict, confidence, rationale, Instant.now());
        persistence.appendFeedback(f);
        feedback.add(f);
        alert.setStatus(feedbackFor(alert.getId()).size() < 2 ? "PENDING_SECOND_REVIEW"
                : hasDisagreement(alert.getId()) ? "DISAGREEMENT" : "AWAITING_ADJUDICATION");
        ledger.append(actor.getUsername(), "FEEDBACK_SUBMITTED", f.canonicalForm());
    }

    public void adjudicate(User actor, NetworkAlert alert, String verdict, String rationale)
            throws UnauthorizedRoleException, IOException {
        if (!(actor instanceof SocLeadAdmin)) throw new UnauthorizedRoleException("Only SOC Lead Administrators may adjudicate.");
        if (alert == null) throw new IllegalArgumentException("Alert not found.");
        if (adjudications.containsKey(alert.getId()))
            throw new IllegalArgumentException("Alert has already been adjudicated.");
        if (!(alert.getRisk() == NetworkAlert.Risk.HIGH && "ESCALATED".equals(alert.getStatus()))
                && feedbackFor(alert.getId()).size() < 2)
            throw new IllegalArgumentException("Adjudication requires two distinct reviews or an escalated HIGH alert.");
        if (!Set.of("ATTACK", "BENIGN", "INCONCLUSIVE").contains(verdict)) throw new IllegalArgumentException("Invalid adjudication.");
        if (rationale == null || rationale.isBlank() || rationale.length() > 500) throw new IllegalArgumentException("Rationale is required.");
        Adjudication a = new Adjudication(alert.getId(), actor.getUsername(), verdict, rationale, Instant.now());
        persistence.appendAdjudication(a);
        adjudications.put(alert.getId(), a);
        alert.setStatus("ADJUDICATED");
        ledger.append(actor.getUsername(), "ALERT_ADJUDICATED", a.canonicalForm());
    }

    public boolean hasReviewed(String id, String analyst) {
        return feedback.stream().anyMatch(f -> f.alertId().equals(id) && f.analyst().equalsIgnoreCase(analyst));
    }

    public boolean hasDisagreement(String id) {
        return feedbackFor(id).stream().map(AnalystFeedback::verdict).distinct().count() > 1;
    }

    public List<AnalystFeedback> allFeedback() { return Collections.unmodifiableList(feedback); }
    public List<AnalystFeedback> feedbackForAnalyst(String analystUsername) {
        if (analystUsername == null || analystUsername.isBlank()) return List.of();
        return feedback.stream().filter(f -> f.analyst().equalsIgnoreCase(analystUsername)).toList();
    }
    public List<AnalystFeedback> feedbackFor(String alertId) {
        return feedback.stream().filter(f -> f.alertId().equals(alertId)).toList();
    }
    public Collection<Adjudication> allAdjudications() { return Collections.unmodifiableCollection(adjudications.values()); }
    public Map<String, Adjudication> adjudicationMap() { return Collections.unmodifiableMap(adjudications); }
}
