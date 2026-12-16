package org.sentinelhitl;

import java.util.*;

/** Routes alerts and maintains the priority queue for two distinct analyst reviews. */
public final class TriageEngine {
    private final Map<String, NetworkAlert> alerts = new HashMap<>();
    private final Set<String> seenIds = new HashSet<>();
    private final PriorityQueue<NetworkAlert> reviewQueue = new PriorityQueue<>();
    private final RiskPolicy policy;

    public TriageEngine(RiskPolicy policy) { this.policy = policy; }

    public boolean addAlert(NetworkAlert alert) {
        if (!seenIds.add(alert.getId())) return false;
        alerts.put(alert.getId(), alert);
        if (alert.getRisk() == NetworkAlert.Risk.MEDIUM && "PENDING_REVIEW".equals(alert.getStatus()))
            reviewQueue.offer(alert);
        return true;
    }

    private void route(NetworkAlert alert) {
        NetworkAlert.Risk risk = policy.classify(alert);
        alert.setRisk(risk);
        alert.setAssignedAnalyst("");
        alert.setStatus(switch (risk) {
            case LOW -> "AUTO_LOGGED";
            case MEDIUM -> "PENDING_REVIEW";
            case HIGH -> "ESCALATED";
        });
    }

    public int assessUnassessed() {
        int assessed = 0;
        for (NetworkAlert alert : alerts.values()) {
            if (alert.getRisk() != null) continue;
            route(alert);
            if (alert.getRisk() == NetworkAlert.Risk.MEDIUM) reviewQueue.offer(alert);
            assessed++;
        }
        return assessed;
    }

    /** Reassess untouched alerts; never overwrite completed or active human decisions. */
    public void assessAll() {
        reviewQueue.clear();
        for (NetworkAlert alert : alerts.values()) {
            if (!Set.of("IN_REVIEW", "AWAITING_ADJUDICATION", "DISAGREEMENT", "ADJUDICATED",
                    "PENDING_SECOND_REVIEW").contains(alert.getStatus())) route(alert);
            if (isPending(alert)) reviewQueue.offer(alert);
        }
    }

    private static boolean isPending(NetworkAlert alert) {
        return "PENDING_REVIEW".equals(alert.getStatus()) || "PENDING_SECOND_REVIEW".equals(alert.getStatus());
    }

    public NetworkAlert pollNextForReview(String analyst) {
        return pollNextForReview(analyst, null);
    }

    /** Skip alerts already reviewed by this analyst without losing them from the queue. */
    public NetworkAlert pollNextForReview(String analyst, FeedbackManager feedback) {
        List<NetworkAlert> skipped = new ArrayList<>();
        NetworkAlert selected = null;
        while (!reviewQueue.isEmpty()) {
            NetworkAlert alert = reviewQueue.poll();
            if (!isPending(alert)) continue;
            if (feedback != null && feedback.hasReviewed(alert.getId(), analyst)) {
                skipped.add(alert);
                continue;
            }
            alert.setAssignedAnalyst(analyst);
            alert.setStatus("IN_REVIEW");
            selected = alert;
            break;
        }
        reviewQueue.addAll(skipped);
        return selected;
    }

    /** Reconstruct status from persisted decisions (also repairs interrupted reviews on restart). */
    public void reconcile(FeedbackManager feedback) {
        reviewQueue.clear();
        for (NetworkAlert alert : alerts.values()) {
            int count = feedback.feedbackFor(alert.getId()).size();
            alert.setAssignedAnalyst("");
            if (feedback.adjudicationMap().containsKey(alert.getId())) {
                alert.setStatus("ADJUDICATED");
            } else if (count >= 2) {
                alert.setStatus(feedback.hasDisagreement(alert.getId()) ? "DISAGREEMENT" : "AWAITING_ADJUDICATION");
            } else if (count == 1) {
                alert.setRisk(NetworkAlert.Risk.MEDIUM);
                alert.setStatus("PENDING_SECOND_REVIEW");
            } else if (alert.getRisk() == null || "IN_REVIEW".equals(alert.getStatus())
                    || "NEW".equals(alert.getStatus())) {
                route(alert);
            }
            if (isPending(alert)) reviewQueue.offer(alert);
        }
    }

    public void afterFeedback(NetworkAlert alert, FeedbackManager feedback) {
        alert.setAssignedAnalyst("");
        if (feedback.feedbackFor(alert.getId()).size() < 2) {
            alert.setStatus("PENDING_SECOND_REVIEW");
            reviewQueue.offer(alert);
        } else {
            alert.setStatus(feedback.hasDisagreement(alert.getId()) ? "DISAGREEMENT" : "AWAITING_ADJUDICATION");
        }
    }

    public Collection<NetworkAlert> allAlerts() {
        List<NetworkAlert> sorted = new ArrayList<>(alerts.values());
        sorted.sort(Comparator.comparing(NetworkAlert::getId));
        return Collections.unmodifiableList(sorted);
    }
    public NetworkAlert find(String id) { return alerts.get(id); }
    public int countByRisk(NetworkAlert.Risk risk) {
        return (int) alerts.values().stream().filter(a -> a.getRisk() == risk).count();
    }
    public int pendingCount() {
        return (int) alerts.values().stream().filter(a -> isPending(a) || "IN_REVIEW".equals(a.getStatus())).count();
    }
    public void markAdjudicated(String id) {
        NetworkAlert a = alerts.get(id);
        if (a != null) {
            a.setStatus("ADJUDICATED");
            // Iterator-based removal demonstrates safe collection updates.
            Iterator<NetworkAlert> iterator = reviewQueue.iterator();
            while (iterator.hasNext()) if (iterator.next().getId().equals(id)) iterator.remove();
        }
    }
    public void requeue(String id, FeedbackManager feedback) {
        NetworkAlert a = alerts.get(id);
        if (a != null && "IN_REVIEW".equals(a.getStatus())) {
            a.setAssignedAnalyst("");
            a.setStatus(feedback.feedbackFor(id).isEmpty() ? "PENDING_REVIEW" : "PENDING_SECOND_REVIEW");
            reviewQueue.offer(a);
        }
    }
}
