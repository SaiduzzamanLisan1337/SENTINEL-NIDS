package org.sentinelhitl;

import java.time.Instant;
import java.util.Locale;

public final class NetworkAlert implements Comparable<NetworkAlert>, Auditable {
    public enum Risk { LOW, MEDIUM, HIGH }

    private final String id, organization, sourceIp, destinationIp, attackType, description, datasetLabel;
    private final double score;
    private final int severity;
    private final Instant createdAt;
    private Risk risk;
    private String status = "NEW";
    private String assignedAnalyst = "";

    public NetworkAlert(String id, String organization, String sourceIp, String destinationIp,
                        String attackType, double score, int severity, String description) {
        this(id, organization, sourceIp, destinationIp, attackType, score, severity, description, "");
    }

    /**
     * Dataset-aware constructor. datasetLabel is ground truth, not a model prediction and must
     * not be shown to analysts during blind review.
     */
    public NetworkAlert(String id, String organization, String sourceIp, String destinationIp,
                        String attackType, double score, int severity, String description,
                        String datasetLabel) {
        this.id = id; this.organization = organization; this.sourceIp = sourceIp;
        this.destinationIp = destinationIp; this.attackType = attackType;
        this.score = score; this.severity = severity; this.description = description;
        this.datasetLabel = datasetLabel == null ? "" : datasetLabel;
        this.createdAt = Instant.now();
    }

    public String getId() { return id; }
    public String getOrganization() { return organization; }
    public String getSourceIp() { return sourceIp; }
    public String getDestinationIp() { return destinationIp; }
    public String getAttackType() { return attackType; }
    public double getScore() { return score; }
    public int getSeverity() { return severity; }
    public String getDescription() { return description; }
    public String getDatasetLabel() { return datasetLabel; }
    public Instant getCreatedAt() { return createdAt; }
    public Risk getRisk() { return risk; }
    public String getStatus() { return status; }
    public String getAssignedAnalyst() { return assignedAnalyst; }
    public void setRisk(Risk risk) { this.risk = risk; }
    public void setStatus(String status) { this.status = status; }
    public void setAssignedAnalyst(String username) { this.assignedAnalyst = username == null ? "" : username; }

    @Override public int compareTo(NetworkAlert other) {
        int riskOrder = Integer.compare(rank(other.risk), rank(this.risk));
        if (riskOrder != 0) return riskOrder;
        int severityOrder = Integer.compare(other.severity, this.severity);
        if (severityOrder != 0) return severityOrder;
        int scoreOrder = Double.compare(other.score, this.score);
        return scoreOrder != 0 ? scoreOrder : this.id.compareTo(other.id);
    }

    private static int rank(Risk r) {
        if (r == Risk.HIGH) return 3;
        if (r == Risk.MEDIUM) return 2;
        if (r == Risk.LOW) return 1;
        return 0;
    }

    @Override public String canonicalForm() {
        return String.join("|", id, organization, sourceIp, destinationIp, attackType,
                String.format(Locale.ROOT, "%.4f", score), Integer.toString(severity),
                risk == null ? "UNASSESSED" : risk.name(), status, assignedAnalyst, datasetLabel);
    }
}
