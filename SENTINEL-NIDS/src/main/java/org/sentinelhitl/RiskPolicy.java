package org.sentinelhitl;

public final class RiskPolicy {
    private double lowMaximum = 0.35;
    private double highMinimum = 0.72;
    private int criticalSeverity = 9;

    public NetworkAlert.Risk classify(NetworkAlert alert) {
        if (alert.getSeverity() >= criticalSeverity || alert.getScore() >= highMinimum)
            return NetworkAlert.Risk.HIGH;
        if (alert.getScore() <= lowMaximum && alert.getSeverity() <= 3)
            return NetworkAlert.Risk.LOW;
        return NetworkAlert.Risk.MEDIUM;
    }

    public void configure(double lowMaximum, double highMinimum, int criticalSeverity) {
        if (!Double.isFinite(lowMaximum) || !Double.isFinite(highMinimum) || lowMaximum < 0 || lowMaximum >= highMinimum || highMinimum > 1
                || criticalSeverity < 1 || criticalSeverity > 10)
            throw new IllegalArgumentException("Invalid risk thresholds.");
        this.lowMaximum = lowMaximum;
        this.highMinimum = highMinimum;
        this.criticalSeverity = criticalSeverity;
    }

    public double getLowMaximum() { return lowMaximum; }
    public double getHighMinimum() { return highMinimum; }
    public int getCriticalSeverity() { return criticalSeverity; }
}
