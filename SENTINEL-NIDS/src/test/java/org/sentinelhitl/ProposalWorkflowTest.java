package org.sentinelhitl;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;

/** No external test framework: verifies the additional proposal requirements. */
public final class ProposalWorkflowTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("sentinel-workflow-");
        FilePersistenceManager store = new FilePersistenceManager(dir);
        AuditLedger ledger = new AuditLedger(dir.resolve("audit_ledger.txt"));
        AuthService auth = new AuthService(store);
        User lead = auth.createUser("lead.one", "N7!kP4$vR9@qL2".toCharArray(), true);
        User secondLead = auth.createAccount(lead, "lead.two", "Z8#tQ6&xM3!bR5".toCharArray(), true).user();
        User first = auth.createAccount(lead, "review.one", "J9$kR2!mV7#pQ4".toCharArray(), false).user();
        User second = auth.createAccount(lead, "review.two", "K8@vM3#qT6!xP9".toCharArray(), false).user();
        try {
            auth.createAccount(first, "unauthorized", "Q7!zN4@tC9#pL2".toCharArray(), true);
            throw new AssertionError("Analyst created an administrator");
        } catch (UnauthorizedRoleException expected) { }
        check(auth.login("lead.two", "Z8#tQ6&xM3!bR5".toCharArray()) instanceof SocLeadAdmin, "Second administrator cannot log in");

        String csv = """
                alert_id,organization,source_ip,destination_ip,attack_type,score,severity,description
                ALT-9010,Org,192.0.2.1,192.0.2.2,Test,0.60,6,"Quoted, description"
                ALT-9010,Org,192.0.2.1,192.0.2.2,Test,0.60,6,duplicate
                ALT-9011,Org,999.0.2.1,192.0.2.2,Test,0.60,6,invalid IP
                ALT-9012,Org,192.0.2.1,192.0.2.2,Test,NaN,6,invalid score
                ALT-9013,Org,192.0.2.1,192.0.2.2,Test,0.60,6,"unclosed
                ALT-9014,Org,192.0.2.1,192.0.2.2,Test,0.10,10,critical override
                ALT-9015,Org,192.0.2.1,192.0.2.2,Test,0.10,1,low
                """;
        var imported = new AlertCsvImporter().read(new ByteArrayInputStream(csv.getBytes(StandardCharsets.UTF_8)));
        check(imported.invalidRows() == 3 && imported.alerts().size() == 4, "CSV validation or quote handling failed");
        check(imported.alerts().get(0).getDescription().equals("Quoted, description"), "Quoted comma was not preserved");

        RiskPolicy policy = new RiskPolicy();
        TriageEngine engine = new TriageEngine(policy);
        int duplicates = 0;
        for (NetworkAlert alert : imported.alerts()) if (!engine.addAlert(alert)) duplicates++;
        check(duplicates == 1, "Duplicate ID not rejected");
        check(engine.assessUnassessed() == 3, "Expected three unique alerts");
        NetworkAlert medium = engine.find("ALT-9010");
        NetworkAlert high = engine.find("ALT-9014");
        check(high.getRisk() == NetworkAlert.Risk.HIGH && high.getStatus().equals("ESCALATED"), "Critical routing failed");
        check(engine.countByRisk(NetworkAlert.Risk.LOW) == 1, "LOW routing failed");

        FeedbackManager feedback = new FeedbackManager(store, ledger);
        check(engine.pollNextForReview(first.getUsername(), feedback) == medium, "First assignment failed");
        engine.requeue(medium.getId(), feedback);
        check(engine.pollNextForReview(first.getUsername(), feedback) == medium, "Cancelled review not restored");
        feedback.submit(first, medium, "ATTACK", 80, "Several suspicious indicators.");
        engine.afterFeedback(medium, feedback);
        check(medium.getStatus().equals("PENDING_SECOND_REVIEW"), "Second review was not queued");
        check(engine.pollNextForReview(first.getUsername(), feedback) == null, "First analyst received same alert twice");
        try {
            feedback.adjudicate(lead, medium, "ATTACK", "Too early");
            throw new AssertionError("Adjudicated before second review");
        } catch (IllegalArgumentException expected) { }
        store.saveAlerts(engine.allAlerts());

        // Reload after first review and ensure a different analyst can complete it.
        store = new FilePersistenceManager(dir);
        ledger = new AuditLedger(dir.resolve("audit_ledger.txt"));
        feedback = new FeedbackManager(store, ledger);
        engine = new TriageEngine(policy);
        for (NetworkAlert alert : store.loadAlerts()) engine.addAlert(alert);
        engine.reconcile(feedback);
        medium = engine.find("ALT-9010");
        high = engine.find("ALT-9014");
        check(engine.pollNextForReview(first.getUsername(), feedback) == null, "Restart allowed duplicate review");
        check(engine.pollNextForReview(second.getUsername(), feedback) == medium, "Second analyst not assigned after restart");
        feedback.submit(second, medium, "BENIGN", 70, "Evidence may be normal.");
        engine.afterFeedback(medium, feedback);
        check(medium.getStatus().equals("DISAGREEMENT") && feedback.hasDisagreement(medium.getId()), "Disagreement not detected");
        check(new AnalystReliabilityService().calculate(feedback.allFeedback(), feedback.adjudicationMap()).isEmpty(),
                "Unadjudicated cases affected reliability");
        try {
            feedback.adjudicate(first, medium, "ATTACK", "Not permitted");
            throw new AssertionError("Analyst adjudicated");
        } catch (UnauthorizedRoleException expected) { }
        feedback.adjudicate(secondLead, medium, "ATTACK", "Lead reviewed both verdicts.");
        engine.markAdjudicated(medium.getId());
        feedback.adjudicate(secondLead, high, "INCONCLUSIVE", "High impact but insufficient evidence.");
        engine.markAdjudicated(high.getId());
        try {
            feedback.adjudicate(lead, medium, "BENIGN", "Duplicate adjudication");
            throw new AssertionError("Duplicate adjudication accepted");
        } catch (IllegalArgumentException expected) { }
        var scores = new AnalystReliabilityService().calculate(feedback.allFeedback(), feedback.adjudicationMap());
        check(scores.size() == 2 && scores.stream().allMatch(s -> s.attackCases() == 1 && s.benignCases() == 0), "Class-aware counts wrong");
        check(scores.get(0).attackAgreement() > scores.get(1).attackAgreement(), "Correct analyst not credited");

        policy.configure(0.20, 0.80, 8);
        store.savePolicy(policy);
        RiskPolicy restored = new RiskPolicy();
        store.loadPolicy(restored);
        check(restored.getLowMaximum() == 0.20 && restored.getHighMinimum() == 0.80 && restored.getCriticalSeverity() == 8,
                "Risk policy did not persist");
        engine.assessAll();
        check(medium.getStatus().equals("ADJUDICATED"), "Reassessment erased a decision");
        store.saveAlerts(engine.allAlerts());
        var reloadedFeedback = new FeedbackManager(store, new AuditLedger(dir.resolve("audit_ledger.txt")));
        var reloadedEngine = new TriageEngine(restored);
        store.loadAlerts().forEach(reloadedEngine::addAlert);
        reloadedEngine.reconcile(reloadedFeedback);
        check(reloadedEngine.find("ALT-9010").getStatus().equals("ADJUDICATED")
                && reloadedFeedback.allFeedback().size() == 2, "Final decisions did not persist");
        check(new AuthService(store).allUsers().size() == 4, "Accounts did not persist");
        ledger.verify();
        check(ledger.recent(2).size() == 2, "Audit history missing");
        System.out.println("Proposal workflow tests: PASS");
    }
}
