package org.sentinelhitl;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;

public final class MainApp {
    private final ConsoleInput input;
    private final FilePersistenceManager persistence;
    private final AuditLedger ledger;
    private final AuthService auth;
    private final RiskPolicy policy = new RiskPolicy();
    private final TriageEngine triage = new TriageEngine(policy);
    private final FeedbackManager feedback;
    private final AnalystReliabilityService reliability = new AnalystReliabilityService();
    private final NidsConsoleApp traffic;

    private MainApp(Path runtimeData,Path projectRoot) throws Exception {
        input = new ConsoleInput();
        persistence = new FilePersistenceManager(runtimeData);
        ledger = new AuditLedger(runtimeData.resolve("audit_ledger.txt"));
        auth = new AuthService(persistence);
        persistence.loadPolicy(policy);
        for (NetworkAlert a : persistence.loadAlerts()) triage.addAlert(a);
        feedback = new FeedbackManager(persistence, ledger);
        traffic = new NidsConsoleApp(runtimeData,input,persistence,ledger,triage,projectRoot);
        triage.reconcile(feedback);
        if (!triage.allAlerts().isEmpty()) persistence.saveAlerts(triage.allAlerts());
    }

    public static void main(String[] args) {
        try {
            Path root = ProjectPaths.findProjectRoot(Path.of(System.getProperty("user.dir",".")),locateCodeLocation());
            Path data = Path.of(System.getProperty("sentinel.dataDir",root.resolve("data").toString())).toAbsolutePath().normalize();
            Files.createDirectories(data);
            try (var channel = java.nio.channels.FileChannel.open(data.resolve("session.lock"),
                    StandardOpenOption.CREATE,StandardOpenOption.WRITE);
                 var lock = channel.tryLock()) {
                if (lock==null) throw new IOException("Another SENTINEL session is using this data directory.");
                new MainApp(data,root).run();
            }
        } catch (InputClosedException e) {
            System.out.println("\nConsole input closed. Goodbye.");
        } catch (Exception e) {
            System.err.println("Application error: " + e.getMessage());
            System.err.println("Check data file permissions and audit integrity.");
            System.exit(1);
        }
    }

    private void run() throws Exception {
        while (true) {
            System.out.println();
            for (String line : welcomeMenuLines()) System.out.println(line);
            try {
                String choice = ask("Select option: ");
                if ("1".equals(choice)) login();
                else if ("2".equals(choice)) bootstrapAdmin();
                else if ("3".equals(choice)) forgotPassword();
                else if ("4".equals(choice)) { System.out.println("Goodbye."); return; }
                else System.out.println("Invalid option.");
            } catch (InputCancelledException e) {
                showCancellation();
            }
        }
    }


    // Build each welcome-menu row to the same visible width. This avoids
    // stray/misaligned right borders when a hint line is one character short.
    static List<String> welcomeMenuLines() {
        return List.of(
                "╔" + "═".repeat(58) + "╗",
                boxedMenuLine("                    SENTINEL-NIDS"),
                boxedMenuLine("        GENERAL-PURPOSE NETWORK INTRUSION DETECTION"),
                "╠" + "═".repeat(58) + "╣",
                boxedMenuLine(" 1. Login"),
                boxedMenuLine(" 2. Create first administrator"),
                boxedMenuLine(" 3. Forgot password / recover account"),
                boxedMenuLine(" 4. Exit"),
                boxedMenuLine("    Cancel: type :cancel + Enter at any prompt"),
                "╚" + "═".repeat(58) + "╝"
        );
    }

    private static String boxedMenuLine(String content) {
        final int innerWidth = 58;
        if (content.length() > innerWidth) {
            throw new IllegalArgumentException("Welcome-menu text is wider than the border");
        }
        return "║" + content + " ".repeat(innerWidth - content.length()) + "║";
    }

    private void bootstrapAdmin() throws Exception {
        if (auth.hasUsers()) {
            System.out.println("An account already exists. Ask an administrator to create users.");
            return;
        }
        while (true) {
            String username = ask("Choose administrator username: ");
            try {
                auth.validateNewUsername(username);
            } catch (IllegalArgumentException e) {
                System.out.println(e.getMessage());
                continue;
            }

            while (true) {
                char[] password = readPassword(passwordPrompt("Choose password"));
                try {
                    AccountCreation created = auth.createUserWithRecovery(username, password, true);
                    User u = created.user();
                    ledger.append(u.getUsername(), "INITIAL_ADMIN_CREATED", u.getUserId());
                    displayRecoveryCode(u, created.recoveryCode(), "initial administrator account");
                    System.out.println("Administrator created. Please log in.");
                    return;
                } catch (IllegalArgumentException e) {
                    System.out.println(e.getMessage());
                    System.out.println("Enter a different password, or type :cancel and press Enter to return to the main menu.");

                }
            }
        }
    }

    private void login() throws Exception {
        String username = ask("Username: ");
        char[] password = readPassword("Password: ");
        User user;
        try { user = auth.login(username, password); }
        catch (AuthenticationException e) { System.out.println(e.getMessage()); return; }
        ledger.append(user.getUsername(), "LOGIN", user.getRole());
        String newlyIssuedRecoveryCode = auth.ensureRecoveryCode(user.getUsername());
        if (newlyIssuedRecoveryCode != null) {
            displayRecoveryCode(user, newlyIssuedRecoveryCode, "existing account recovery enrollment");
        }
        if (user instanceof SocLeadAdmin) adminMenu(user); else analystMenu(user);
    }

    private void forgotPassword() throws Exception {
        System.out.println("\n================ PASSWORD RECOVERY ================");
        System.out.println("Use the one-time recovery code issued when your account was created or first logged in.");
        System.out.println("Type :cancel at any prompt to return to the main menu.");

        while (true) {
            String username = ask("Username: ");
            String recoveryCode = ask("Recovery code: ");
            if (!auth.isRecoveryCodeValid(username, recoveryCode)) {
                System.out.println("Username or recovery code is incorrect. Please enter them again.");
                continue;
            }

            while (true) {
                char[] newPassword = readPassword(passwordPrompt("New password"));
                try {
                    char[] confirmation = readPassword("Confirm new password: ");
                    boolean matches;
                    try {
                        matches = Arrays.equals(newPassword, confirmation);
                    } finally {
                        Arrays.fill(confirmation, '\0');
                    }
                    if (!matches) {
                        System.out.println("Passwords do not match. Please enter the new password again.");
                        continue;
                    }

                    try {
                        String nextRecoveryCode = auth.resetPassword(username, recoveryCode, newPassword);
                        ledger.append(username, "PASSWORD_RESET_WITH_RECOVERY_CODE", "Recovery code rotated");
                        User resetUser = auth.allUsers().stream()
                                .filter(u -> u.getUsername().equalsIgnoreCase(username)).findFirst().orElse(null);
                        if (resetUser != null) displayRecoveryCode(resetUser, nextRecoveryCode, "password reset");
                        System.out.println("Password reset successfully. You can now log in with your new password.");
                        return;
                    } catch (AuthenticationException e) {
                        System.out.println(e.getMessage());
                        break; // Ask for username and recovery code again.
                    } catch (IllegalArgumentException e) {
                        System.out.println("Password reset rejected: " + e.getMessage());
                        System.out.println("Please choose another password.");
                    }
                } finally {
                    Arrays.fill(newPassword, '\0');
                }
            }
        }
    }

    private void regenerateMyRecoveryCode(User user) throws Exception {
        char[] currentPassword = readPassword("Enter your current password to regenerate your recovery code: ");
        try {
            String newCode = auth.regenerateRecoveryCode(user.getUsername(), currentPassword);
            ledger.append(user.getUsername(), "RECOVERY_CODE_ROTATED", "User-initiated recovery code rotation");
            displayRecoveryCode(user, newCode, "user-requested recovery code rotation");
        } catch (AuthenticationException e) {
            System.out.println(e.getMessage());
        }
    }

    private void displayRecoveryCode(User user, String code, String reason) {
        System.out.println("\nIMPORTANT: Save this one-time recovery code now.");
        System.out.println("Account: " + user.getUsername() + " (" + user.getRole() + ")");
        System.out.println("Recovery setup: " + reason);
        System.out.println("Recovery code: " + code);
        System.out.println("This code is shown only once. Store it in a password manager or another secure place.");
        System.out.println("A successful password reset invalidates this code and issues a replacement.");
    }

    private void adminMenu(User admin) throws Exception {
        while (true) {
            printAdminSummary(admin);
            System.out.println("\n1 Import pre-scored SOC demo alerts (optional)\n2 Reassess untouched alerts\n3 View alerts\n4 Create analyst account");
            System.out.println("5 Review feedback and adjudicate\n6 Analyst reliability report\n7 Configure risk policy");
            System.out.println("8 Verify audit ledger\n9 Save state\n10 Regenerate my recovery code\n11 Create administrator account\n12 Network intrusion detection\n13 View recent audit records\n14 Configure model alert sensitivity\n15 List/delete accounts\n16 Archive/purge audit logs\n17 Train/calibrate model (CIC-IDS-2017)\n0 Logout");
            try {
                String c = ask("Select option: ");
                switch (c) {
                    case "1" -> importMenu(admin);
                    case "2" -> {
                        triage.assessAll();
                        persistence.saveAlerts(triage.allAlerts());
                        ledger.append(admin.getUsername(), "RISK_ASSESSMENT", "Untouched alerts reassessed");
                        System.out.println("Assessment completed.");
                    }
                    case "3" -> listAlerts(true);
                    case "4" -> createAccount(admin, false);
                    case "5" -> adjudicationMenu(admin);
                    case "6" -> showReliability(null);
                    case "7" -> configurePolicy(admin);
                    case "8" -> verifyLedger();
                    case "9" -> saveState();
                    case "10" -> regenerateMyRecoveryCode(admin);
                    case "11" -> createAccount(admin, true);
                    case "12" -> traffic.run(admin);
                    case "13" -> showAuditHistory();
                    case "14" -> traffic.configure(admin);
                    case "15" -> deleteAccount(admin);
                    case "16" -> rotateAudit(admin);
                    case "17" -> traffic.train(admin);
                    case "0" -> { ledger.append(admin.getUsername(), "LOGOUT", ""); return; }
                    default -> System.out.println("Invalid option.");
                }
            } catch (InputCancelledException e) {
                showCancellation();
            }
        }
    }

    private void analystMenu(User analyst) throws Exception {
        while (true) {
            System.out.println("\n================ " + analyst.dashboardTitle() + " DASHBOARD ================");
            System.out.println("Analyst: " + analyst.getUsername());
            System.out.println("Pending review count: " + triage.pendingCount());
            System.out.println("1 View alerts (ground-truth labels hidden)\n2 Open next priority alert and submit feedback");
            System.out.println("3 View my feedback history\n4 View my reliability\n5 Regenerate my recovery code\n6 Network intrusion detection\n0 Logout");
            try {
                String c = ask("Select option: ");
                switch (c) {
                    case "1" -> listAlerts(false);
                    case "2" -> reviewNext(analyst);
                    case "3" -> showMyFeedbackHistory(analyst);
                    case "4" -> showReliability(analyst.getUsername());
                    case "5" -> regenerateMyRecoveryCode(analyst);
                    case "6" -> traffic.run(analyst);
                    case "0" -> { ledger.append(analyst.getUsername(), "LOGOUT", ""); saveState(); return; }
                    default -> System.out.println("Invalid option.");
                }
            } catch (InputCancelledException e) {
                showCancellation();
            }
        }
    }


    private void deleteAccount(User admin) {
        try {
            auth.allUsers().stream().sorted(Comparator.comparing(User::getUsername))
                    .forEach(u -> System.out.println(u.getUsername()+" | "+u.getRole()));
            String username=ask("Account to delete (blank = back): ");
            if(username.isBlank()) return;
            if(!ask("Type DELETE to confirm: ").equals("DELETE")) return;
            auth.deleteAccount(admin,username);
            ledger.append(admin.getUsername(),"ACCOUNT_DELETE",username);
            System.out.println("Account deleted; username retired to preserve historical attribution.");
        } catch (IOException | IllegalArgumentException | UnauthorizedRoleException e) {
            System.out.println("Account operation rejected: "+e.getMessage());
        }
    }

    private void rotateAudit(User admin) {
        try {
            String action=ask("Type ARCHIVE or PURGE (blank = back): ").toUpperCase(Locale.ROOT);
            if(!action.equals("ARCHIVE")&&!action.equals("PURGE")) return;
            if(!ask("Type "+action+" again to confirm: ").equals(action)) return;
            Path archive=ledger.rotate(admin.getUsername(),action.equals("PURGE"));
            System.out.println(archive==null?"Active ledger reset; old active records not retained.":"Verified ledger archived: "+archive);
        } catch(IOException | AuditTamperException e) { System.out.println("Audit operation rejected: "+e.getMessage()); }
    }

    private void showMyFeedbackHistory(User analyst) {
        List<AnalystFeedback> history = feedback.feedbackForAnalyst(analyst.getUsername());
        if (history.isEmpty()) {
            System.out.println("\nNo feedback history yet. You have not submitted any alert feedback.");
            return;
        }
        System.out.println("\n================ MY FEEDBACK HISTORY ================");
        System.out.println("Records: " + history.size());
        for (AnalystFeedback f : history) {
            System.out.printf("%s | %s | %s | confidence %d | %s%n",
                    f.alertId(), f.verdict(), f.submittedAt(), f.confidence(), f.rationale());
        }
    }

    private void importMenu(User admin) throws IOException {
        String path = ask("CSV path (blank = bundled demo data): ");
        AlertCsvImporter importer = new AlertCsvImporter();
        AlertCsvImporter.Result result;
        try {
            result = path.isBlank()
                    ? importer.read(MainApp.class.getResourceAsStream("/sample_data/sample_alerts.csv"))
                    : importer.read(Path.of(path));
        } catch (IOException | InvalidPathException e) {
            System.out.println("Import failed: " + e.getMessage());
            return;
        }
        importAlerts(admin.getUsername(), result);
    }

    private void importAlerts(String actor, AlertCsvImporter.Result result) throws IOException {
        int added = 0, duplicates = 0;
        for (NetworkAlert alert : result.alerts()) {
            if (triage.addAlert(alert)) added++; else duplicates++;
        }
        triage.assessUnassessed();
        persistence.saveAlerts(triage.allAlerts());
        String summary = "Added=" + added + " | Duplicates=" + duplicates
                + " | Invalid=" + result.invalidRows();
        ledger.append(actor, "ALERT_CSV_IMPORT", summary);
        System.out.println("CSV import: " + summary);
        result.warnings().forEach(System.out::println);
    }

    private static Path locateCodeLocation() {
        try {
            return Path.of(MainApp.class.getProtectionDomain().getCodeSource()
                    .getLocation().toURI()).toAbsolutePath().normalize();
        } catch (Exception ignored) {
            return Path.of(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        }
    }

    private void createAccount(User admin, boolean administrator) throws Exception {
        System.out.println("To cancel account creation in IntelliJ, type :cancel and press Enter at any prompt.");

        while (true) {
            String username = ask("New " + (administrator ? "administrator" : "analyst") + " username: ");
            try {
                auth.validateNewUsername(username);
            } catch (IllegalArgumentException e) {
                System.out.println(e.getMessage());
                continue;
            }

            while (true) {
                char[] password = readPassword(passwordPrompt("Temporary password"));
                try {
                    AccountCreation created = auth.createAccount(admin, username, password, administrator);
                    User u = created.user();
                    ledger.append(admin.getUsername(), "ACCOUNT_CREATED", u.getUsername() + " (" + u.getRole() + ")");
                    displayRecoveryCode(u, created.recoveryCode(), "new " + u.getRole() + " account");
                    System.out.println("Account created. Share the initial password and recovery code securely with the account owner.");
                    return;
                } catch (IllegalArgumentException e) {
                    System.out.println(e.getMessage());
                    System.out.println("Please enter another password, or type :cancel and press Enter to cancel account creation.");

                }
            }
        }
    }

    private void reviewNext(User analyst) throws Exception {
        NetworkAlert alert = triage.pollNextForReview(analyst.getUsername(), feedback);
        if (alert == null) {
            System.out.println("No eligible pending medium-risk alert for your account. Another analyst may need to review.");
            return;
        }

        try {
            showAlert(alert);
            String verdict = readChoice("Verdict [ATTACK/BENIGN/UNSURE]: ", "ATTACK", "BENIGN", "UNSURE");
            int confidence = readInt("Confidence (0-100): ", 0, 100);
            String rationale = readRequiredText("Rationale (required): ");
            feedback.submit(analyst, alert, verdict, confidence, rationale);
            triage.afterFeedback(alert, feedback);
            persistence.saveAlerts(triage.allAlerts());
            System.out.println("Feedback submitted. A second analyst or SOC lead will continue the workflow.");
        } catch (InputCancelledException | InputClosedException e) {
            triage.requeue(alert.getId(), feedback);
            throw e;
        }
    }

    private void adjudicationMenu(User admin) throws Exception {
        List<NetworkAlert> candidates = triage.allAlerts().stream()
                .filter(a -> Set.of("DISAGREEMENT", "AWAITING_ADJUDICATION", "ESCALATED").contains(a.getStatus()))
                .toList();
        if (candidates.isEmpty()) { System.out.println("No alerts ready for lead adjudication."); return; }
        for (NetworkAlert a : candidates) {
            System.out.printf("%s | %s | %s%n", a.getId(), a.getRisk(), a.getStatus());
        }
        String id = ask("Alert ID to adjudicate (blank to cancel): ");
        if (id.isBlank()) return;
        NetworkAlert alert = triage.find(id);
        if (alert == null || !candidates.contains(alert)) {
            System.out.println("Alert is not ready for adjudication."); return;
        }
        showAlert(alert);
        for (AnalystFeedback f : feedback.feedbackFor(id)) {
            System.out.printf("%s | %s | confidence %d | %s%n",
                    f.analyst(), f.verdict(), f.confidence(), f.rationale());
        }
        if (!alert.getDatasetLabel().isBlank()) {
            String expected = "BENIGN".equalsIgnoreCase(alert.getDatasetLabel()) ? "BENIGN" : "ATTACK";
            System.out.println("Imported historical ground truth (administrator only): "
                    + alert.getDatasetLabel() + " => " + expected);
        }
        String verdict = readChoice("Independent outcome [ATTACK/BENIGN/INCONCLUSIVE]: ",
                "ATTACK", "BENIGN", "INCONCLUSIVE");
        String reason = readRequiredText("Adjudication rationale: ");
        feedback.adjudicate(admin,alert,verdict,reason);
        triage.markAdjudicated(id);
        persistence.saveAlerts(triage.allAlerts());
        System.out.println("Adjudication saved.");
    }

    private void configurePolicy(User admin) throws Exception {
        while (true) {
            double low = readDouble("LOW maximum score (0-1): ", 0.0, 0.999);
            double high = readDouble("HIGH minimum score (greater than LOW, up to 1): ", low + 0.001, 1.0);
            int severity = readInt("Critical severity override (1-10): ", 1, 10);
            try {
                policy.configure(low, high, severity);
                persistence.savePolicy(policy);
                ledger.append(admin.getUsername(), "RISK_POLICY_CHANGED", low + "," + high + "," + severity);
                System.out.println("Policy saved. Re-run risk assessment to apply to untouched alerts.");
                return;
            } catch (IllegalArgumentException e) {
                System.out.println(e.getMessage() + " Please enter the policy values again.");
            }
        }
    }

    private double readDouble(String prompt, double min, double max) {
        while (true) {
            String value = ask(prompt);
            try {
                double parsed = Double.parseDouble(value);
                if (Double.isFinite(parsed) && parsed >= min && parsed <= max) return parsed;
            } catch (NumberFormatException ignored) { }
            System.out.println("Enter a number between " + min + " and " + max + ".");
        }
    }

    private void showReliability(String analystUsername) {
        var scores = reliability.calculate(feedback.allFeedback(), feedback.adjudicationMap()).stream()
                .filter(score -> analystUsername == null || score.analyst().equalsIgnoreCase(analystUsername))
                .toList();
        System.out.println("\nAnalyst reliability (class-aware, 180-day half-life, adjudicated cases only)");
        for (var score : scores) {
            System.out.printf(Locale.ROOT, "%s | cases=%d | ATTACK n=%d agreement=%.3f | BENIGN n=%d agreement=%.3f | balanced=%.3f%n",
                    score.analyst(), score.adjudicatedCases(), score.attackCases(), score.attackAgreement(),
                    score.benignCases(), score.benignAgreement(), score.reliability());
        }
        if (scores.isEmpty()) System.out.println("No eligible adjudicated feedback is available yet.");
    }

    private void showAuditHistory() throws IOException, AuditTamperException {
        ledger.recent(20).forEach(System.out::println);
    }

    private void verifyLedger() {
        try { ledger.verify(); System.out.println("Audit chain verification: SUCCESS"); }
        catch (Exception e) { System.out.println("AUDIT VERIFICATION FAILED: " + e.getMessage()); }
    }

    private void printAdminSummary(User admin) {
        System.out.println("\n================ " + admin.dashboardTitle() + " DASHBOARD ================");
        System.out.printf("Alerts: %d | LOW: %d | MEDIUM: %d | HIGH: %d | Pending: %d%n",
                triage.allAlerts().size(),triage.countByRisk(NetworkAlert.Risk.LOW),
                triage.countByRisk(NetworkAlert.Risk.MEDIUM),triage.countByRisk(NetworkAlert.Risk.HIGH),triage.pendingCount());
        long reviewed = triage.allAlerts().stream().filter(a -> !feedback.feedbackFor(a.getId()).isEmpty()).count();
        long disputed = triage.allAlerts().stream().filter(a -> feedback.hasDisagreement(a.getId())).count();
        long adjudicated = feedback.allAdjudications().size();
        System.out.printf(Locale.ROOT, "Reviews: %d | Disputed: %d/%d reviewed (%.1f%%) | Adjudicated: %d/%d alerts (%.1f%%)%n",
                feedback.allFeedback().size(), disputed, reviewed, reviewed == 0 ? 0.0 : 100.0 * disputed / reviewed,
                adjudicated, triage.allAlerts().size(), triage.allAlerts().isEmpty() ? 0.0 : 100.0 * adjudicated / triage.allAlerts().size());
        System.out.printf(Locale.ROOT, "Policy: LOW <= %.2f (severity <= 3); HIGH >= %.2f or severity >= %d%n",
                policy.getLowMaximum(), policy.getHighMinimum(), policy.getCriticalSeverity());
    }

    private void listAlerts(boolean showGroundTruth) {
        if (showGroundTruth) {
            System.out.println("\nID                    ORGANIZATION  FLOW TYPE     SCORE  SEV  RISK    STATUS          DATASET GROUND TRUTH");
            for (NetworkAlert a : triage.allAlerts())
                System.out.printf("%-21s %-13s %-13s %.2f   %2d   %-7s %-15s %s%n", a.getId(),
                        a.getOrganization(), a.getAttackType(), a.getScore(), a.getSeverity(), a.getRisk(),
                        a.getStatus(), a.getDatasetLabel().isBlank() ? "—" : a.getDatasetLabel());
        } else {
            System.out.println("\nID                    ORGANIZATION  FLOW TYPE     SCORE  SEV  RISK    STATUS");
            for (NetworkAlert a : triage.allAlerts())
                System.out.printf("%-21s %-13s %-13s %.2f   %2d   %-7s %s%n", a.getId(),
                        a.getOrganization(), a.getAttackType(), a.getScore(), a.getSeverity(), a.getRisk(), a.getStatus());
        }
    }

    private void showAlert(NetworkAlert a) {
        System.out.println("\nAlert: "+a.getId()+" | "+a.getRisk()+" | "+a.getAttackType());
        System.out.println("Organization: "+a.getOrganization()+" | "+a.getSourceIp()+" -> "+a.getDestinationIp());
        System.out.println("Score: "+a.getScore()+" | Severity: "+a.getSeverity());
        System.out.println("Description: "+a.getDescription());
    }

    private void saveState() throws IOException { persistence.saveAlerts(triage.allAlerts()); System.out.println("State saved."); }
    private int readInt(String prompt, int min, int max) {
        while (true) {
            String value = ask(prompt);
            try {
                int parsed = Integer.parseInt(value);
                if (parsed >= min && parsed <= max) return parsed;
            } catch (NumberFormatException ignored) { }
            System.out.println("Enter a whole number between " + min + " and " + max + ".");
        }
    }

    private String readChoice(String prompt, String... allowed) {
        Set<String> options = new LinkedHashSet<>(Arrays.asList(allowed));
        while (true) {
            String value = ask(prompt).toUpperCase(Locale.ROOT);
            if (options.contains(value)) return value;
            System.out.println("Please enter one of: " + String.join(", ", options));
        }
    }

    private String readRequiredText(String prompt) {
        while (true) {
            String value = ask(prompt);
            if (!value.isBlank() && value.length() <= 500) return value;
            System.out.println("Please enter a reason (1-500 characters).");
        }
    }

    private String ask(String prompt) {
        return input.readLine(prompt, false);
    }

    private String passwordPrompt(String label) {
        return label + " (12+ characters; uppercase, lowercase, number and symbol; unique; no personal info): ";
    }

    private char[] readPassword(String prompt) {
        return input.readPassword(prompt);
    }

    private void showCancellation() {
        System.out.println("\nInput cancelled. Returning to the previous menu. Any unfinished form was discarded.");
    }
}
