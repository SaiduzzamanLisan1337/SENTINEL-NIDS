package org.sentinelhitl;

import java.nio.file.*;

public final class SentinelSmokeTest {
    public static void main(String[] args) throws Exception {
        RiskPolicy policy = new RiskPolicy();
        NetworkAlert low = new NetworkAlert("ALT-1001", "Test", "192.0.2.1", "192.0.2.2", "Test", 0.10, 1, "low");
        NetworkAlert critical = new NetworkAlert("ALT-1002", "Test", "192.0.2.1", "192.0.2.2", "Test", 0.20, 10, "critical");
        if (policy.classify(low) != NetworkAlert.Risk.LOW) throw new AssertionError("LOW routing failed");
        if (policy.classify(critical) != NetworkAlert.Risk.HIGH) throw new AssertionError("Critical override failed");

        testPasswordPolicy();
        testBundledSampleCsv();
        testCicids2017Adapter();
        testCicidsZipImport();
        testProjectPathResolution();
        testAssessmentPreservesExistingReviewState();
        testPasswordHashingAndAccountUniqueness();
        testPasswordRecoveryAndLegacyMigration();
        testFeedbackHistoryIsEmptyForNewAnalyst();
        testConsoleInputCancellation();
        testWelcomeMenuBorderAlignment();

        TriageEngine engine = new TriageEngine(policy);
        if (!engine.addAlert(low) || engine.addAlert(low)) throw new AssertionError("Duplicate filtering failed");

        Path temp = Files.createTempDirectory("sentinel-audit-test");
        Path ledgerPath = temp.resolve("ledger.txt");
        AuditLedger ledger = new AuditLedger(ledgerPath);
        ledger.append("tester", "TEST", "first");
        ledger.append("tester", "TEST", "second");
        ledger.verify();
        String content = Files.readString(ledgerPath);
        Files.writeString(ledgerPath, content.replace("first", "tampered"));
        boolean detected = false;
        try { new AuditLedger(ledgerPath); } catch (AuditTamperException expected) { detected = true; }
        if (!detected) throw new AssertionError("Tampering was not detected");
        System.out.println("SENTINEL-HITL smoke tests: PASS");
    }


    private static void testWelcomeMenuBorderAlignment() {
        var lines = MainApp.welcomeMenuLines();
        if (lines.size() != 10) throw new AssertionError("Welcome menu should contain ten rows");
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).length() != 60) {
                throw new AssertionError("Welcome-menu border row " + (i + 1)
                        + " has width " + lines.get(i).length() + " instead of 60");
            }
        }
        if (!lines.get(8).contains(":cancel + Enter"))
            throw new AssertionError("Welcome-menu cancellation hint is missing");
    }

    private static void testBundledSampleCsv() throws Exception {
        try (var sample = SentinelSmokeTest.class.getResourceAsStream("/sample_data/sample_alerts.csv")) {
            if (sample == null) throw new AssertionError("Bundled sample CSV resource is missing");
            var rows = FilePersistenceManager.readCsv(sample);
            if (rows.size() != 9) throw new AssertionError("Expected a header and eight sample alerts");
            for (int i = 1; i < rows.size(); i++) {
                if (rows.get(i).length != 8)
                    throw new AssertionError("Sample alert row " + (i + 1) + " has an unexpected column count");
            }
        }
    }


    private static void testCicids2017Adapter() throws Exception {
        Cicids2017Importer.ImportResult result;
        try (var sample = SentinelSmokeTest.class.getResourceAsStream("/sample_data/cicids2017_sample.csv")) {
            result = Cicids2017Importer.importResource(sample, "cicids2017_sample.csv", 100);
        }
        if (result.filesRead() != 1) throw new AssertionError("CICIDS sample file count was not one");
        if (result.rowsScanned() != 150 || result.rowsValid() != 150)
            throw new AssertionError("Expected 150 valid CICIDS2017 sample rows");
        if (result.alerts().size() != 150) throw new AssertionError("Expected all 150 sample rows to be selected");
        if (result.selectedLabelCounts().size() != 15)
            throw new AssertionError("Expected all 15 CICIDS2017 labels in the bundled sample");
        TriageEngine sampleTriage = new TriageEngine(new RiskPolicy());
        result.alerts().forEach(sampleTriage::addAlert);
        sampleTriage.assessAll();
        if (sampleTriage.countByRisk(NetworkAlert.Risk.LOW) == 0
                || sampleTriage.countByRisk(NetworkAlert.Risk.MEDIUM) == 0
                || sampleTriage.countByRisk(NetworkAlert.Risk.HIGH) == 0)
            throw new AssertionError("Bundled CICIDS sample should exercise LOW, MEDIUM, and HIGH risk routes");
        for (NetworkAlert alert : result.alerts()) {
            if (!"CICIDS2017".equals(alert.getOrganization())) throw new AssertionError("Dataset organization missing");
            if (!"N/A".equals(alert.getSourceIp()) || !"N/A".equals(alert.getDestinationIp()))
                throw new AssertionError("Missing IP addresses must not be fabricated");
            if (alert.getDatasetLabel().isBlank()) throw new AssertionError("Ground-truth label was not retained");
            if (!"Network Flow".equals(alert.getAttackType())) throw new AssertionError("Ground-truth label leaked into flow type");
            if (alert.getScore() < 0 || alert.getScore() > 1) throw new AssertionError("Feature score outside [0,1]");
            if (alert.getDescription().contains("groundTruth") || alert.getDescription().contains("Label="))
                throw new AssertionError("Ground-truth label leaked into analyst-visible description");
        }

        Path persistenceDir = Files.createTempDirectory("sentinel-cicids-persistence");
        FilePersistenceManager persistence = new FilePersistenceManager(persistenceDir);
        persistence.saveAlerts(result.alerts());
        var reloaded = persistence.loadAlerts();
        if (reloaded.size() != 150) throw new AssertionError("CICIDS alerts did not persist");
        if (reloaded.stream().noneMatch(a -> "Heartbleed".equals(a.getDatasetLabel())))
            throw new AssertionError("Ground-truth label was not persisted");

        // Backward compatibility: an older 11-column alert row remains loadable.
        Path legacyDir = Files.createTempDirectory("sentinel-legacy-alerts");
        Files.writeString(legacyDir.resolve("alerts.csv"),
                "alert_id,organization,source_ip,destination_ip,attack_type,score,severity,description,risk,status,assigned_analyst\n"
                        + "ALT-9001,Legacy,192.0.2.1,192.0.2.2,Test,0.2,2,legacy,UNASSESSED,NEW,\n");
        var legacyLoaded = new FilePersistenceManager(legacyDir).loadAlerts();
        if (legacyLoaded.size() != 1 || !legacyLoaded.get(0).getDatasetLabel().isBlank())
            throw new AssertionError("Legacy alert CSV compatibility failed");
    }


    private static void testCicidsZipImport() throws Exception {
        Path zipPath = Files.createTempFile("cicids-sample", ".zip");
        try (var sample = SentinelSmokeTest.class.getResourceAsStream("/sample_data/cicids2017_sample.csv");
             var zip = new java.util.zip.ZipOutputStream(Files.newOutputStream(zipPath))) {
            if (sample == null) throw new AssertionError("Bundled CICIDS sample resource is missing");
            zip.putNextEntry(new java.util.zip.ZipEntry("MachineLearningCVE/cicids2017_sample.csv"));
            sample.transferTo(zip);
            zip.closeEntry();
        }
        var result = Cicids2017Importer.importDataset(zipPath, 5);
        if (result.filesRead() != 1 || result.rowsScanned() != 150)
            throw new AssertionError("CICIDS ZIP streaming import failed");
        if (result.alerts().size() != 75)
            throw new AssertionError("Per-label reservoir limit was not applied to ZIP import");
        if (result.selectedLabelCounts().values().stream().anyMatch(count -> count != 5))
            throw new AssertionError("ZIP import did not retain exactly five rows per label");
    }


    private static void testProjectPathResolution() throws Exception {
        Path root = Files.createTempDirectory("sentinel-project-root");
        Path jar = root.resolve("target/sentinel-hitl.jar");
        Files.createDirectories(jar.getParent());
        Files.writeString(jar, "test-jar");
        Files.writeString(root.resolve("pom.xml"), "<project/>");
        Path dataset = ProjectPaths.datasetArchive(root);
        Files.createDirectories(dataset.getParent());
        Files.writeString(dataset, "test-archive");

        Path unrelatedWorkingDirectory = Files.createTempDirectory("sentinel-unrelated-cwd");
        Path resolved = ProjectPaths.findProjectRoot(unrelatedWorkingDirectory, jar);
        if (!root.equals(resolved))
            throw new AssertionError("Project root was not resolved relative to the application JAR");
        if (!dataset.equals(ProjectPaths.datasetArchive(resolved)))
            throw new AssertionError("Fixed CICIDS2017 archive location was not resolved");
    }

    private static void testAssessmentPreservesExistingReviewState() {
        RiskPolicy policy = new RiskPolicy();
        TriageEngine engine = new TriageEngine(policy);
        NetworkAlert inReview = new NetworkAlert("ALT-8101", "Test", "192.0.2.1", "192.0.2.2",
                "Test", 0.50, 5, "medium one");
        engine.addAlert(inReview);
        if (engine.assessUnassessed() != 1) throw new AssertionError("New alert was not assessed");
        if (engine.pollNextForReview("analyst01") != inReview)
            throw new AssertionError("Medium-risk alert was not queued for review");

        NetworkAlert newAlert = new NetworkAlert("ALT-8102", "Test", "192.0.2.1", "192.0.2.2",
                "Test", 0.55, 5, "medium two");
        engine.addAlert(newAlert);
        if (engine.assessUnassessed() != 1) throw new AssertionError("Newly added alert was not assessed");
        if (!"IN_REVIEW".equals(inReview.getStatus()))
            throw new AssertionError("Incremental assessment reset an analyst's active review");
        if (engine.pendingCount() != 2)
            throw new AssertionError("Active review and queued review were not retained");
        if (engine.assessUnassessed() != 0)
            throw new AssertionError("Already assessed alerts were processed again");

        TriageEngine restored = new TriageEngine(policy);
        NetworkAlert persistedPending = new NetworkAlert("ALT-8103", "Test", "192.0.2.1", "192.0.2.2",
                "Test", 0.50, 5, "persisted pending");
        persistedPending.setRisk(NetworkAlert.Risk.MEDIUM);
        persistedPending.setStatus("PENDING_REVIEW");
        restored.addAlert(persistedPending);
        if (restored.pollNextForReview("analyst02") != persistedPending)
            throw new AssertionError("Persisted pending alert was not restored to the analyst queue");
    }

    private static void testPasswordPolicy() {
        PasswordPolicy.validate("N7!kP4$vR9@qL2".toCharArray(), "analyst.one");
        expectPolicyRejection("shortA1!", "analyst.one", "minimum length");
        expectPolicyRejection("alllowercase123!", "analyst.one", "uppercase requirement");
        expectPolicyRejection("ALLUPPERCASE123!", "analyst.one", "lowercase requirement");
        expectPolicyRejection("NoDigitsHere!!", "analyst.one", "number requirement");
        expectPolicyRejection("NoSpecialSymbol123", "analyst.one", "special-symbol requirement");
        expectPolicyRejection("Password123!Ab", "analyst.one", "common-password blocklist");
        expectPolicyRejection("AliceSecure#582", "Alice", "username exclusion");
        expectPolicyRejection("AnalystSecure#582", "analyst01", "username-fragment exclusion");
        expectPolicyRejection("Abcd!2345xyzQ", "analyst.one", "sequential characters");
        expectPolicyRejection("Strong!AAAA882", "analyst.one", "repeated-character exclusion");
        expectPolicyRejection("Secure!Pass2026", "analyst.one", "year/date exclusion");
        expectPolicyRejection("Strong!Password 82", "analyst.one", "whitespace exclusion");
    }

    private static void expectPolicyRejection(String candidate, String username, String rule) {
        try {
            PasswordPolicy.validate(candidate.toCharArray(), username);
            throw new AssertionError("Password policy did not reject " + rule);
        } catch (IllegalArgumentException expected) {
            // Expected policy rejection.
        }
    }

    private static void testPasswordHashingAndAccountUniqueness() throws Exception {
        String salt = PasswordUtil.newSaltHex();
        char[] secret = "N7!kP4$vR9@qL2".toCharArray();
        String hash = PasswordUtil.deriveHashHex(secret, salt);
        if (!PasswordUtil.verify("N7!kP4$vR9@qL2".toCharArray(), salt, hash))
            throw new AssertionError("Password verify failed");
        if (PasswordUtil.verify("wrong-password".toCharArray(), salt, hash))
            throw new AssertionError("Wrong password accepted");

        Path userData = Files.createTempDirectory("sentinel-user-test");
        AuthService auth = new AuthService(new FilePersistenceManager(userData));
        boolean badUsernameRejected = false;
        try { auth.validateNewUsername("ab"); }
        catch (IllegalArgumentException expected) { badUsernameRejected = true; }
        if (!badUsernameRejected) throw new AssertionError("Invalid username was not rejected before password entry");
        char[] firstPassword = "N7!kP4$vR9@qL2".toCharArray();
        auth.createUser("analyst.one", firstPassword, false);
        for (char value : firstPassword) {
            if (value != '\0') throw new AssertionError("Password char array was not cleared after account creation");
        }
        if (Files.readString(userData.resolve("users.csv")).contains("N7!kP4$vR9@qL2"))
            throw new AssertionError("Plaintext password was written to users.csv");

        // Reload persisted account records to prove reuse checks survive application restarts.
        AuthService reloadedAuth = new AuthService(new FilePersistenceManager(userData));
        boolean reuseRejected = false;
        char[] reusedPassword = "N7!kP4$vR9@qL2".toCharArray();
        try {
            reloadedAuth.createUser("analyst.two", reusedPassword, false);
        } catch (IllegalArgumentException expected) {
            reuseRejected = expected.getMessage().contains("different password");
        }
        if (!reuseRejected) throw new AssertionError("Reusing another SENTINEL-HITL account password was accepted");
        for (char value : reusedPassword) {
            if (value != '\0') throw new AssertionError("Password char array was not cleared after failed account creation");
        }

        reloadedAuth.createUser("analyst.two", "Z8#tQ6&xM3!bR5".toCharArray(), false);
        if (reloadedAuth.allUsers().size() != 2) throw new AssertionError("Unique-password account creation failed");
    }
    private static void testPasswordRecoveryAndLegacyMigration() throws Exception {
        Path userData = Files.createTempDirectory("sentinel-recovery-test");
        AuthService auth = new AuthService(new FilePersistenceManager(userData));
        AccountCreation created = auth.createUserWithRecovery(
                "recovery.user", "J9$kR2!mV7#pQ4".toCharArray(), false);
        if (created.recoveryCode() == null || !created.recoveryCode().matches("[A-F0-9]{4}(-[A-F0-9]{4}){7}"))
            throw new AssertionError("Account recovery code format is invalid");
        if (!auth.isRecoveryCodeValid("recovery.user", created.recoveryCode()))
            throw new AssertionError("Correct recovery code was not accepted for pre-validation");
        if (auth.isRecoveryCodeValid(created.recoveryCode(), created.recoveryCode()))
            throw new AssertionError("A recovery code entered as the username was incorrectly accepted");
        if (auth.isRecoveryCodeValid("recovery.user", "wrong-code"))
            throw new AssertionError("Incorrect recovery code was accepted by pre-validation");
        String storedUsers = Files.readString(userData.resolve("users.csv"));
        if (storedUsers.contains(created.recoveryCode()))
            throw new AssertionError("Plaintext recovery code was persisted");

        boolean wrongCodeRejected = false;
        try {
            auth.resetPassword("recovery.user", "0000-0000-0000-0000-0000-0000-0000-0000",
                    "K8@vM3#qT6!xP9".toCharArray());
        } catch (AuthenticationException expected) {
            wrongCodeRejected = true;
        }
        if (!wrongCodeRejected) throw new AssertionError("Invalid recovery code was accepted");

        String regeneratedCode = auth.regenerateRecoveryCode(
                "recovery.user", "J9$kR2!mV7#pQ4".toCharArray());
        if (regeneratedCode.equals(created.recoveryCode()))
            throw new AssertionError("Authenticated recovery-code regeneration did not rotate the code");
        boolean replacedCodeRejected = false;
        try {
            auth.resetPassword("recovery.user", created.recoveryCode(), "K8@vM3#qT6!xP9".toCharArray());
        } catch (AuthenticationException expected) {
            replacedCodeRejected = true;
        }
        if (!replacedCodeRejected) throw new AssertionError("Regenerated recovery code did not invalidate the previous code");

        char[] newPassword = "Q7!zN4@tC9#pL2".toCharArray();
        String replacementCode = auth.resetPassword("recovery.user", regeneratedCode, newPassword);
        for (char c : newPassword) if (c != '\0') throw new AssertionError("Reset password array was not cleared");
        if (replacementCode.equals(created.recoveryCode()))
            throw new AssertionError("Recovery code was not rotated after password reset");
        auth.login("recovery.user", "Q7!zN4@tC9#pL2".toCharArray());
        boolean oldCodeRejected = false;
        try {
            auth.resetPassword("recovery.user", created.recoveryCode(), "R6!mK2@pW8#xD5".toCharArray());
        } catch (AuthenticationException expected) {
            oldCodeRejected = true;
        }
        if (!oldCodeRejected) throw new AssertionError("Previously used recovery code was accepted twice");

        // Migrate a v1.2 legacy users.csv row (five columns, no recovery verifier).
        Path legacyData = Files.createTempDirectory("sentinel-legacy-user-recovery");
        String legacySalt = PasswordUtil.newSaltHex();
        char[] legacyPassword = "L8#qT5!mV2@zN7".toCharArray();
        String legacyHash = PasswordUtil.deriveHashHex(legacyPassword, legacySalt);
        java.util.Arrays.fill(legacyPassword, '\0');
        Files.writeString(legacyData.resolve("users.csv"),
                "user_id,username,role,salt_hex,password_hash_hex\n"
                        + "USR-LEGACY1,legacy.user,ANALYST," + legacySalt + "," + legacyHash + "\n");
        AuthService legacyAuth = new AuthService(new FilePersistenceManager(legacyData));
        legacyAuth.login("legacy.user", "L8#qT5!mV2@zN7".toCharArray());
        String migratedCode = legacyAuth.ensureRecoveryCode("legacy.user");
        if (migratedCode == null) throw new AssertionError("Legacy account did not receive a recovery code");
        AuthService migratedAuth = new AuthService(new FilePersistenceManager(legacyData));
        if (!migratedAuth.allUsers().iterator().next().hasRecoveryCode())
            throw new AssertionError("Legacy recovery enrollment was not persisted");
        migratedAuth.resetPassword("legacy.user", migratedCode, "S5!wP8@cM3#rT6".toCharArray());
        migratedAuth.login("legacy.user", "S5!wP8@cM3#rT6".toCharArray());
    }

    private static void testFeedbackHistoryIsEmptyForNewAnalyst() throws Exception {
        Path data = Files.createTempDirectory("sentinel-feedback-history");
        FilePersistenceManager persistence = new FilePersistenceManager(data);
        AuditLedger ledger = new AuditLedger(data.resolve("audit_ledger.txt"));
        FeedbackManager manager = new FeedbackManager(persistence, ledger);
        if (!manager.feedbackForAnalyst("zaman").isEmpty())
            throw new AssertionError("A new analyst should have an empty feedback history");

        SocAnalyst analyst = new SocAnalyst("USR-TEST001", "zaman", "salt", "hash");
        NetworkAlert alert = new NetworkAlert("ALT-7001", "CICIDS2017", "N/A", "N/A",
                "Network Flow", 0.55, 6, "synthetic test flow");
        alert.setRisk(NetworkAlert.Risk.MEDIUM);
        alert.setAssignedAnalyst(analyst.getUsername());
        alert.setStatus("IN_REVIEW");
        manager.submit(analyst, alert, "UNSURE", 33,
                "Available flow features do not provide enough evidence for a confident verdict.");
        if (manager.feedbackForAnalyst("zaman").size() != 1)
            throw new AssertionError("Submitted feedback did not appear in the analyst's history");
        if (!manager.feedbackForAnalyst("another.analyst").isEmpty())
            throw new AssertionError("Feedback history was not filtered by analyst identity");
    }

    private static void testConsoleInputCancellation() {
        // Simulate the administrator setup flow: username, rejected password, then
        // :cancel at the password retry prompt. The next menu must still be readable.
        String scriptedInput = "valid-admin\nshort\n:cancel\nmain-menu-choice\n";
        ConsoleInput input = new ConsoleInput(
                new java.io.ByteArrayInputStream(scriptedInput.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                false, false);
        if (!"valid-admin".equals(input.readLine("", false)))
            throw new AssertionError("Console input did not return the administrator username");
        if (!"short".equals(input.readLine("", true)))
            throw new AssertionError("Console input did not return the rejected password for policy validation");
        boolean cancelled = false;
        try {
            input.readLine("", true);
        } catch (InputCancelledException expected) {
            cancelled = true;
        }
        if (!cancelled) throw new AssertionError("The :cancel command did not cancel a password retry prompt");
        if (!"main-menu-choice".equals(input.readLine("", false)))
            throw new AssertionError("Console input did not continue at the main menu after password cancellation");
    }

}
