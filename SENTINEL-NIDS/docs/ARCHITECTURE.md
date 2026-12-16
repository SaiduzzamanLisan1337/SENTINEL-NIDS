# Architecture: SENTINEL-NIDS

## Separation of training and runtime

```mermaid
flowchart TD
  Admin[Authenticated administrator] --> TP[CicIdsTrainingParser]
  D[Labeled CIC-IDS-2017 CSV / ZIP] --> TP
  TP --> T[ModelTrainer: fit and threshold selection]
  T --> S[ModelStore: versioned properties]
  U[Authenticated analyst] --> G[GenericLogParser / manual flow]
  L[Independent unlabeled logs] --> G
  G --> F[NetworkFlow: canonical features]
  F --> C[AnomalyClassifier: inference]
  S --> C
  C --> B[Likely benign count]
  C --> A[Suspicious incident CSV]
  A --> Q[Bounded handoff to TriageEngine]
  Q --> H[FeedbackManager and adjudication]
  H --> R[AnalystReliabilityService]
  U --> X[Search and export]
  A --> X
```

Training records have a label; runtime records have no label. Both parser adapters implement `FlowParser`, but only the generic adapter is accepted by `NidsService.scan`; a manual flow has no label. Historical v3 detection utilities and the old CIC alert adapter live under `src/test/java` solely to retain legacy regression tests; they are not compiled into the executable JAR. No CIC dataset is embedded in the JAR. Only the trained properties file and independent sample flow log (plus optional pre-scored SOC sample) are embedded.

## Class responsibility and course mapping

| Type | Responsibility |
|---|---|
| MainApp | Main CLI, account bootstrap, authentication session, dispatch and data-directory lock |
| User / SocLeadAdmin / SocAnalyst | Abstract account type, inherited role implementations and polymorphic dashboard methods |
| AuthService / PasswordUtil | Multiple accounts, role authorization, salted PBKDF2, recovery verifiers |
| NetworkFlow | Immutable canonical flow, wrapper ports, validated rates and duration |
| FlowParser | Interface for normalized row streaming |
| CicIdsTrainingParser | Labeled dataset adapter, ZIP/CSV/directory readers |
| GenericLogParser / FlowCsv | Unlabeled CSV/TXT adapter, configurable field names and units |
| ModelTrainer | Streaming Gaussian NB fit and disjoint threshold/test partitions |
| AnomalyClassifier | Encapsulated model, pure statistical prediction |
| ModelStore | Versioned, validated and atomically saved parameters |
| NidsService | Streaming inference and persistent report/history generation |
| NidsConsoleApp | Operational CLI and admin-only training/sensitivity commands |
| FilePersistenceManager | Existing users, feedback, alerts, risk settings and adjudication flat-file store |
| TriageEngine / RiskPolicy | Score-based triage, priority queue, safe iterator removal |
| FeedbackManager / Adjudication | Independent analyst verdicts and lead resolution |
| AuditLedger / Auditable | Hash-linked event log, verification and authorized rotation |

The seven core proposal roles are implemented across the existing project classes: `AdminUser` and `AnalystUser` correspond to `SocLeadAdmin` and `SocAnalyst`; `PersistenceManager` is split between `FilePersistenceManager` and `ModelStore`; the main console controller is split between `MainApp` and `NidsConsoleApp`. Existing roles are not duplicated just to match names.

## Statistical model

For each class c and transformed feature x_j = log(1 + raw_j), calculate sample count, mean mu_cj and population variance v_cj with online Welford updates; apply variance floor. Score a new flow using L_c = log(prior_c) - 0.5 * sum(log(2*pi*v_cj) + (x_j-mu_cj)^2/v_cj). The attack score is exp(L_attack)/(exp(L_attack)+exp(L_benign)), computed using a stable logistic difference. Gaussian independence and distribution assumptions are simplified. Scores are not calibrated real-world probabilities. The selected threshold is optimized for balanced accuracy on a held-out calibration split; users can adjust it.

## Persistence and reliability

File lock prevents concurrent sessions over the same runtime state. Model metadata and all parameters are validated at load; a corrupt override fails closed rather than falling back silently. Reports are written into temporary directories and published after a complete scan. The application stores every flagged incident but transfers only the first 1,000 per scan into the historical SOC in-memory workflow. The first 100,000 unique flagged source IPs per scan are tracked for summary counts; larger cardinality is explicitly marked as capped. Human feedback affects reliability/adjudication, not classifier retraining. No attack labels are available during operational inference.
