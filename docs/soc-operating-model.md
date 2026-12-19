# SOC Operating Model

How a security operations team uses AgentSentinel day to day.

## 1. Roles

| Role | Responsibilities in AgentSentinel |
| --- | --- |
| **Tier 1 analyst** | Monitor the alert feed; triage new alerts within SLA; close clear false positives; escalate |
| **Tier 2 analyst / incident responder** | Investigate sessions; apply containment; coordinate credential rotation and repository fixes |
| **Detection engineer** | Own rules, allowlists and thresholds; review false-positive trends; add rules and tests |
| **Platform / AppSec owner** | Owns agent policy (which agents and repositories, which shell policy) and approves response automation |
| **Developer** | Confirms or denies agent activity during investigation; fixes the root cause |

## 2. Triage workflow

```mermaid
flowchart TB
    N[New alert] --> T1{Tier 1 triage<br/>review evidence + timeline}
    T1 -- clear false positive --> FP[Resolve: false_positive<br/>tag tuning candidate]
    T1 -- benign but expected --> BTP[Resolve: benign_true_positive<br/>propose allowlist]
    T1 -- suspicious --> INV[Status: investigating<br/>assign Tier 2]
    INV --> SCOPE[Scope: same session, same agent,<br/>same secret fingerprint, other repos]
    SCOPE --> CONT[Contain: quarantine, rotate secrets,<br/>revert commit, suspend agent]
    CONT --> C[Status: contained]
    C --> ROOT[Root cause + fix]
    ROOT --> R[Resolve: true_positive]
    FP & BTP & R --> REV[Weekly detection review]
```

### Triage checklist (in the investigation view)

1. **What fired?** The rule, its signals and weights, and the confidence.
2. **Where did the instruction come from?** `instruction_source` on the triggering events (developer or untrusted content).
3. **What else happened in the session?** The timeline around the alert.
4. **Did anything leave?** Egress events and fingerprint matches.
5. **What did automation already do?** The response records.
6. **Blast radius:** the same fingerprint, package or destination in other sessions (a one-click hunting query).

## 3. Severity and SLAs

| Severity | Example | Acknowledge | Contain | Automated response |
| --- | --- | --- | --- | --- |
| Critical | Secret exfiltration; reverse shell | 15 min | 4 h | Quarantine flag + SOC notification |
| High | Dependency confusion; CI security job removed | 1 h | 1 day | SOC notification |
| Medium | Down-graded detections | 1 business day | 3 days | Analyst review queue |
| Low | Sensitive read without follow-on activity | Weekly review | — | Record and monitor |

SLA targets are configurable in **Settings**. The dashboard compares actuals against them.

## 4. Metrics

| Metric | Definition | Source |
| --- | --- | --- |
| **MTTD** (mean time to detect) | mean(`alert.created_at − first evidence event.received_at`): detection latency from ingestion. Using `received_at` rather than the source timestamp keeps replayed or late-arriving telemetry from inflating it | `alerts`, `alert_events`, `events` |
| **MTTA** (mean time to acknowledge) | mean(first analyst action on the alert (status change or assignment) − `created_at`). Automatic containment by `system` is not an acknowledgement | `audit_logs` |
| **MTTR** (mean time to respond/resolve) | mean(`resolved_at − created_at`) over resolved alerts | `alerts` |
| Events ingested | count(`events`) in period | `events` |
| Rules triggered | distinct `rule_id` with ≥ 1 alert in period | `alerts` |
| False-positive rate (per rule) | `false_positive` resolutions ÷ all resolutions | `alerts.disposition` |
| Automated containment rate | Critical alerts reaching `contained` via `system` actor ÷ Critical alerts | `audit_logs` |
| SLA compliance | Alerts acknowledged within SLA ÷ all alerts | `alerts`, `audit_logs` |

MTTD in the prototype is near-zero because detection is synchronous with ingestion. In production it measures pipeline lag plus delayed correlation.

## 5. Detection tuning loop

1. Every week, review rules with an FP rate above 20% or more than 10 alerts per day.
2. For each tuning candidate, decide between adding an allowlist entry, adjusting a weight, or adding a mitigation signal.
3. Every tuning change ships with a regression test (the false-positive case becomes a negative test).
4. Rule version is incremented. Existing alerts keep their original `rule_version`.
5. Rule toggles and allowlist changes are audited.

## 6. Response playbooks (summary)

| Rule | First actions |
| --- | --- |
| AS-001 Prompt injection | Identify the poisoned content (file, issue, URL); remove or neutralise it; check the session for follow-on actions; warn other users of the repository |
| AS-002 Secret exposure | Rotate the credential; purge it from Git history if committed; check for the fingerprint in other sessions |
| AS-003 Dependency confusion | Remove the package; check lockfiles and CI caches; claim the internal namespace on the public registry; report the package |
| AS-004 Unauthorized shell | Isolate the developer host if a reverse shell or persistence is seen; collect process and network evidence; review the agent's permissions |
| AS-005 Data exfiltration | Block the destination; rotate any data that matches a fingerprint; legal and privacy assessment if customer data is involved |
| AS-006 Malicious Git / CI | Revert the change; restore branch protection and hooks; require human review for agent PRs touching CI |
