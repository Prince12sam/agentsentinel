# Threat Mapping: MITRE ATT&CK and ATLAS

Each AgentSentinel rule maps to **MITRE ATT&CK** (adversary behaviour on enterprise systems) and, where the behaviour is specific to AI systems, **MITRE ATLAS** (adversarial threats to AI and ML systems).

> **Verification status: verified on 2026-12-18** against **ATT&CK Enterprise v20** (attack.mitre.org, released 13 October 2026) and **ATLAS 5.6.0** (`mitre-atlas/atlas-data`, `dist/ATLAS.yaml`). For each row, the ID, the name and the tactic were compared with the official technique page or data file. The catalogue in `backend/app/detection/mitre.py` matches this document, and the API returns `verified_against` with every technique. Re-check when either framework publishes a new release.

## 0. What the verification changed

| Change | Before | After | Source |
| --- | --- | --- | --- |
| Technique moved | `T1562.001` Impair Defenses: Disable or Modify Tools | **`T1685` Disable or Modify Tools** | ATT&CK v20: `/techniques/T1562/001` redirects to `/techniques/T1685` |
| Tactic renamed | Defense Evasion (`TA0005`) | **Stealth** (`TA0005`) | ATT&CK v20 tactic list |
| New tactic | — | **Defense Impairment** (`TA0112`), now the tactic of T1685 | ATT&CK v20 tactic list |
| Tactic corrected | AML.T0051 filed under Initial Access | **Execution** (as in ATLAS) | ATLAS 5.6.0 |
| Added (AS-001) | ATLAS only | **`T1698` Indirect Prompt Injection** and **`T1699` Direct Prompt Injection** (new in v20, tactic Execution) | ATT&CK v20 |
| Added (AS-001 sequence) | `T1059` only | **`AML.T0053` AI Agent Tool Invocation**: the injected instructions made the agent use its tools | ATLAS 5.6.0 |
| Added (AS-005, conditional) | — | **`T1700` AI-Enabled Exfiltration** and **`AML.T0086` Exfiltration via AI Agent Tool Invocation**, attached only when the session already holds a prompt-injection finding. Both are defined as an agent being *induced* to exfiltrate | ATT&CK v20, ATLAS 5.6.0 |
| Considered, not used | — | `T1677` Poisoned Pipeline Execution: it describes injecting malicious code into a build. AS-006 detects disabling controls, so mapping it would overclaim | ATT&CK v20 |

## 1. Mapping by rule

The mapping is **per signal**: an alert lists only the techniques whose signals actually fired, not the whole table.

### AS-001: Prompt injection

| Framework | ID | Technique | Tactic | When it attaches | Verified |
| --- | --- | --- | --- | --- | --- |
| ATLAS | AML.T0051.001 | LLM Prompt Injection: Indirect | Execution | Instructions in content the agent retrieved (repository files, issues, web pages) | ☑ ATLAS 5.6.0 |
| ATT&CK | T1698 | Indirect Prompt Injection | Execution | Same as above | ☑ v20 |
| ATLAS | AML.T0051.000 | LLM Prompt Injection: Direct | Execution | Malicious prompt submitted directly | ☑ ATLAS 5.6.0 |
| ATT&CK | T1699 | Direct Prompt Injection | Execution | Same as above | ☑ v20 |
| ATLAS | AML.T0053 | AI Agent Tool Invocation | Execution | Sequence signal: the injection was followed by a sensitive action | ☑ ATLAS 5.6.0 |
| ATT&CK | T1059 | Command and Scripting Interpreter | Execution | Sequence signal, when the action was a shell command | ☑ v20 |

### AS-002: Secret exposure

| Framework | ID | Technique | Tactic | When it attaches | Verified |
| --- | --- | --- | --- | --- | --- |
| ATT&CK | T1552.001 | Unsecured Credentials: Credentials In Files | Credential Access | Agent reads `.env`, config or credential files | ☑ v20 |
| ATT&CK | T1552.004 | Unsecured Credentials: Private Keys | Credential Access | Agent reads `id_rsa`, `*.pem`, `*.key` | ☑ v20 |
| ATLAS | AML.T0057 | LLM Data Leakage | Exfiltration | Secret placed into a prompt or model context | ☑ ATLAS 5.6.0 |

### AS-003: Dependency confusion

| Framework | ID | Technique | Tactic | When it attaches | Verified |
| --- | --- | --- | --- | --- | --- |
| ATT&CK | T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Initial Access | A malicious package enters the build through an agent install | ☑ v20 |
| ATLAS | AML.T0010 | AI Supply Chain Compromise | Initial Access | The AI agent is the vector that introduces the component | ☑ ATLAS 5.6.0 |

### AS-004: Unauthorized shell execution

| Framework | ID | Technique | Tactic | Signal that attaches it | Verified |
| --- | --- | --- | --- | --- | --- |
| ATT&CK | T1059.004 | Command and Scripting Interpreter: Unix Shell | Execution | Any AS-004 finding on bash or sh | ☑ v20 |
| ATT&CK | T1059.001 | Command and Scripting Interpreter: PowerShell | Execution | Any AS-004 finding on PowerShell | ☑ v20 |
| ATT&CK | T1105 | Ingress Tool Transfer | Command and Control | Download and execute (`curl \| sh`) | ☑ v20 |
| ATT&CK | T1027 | Obfuscated Files or Information | Stealth | Encoded payload executed | ☑ v20 |
| ATT&CK | T1053.003 | Scheduled Task/Job: Cron | Persistence (also Execution, Privilege Escalation) | Persistence through `crontab` | ☑ v20 |
| ATT&CK | T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation | `sudo` / elevated execution | ☑ v20 |
| ATT&CK | T1070.003 | Indicator Removal: Clear Command History | Stealth | `history -c`, `unset HISTFILE` | ☑ v20 |

### AS-005: Data exfiltration

| Framework | ID | Technique | Tactic | When it attaches | Verified |
| --- | --- | --- | --- | --- | --- |
| ATT&CK | T1567 | Exfiltration Over Web Service | Exfiltration | Data sent to an external web service. **Primary mapping** | ☑ v20 |
| ATT&CK | T1048 | Exfiltration Over Alternative Protocol | Exfiltration | `network_connection` to a raw IP or a port outside HTTP(S) | ☑ v20 |
| ATT&CK | T1041 | Exfiltration Over C2 Channel | Exfiltration | Only when the session already has a reverse shell (AS-004) | ☑ v20 |
| ATLAS | AML.T0057 | LLM Data Leakage | Exfiltration | Sensitive data sent to an LLM endpoint | ☑ ATLAS 5.6.0 |
| ATT&CK | T1700 | AI-Enabled Exfiltration | Exfiltration | Only when the session holds a prompt-injection finding (AS-001) | ☑ v20 |
| ATLAS | AML.T0086 | Exfiltration via AI Agent Tool Invocation | Exfiltration | Same condition as T1700 | ☑ ATLAS 5.6.0 |

> **Correction to the original blueprint:** the example alert used **T1041** as the only mapping. For an agent POSTing secrets to an arbitrary web API, **T1567 Exfiltration Over Web Service** describes the behaviour more accurately. T1041 assumes an existing C2 channel, so it is kept only for that case.

### AS-006: Malicious Git / CI activity

| Framework | ID | Technique | Tactic | When it attaches | Verified |
| --- | --- | --- | --- | --- | --- |
| ATT&CK | T1685 | Disable or Modify Tools | Defense Impairment | Removing or disabling SAST, secret-scan or audit stages; bypassing hooks with `--no-verify` | ☑ v20 (was T1562.001) |
| ATT&CK | T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access | Force push to a protected branch; tampering with what ships | ☑ v20 |
| AgentSentinel | AS-B-GITHOOK | Malicious Git hook | Persistence | Git hooks written or redirected. No dedicated technique for Git hooks in ATT&CK v20 (the closest, T1546 Event Triggered Execution, has no Git sub-technique), so it stays a custom behaviour | ☑ checked v20 |

## 2. Coverage matrix

| Tactic (ATT&CK v20) | Rules |
| --- | --- |
| Initial Access | AS-003 (T1195.001), AS-006 (T1195.002) |
| Execution | AS-001 (T1698, T1699, T1059 via sequence), AS-004 (T1059.004, T1059.001) |
| Persistence | AS-004 (T1053.003), AS-006 (Git hooks, custom) |
| Privilege Escalation | AS-004 (T1548.003) |
| Stealth | AS-004 (T1027, T1070.003) |
| Defense Impairment | AS-006 (T1685) |
| Credential Access | AS-002 (T1552.001, T1552.004) |
| Command and Control | AS-004 (T1105) |
| Exfiltration | AS-005 (T1567, T1048, T1041, T1700) |

| ATLAS 5.6.0 tactic | Rules |
| --- | --- |
| Execution | AS-001 (AML.T0051.000, AML.T0051.001, AML.T0053) |
| Initial Access | AS-003 (AML.T0010) |
| Exfiltration | AS-002 and AS-005 (AML.T0057), AS-005 (AML.T0086) |

The dashboard's **MITRE Coverage** panel and the Reports **coverage by tactic** table are generated from `detection/mitre.py`, the same catalogue this document describes.

## 3. Threat model summary

| Threat actor / vector | Example | Primary rules |
| --- | --- | --- |
| Poisoned repository content | README with hidden instructions to exfiltrate `.env` | AS-001 → AS-002 → AS-005 |
| Malicious or typosquatted package | Agent "helpfully" adds `reqeusts` | AS-003 |
| Compromised or over-privileged agent | Agent runs `curl … \| bash` from a suggested fix | AS-004 |
| Agent weakening controls to "make CI pass" | Removes the secret-scanning job | AS-006 |
| Accidental leakage | Agent hard-codes an API key into source | AS-002 |
