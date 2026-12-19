# sample-workspace

The only directory AgentSentinel's simulated quarantine may touch (`QUARANTINE_ROOT`).

- `payments-api/`, `infra-tools/`: small sample files named in the simulated scenarios. When a critical
  alert points at one of them, quarantine **copies** it to `.quarantine/<alert_id>/` with a
  `.quarantined` marker. The original is never deleted or modified.
- Paths that are absolute, contain `..`, pass through a symlink or resolve outside this folder are
  rejected; the flag is still recorded in the `responses` table.
- `.quarantine/` is generated and git-ignored.
