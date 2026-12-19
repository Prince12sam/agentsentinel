# Dashboard & Design System

The visual direction comes from the reference SOC dashboard: a near-black charcoal canvas, compact analytical cards with thin borders, muted teal and green accents, and high information density. AgentSentinel uses its own brand, iconography and content. The reference sets the *style*, not the product.

**Source of truth:** the Figma file [AgentSentinel – SOC Dashboard](https://www.figma.com/design/8aAjdDEDZQOiwi88eFV9he) (private: it needs Figma access; the screenshots in the README show the built screens). It has two pages:

- `Dashboard`: all nine screens side by side, in nav order. Every screen is 1440 × 900 except Alert Detail, which scrolls.

  | Frame | Size |
  | --- | --- |
  | `Dashboard — 1440` | 1440 × 900 |
  | `Alerts — 1440` | 1440 × 900 |
  | `Alert Detail — ALT-0001` | 1440 × 1724 |
  | `Threat Hunting — 1440` | 1440 × 900 |
  | `Detection Rules — 1440` | 1440 × 900 |
  | `Investigations — 1440` | 1440 × 900 |
  | `Agents — 1440` | 1440 × 900 |
  | `Reports — 1440` | 1440 × 900 |
  | `Settings — 1440` | 1440 × 900 |

- `Foundations`: icon components plus the `NavItem`, `CardHeader`, `SeverityBadge`, `StatusPill`, `Button`, `Dropdown`, `Checkbox`, `Toggle`, `AlertRow` and `TimelineEvent` components. The file's local variables (collection *AgentSentinel Tokens*) and text styles hold the tokens below.

The Tailwind config in `frontend/tailwind.config.ts` mirrors those variables one-to-one. All numbers in the Figma file are **illustrative design data**. The built dashboard must render API data.

## 1. Design principles

1. **Density with hierarchy.** Many panels, one clear focal point: the critical-alert count and the latest threats.
2. **Colour means something.** Severity colours are only used for severity. Teal is for interaction and healthy states. Everything else is greyscale.
3. **Every number is clickable.** A metric links to the filtered alert or event list behind it.
4. **Real data only.** Panels render API data; empty states say "No data in this period" and never show placeholder numbers.
5. **Evidence over decoration.** IDs, hashes and paths use the monospace face so they can be copied and compared.

## 2. Tokens

### Colour

| Token | Hex | Use |
| --- | --- | --- |
| `bg/canvas` | `#0B0D0E` | App background |
| `bg/sidebar` | `#0E1012` | Navigation rail |
| `bg/surface` | `#131618` | Cards |
| `bg/surface-raised` | `#1A1E21` | Hover, table header, inputs |
| `border/subtle` | `#22272B` | Card borders, dividers |
| `border/strong` | `#2E353A` | Inputs, focused card |
| `text/primary` | `#E6EBED` | Headings, values |
| `text/secondary` | `#9BA5AB` | Labels |
| `text/muted` | `#626C72` | Axis labels, captions |
| `accent/teal` | `#1FC7A8` | Primary interaction, active nav, links, "open" status |
| `accent/teal-soft` | `#0E3B35` | Active nav background, selected rows, funnel fill |
| `accent/green` | `#3DC95C` | Resolved, healthy, positive trend |
| `severity/critical` | `#E5484D` | Critical |
| `severity/high` | `#F2703A` | High |
| `severity/medium` | `#F2B23A` | Medium, "investigating" |
| `severity/low` | `#E3D35A` | Low |
| `severity/info` | `#5B9BD5` | Informational, "contained" |

Translucent tokens carry their alpha **inside the variable**, so they are never a paint-level opacity on a solid token. Figma drops a paint opacity applied to a bound variable inside nested instances. Tailwind uses the same RGBA values.

| Token | Value | Use |
| --- | --- | --- |
| `severity/*-soft` | severity colour at 14% alpha | Badge backgrounds, evidence highlights, danger button |
| `severity/critical-line` | `#E5484D` at 40% alpha | Borders on evidence rows and the danger button |
| `accent/green-soft` | `#3DC95C` at 15% alpha | Success status circles |

### Typography

| Token | Font | Size / line height | Weight | Use |
| --- | --- | --- | --- | --- |
| `display` | Barlow | 32 / 36 | 600 | Hero numbers (donut centre) |
| `metric` | Barlow | 24 / 28 | 600 | KPI values |
| `title` | Barlow | 20 / 28 | 600 | Page title |
| `card-title` | Barlow | 14 / 20 | 600 | Card headers |
| `body` | Barlow | 13 / 18 | 400 | Table cells, list items |
| `label` | Barlow | 12 / 16 | 500 | Labels, legends |
| `caption` | Barlow | 11 / 14 | 400 | Axis, timestamps |
| `mono` | JetBrains Mono | 12 / 16 | 400 | IDs, hashes, paths, commands |

Barlow's slightly condensed, technical letterforms suit dense operational UIs. Fallback: `system-ui`.

### Spacing, radius, elevation

- 4 px base grid: `4, 8, 12, 16, 20, 24, 32`.
- Card padding 16. Gap between cards 12.
- Radius: cards 6, badges 4, buttons 6, pills 999.
- No drop shadows. Elevation comes from surface colour and border only.

### Layout

- Desktop frame **1440 × 900**. Sidebar rail 84 px; header 64 px; content padding 20 px.
- Dashboard grid: 4 columns of 320 px on 1440 px, with 12 px gutters. The top band is 532 px tall: column 1 stacks 220 + 300; columns 2–3 stack a 136 px KPI strip over two 384 px panels; column 4 stacks 300 + 220. The bottom row is 252 px.
- Breakpoints: ≥ 1440 four columns · 1024–1439 three · < 1024 two (the dashboard is desktop-first).

## 3. Components

| Component | Variants / notes |
| --- | --- |
| `Card` | Header (icon, title, kebab menu) plus body; optional footer link "View all →" |
| `SeverityBadge` | critical · high · medium · low · info; soft background + coloured text + 6 px dot |
| `StatusPill` | open · investigating · contained · resolved |
| `KpiStat` | Value, label, optional delta (▲/▼ vs previous period), icon |
| `DonutChart` | Centre total; legend on the right; segment click filters |
| `Funnel` | Events → findings → alerts → contained, using the reference's stacked-ellipse funnel |
| `TrendChart` | Line or area (Recharts); teal area fill at 12% |
| `RankedList` | Label, value, thin bar (MITRE tactics, top agents) |
| `SlaBar` | Target marker plus actual bar; red when actual > target |
| `DataTable` | Dense 36 px rows, sticky header, sortable, row click opens detail |
| `NavItem` | Icon + label stacked; active state = teal icon and text + teal-soft background + 2 px left bar |
| `MonoChip` | IDs and hashes with a copy button |

## 4. Dashboard: panel specification

```
┌──────┬───────────────────────────────────────────────────────────────────────────────┐
│      │ Dashboard                          [Last 30 days ▾]  [Replay demo]  (?) 🔔  SB │
│ NAV  ├───────────────────┬───────────────────────────────────────┬───────────────────┤
│      │ 02 Alert          │ 01 Security Overview (KPI strip)      │ 04 Latest Threats │
│      │    Distribution   │  Critical · High · Medium · Total     │  (feed, 4 items)  │
│      │  (donut)          ├───────────────────┬───────────────────┤                   │
│      ├───────────────────┤ 05 Detection      │ 07 MITRE Coverage ├───────────────────┤
│      │ 03 Agent Risk     │    Pipeline       │  (top techniques) │ Monitored Agents  │
│      │    Summary        │  (funnel)         │                   │  (inventory)      │
│      ├───────────────────┼───────────────────┼───────────────────┼───────────────────┤
│      │ SLA Status        │ 06 Remediation    │ MTTR Trend        │ Alert Trend       │
│      │                   │    Status (donut) │                   │ (opened/closed)   │
└──────┴───────────────────┴───────────────────┴───────────────────┴───────────────────┘
```

| # | Panel | Content | Data source |
| --- | --- | --- | --- |
| 01 | Security Overview | Critical, High, Medium and Total alert counts with the delta against the previous period | `/dashboard/summary.alerts` |
| 02 | Alert Distribution | Donut by severity (the Security Overview KPIs act as its legend) plus a ranked list by threat category | `/dashboard/summary.alerts`, `.by_category` |
| 03 | Agent Risk Summary | Top high-risk agents: agent, repository, risk score, top category | `/agents?sort=-risk` |
| 04 | Latest Threats | Last 4 alerts: title, severity, agent, repository, time, status | `/alerts?limit=4&sort=-created_at` |
| 05 | Detection Pipeline | Funnel: events ingested → findings → alerts → contained; caption with MTTD | `/dashboard/summary` |
| 06 | Remediation Status | Donut: open · investigating · contained · resolved | `/dashboard/summary.by_status` |
| 07 | MITRE Coverage | Top techniques with counts; ATT&CK/ATLAS toggle | `/dashboard/mitre` |
| — | Monitored Agents | Agents by vendor (Cursor, Copilot, Claude Code, internal) with counts; repositories monitored | `/agents` |
| — | SLA Status | Target and actual per severity | `/dashboard/summary` + settings |
| — | MTTR Trend | Area chart of MTTR by day | `/dashboard/trends?metric=mttr` |
| — | Alert Trend | Lines: alerts opened vs resolved | `/dashboard/trends?metric=alerts` |

Header controls: a period selector (24 h, 7 d, 30 d, custom), **Replay demo** (calls `/demo/replay`, only shown in demo mode), help, a notification bell with the open Critical count, and the user menu.

## 4a. Alerts feed: specification

Figma frame: `Alerts — 1440`.

| Zone | Content | Behaviour / data |
| --- | --- | --- |
| Severity tabs | All · Critical · High · Medium · Low, each with a count | Sets the `severity` filter; counts come from `/dashboard/summary.alerts` |
| Actions | **Bulk actions** (status change or assign for selected rows), **Export CSV** | Bulk actions is enabled once at least one row is checked |
| Toolbar | Search (`/` shortcut; matches title, evidence, event ID, agent, repository) plus dropdowns for Status, Category, Agent, Repository, Time and Sort | Maps 1:1 to `GET /alerts` query parameters |
| Active filters | Removable chips, *Clear all*, result count and sort order | The default view is Status = not resolved, last 30 days, sorted by risk |
| Table (`AlertRow`) | Checkbox · Severity badge · Title + rule ID and category · Agent ID + vendor · Repository · Risk bar + score · Confidence · Status pill · Primary MITRE technique · Created (relative) · Open chevron | 52 px rows; clicking a row opens Alert Detail; the selected row gets a `accent/teal-soft` tint |
| Pagination | "Showing 1–11 of 43", page buttons | Cursor-based on the API; page numbers are a UI convenience |

## 4b. Alert detail: specification

Figma frame: `Alert Detail — ALT-0001`. This is the investigation view for the AS-005 worked example in [detection-logic §5](detection-logic.md#5-scoring-model).

| Zone | Content | Source |
| --- | --- | --- |
| Back row | Back to alerts; position in the current filtered view with previous/next | Feed state |
| Summary card | Severity stripe, badge, status, copyable alert ID; actions **Assign**, **Change status**, **Mark false positive**, **Run response**; title, plain-language description; score tiles (risk, confidence, evidence events, detection delay); facts row (rule and version, category, agent, user, repository and criticality, session, first event, created, assignee) | `GET /alerts/{id}` |
| Why this fired | One row per signal: name, evidence description, event ID, weight bar; total line showing the raw sum, the clamped confidence and any mitigations | `alert.evidence[]`, `findings[].signals` |
| Session timeline (`TimelineEvent`) | Every event in the correlation window. **Evidence** events are highlighted, and **System** events (alert raised, response executed) are teal. Toggle: all events or evidence only | `timeline[]` |
| Raw event | Normalized or raw JSON of the selected evidence event; keys in teal, redaction markers in red; copy button | `GET /events/{event_id}` |
| MITRE mapping | ATT&CK and ATLAS techniques with framework chip, name and tactic | `alert.mitre_mapping` |
| Automated response | Each action with status icon, outcome and time; policy and idempotency note | `responses[]` |
| Recommended actions | Analyst checklist, with a pivot to a threat-hunting query | Rule playbook ([SOC operating model §6](soc-operating-model.md#6-response-playbooks-summary)) |
| Related alerts | Alerts correlated through the same session or fingerprint | `related_alerts[]` |
| Audit trail | Time, actor (system or analyst), action; hash-chain verification state | `audit[]` |

## 4c. Threat hunting: specification

Figma frame: `Threat Hunting — 1440`.

| Zone | Content | Source / behaviour |
| --- | --- | --- |
| Query bar | Field-based query (`field:value`, `AND` / `OR`, parentheses) with syntax colouring, time range, **Run hunt** | `GET /events` parameters |
| Saved hunts | One-click starter queries: egress to non-allowlisted hosts, secret fingerprint in egress, pipe-to-shell, new registries, hook / CI writes, untrusted instruction source | Stored per user (planned); shipped as defaults |
| Facets | Event type, agent, sensitivity and result with counts; checking a value narrows the query | Aggregations over the current result set |
| Events over time | Hourly histogram of all events, with matches overlaid in teal | `/dashboard/trends?metric=events&interval=hour` plus query |
| Results table | Time, event type, agent, session, resource, sensitivity, linked alert | `GET /events` |
| Event inspector | Selected event's fields, linked alert, **pivots** (same session, same destination, same fingerprint), and **Save as detection draft** | `GET /events/{id}`; a pivot rewrites the query |

## 4d. Detection rules: specification

Figma frame: `Detection Rules — 1440`.

| Zone | Content | Source / behaviour |
| --- | --- | --- |
| KPI strip | Rules enabled, alerts (30 d), average false-positive rate (flags tuning candidates), techniques covered, tests passing | `/rules`, `/dashboard/summary`, CI results |
| Rules table | Enable toggle, ID and name with a description, default severity, alerts (30 d), false-positive rate bar (amber above 15%), version, last hit | `GET /rules`; the toggle calls `PATCH /rules/{id}` and is audited |
| Recent rule changes | Version history with the reason for each change | `rule_versions` (planned) / audit log |
| Rule detail | Enabled state, description, default severity, event types, correlation window, **every signal with its weight (mitigations in green)**, severity bands, MITRE techniques, test status, **View policy YAML**, **Replay last 24 h** | `GET /rules/{id}` |

## 4e. Investigations: specification (built in milestone 4)

Figma frame: `Investigations — 1440`.

| Zone | Content |
| --- | --- |
| KPI strip | Open cases, investigating, average time to contain, closed (30 d), alerts linked |
| Cases table | Case ID, title and scope, severity, number of linked alerts, owner, status, last update; filters by state, assignee and severity; **New case** |
| Case panel | Severity, status, owner; linked alerts; scope chips (agent, session, repository, fingerprint); task checklist; notes thread with a composer |

Backed by the `investigations` and `investigation_alerts` tables ([data model §3a](data-model.md#3a-investigations-built-in-milestone-4)).

## 4f. Agents: specification

Figma frame: `Agents — 1440`.

| Zone | Content | Source |
| --- | --- | --- |
| KPI strip | Monitored, active now, high risk, repositories, events in the last 24 h (labelled *simulated* in v0.1) | `GET /agents` |
| Inventory table | Agent, vendor and version, repositories, active or idle, last seen, events (24 h), open alerts, risk bar | `GET /agents` |
| Agent profile | Identity, risk score and its definition, 7-day risk trend, activity by event type, open alerts, **Hunt this agent**, **Suspend agent** (a policy action that needs approval) | `GET /agents/{id}` (planned), `/events`, `/alerts` |

## 4g. Reports: specification

Figma frame: `Reports — 1440`.

| Zone | Content | Source |
| --- | --- | --- |
| Toolbar | Period (7 d, 30 d, quarter), repository, agent; **Export CSV**, **Export PDF report** | — |
| KPI strip | MTTD, MTTA (critical), MTTR, SLA compliance, automated containment rate, false-positive rate, each with its target or trend | Definitions in [SOC operating model §4](soc-operating-model.md#4-metrics) |
| Alerts by severity, weekly | Stacked bars (critical, high, medium) with weekly totals | `/dashboard/trends?metric=alerts&interval=week&group_by=severity` |
| Alerts by category | Ranked bars | `/dashboard/summary.by_category` |
| False-positive rate by rule | Bars against the 20% review threshold | `alerts.disposition` |
| SLA compliance | Acknowledge and contain compliance per severity against a 90% target | `alerts`, `audit_logs` |
| Coverage by tactic | ATT&CK tactic, rules, techniques, alerts | `/dashboard/mitre` |
| Response actions | Counts and outcomes per action type | `responses` |

## 4h. Settings: specification (built in milestone 5)

Figma frame: `Settings — 1440`. It shows the *Detection & scoring* section.

| Section | Controls |
| --- | --- |
| Detection & scoring | Alert minimum confidence, severity band thresholds, correlation window, repository criticality tiers |
| SLA targets | Acknowledge and contain targets per severity |
| Allowlists | Egress hosts (exact host or `*.domain`), with what each entry is for |
| Response policy | Severity × action matrix (quarantine, webhook, audit, analyst review, resulting status); toggles for *analyst approval for enforcement* and *quarantine sandbox only* |
| Integrations, API keys, retention, audit log | Separate sections in the settings nav |

A save bar shows the number of unsaved changes. Saving writes a `settings.changed` audit entry with the before and after values.

Built: Detection & scoring, SLA targets, Allowlists, Response policy (matrix, approval toggle, manual actions), Integrations (webhook endpoint, signing, delivery, mock outage toggle, last deliveries received by the mock) and Audit log (latest entries with the hash-chain check). Severity bands and repository tiers are shown read-only; API keys and retention are environment settings and are not editable from the console.

## 5. Navigation

| Nav item | Screen | Key functionality |
| --- | --- | --- |
| Dashboard | Overview | Security posture |
| Alerts | Alert feed | Search; filter by severity, status, category, agent, repository; bulk status change |
| *(from Alerts)* | Alert detail | Header (severity, status, risk, confidence), evidence with signal weights, session timeline, raw JSON, MITRE mapping, responses, audit, actions |
| Investigations | Cases | Group related alerts (planned extension) |
| Threat Hunting | Event search | Query by agent, user, session, event type, sensitivity, free text; pivot from any value |
| Detection Rules | Rules | List, enable/disable, signals and weights, MITRE, hit count and FP rate |
| Agents | Inventory | Agents, versions, repositories, last seen, risk |
| Reports | Metrics | MTTD, MTTR, SLA compliance, FP rate per rule; export |
| Settings | Config | Severity thresholds, SLA targets, allowlists, response policy |

## 6. Accessibility

- Text contrast ≥ 4.5:1 on `bg/surface` (`text/secondary` #9BA5AB on #131618 ≈ 7.2:1; `text/muted` is for non-essential captions only).
- Severity is never conveyed by colour alone; badges always carry text.
- Charts have a table fallback (the "View data" item in the card menu).
- Visible focus ring: 2 px `accent/teal`.
