# SOC Radar — Detection Posture Management

An interactive browser-only portfolio demo for SOC and detection engineering. No credentials, backend, installation or external API required. The synthetic Fusion SOC Lab includes 41 rules, 11 source records and 48 selected Enterprise ATT&CK parent technique families spanning 12 tactics.

## Run
Open `index.html` in a browser, or run `python -m http.server 8000` and visit http://localhost:8000. All application files are static. No customer data is included; imported CSV stays in memory in the visitor's browser and is lost on refresh.

## Publish on GitHub Pages
Upload these files to a public repository, then go to Settings → Pages → Build and deployment → Deploy from a branch → main → /(root) → Save. The published URL appears in Pages settings. Do not publish or import real customer data. The public site has no authentication, and no real SIEM connector.

## Features
- Overview and readiness metrics derived from data (not hardcoded KPI values).
- Scrollable interactive ATT&CK matrix and technique detail drawer.
- Searchable rule inventory and editable self-reported rule evidence; recalculates metrics.
- Source health inventory, synthetic field coverage and ingestion lag.
- Prioritized detection gaps with recommended actions and links to MITRE.
- Client-side CSV import, sample CSV download, JSON assessment and CSV export.
- Browser print/PDF overview and synthetic demo reset.

## Methodology and limits
The denominator is **48 selected technique families**, not the entire ATT&CK matrix. Sub-technique IDs roll up to parent IDs. Each selected family has one assigned tactic for display; multi-tactic relationships and full ATT&CK scope are not modeled. Mapping is supplied by the rule inventory, not inferred from SPL.

A family is classified as validated if at least one mapped rule is enabled, its source status is Healthy, fields are marked yes, and tested is marked yes. This is **self-reported evidence**, not actual attack simulation or proven coverage of every procedure. Partial means an enabled mapped rule lacks evidence; disabled only means mapped rules exist but none enabled; unmapped means no rule mapped within this scoped catalog. Coverage is validated family count divided by 48. A separate mapped metric counts all families with rules. Missing or unknown telemetry blocks validation. Imported CSV source statuses start Unknown, deliberately preventing inflated validation. Priority is a transparent heuristic: selected higher-impact tactics receive four points; unmapped three, disabled two, partial one. This is not a CVSS or risk score.

CSV columns: `name,mitre,source,status,fields,tested,severity`. Status enabled/disabled; evidence yes/no/unknown; severity critical/high/medium/low. Source health from import is not automatically asserted; a user can record self-reported health evidence in Telemetry. There is no live Splunk integration, no automated rule generation, and no production assurance.

## Tests
`node --test tests/engine.test.js` runs the dependency-free engine tests. The engine and JavaScript syntax are tested locally; full browser visual QA should be performed after Pages deployment.

## Reference
Technique IDs/names based on MITRE ATT&CK Enterprise: https://attack.mitre.org/. This project is an independent demo, not affiliated with MITRE or Splunk.

## Roadmap
Approved on-premises Splunk read-only integration, full versioned ATT&CK catalog, audited test evidence and telemetry mapping, and enterprise access control.
