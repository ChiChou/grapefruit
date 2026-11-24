---
name: mastg
description: >-
  Audit an iOS or Android application against OWASP MASVS/MASTG using
  focused Frida probes and IGF captures, with findings tied to saved evidence.
---

# Mobile security audit

Use the user's target and audit scope. Confirm the device and application when
ambiguous. Choose one project directory for captured evidence and keep custom
Frida scripts beside the report so observations can be reproduced.

IGF provides session, capture, and evidence commands. It has no generic RPC,
`agent`, `device`, `log`, or `history` command. Use Frida or platform tooling for
discovery, static inspection, filesystem access, and custom runtime probes.

## Working loop

1. Identify the target and open an IGF session with `session open --device ID
   --platform ios|android --bundle ID`. Retain its `id`, `pid`, and `identifier`.
2. Use `capture list --session ID` to discover available presets.
3. Select captures or write a focused Frida script for the behavior under test.
   Start the relevant preset with `capture start NAME --session ID`.
4. Exercise the application behavior, stop capture, and query the saved evidence.
5. Record observed behavior, reproduction steps, evidence IDs, and limitations.
   Distinguish untested behavior from verified absence of a weakness.

Work within the user's authorization. Ask when an operation requires additional
scope or would disrupt another active task; do not repeatedly request approval
for already authorized audit steps.

## Selecting evidence

| Area | Investigation |
|------|---------------|
| Storage | Inspect app files, preferences, databases, keychain/keystore, backups, and logging using platform tools or focused scripts. |
| Crypto | Capture crypto operations and inspect algorithms, key sizes, IV generation, and actual key handling. |
| Network | Capture HTTP on Android or NSURL on iOS; inspect traffic, TLS configuration, trust evaluation, and sensitive payloads. |
| Platform | Inspect exported components, deep links, WebViews, IPC, pasteboard, and sensitive UI behavior. |
| Code | Inspect binary protections, dependencies, signing, and runtime errors with suitable static and dynamic tools. |
| Resilience | Assess debug configuration, tamper checks, and root/jailbreak handling against the agreed threat model. |
| Privacy | Capture sensitive API access and correlate it with user actions, consent, and network activity. |

Choose relevant MASTG tests for the platform and agreed assessment level. Verify
test identifiers against the applicable MASTG edition before citing them. Do not
infer severity solely from a count of permissions, a tool's label, or the lack
of observed capture events.

```sh
igf evidence list
igf evidence query crypto --device DEVICE --identifier IDENTIFIER --limit 50
igf evidence query privacy --device DEVICE --identifier IDENTIFIER --limit 50
igf evidence export http --device DEVICE --identifier IDENTIFIER --format har --output traffic.har
```

Evidence queries are bounded previews. Follow `nextBefore` for more records and
export full records or binary attachments when needed. Preserve project/device/
identifier and row IDs in the report. Query completed HTTP requests again after
capture stops because their records update in place.

## Report and cleanup

Write the requested report, defaulting to `mastg-report.md`. Include target,
date, scope, assessment limitations, findings, severity rationale, applicable
MASTG references, reproducible steps, evidence IDs/artifacts, and remediation.
Separate confirmed findings, positive results, and untested items.

Stop captures started for the task, unload custom Frida scripts, and close the
IGF session with `session close ID`. Preserve evidence and scripts for review.
