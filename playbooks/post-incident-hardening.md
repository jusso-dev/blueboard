---
id: post-incident-hardening
title: Post-incident detection gap & hardening review
scope: general
steps:
  - id: map-mitre-gaps
    stage: triage
    title: Map observed incident MITRE techniques against current detection coverage
    detail: Review the resolved incident's timeline (get_incident_timeline) and alerts. List each MITRE ATT&CK technique observed and identify any pivot or persistence step that had no automated detection rule.
  - id: check-attack-paths
    stage: investigate
    title: Check residual exposure and blast-radius choke points
    detail: Call get_attack_paths and lookup_watchlist for the affected users, devices and service principals. Identify the smallest hardening change that breaks the attack path.
    after: [map-mitre-gaps]
  - id: draft-backtest-rule
    stage: contain
    title: Draft and backtest a custom detection covering the uncovered behaviour
    detail: Write a behavioural KQL rule (no ago()/now()/take) and run backtest_detection over 14–30 days in Defender XDR or Sentinel. Post hit counts, distinct entities and false-positive notes.
    after: [map-mitre-gaps]
  - id: propose-detection
    stage: eradicate
    title: Propose the backtested detection rule for human approval
    detail: File request_action kind create_detection_rule bound to the backtest_id, with MITRE mappings and entity mappings. A human approver decides before anything is published.
    after: [draft-backtest-rule]
    suggested_action: create_detection_rule
  - id: update-memory-watchlists
    stage: record
    title: Record durable baselines in Shared Memory and close hardening actions
    detail: Save any confirmed environment facts or benign baselines via remember (for human verification), note any watchlist updates needed (e.g. high-value asset owners), and record remediation tickets for IT/engineering.
    after: [check-attack-paths, propose-detection]
---

Mirrors Microsoft Perception's closed-loop "Investigate → Close Detection Gaps → Shrink Attack Surface" pattern,
while keeping every detection rule publication and remediation change behind blueboard's backtest binding and
human approval gate.
