---
id: scheduled-threat-brief
title: Scheduled SOC threat & exposure brief
scope: scheduled
steps:
  - id: review-new-intel
    stage: triage
    title: Review new threat intel findings and KEV updates since the last brief
    detail: Call list_ti_findings (status=open), list_ti_watches and list_watchlists. Summarise any new high/critical advisories or CISA KEV additions that match our configured tech stack or high-value assets.
  - id: check-priority-exposures
    stage: investigate
    title: Check top prioritised exposures and attack paths to critical assets
    detail: Call prioritize_exposures (limit=10) and get_attack_paths. Highlight any newly exposed internet-facing or high-value devices and cross-reference owners via lookup_watchlist.
    after: [review-new-intel]
  - id: check-open-queue
    stage: investigate
    title: Summarise open incidents needing human input or pending approvals
    detail: Call list_incidents (view=queue) and list_actions (status=open). Flag stale incidents, pending approvals, or disputed agent verdicts for the incoming shift.
  - id: post-shift-brief
    stage: record
    title: Post the consolidated shift brief and tag owners for follow-up
    detail: Combine intel matches, top exposures and open queue priorities into one concise finding in this thread. Include links to CVEs, watchlists and incidents so analysts can act immediately.
    after: [check-priority-exposures, check-open-queue]
---

Designed for recurring daily or weekday runs via `/schedules` (or on-demand from `/playbooks`). Pulls together
threat intel findings, prioritised Defender Vulnerability Management exposures, watchlist ownership context and open
queue items into a single morning or shift-handover brief.
