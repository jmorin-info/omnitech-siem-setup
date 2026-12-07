---
name: Detection change
about: Propose a new detection or change an existing one
title: "[Detection] "
labels: detection
---

## Behavior to detect

<!-- Attack or abuse scenario, in one or two sentences. -->

## MITRE ATT&CK mapping

- Technique(s):
- Tactic(s):

## Required telemetry

- Sources and normalized fields (`event_source`, `event_action`, `user`, `host`...):
- Telemetry already collected: yes / no (details)

## Proposed logic

<!-- Query, threshold, window, grouping. Existing detection changed, if any. -->

## Validation

- Noise measured on history (period, number of matches):
- Positive test case (synthetic event or controlled scenario):
- Expected negative case (legitimate activity that must not alert):

## Expected response

- Severity and routing (console, digest, immediate mail):
- SOAR action: none / simulation / block (justify)
