# Google AVDH Agentic Review Lane

Source: Google Cloud Blog, "Staying Ahead of Adversarial AI Through Agentic Source Code Review" (2026-08-18), describing Mandiant's Agentic Vulnerability Discovery Harness.

## Adopted Ideas

AVDH's transferable idea is phase separation with deterministic orchestration: threat modeling, entrypoint discovery, context enrichment, hypothesis generation, independent validation, human/expert review, and benchmark grading. APPLEWORM already has stricter Apple-specific runtime gates, so the adaptation is an admission lane before expensive verification, not a replacement for Gate 0.

## APPLEWORM Mapping

- `threat_model/recorded`: boundary, distinct Apple victim/consumer, attacker input, expected Gate-0 artifact, provenance.
- `entrypoint/discovered`: concrete IPC/Mach/XPC/IOKit/parser/handler entrypoint.
- `context/enriched`: caller chain, sinks, sanitizer/bounds context, disasm/source anchor, false-positive refs, skill routing.
- `hypothesis/generated`: bug class, trusted field, sink, cheap filter, oracle, expected artifact, reject-if conditions.
- `hypothesis/validated`: independent checker verdict. This may admit runtime verification; it does not prove a finding.

The hard rule is unchanged: only a runtime artifact in the correct Apple victim/consumer, Target Flag capture, or captured side effect satisfies Gate 0.

## Non-Adopted Ideas

APPLEWORM does not adopt source-review confidence as submission proof, broad untyped agent fan-out, or benchmark semantic similarity grading. Matches must be exact enough to prevent duplicate suppression and false positives from hiding real work.
