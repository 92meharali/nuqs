<!-- Wireframe for completed scan results and the live-scan state. -->

# Scan results

```text
┌──────────────┬──────────────────────────────────────────────┐
│ NUQS         │ Office scan                 [New scan]       │
│ Home         │ 2 new · 1 fixed · 8 still open               │
│ Scans        ├──────────────────────────────────────────────┤
│ Checks       │ [ By fix ] [ By host ] [ All findings ]      │
│              │                                              │
│              │ Severity  Host  Check  Confidence  [Filter]  │
│              │ ┌────────────────────────────────────────┐   │
│              │ │ HIGH  Update OpenSSH   6 findings  3 h │   │
│              │ │ MED   Add headers      2 findings  1 h │   │
│              │ └────────────────────────────────────────┘   │
│              │                                              │
│              │ Live state: Found 2 hosts · Checks 5/12      │
│              │ [██████████████░░░░] Running checks          │
│              │                         [ Stop scan ]        │
└──────────────┴──────────────────────────────────────────────┘
```

The live state occupies the same main region before completion, then turns into the normal three-tab results view. Stopping keeps everything already discovered.
