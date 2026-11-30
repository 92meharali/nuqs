<!-- Wireframe for creating a scan. -->

# New scan

```text
┌──────────────┬──────────────────────────────────────────────┐
│ NUQS         │ New scan                                     │
│ Home         ├──────────────────────────────────────────────┤
│ Scans        │ Target                                       │
│ Checks       │ ┌──────────────────────────────────────┐     │
│ Settings     │ │ 127.0.0.1, CIDR, range or hostname  │      │
│              │ └──────────────────────────────────────┘     │
│              │ ✓ Target is inside the allowed scope         │
│              │                                              │
│              │ Scan type   ( Quick ) ( Full ) ( Custom )    │
│              │                                              │
│              │ ▸ Advanced                                   │
│              │   Ports · checks · speed · timeout           │
│              │                                              │
│              │                         [ Scan ]             │
└──────────────┴──────────────────────────────────────────────┘
```

Scope validation is shown beside the target before submission. Advanced controls stay folded until requested.
