<!-- Wireframe for live scanning while hosts and checks arrive. -->

# Live scan

```text
┌──────────────┬────────────────────────────────────────────┐
│ NUQS         │ Office scan                    [Stop]      │
│ Home         │ Finding hosts · 38% · about 20s left       │
│ Scans        │ [██████████░░░░░░░░░░░░]                   │
│ Checks       │ Hosts 2 · Checks 5/12 · Findings 1         │
│              ├────────────────────────────────────────────┤
│              │ 192.168.1.10 · 3 services · 1 finding      │
│              │ 192.168.1.12 · 2 services · checking       │
│              │ Latest: running HTTP header check          │
└──────────────┴────────────────────────────────────────────┘
```

Hosts and findings append without a reload. Stopping keeps the partial report.
