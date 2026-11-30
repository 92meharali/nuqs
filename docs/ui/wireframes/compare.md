<!-- Wireframe for comparing two saved scans. -->

# Compare

```text
┌──────────────┬──────────────────────────────────────────────┐
│ NUQS         │ Compare scans                                │
│ Home         │ Baseline Nov 28  ↔  Office scan Nov 30       │
│ Scans        ├──────────────────────────────────────────────┤
│ Checks       │ New (2)                                      │
│              │  + Add security headers · 192.168.1.10       │
│              │  + Anonymous FTP · 192.168.1.12              │
│              │                                              │
│              │ Fixed (1)                                    │
│              │  − Telnet open · 192.168.1.10                │
│              │                                              │
│              │ Still open (6)                               │
│              │  = Update OpenSSH · 3 hosts                  │
│              │                                              │
│              │ Notes: partial scan / different ports ...    │
└──────────────┴──────────────────────────────────────────────┘
```

Comparison notes explain uncertainty when either scan did not finish or used different targets and ports.

The comparison summary is arranged side by side on wide screens; each column becomes a stacked section on a phone:

```text
┌──────────────────────┬──────────────────────┐
│ New (2)              │ Fixed (1)            │
│ + headers            │ - telnet             │
├──────────────────────┼──────────────────────┤
│ Still open (6)       │ Notes                │
│ = OpenSSH · 3 hosts  │ partial / ports ...  │
└──────────────────────┴──────────────────────┘
```
