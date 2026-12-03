<!-- Wireframe for one finding across hosts and scans. -->

# Finding detail

```text
┌──────────────┬──────────────────────────────────────────────┐
│ NUQS         │ Findings / OpenSSH weak algorithm            │
│ Home         ├──────────────────────────────────────────────┤
│ Scans        │ [ HIGH ] [ Confirmed ]                       │
│ Checks       │                                              │
│              │ What we saw                                  │
│              │ ┌────────────────────────────────────────┐   │
│              │ │ exact evidence returned by the check   │   │
│              │ └────────────────────────────────────────┘   │
│              │                                              │
│              │ How to fix it              [Copy fix]        │
│              │ Upgrade OpenSSH and disable the weak ...     │
│              │ References: CVE links                        │
│              │                                              │
│              │ First seen · Last seen                       │
│              │ Affected hosts                               │
│              │ 192.168.1.10:22                 [Check again]│
└──────────────┴──────────────────────────────────────────────┘
```

Evidence is presented verbatim and escaped. Inferred findings use the same layout but clearly label their confidence.
