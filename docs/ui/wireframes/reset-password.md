<!-- Wireframe for the one-time password reset screen. -->

# Set or reset password

```text
┌──────────────────────────────────────────────────────────┐
│ NUQS                                                     │
│ Set or reset password                                    │
│                                                          │
│ Username                                                 │
│ [ username                                             ] │
│ One-time reset code                                      │
│ [ code from an administrator                           ] │
│ New password                                             │
│ [ ••••••••                                             ] │
│ Confirm new password                                     │
│ [ ••••••••                                             ] │
│                                                          │
│ [ Set password ]   [ Back to sign in ]                   │
└──────────────────────────────────────────────────────────┘
```

At `/reset-password`, enter a username, the one-time code issued by an administrator, and a new password. Codes come from `/users` or `nuqs user reset-password <name>`. Errors appear beside the form; success returns to sign-in.

