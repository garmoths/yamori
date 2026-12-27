# Use it from the terminal

[Back to the README](../README.md)

```bash
yamori connect https://siem.example.com:8787
```

This signs in once and stores a key that lasts 90 days, never the password. Then:

| Command | What it does |
|---|---|
| `yamori top` | All open alerts, live. Enter shows the evidence, `r` resolves, `f` marks a false alarm, `/` searches |
| `yamori status` | A short summary. Ends with exit code 3 while a critical alert is open |
| `yamori alerts -level high` | Lists alerts |
| `yamori show 3fa9c1d2` | One alert with its evidence |
| `yamori close -false-alarm -note "backup job" 3fa9c1d2` | Closes alerts |
| `yamori search 'user:root sshd'` | Searches events |

Every listing takes `-json`. Scripts can set `YAMORI_URL`, `YAMORI_KEY` and `YAMORI_PIN` instead of connecting. With `LANG=tr_TR.UTF-8` or `YAMORI_LANG=tr` the terminal speaks Turkish.
