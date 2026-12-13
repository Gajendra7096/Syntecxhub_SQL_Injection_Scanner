# Simple SQL Injection Scanner

A small Python script that tests web inputs for common SQL injection patterns.
It sends a few crafted requests, looks for signs of injection, and saves the
results.

> **Authorized testing only.** Use it on localhost, DVWA, or apps you own or
> have written permission to test. Scanning other people's systems is illegal.

## Files

```text
scanner.py    the scanner
demo_app.py   intentionally vulnerable local app for testing
README.md     this file
```

No extra packages are needed. Python 3.10+ works.

## Try it

Terminal 1:

```powershell
python demo_app.py
```

Terminal 2:

```powershell
python scanner.py "http://127.0.0.1:8000/vulnerable?id=1"

# safe endpoint - should show no findings
python scanner.py "http://127.0.0.1:8000/safe?id=1"
```

If you run `python scanner.py` without a URL, it simply asks:

```text
Target URL:
```

## What it checks

- **Error-based** - sends quotes/broken syntax and matches database error text.
- **Boolean-based** - compares TRUE/FALSE responses with the normal page.
- **UNION-based** - tries `UNION SELECT` with 1-6 columns and a random marker.
- **Time-based** - tries `SLEEP` / `pg_sleep` / `WAITFOR` and measures the delay.

All four run automatically, one parameter at a time (with a small thread pool).

## Input options

Only a URL is required. Everything else is optional:

```powershell
# POST form
python scanner.py "http://127.0.0.1:8000/login" --post "username=admin&password=x"

# DVWA needs a session cookie
python scanner.py "http://127.0.0.1/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" ^
  --cookie "PHPSESSID=abc123; security=low"

# local demo with faster requests
python scanner.py "http://127.0.0.1:8000/vulnerable?id=1" --rate 20 --workers 4
```

| Option | Default | Meaning |
|---|---|---|
| `--post` | none | test form fields instead of query string |
| `--cookie` | none | send a Cookie header |
| `--workers` | 4 | parallel parameter scans |
| `--rate` | 5 | requests per second |
| `--timeout` | 10 | request timeout in seconds |
| `--allow` | none | allow a non-local lab host |
| `--authorized` | off | confirm permission for allow-listed hosts |

## Safety rules

- `localhost`, `127.0.0.1` and `::1` are allowed by default.
- Any other host is blocked unless you pass both `--allow HOST` and
  `--authorized`. Redirects are checked too.
- Requests are evenly rate-limited and time-based checks run one at a time.
- The scanner only looks for indicators. It does not dump data or brute force
  logins.

For an authorized lab machine:

```powershell
python scanner.py "https://lab.local/app?id=1" --allow lab.local --authorized
```

## Results

After every scan you get a console summary plus two files:

```text
results/
  scan_20261213_101500.json   full result (target, findings, request count)
  scan_20261213_101500.log    plain text summary
```

## Limitations

- Time-based tests are noisy on slow networks; use `--rate 2` and run when the
  target is quiet.
- Only query strings and flat form bodies are tested. JSON, headers and multipart
  forms are not supported.
- A clean result does not prove the app is safe. Manual testing may still find
  issues.

## Disclaimer

This tool is for learning and authorized security testing only. You are
responsible for having permission to test a target. The author is not liable for
misuse.
