# SigortaLab — Vulnerable Insurance Claims Portal + DevSecOps Pipeline

> ⚠️ **Warning:** This app is **vulnerable on purpose** and is only for learning. Think of it like OWASP Juice Shop, DVWA or WebGoat. **Do not run it** on a public server or in production. The sample passwords and keys inside are not real, they are lab data.

SigortaLab is a small insurance claims portal written in Flask. The project shows two things together:

1. How **OWASP Top 10** vulnerabilities look in an insecure application.
2. How a **DevSecOps / SSDLC pipeline** (SAST + SCA + DAST + automatic report) catches them.

## Project structure

```
app/              Flask app (vulnerable on purpose) and templates
tests/            pytest tests that prove each vulnerability
scripts/          Script that maps findings to OWASP and builds one report
.github/workflows DevSecOps pipeline (SAST, SCA, DAST, verification, report)
Dockerfile        Used for the container scan (old base image on purpose)
```

## DevSecOps pipeline

Every `push` and `pull_request` runs these jobs in parallel:

| Stage | Tool | What it does |
| --- | --- | --- |
| SAST | Semgrep + Bandit | Scans the source code, creates SARIF and uploads it to the GitHub Security tab |
| SCA | Trivy | Finds known CVEs in `requirements.txt` and misconfigurations in the Dockerfile |
| DAST | OWASP ZAP | Runs a baseline scan against the running app |
| Verification | pytest | Proves that the vulnerabilities can still be exploited |
| Report | `scripts/rapor_uret.py` | Puts all findings into one Markdown report, sorted by risk and mapped to OWASP |

## Vulnerabilities inside

| # | Vulnerability | OWASP Top 10 (2021) | Where |
| --- | --- | --- | --- |
| 01 | Hardcoded JWT secret | A02 Cryptographic Failures | `app.py` |
| 02 | Passwords stored in plain text | A02 Cryptographic Failures | `db_hazirla` |
| 03 | JWT without expiry (no `exp`) | A07 Identification and Authentication Failures | `token_uret` |
| 04 | JWT signature check turned off | A07 / A08 | `aktif_kullanici` |
| 05 | SQL injection (login form) | A03 Injection | `/giris` |
| 06 | Database error shown to the user | A05 Security Misconfiguration | `/giris` |
| 07 | Insecure session cookie (no HttpOnly/Secure/SameSite) | A05 / A07 | `/giris` |
| 08 | IDOR, reading someone else's claim | A01 Broken Access Control | `/hasar/<id>` |
| 09 | Stored XSS (claim description) | A03 Injection | `/hasar/yeni` |
| 10 | No CSRF protection | A01 Broken Access Control | `/hasar/yeni` |
| 11 | SSTI + reflected XSS (search) | A03 Injection | `/ara` |
| 12 | Path traversal | A01 Broken Access Control | `/belge` |
| 13 | Role check trusts a token the user can change | A01 | `/eksper/plaka-sorgu` |
| 14 | OS command injection (`shell=True`) | A03 Injection | `/eksper/plaka-sorgu` |
| 15 | Debug mode on and listening on all interfaces | A05 Security Misconfiguration | `app.run` |
| 16 | Old base image, running as root | A05 / A06 | `Dockerfile` |

## Running it locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r app/requirements.txt
cd app && python app.py        # http://127.0.0.1:5000
```

Sample accounts: `ayse / ayse123`, `mehmet / mehmet123`, `admin / Admin!2026`.

The dependency versions in `app/requirements.txt` are old on purpose, so that the SCA step has something to find.

### Trying a few vulnerabilities

```bash
# SQL injection, log in without a password. Username:  admin' --
# SSTI:
curl 'http://127.0.0.1:5000/ara?q={{7*7}}'      # -> "Aranan: 49"
# Path traversal:
curl 'http://127.0.0.1:5000/belge?dosya=../app.py'
```

### Tests

```bash
pip install -r app/requirements-dev.txt
python -m pytest -q tests
```

## Building the report locally

```bash
# after putting the finding files into one folder:
python scripts/rapor_uret.py <findings_folder> --cikti security-report.md
```

## Why I built this

I wanted to show the secure software development process (SSDLC) from start to end: attack surface analysis, code review, adding SAST/DAST/SCA to CI and reporting the findings in a clear way.

The app's interface and code comments are in Turkish.

## License

MIT, see [LICENSE](LICENSE).
