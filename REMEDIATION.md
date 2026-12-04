# Remediation guide

Fix these on a branch, one pull request per category, so the history tells the story. Each item says what's wrong and what the fix looks like. Write the code yourself: being able to explain each fix is the point.

## SAST (app/main.py)

| Issue | Why it matters | Fix |
|---|---|---|
| SQL injection in `/devices/<device_id>` | `x' OR '1'='1` returns data it shouldn't. On a medical device backend that's patient data. | Parameterized query: `conn.execute("... WHERE id = ?", (device_id,))` |
| Command injection in `/diagnostics/ping` | `host=127.0.0.1;cat /etc/passwd` runs arbitrary commands. | Validate `host` with `ipaddress.ip_address()` and call `subprocess.run(["ping", "-c", "1", host])` without `shell=True`. |
| Unsafe YAML in `/config` | `yaml.Loader` can build arbitrary Python objects, which can lead to remote code execution. | `yaml.safe_load(request.data)` |
| `debug=True` | The Werkzeug debugger gives anyone a Python shell. | Remove it, or read it from an env var that defaults to off. |

## Secrets

| Issue | Fix |
|---|---|
| `TELEMETRY_API_KEY` and `SECRET_KEY` are hardcoded | Read them with `os.environ[...]`; in production they'd come from AWS Secrets Manager or Vault. In real life you'd also **rotate** a leaked key, since it stays in git history. |

## SCA (app/requirements.txt)

Upgrade to current versions: Flask 3.x, Werkzeug 3.x, Jinja2 3.1.x, PyYAML 6.x, gunicorn 22+. Let Flask pull its own matching dependencies, then rerun the app tests.

## Container (Dockerfile)

| Issue | Fix |
|---|---|
| Old base image | Use `python:3.12-slim` (or a distroless image) |
| Runs as root | `RUN useradd --create-home appuser` then `USER appuser` |
| No health check | `HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')"` |

## IaC (infra/main.tf)

| Issue | Fix |
|---|---|
| Public bucket | Remove the `public-read` ACL and add `aws_s3_bucket_public_access_block` with all four settings `true` |
| No encryption | Add `aws_s3_bucket_server_side_encryption_configuration` (KMS) |
| No versioning or logging | Add `aws_s3_bucket_versioning` and `aws_s3_bucket_logging` |
| SSH open to `0.0.0.0/0` | Remove the rule (use SSM Session Manager) or restrict it to a known CIDR |

Some Checkov findings may not be worth fixing for a demo (for example cross-region replication). Don't just delete them: add them to `policy.json` with a reason, an owner and an expiry date. That's risk acceptance, and it's a good interview talking point.

## DAST (headers)

Add an `@app.after_request` hook that sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store` on API responses.
