# DevSecOps Security Platform — Database Reverse Engineering

## Tables inferred from source code

| Table | Purpose | Evidence in code |
|---|---|---|
| `findings` | Semgrep/source-code findings, lifecycle status, AI remediation, approval and ticket fields | `processor/lifecycle.py`, processor API, Excel/report queries |
| `dependency_findings` | OWASP Dependency-Check CVE/package findings, version intelligence, false-positive state, lifecycle | `OWASPProcessor/lifecycle.py`, report and Excel queries |
| `outdated_libraries` | Outdated package and end-of-life tracking, recommended upgrade, lifecycle | `OWASPProcessor/outdated_processor.py` |
| `ai_remediation_cache` | Cached AI dependency remediation keyed by CVE | `OWASPProcessor/ai_service.py` |
| `eol_catalog` | Product/version-cycle lifecycle metadata | `common/eol_sync.py`, outdated processor |
| `dependency_scan_exceptions` | Dependency scan failure/exception records and AI owner guidance | `OWASPProcessor/dependency_exception_processor.py` |

## Important limitations

- The uploaded code does not include a database migration, SQLAlchemy declarative model, or authoritative schema dump. The SQL file is therefore a **reverse-engineered baseline**, not a guaranteed byte-for-byte reconstruction of the live database.
- Some columns are included because report/API queries reference them (for example, ticket and approval fields). Confirm whether your deployed database has additional columns, constraints, triggers, or indexes.
- The code identifies findings by fingerprint/hash and uses organization/repository/branch as lifecycle scope. The script creates uniqueness on each finding hash/fingerprint; validate this against the live DB before applying if the same fingerprint can intentionally exist in multiple tenant scopes.
- Apply first to a disposable PostgreSQL database and compare `information_schema` output. Do not run against production without backup and migration review.

## Apply to a new development database

```bash
createdb devsecops_security
psql -d devsecops_security -v ON_ERROR_STOP=1 -f devsecops_security_schema.sql
```

Use a secret manager or environment variable for `DATABASE_URL`; never commit the password into source.
