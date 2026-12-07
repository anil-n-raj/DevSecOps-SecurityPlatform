# DevSecOps Security Platform

An open-source DevSecOps security platform designed to integrate automated source-code and dependency vulnerability scanning into the CI/CD workflow. It combines **Semgrep**, **OWASP Dependency-Check**, Jenkins orchestration, Python-based processing services, PostgreSQL persistence, security reporting, and AI-assisted analysis to help development teams identify, understand, prioritize, and remediate vulnerabilities earlier in the Software Development Life Cycle (SDLC).

> **Portfolio project:** This repository is a sanitized project snapshot. Review deployment endpoints, credentials, configuration values, and Git history before publishing or deploying it in another environment.

## Project Goals

- Integrate security scanning into CI/CD pipelines.
- Scan source code for security issues using Semgrep.
- Identify vulnerable third-party dependencies using OWASP Dependency-Check.
- Process and normalize scanner output through Python services.
- Persist scan findings and related metadata in PostgreSQL.
- Generate security reports for engineering and security teams.
- Provide AI-assisted explanations and remediation guidance where configured.
- Support scan lifecycle, exception handling, and dependency/version analysis.

## High-Level Workflow

```mermaid
flowchart LR
    A[Developer / Source Repository] --> B[Jenkins Pipeline]
    B --> C[Repository Checkout / Cache]
    C --> D[Semgrep SAST Scan]
    C --> E[OWASP Dependency-Check]
    D --> F[Semgrep Processor API]
    E --> G[OWASP Processor API]
    F --> H[Shared Processing Modules]
    G --> H
    H --> I[(PostgreSQL)]
    H --> J[Reports / Notifications]
    H --> K[AI-Assisted Analysis]
    I --> L[Security Reporting / Review]
    J --> L
    K --> L
```

The exact endpoints, credentials, scanner installation paths, and service configuration are environment-specific and must be configured for your deployment.

## Repository Structure

The repository is organized into two main project folders.

```text
.
├── DevSecOps/
│   ├── Jenkins/
│   │   ├── SecurityScanCE.groovy
│   │   └── SecurityScan-AQA.groovy
│   └── Config/
│       └── organizationsCE.json
│
├── DevSecOps-SecurityPlatform/
│   ├── common/
│   │   ├── postgres.py
│   │   ├── report_service.py
│   │   ├── excel_service.py
│   │   ├── email_service.py
│   │   ├── mail_templates.py
│   │   ├── bugzilla_service.py
│   │   └── eol_sync.py
│   │
│   ├── processor/
│   │   ├── app.py
│   │   ├── parser.py
│   │   ├── lifecycle.py
│   │   ├── fingerprint.py
│   │   ├── ai_client.py
│   │   ├── ai_semgrep_service.py
│   │   ├── postgres.py
│   │   └── requirements.txt
│   │
│   └── OWASPProcessor/
│       ├── app.py
│       ├── parser.py
│       ├── lifecycle.py
│       ├── outdated_processor.py
│       ├── outdated_library_ai.py
│       ├── package_classifier.py
│       ├── dependency_exception_processor.py
│       ├── exception_ai.py
│       ├── ai_service.py
│       ├── ai_client.py
│       ├── postgres.py
│       ├── resolvers/
│       │   ├── nuget_resolver.py
│       │   └── version_resolver.py
│       └── requirements.txt
│
├── docs/
│   └── database/
│       ├── devsecops_security_schema.sql
│       ├── DevSecOps-DB-Reverse-Engineering-Notes.md
│       └── DevSecOps-DB-ERD.md
│
└── README.md
```

*The `docs/database/` directory is the recommended location for the database artifacts. Add those files to the repository if they are not already present.*

### 1. `DevSecOps/` — CI/CD Orchestration

This folder contains the Jenkins pipeline definitions and scan configuration used to coordinate security scanning.

**Jenkins/**
- `SecurityScanCE.groovy` — pipeline for the configured repository security scan workflow.
- `SecurityScan-AQA.groovy` — pipeline definition for the configured AQA scan workflow.

**Config/**
- `organizationsCE.json` — sample organization/repository scan configuration, including enabled state, notification recipients, exclusions, branches, and scan strategies.

The pipeline workflow can include retrieving repository access credentials from a secrets manager, loading scan configuration, checking out or caching repositories, running scanners, and submitting reports to the processing APIs.

### 2. `DevSecOps-SecurityPlatform/` — Security Processing Services

This folder contains the Python components that process scan results and support the platform's security reporting workflow.

**`common/` — Shared Services**
- PostgreSQL connectivity and shared database functions.
- Report and Excel generation.
- Email delivery and mail templates.
- Bug-tracking integration utilities.
- End-of-life (EOL) data synchronization.

**`processor/` — Semgrep Processing**
- FastAPI application and processing endpoints.
- Semgrep result parsing and lifecycle handling.
- Finding fingerprinting and deduplication support.
- AI-assisted Semgrep analysis and remediation cache/service.
- PostgreSQL persistence.

**`OWASPProcessor/` — Dependency Scan Processing**
- OWASP Dependency-Check report parsing and processing.
- Dependency and package classification.
- Outdated library/version analysis.
- Dependency exception processing.
- AI-assisted dependency or exception analysis.
- Package/version resolver utilities.
- PostgreSQL persistence.

## Technology Stack

| Area | Technology |
|---|---|
| CI/CD orchestration | Jenkins |
| SAST | Semgrep |
| Software Composition Analysis (SCA) | OWASP Dependency-Check |
| Backend APIs | Python, FastAPI |
| Data storage | PostgreSQL |
| Reporting | Excel/report generation modules |
| AI integration | Configurable AI client and analysis services |
| Secrets integration | Jenkins credentials / Vault-based configuration in pipeline |

## Configuration and Secrets

Do not commit credentials, tokens, certificates, private repository URLs, or production configuration.

Before running the platform:

1. Review and update the Jenkins pipeline configuration for your environment.
2. Configure repository access through Jenkins credentials or an approved secrets manager.
3. Configure PostgreSQL using environment variables, including `DATABASE_URL` where supported.
4. Configure scanner executable paths and report output directories.
5. Configure the processor API URLs and ports.
6. Review `organizationsCE.json` and replace the sample values with your own approved configuration.
7. Configure the AI provider/model endpoint and credentials through secure runtime configuration.

Use a `.env.example` file for documenting required variables, but keep the actual `.env` file out of Git.

## Database

The platform uses PostgreSQL for scan-related persistence.

Database reference artifacts:

- `docs/database/devsecops_security_schema.sql` — reverse-engineered schema baseline.
- `docs/database/DevSecOps-DB-Reverse-Engineering-Notes.md` — notes on the inferred database structure.
- `docs/database/DevSecOps-DB-ERD.md` — logical entity relationship documentation.

**Important:** The SQL was inferred from the available application source and should be validated against the actual deployed database and migrations before being used for production restoration or migration.

## Getting Started

This repository snapshot is intended as a starting point for review and environment-specific setup. The following is a general preparation sequence; exact startup commands depend on the service configuration and deployment environment.

### Prerequisites

- Python version compatible with the service requirements.
- PostgreSQL instance and database.
- Jenkins with Pipeline support and required plugins.
- Semgrep CLI.
- OWASP Dependency-Check CLI.
- Access to the source repository provider.
- Optional: Vault or another approved secrets manager.
- Optional: configured AI model/provider endpoint.

### Setup

1. Clone the repository.
2. Create and activate a Python virtual environment for each service, or use your approved packaging approach.
3. Install dependencies from each service's `requirements.txt`.
4. Configure PostgreSQL and set the required environment variables.
5. Configure Semgrep and OWASP Dependency-Check.
6. Update the Jenkins pipeline paths, API endpoints, and credentials for your environment.
7. Review the sample scan configuration.
8. Start the processor APIs using the deployment method you have configured.
9. Run a test scan against a non-production or intentionally vulnerable test repository.
10. Verify the findings, database records, and generated reports.

Example Python environment setup:

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux:

```bash
source .venv/bin/activate
```

Install a service's dependencies from its own directory:

```bash
pip install -r requirements.txt
```

Refer to each service's `requirements.txt` and application configuration before starting it. Do not assume one dependency file installs every service's requirements.

## Security and Responsible Use

- Scan only repositories and systems for which you have authorization.
- Treat scanner output and repository source code as confidential.
- Protect scan reports because they may reveal vulnerable components and internal code paths.
- Use least-privilege credentials for repository access and database connectivity.
- Store secrets in a secrets manager or secure CI/CD credential store.
- Validate AI-generated remediation before applying it; AI output is advisory and may be incorrect.
- Review the source and Git history for sensitive information before making the repository public.

## Current Scope and Notes

This repository snapshot includes the Jenkins pipeline/configuration folder and the Python Semgrep and OWASP Dependency-Check processing components described above. Additional UI, portal, or deployment components should be documented only when they are included in the repository and verified.

The portfolio copy includes sanitization notes. Sanitization is not a substitute for a full security review; inspect all remaining files and commit history before public release.

## Contributing

Contributions and improvements are welcome. For proposed changes:

1. Describe the issue or enhancement.
2. Keep credentials and organization-specific configuration out of commits.
3. Test changes using a non-production repository.
4. Include relevant documentation updates.
5. Submit a pull request with a clear summary and validation details.

## Disclaimer

This project is provided for learning, development, and security engineering purposes. Use it in accordance with your organization's policies and applicable laws. Validate configurations and generated remediation before using them in production.

## License

Add a license file before distributing this project as open source. Choose a license that reflects how you want others to use, modify, and redistribute the code.
