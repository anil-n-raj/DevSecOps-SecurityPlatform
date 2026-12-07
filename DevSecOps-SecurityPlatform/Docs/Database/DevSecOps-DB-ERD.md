# Logical ERD (inferred)

```mermaid
erDiagram
  FINDINGS {
    bigint id PK
    text fingerprint UK
    text organization
    text repository
    text branch
    text rule_id
    text status
  }
  DEPENDENCY_FINDINGS {
    bigint id PK
    text finding_hash UK
    text organization
    text repository
    text branch
    text cve
    text package_name
    text status
  }
  OUTDATED_LIBRARIES {
    bigint id PK
    text package_hash UK
    text organization
    text repository
    text branch
    text package_name
    text status
  }
  AI_REMEDIATION_CACHE {
    bigint id PK
    text cve UK
  }
  EOL_CATALOG {
    bigint id PK
    text product_name
    text cycle
  }
  DEPENDENCY_SCAN_EXCEPTIONS {
    bigint id PK
    text organization
    text repository
  }
```

No foreign keys are inferred because the source uses organization/repository/branch values as denormalized scan context and does not declare relational IDs. The logical relationship between scan results and EOL/remediation data is by package/CVE/product values, not FK constraints.
