# Top 5 most detected issues (by `Title` row count)

There is no dedicated **CVE** column in `Issues_export.csv`. The closest stable identifier is **`Title`**, so “most detected” here means **most rows sharing the same `Title`** (same issue text repeated across packages/images).

Counts below were **verified locally** against `Issues_export.csv` in this workspace.

## Top 5

| Rank | Detections | Title |
|---:|---:|---|
| 1 | 106 | During chain building, the amount of work that is done is not correctl … |
| 2 | 102 | net/url: Incorrect parsing of IPv6 host literals in net/url |
| 3 | 101 | crypto/tls: crypto/tls: Incorrect certificate validation during TLS session resumption |
| 4 | 99 | crypto/x509: golang: Panic when validating certificates with DSA public keys in crypto/x509 |
| 5 | 99 | encoding/pem: Quadratic complexity when parsing some invalid inputs in encoding/pem |

## Graph (Mermaid)

```mermaid
xychart-beta
    title "Top 5 issues by row count (same Title)"
    x-axis ["Chain building work", "net/url IPv6 literals", "crypto/tls resume bug", "crypto/x509 DSA panic", "encoding/pem quadratic"]
    y-axis "Rows" 0 --> 120
    bar [106, 102, 101, 99, 99]
```

```mermaid
flowchart TB
  A[Top issue titles] --> B[Chain building / work miscount<br/>106 rows]
  A --> C[net/url IPv6 host literals<br/>102 rows]
  A --> D[crypto/tls cert validation on resume<br/>101 rows]
  A --> E[crypto/x509 DSA panic<br/>99 rows]
  A --> F[encoding/pem quadratic parse<br/>99 rows]
```
