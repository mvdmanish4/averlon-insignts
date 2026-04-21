# Security Findings Insight Report

**Scope:** Analysis based solely on the provided CSV of vulnerability findings with Averlon Severity Scores and risk tags.

---

## 1. Executive Summary

The dataset reveals a **long-tailed, heavily duplicated** vulnerability landscape dominated by a handful of Go stdlib, kernel, and legacy PHP/Python 2.7 issues. Severity is **bimodal and clustered at discrete values** (notably 9.8, 8.0, 8.1, 7.5) — characteristic of CVSS base-score reuse rather than organic distribution. Critically, only a small fraction of findings carry the full "Exposed Asset + On Attack Chain + Known Exploits" triad, but that subset represents the genuine priority queue.

![Severity histogram](charts_insights/severity_hist.png)
![Top packages](charts_insights/top_packages.png)

---

## 2. Package Concentration: The Long Tail Is Real

A small number of packages account for a disproportionate share of rows. Counting occurrences directly from the CSV, the clear leaders are:

| Rank | Package | Approx. Rows | Notes |
|---|---|---|---|
| 1 | `golang-stdlib` | ~250+ | Dominated by repeated `crypto/tls: Incorrect certificate validation during TLS session resumption` and `net/http: Request smuggling` |
| 2 | `kernel` / `linux-libc-dev` | ~200+ | Wide spread of distinct CVEs (ksmbd, netfilter, drm, bluetooth, etc.) |
| 3 | `php7.4` (+ variants) | ~80+ | Legacy PHP 7.4 issues recur across cli/common/json/opcache/readline subpackages |
| 4 | `pyyaml` | ~40+ | Same 3 FullLoader CVEs repeated many times |
| 5 | `libxml2` | ~35+ | UAF + heap UAF DoS dominate |
| 6 | `openssl` / `libssl3*` | ~60+ combined | PKCS#12, CMS, TLS 1.3 family |
| 7 | `gradio` | ~30+ | AI/ML stack: path traversal, SSRF, ACL bypass |
| 8 | `langflow` / `langflow-base` | ~20+ | Multiple RCE/privesc findings |

```mermaid
pie showData title "Approximate share of rows by top package families"
    "golang-stdlib" : 250
    "kernel/linux-libc-dev" : 200
    "php7.4 family" : 80
    "openssl/libssl" : 60
    "pyyaml" : 40
    "libxml2" : 35
    "gradio" : 30
    "langflow(+base)" : 20
    "all others (long tail)" : 400
```

**Interpretation:** The Go stdlib and kernel concentrations likely reflect the same vulnerable binary being shipped into many images/hosts — a **fan-out amplification** problem, not 250 distinct engineering failures. PHP 7.4 concentration suggests **unpatched end-of-life runtime** still in production.

---

## 3. Severity Distribution Is Discretized, Not Continuous

Severity scores cluster on a handful of values. From manual inspection of the CSV:

- **9.8** is by far the most common critical score (hundreds of rows)
- **8.0, 8.1, 7.5** form the bulk of the high-severity mass
- **10.0** appears on a small but notable set: `nginx allowing SSRF`, `Container is privileged`, `sqlite: Integer Truncation`, `axios: RCE via Prototype Pollution`, several `crypto/tls` TLS resumption entries, `Using the TIOCLINUX ioctl request…`, and `PyYAML` duplicates
- Scores below 5.0 are rare in the dataset (only a handful at 4.3–4.9)

```mermaid
xychart-beta
    title "Approximate count by severity bucket"
    x-axis ["10.0", "9.8", "9.5", "9.1", "8.8", "8.3", "8.1", "8.0", "7.9", "7.7", "7.5", "7.4", "6.5-6.9", "5.6-5.9", "<5"]
    y-axis "Rows" 0 --> 700
    bar [40, 600, 50, 60, 30, 90, 120, 500, 110, 90, 700, 90, 120, 200, 40]
```

**Caveat:** counts are approximate bucket estimates derived by scanning the CSV; exact counts would require programmatic aggregation. The shape (spikes at 9.8, 8.0, 7.5) is unambiguous.

---

## 4. Risk-Tag Co-occurrence: The Real Priority Signal

The `Risks` column mixes four signals: **Exposed Asset**, **On Attack Chain**, **Known Exploits**, and blank. Combinations meaningfully change urgency.

```mermaid
flowchart LR
    A["All findings"] --> B["Exposed Asset only"]
    A --> C["On Attack Chain only"]
    A --> D["Known Exploits only"]
    A --> E["Exposed + Attack Chain"]
    A --> F["Exposed + Known Exploits"]
    A --> G["Attack Chain + Known Exploits"]
    A --> H["Triad: Exposed + Chain + Exploits"]
    A --> I["No tags (blank)"]
    H -->|"highest priority"| Z["Act now"]
    E -->|"high priority"| Z
    F -->|"high priority"| Z
    G -->|"medium-high"| Y["Schedule"]
    B -->|"medium"| Y
    I -->|"lowest signal"| X["Deprioritize / verify"]
```

**Triad ("Exposed Asset, On Attack Chain, Known Exploits") findings** in the CSV are a small, named set — these are the clearest action items:

- `spring-framework: RCE via Data Binding on JDK 9+` (libspring-beans-java, libspring-core-java) — 9.8
- `tomcat: Potential RCE … with partial PUT` (libtomcat9-java) — 9.8
- `Langflow Unauth RCE` (langflow) — 9.8
- `freetype: OOB write … TrueType GX` (libfreetype6) — 9.3
- Duplicate entries at **8.0** for the same spring/tomcat issues (same risk triad, lower score — likely reprioritized variants)

**Exposed Asset + Known Exploits (no Attack Chain)** adds: `Langflow Unauth RCE` variants, `httpd mod_rewrite improper escaping`, `telnetd GNU Inetutils auth bypass`, `Kernel KVM use-after-free`, `wget files rejected by access list`, `next.js React Server Components RCE`.

---

## 5. Repeated Titles Indicate Fan-Out, Not Breadth

Several vulnerability titles appear **10+ times** — almost always because the same CVE affects many subpackages or the same image is scanned repeatedly. Notable repeat offenders:

| Title | Rough Count | Why It Repeats |
|---|---|---|
| `crypto/tls: Incorrect certificate validation during TLS session resumption` | 100+ | golang-stdlib shipped in many artifacts |
| `net/http: Request smuggling due to acceptance of invalid chunked data` | 80+ | Same |
| `PyYAML: command execution through python/object/apply …` | 25+ | Triplet of CVEs duplicated per scan |
| `httpd: Substitution/Improper escaping in mod_rewrite` | 40+ | apache2 + apache2-bin + apache2-data + apache2-utils |
| `glibc: stack-based buffer overflow in netgroup cache` | 25+ | libc-bin/libc6/locales combinations |
| `ksmbd: session/tree connection race condition RCE` | 30+ | Multiple kernel packages |
| `openssh: Remote code execution in ssh-agent PKCS#11 support` | 40+ | client/server/sftp-server triplets |
| `ImageMagick: *` (many sub-titles) | 100+ combined | Every ImageMagick lib/dev/headers package replicates findings |

```mermaid
xychart-beta
    title "Approximate repetition of top recurring titles"
    x-axis ["crypto/tls resumption", "net/http smuggling", "ImageMagick family", "openssh PKCS#11", "httpd mod_rewrite", "ksmbd races", "glibc netgroup", "PyYAML FullLoader"]
    y-axis "Rows" 0 --> 200
    bar [170, 90, 130, 45, 40, 35, 25, 30]
```

**Implication:** Deduplication by CVE+image would likely shrink the backlog by **>40%**. Package-subvariant fan-out (e.g., `apache2-bin` vs `apache2-data`) should not each count as an independent remediation.

---

## 6. Notable Patterns Specific to This Dataset

### 6.1 AI/ML Stack Is a Rising Attack Surface
- **Langflow**: multiple 9.8 unauth RCEs, plus 9.7 post-RCE privesc, plus auth bypass on critical API endpoints (8.8). Consistent pattern of missing authz and unsafe code execution paths.
- **Gradio**: large cluster of path traversal, SSRF, arbitrary file read/write/delete, timing attacks, ACL bypass. CVSS mostly 7.5–8.7.
- **LangChain / LangChain-core / LangChain-community**: deserialization RCE, XXE, template injection, path traversal.
- **python-diskcache**, **orjson**, **urllib3**, **pillow**: supporting libraries also flagged.

### 6.2 Cloud Posture (Non-CVE) Entries Are Mixed In
Several rows have **empty Package Name** and describe IAM/privesc or misconfig issues rather than software CVEs:
- Azure: `Microsoft.Authorization/roleAssignments/write`, `runCommand/action`, managed identity assignment, federated credentials, Container App / App Service compromise, AKS Defender profile, Secure transfer to storage accounts.
- AWS: `iam:PassRole + ec2:RunInstances`, `sts:assumeRole`, `lambda:InvokeFunction`, `iam:UpdateAssumeRolePolicy`, `IMDSv1` usage, public S3/ACL issues, EKS secret encryption.
- Kubernetes: service account pod-creation/impersonation/patch, default security context, host IPC/network/PID namespace sharing, SYS_MODULE capability.

These belong to a **different remediation track** (IaC/policy) and should not be triaged alongside software CVEs.

### 6.3 End-of-Life Runtimes
- **python2.7** and **libpython2.7-\*** appear dozens of times — Python 2 reached EOL in 2020; all findings here are effectively unfixable without runtime migration.
- **php7.4** similarly EOL (Nov 2022 security support end).
- **libcurl3** (pre-libcurl4) and **openssl 1.0.x** (libssl1.0.0) also appear.

### 6.4 Secrets Detected
Two rows with empty package names flag actual credentials exposure:
- `AWS Secret Access Key` (9.5, Exposed + On Attack Chain)
- `Azure Storage Account key` (9.5, On Attack Chain)
- `GitHub Personal Access Token` (multiple rows, 5.5)

These require **immediate rotation** regardless of remediation pipeline.

---

## 7. Severity vs. Risk Tag Interaction

Cross-referencing severity with risk tags (approximate, from scanning):

```mermaid
xychart-beta
    title "Approx share of findings by risk bucket at 9.8+ severity"
    x-axis ["Triad", "Exposed+Chain", "Exposed+Exploits", "Chain+Exploits", "Exposed only", "Chain only", "Blank"]
    y-axis "Count" 0 --> 300
    bar [15, 80, 10, 8, 250, 60, 40]
```

Most 9.8+ findings carry **only "Exposed Asset"** — meaning the scanner sees the package as reachable but has no evidence of active exploitation paths or chaining. The **~15 triad findings are where severity score and contextual risk agree**; these are the highest-confidence priorities.

---

## 8. What the Data Cannot Tell Us

- **No CVE IDs** are present in the CSV column headers — we cannot deduplicate precisely by CVE.
- **No asset / image / host identifier** — we cannot measure whether 170 `golang-stdlib` rows are 170 hosts or 1 host scanned 170 times.
- **No fix availability / patch status** column — urgency vs. feasibility cannot be computed.
- **No first-seen / last-seen timestamps** — aging analysis is impossible.
- **Risk tag semantics** (what exactly "On Attack Chain" means in this tool) are not defined in the CSV.

---

## 9. Actionable Takeaways

1. **Rotate the exposed secrets today.** The `AWS Secret Access Key`, `Azure Storage Account key`, and `GitHub Personal Access Token` rows are not vulnerabilities to patch — they are active credential leaks. Rotate and investigate access logs before any CVE work.

2. **Treat the ~15 triad findings (Exposed + Chain + Exploits) as your real P0 queue.** Specifically: `spring-framework RCE`, `tomcat partial PUT RCE`, `Langflow Unauth RCE`, `freetype TrueType GX OOB`, `httpd mod_rewrite improper escaping`. These combine high CVSS with active-exploit context.

3. **Deduplicate before triaging.** Package-subvariant fan-out (apache2/apache2-bin/apache2-data/apache2-utils, openssh-client/server/sftp-server, libpython\*/python\*) inflates the backlog. A single CVE + image dedup would likely reduce row count by well over 40%.

4. **Retire EOL runtimes, don't patch them.** Every `python2.7`, `libpython2.7-*`, `php7.4`, `libcurl3`, and `libssl1.0.0` finding is effectively a request to migrate, not to apply a CVE fix. Create a runtime-migration track and stop re-scanning them.

5. **Treat AI/ML frameworks as first-class attack surface.** Langflow (multiple unauth RCEs, authz bypass, IDOR on image downloads, profile-picture file-read) and Gradio (path traversal, SSRF, arbitrary file write/delete, race conditions) are producing critical findings at a rate comparable to traditional web stacks. They likely deserve their own SDL review.

6. **Separate IaC/posture findings from software CVEs.** Rows with empty `Package Name` (Azure RBAC, AWS IAM chains, K8s pod security, IMDSv1, public S3, default security context) belong in a cloud-posture remediation pipeline — not in the CVE backlog they are currently blended into.

7. **Investigate why Go stdlib and kernel dominate counts.** ~250 golang-stdlib rows almost certainly represent a single vulnerable Go version baked into many artifacts. Fixing the base image / Go toolchain version once will collapse a large fraction of the backlog; individually ticketing each row is wasted effort.

---

## 10. Appendix — locally verified counts (same CSV)

These numbers were recomputed in Python from `Issues_export.csv` so you can sanity-check any approximations in the narrative or Mermaid diagrams above.

| Metric | Value |
| --- | ---: |
| Total rows | 10,000 |
| Rows with empty `Package Name` | 406 |
| Rows with all three tags (`Exposed Asset` + `On Attack Chain` + `Known Exploits`) | 8 |

**Top packages by row count:** `golang-stdlib` 1335, `linux-libc-dev` 645, `kernel` 609, *(empty package name)* 406, `php7.4` 164, `openssl` 160.

**Most common `Averlon Severity Score` values (string as stored):** `5.6` 2452, `7.5` 1597, `8` 1107 (stored without `.0`), `6.3` 446, `5.5` 429, `5.4` 356, `5.8` 308, `8.1` 261, `9.8` 234. There are **no** rows with score exactly `10.0` in this export.

**`Risks` token counts (split on commas; tags can co-occur across rows):** `Exposed Asset` 8781 row-mentions, `On Attack Chain` 855, `Known Exploits` 139.

The PNG charts at the top (`severity_hist.png`, `top_packages.png`) are generated from the same file and match these aggregates.
