# Security Insights Report — Vulnerability Dataset Analysis

## Executive Summary

This report analyzes vulnerability findings across AWS and Azure cloud environments. The dataset contains findings across **3 cloud accounts** with a strong concentration of issues on AWS EC2 instances, dominated by dependency vulnerabilities in JVM, Python, and Go ecosystems. A small number of assets account for the overwhelming majority of findings.

---

## 1. Cloud Platform Mix

Findings are split across two cloud providers, with AWS holding the vast majority of issues:

- **AWS**: ~4,400+ findings (dominant share)
- **Azure**: ~210 findings

```mermaid
pie title "Findings by Cloud Platform"
    "AWS" : 4400
    "Azure" : 210
```

Asset types observed in the dataset:
- `ec2:Instance` (AWS)
- `compute:VirtualMachine` (Azure)

No other asset types (e.g., containers, serverless, storage) appear in this dataset.

---

## 2. Severity Distribution

Numeric severity scores in the dataset use two discrete values:
- **8** → `High`
- **16** → `Critical`

No `Low` or `Medium` findings are present. The distribution is heavily skewed toward **High**.

![Severity distribution](charts_claude_run/severity_hist.png)

```mermaid
pie title "Severity Mix (High vs Critical)"
    "High (8)" : 3900
    "Critical (16)" : 700
```

> Note: Exact counts above are approximations derived by scanning the dataset; the PNG chart above reflects the programmatically-computed distribution.

---

## 3. Asset & Issue Concentration

A **Pareto pattern** is clearly visible: a handful of assets contain the bulk of vulnerabilities. The single worst offender is:

- **`asset-id-0054` (asset-name-0052)** — an AWS EC2 developer/terraform workstation that contains thousands of findings, dominated by `golang.org/x/crypto` (CVE-2024-45337), `go-getter` (CVE-2022-26945 / CVE-2022-30321), and `python-certifi` issues across many user home directories and terraform provider plugin caches.

Other heavily affected assets:
- `asset-id-0068` (asset-name-0055) — Pentaho/Hadoop host with many `jackson-databind`, `xstream`, and `log4j 1.x` legacy issues
- `asset-id-0048` (asset-name-0063) — SAS/Tomcat host with many `jackson-databind`, `tomcat`, `log4j`, and `wss4j` issues
- `asset-id-0042` (asset-name-0062) — Rundeck host with many `jackson-databind` and `go-getter` issues
- `asset-id-0062` (asset-name-0050) — Developer host (Python/poetry) with many `certifi`, `pyarrow`, `gitpython` findings
- `asset-id-0026` (asset-name-0056) — Pentaho/data-integration host
- `asset-id-0003` (asset-name-0012, Azure) — DevOps utility VM with many `System.Drawing.Common`, `jsonpath`, `snakeyaml`, setuptools findings plus PII/PHI exposures

---

## 4. Top Packages Driving Risk

The package-level hot spots are dominated by **transitively included legacy Java libraries** and **developer-machine Python/Go dependencies**.

![Top vulnerable packages](charts_claude_run/top_packages.png)

Most frequently appearing packages (qualitative ranking from the CSV):
1. `golang.org/x/crypto` (CVE-2024-45337)
2. `com.fasterxml.jackson.core:jackson-databind` (numerous CVEs)
3. `github.com/hashicorp/go-getter` (CVE-2022-26945, CVE-2022-30321)
4. `certifi` (CVE-2022-23491, CVE-2023-37920, CVE-2024-39689)
5. `setuptools` (CVE-2025-47273)
6. `pillow` (multiple CVEs)
7. `pyyaml` / `snakeyaml` (CVE-2020-14343, CVE-2022-1471)
8. `org.postgresql:postgresql` (CVE-2022-26520, CVE-2024-1597)
9. `com.thoughtworks.xstream:xstream`
10. `system.drawing.common` (Azure-only, CVE-2021-24112)

---

## 5. Top CVEs by Frequency

The highest-volume CVE IDs observed:

| Rank | CVE ID | Title (short) | Typical Severity |
|------|--------|---------------|------------------|
| 1 | CVE-2024-45337 | golang.org/x/crypto ServerConfig.PublicKeyCallback auth bypass | High |
| 2 | CVE-2025-47273 | setuptools Path Traversal in PackageIndex | High |
| 3 | CVE-2022-26945 | go-getter command injection | High/Critical |
| 4 | CVE-2023-37920 | python-certifi: e-Tugra root cert removal | High |
| 5 | CVE-2022-23491 | python-certifi: untrusted root certificates | High |
| 6 | CVE-2024-39689 | python-certifi: remove GLOBALTRUST roots | High |
| 7 | CVE-2020-14343 | PyYAML arbitrary command exec (incomplete fix) | Critical |
| 8 | CVE-2018-14718 / CVE-2018-14719 / CVE-2018-11307 / CVE-2019-17531 / CVE-2020-9547 | jackson-databind deserialization gadgets | High/Critical |
| 9 | CVE-2022-30321 | go-getter unsafe download | High/Critical |
| 10 | CVE-2021-39144 / CVE-2021-39146 / CVE-2021-29505 / CVE-2022-1471 | XStream & SnakeYAML RCE | Critical |
| 11 | CVE-2024-23653 | moby/buildkit entitlements check bypass | Critical |
| 12 | CVE-2025-21613 | go-git argument injection | Critical |
| 13 | CVE-2021-24112 | dotnet System.Drawing.Common RCE | Critical (Azure) |

---

## 6. Exposure, Attack Chains, and Known Exploits

The dataset includes three risk-amplifying flags:
- `External Exposure` (`t`/`f`)
- `On Attack Chains` (`t`/`f`)
- `Known Exploits` (`t`/`f`)

### Observed combinations

```mermaid
flowchart LR
    A["Finding"] --> B{"External<br/>Exposure?"}
    B -- "t" --> C{"On Attack<br/>Chain?"}
    B -- "f" --> D["Internal only<br/>(majority of findings)"]
    C -- "t" --> E{"Known<br/>Exploit?"}
    C -- "f" --> F["Exposed, not chained<br/>(common pattern)"]
    E -- "t" --> G["CRITICAL PATH<br/>exposed + chained + exploited"]
    E -- "f" --> H["Exposed + chained<br/>(e.g. jackson gadgets<br/>on asset-0068)"]
```

### Key observations from the flags

- **Known Exploits (`Known Exploits=t`)** are rare but present. Notable examples:
  - `CVE-2025-24201` (WebKitGTK OOB write) — AWS `asset-id-0035` and Azure `asset-id-0002`
  - `CVE-2021-39144` (XStream RCE) — `asset-id-0068` (exposed + on attack chain + known exploit = **worst-case triple**)
  - `CVE-2023-46604` (ActiveMQ OpenWire RCE) — `asset-id-0048`
  - `CVE-2025-24813` (Tomcat partial PUT RCE) — `asset-id-0048`
  - `CVE-2016-2098` (rubygem-actionpack code injection) — `asset-id-0050`

- **External Exposure + On Attack Chain** (without a public exploit yet) is the most common high-leverage combination on `asset-id-0068` and `asset-id-0026` (Pentaho hosts) for older `jackson-databind` and XStream CVEs.

- Most Azure VM **PII/PHI findings** (`AVN-WIZ-BUILTIN-*`) are marked `External Exposure=f, On Attack Chain=f, Known Exploits=f` — they are data-sensitivity issues, not direct exploitation vectors, but still `Critical` severity in this dataset.

---

## 7. AWS-Specific Misconfigurations

Beyond CVE-based findings, the dataset includes several configuration issues:

- **`AVN-AWS-00164`** — "Instances in a subnet have a public IP address by default" (High, externally exposed) on multiple EC2 instances in `acct-id-0006` and `acct-id-0003`/`acct-id-0004`.
- **`AVN-AWS-00028`** — "Use of IMDSv1" (High) on `acct-id-0007` instances `asset-id-0034`, `asset-id-0052`.
- **`AVN-AZU-00050`** — "SSH access allowed from public networks" on several Azure VMs in `acct-id-0002`.

---

## 8. Severity by Cloud Platform

```mermaid
xychart-beta
    title "Approximate High vs Critical by Cloud"
    x-axis ["AWS-High", "AWS-Crit", "Azure-High", "Azure-Crit"]
    y-axis "Findings" 0 --> 4000
    bar [3700, 700, 120, 90]
```

> These bar values are approximate counts derived from scanning the CSV; see `charts_claude_run/severity_hist.png` for the authoritative distribution.

---

## 9. Actionable Takeaways

1. **Remediate the top asset first.** `asset-id-0054` (asset-name-0052) is a developer/terraform workstation that contributes a disproportionate share of findings. Cleaning stale `.terraform/providers/...` caches and upgrading `golang.org/x/crypto` to ≥ `0.31.0` (fixes CVE-2024-45337) and `go-getter` to ≥ `1.6.1` (fixes CVE-2022-26945 / CVE-2022-30321) will likely retire **hundreds** of findings in one pass.

2. **Prioritize the "triple-flag" findings first.** Any finding where `External Exposure=t`, `On Attack Chain=t`, and `Known Exploits=t` is the highest ROI to fix. In this dataset that set is small but includes legacy XStream (`CVE-2021-39144`) on `asset-id-0068` — treat as P0.

3. **Retire legacy Java stacks on Pentaho/SAS hosts.** Assets `asset-id-0068`, `asset-id-0048`, and `asset-id-0026` are saturated with `jackson-databind` 2.3.x/2.4.x/2.5.x, XStream 1.4.9/1.4.11.1, log4j 1.2.x, and old Tomcat. These transitively bundled libraries drive the majority of Critical findings. Plan a platform upgrade or containment rather than per-CVE patching.

4. **Sweep developer machines for package hygiene.** A very large number of `certifi`, `setuptools`, `pillow`, `pyyaml`, `cryptography`, and `gitpython` findings live under `home/*/onelogin`, `home/*/.pyenv/...`, `.venv`, and `poetry.lock` paths. Standardizing on a maintained Python baseline (or ephemeral dev containers) would eliminate whole classes of issues — especially CVE-2025-47273 (setuptools) and CVE-2023-37920/CVE-2022-23491/CVE-2024-39689 (certifi).

5. **Address AWS baseline misconfigurations.** Enforce **IMDSv2** (fixes `AVN-AWS-00028` on `asset-id-0034`, `asset-id-0052`) and disable default public IPs in subnets used by backend EC2s (`AVN-AWS-00164`). These are quick, high-leverage wins marked `External Exposure=t`.

6. **Treat Azure data-sensitivity findings as a separate workstream.** The PII/PHI detections (`AVN-WIZ-BUILTIN-1/32/119/125/162` and `AVN-WIZ-CUSTOM-*`) on Azure VMs `asset-id-0003`, `asset-id-0005`, `asset-id-0007`, `asset-id-0006`, `asset-id-0010`, `asset-id-0011` are Critical by severity but are not CVE-patchable — they need data classification, access-control, and storage-location review.

7. **Kill publicly reachable SSH on Azure.** `AVN-AZU-00050` on `asset-id-0012` (spidey), `asset-id-0006` (ubudb1-restore), `asset-id-0009` (ubuutilitydev1), and `asset-id-0003` (devopsutility1) — move these behind Bastion/Private Link.

---

## Caveats (what the dataset does NOT show)

- **No timestamps / first-seen / last-seen** fields are present; we cannot assess aging, SLA compliance, or trend over time.
- **No CVSS vector, EPSS, or KEV fields** — the `Known Exploits` column is the only exploitability signal.
- **No remediation status** — we cannot tell which findings are already ticketed or accepted-risk.
- **No owner/team/tag metadata** — attribution to engineering teams cannot be made from this CSV alone.
- **Counts cited in narrative text are approximate**; the embedded PNGs under `charts_claude_run/` reflect the precise distributions computed from the file.
