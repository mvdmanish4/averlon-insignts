# Top 5 most detected packages (by `Package Name` row count)

“Most detected” means **most CSV rows** that list the same **`Package Name`** (one row per issue row tied to that package in the export).

Counts were **verified locally** against `Issues_export.csv` in this workspace.

## Top 5

| Rank | Rows | Package Name |
|---:|---:|---|
| 1 | 1335 | golang-stdlib |
| 2 | 645 | linux-libc-dev |
| 3 | 609 | kernel |
| 4 | 164 | php7.4 |
| 5 | 160 | openssl |

## Graph (Mermaid)

```mermaid
xychart-beta
    title "Top 5 packages by issue row count"
    x-axis ["golang-stdlib", "linux-libc-dev", "kernel", "php7.4", "openssl"]
    y-axis "Rows" 0 --> 1400
    bar [1335, 645, 609, 164, 160]
```

```mermaid
flowchart LR
  P[Package row counts] --> A[golang-stdlib<br/>1335]
  P --> B[linux-libc-dev<br/>645]
  P --> C[kernel<br/>609]
  P --> D[php7.4<br/>164]
  P --> E[openssl<br/>160]
```
