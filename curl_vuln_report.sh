#!/usr/bin/env bash
# Rebuild JSON body (same system + default user prompt as issue_analyst.py) and POST via curl.
# Requires ANTHROPIC_API_KEY in .env or environment.
set -euo pipefail
cd "$(dirname "$0")"
if [[ -f .env ]]; then set -a && . ./.env && set +a; fi
: "${ANTHROPIC_API_KEY:?Set ANTHROPIC_API_KEY or add it to .env}"

./.venv/bin/python << 'PY'
import json
import os
from pathlib import Path

import issue_analyst as ia

excerpt_chars = int(os.environ.get("CURL_CSV_EXCERPT_CHARS", "14000"))
csv_excerpt = Path("out/issues_first_3000.csv").read_text(encoding="utf-8", errors="replace")[:excerpt_chars]
user_text = (
    "NOTE: Only the beginning of the scanner export is included here so the request stays small; "
    "treat it as representative of the same columns and shape as the full file.\n\n"
    "Dataset (CSV):\n\n```csv\n"
    + csv_excerpt
    + "\n```\n\nQuestion:\n"
    + ia.DEFAULT_USER_QUESTION
    + "\n"
)
body = {
    "model": os.environ.get("ISSUES_MODEL", "claude-opus-4-7"),
    "max_tokens": int(os.environ.get("CURL_MAX_TOKENS", "4096")),
    "system": ia.build_system_prompt([]),
    "messages": [{"role": "user", "content": user_text}],
}
Path("out/curl_messages_body.json").write_text(json.dumps(body), encoding="utf-8")
print("Wrote out/curl_messages_body.json")
PY

curl -sS https://api.anthropic.com/v1/messages \
  -H "Content-Type: application/json" \
  -H "x-api-key: ${ANTHROPIC_API_KEY}" \
  -H "anthropic-version: 2023-06-01" \
  -d @out/curl_messages_body.json \
  | tee out/curl_last_response.json

echo ""
echo "Raw response saved to out/curl_last_response.json"
