#!/usr/bin/env bash
# Reproduction script for GHSA-69wx-xc6j-28v3
# Blind SQL Injection in Admidio ecard_send.php via ecard_recipients parameter
#
# The vulnerability exists because user-controlled values from the
# ecard_recipients POST parameter are appended to $arrayUsers without
# sanitization and then directly concatenated into a SQL WHERE ... IN (...)
# clause via implode(',', $arrayUsers). The fix casts each value to (int).
#
# Detection strategy (observational / static analysis):
#   VULNERABLE: $arrayUsers[] = $value;  (raw string from $_POST)
#   FIXED:      $arrayUsers[] = (int) $value;  (cast to int prevents injection)

set -euo pipefail

# Locate the vulnerable file. The path changed across versions:
#   <= v4.3.8 : adm_program/modules/ecards/ecard_send.php
#   >= v5.x   : modules/photos/ecard_send.php
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_FILE=""

for candidate in \
    "$REPO_ROOT/adm_program/modules/ecards/ecard_send.php" \
    "$REPO_ROOT/modules/photos/ecard_send.php"; do
    if [ -f "$candidate" ]; then
        TARGET_FILE="$candidate"
        break
    fi
done

if [ -z "$TARGET_FILE" ]; then
    echo "ERROR: Could not find ecard_send.php in expected locations"
    echo "REPRO_VULN_NOT_REPRODUCED"
    exit 0
fi

echo "Analyzing: $TARGET_FILE"

# ---- Check 1: Confirm the vulnerable sink exists ----
# The SQL injection sink is: implode(',', $arrayUsers) used inside a SQL string.
if ! grep -qE "implode\(.*arrayUsers" "$TARGET_FILE"; then
    echo "Sink pattern (implode of arrayUsers into SQL) not found."
    echo "REPRO_VULN_NOT_REPRODUCED"
    exit 0
fi
echo "  [+] Found SQL sink: implode(',', \$arrayUsers) in SQL query"

# ---- Check 2: Determine whether the taint source is sanitized ----
# VULNERABLE pattern:  $arrayUsers[] = $value;
# FIXED pattern:       $arrayUsers[] = (int) $value;   (or (int)$value)
if grep -qP '\$arrayUsers\[\]\s*=\s*\(int\)\s*\$value' "$TARGET_FILE"; then
    echo "  [+] Source is cast to (int) before insertion — vulnerability is FIXED."
    echo "REPRO_VULN_NOT_REPRODUCED"
    exit 0
fi

if grep -qP '\$arrayUsers\[\]\s*=\s*\$value' "$TARGET_FILE"; then
    echo "  [!] Source (\$arrayUsers[] = \$value) is NOT sanitized."
    echo "  [!] User-controlled POST data flows directly into SQL via implode()."
    echo "REPRO_VULN_CONFIRMED"
    exit 0
fi

# Fallback: pattern not matched either way
echo "  [?] Could not determine sanitization status."
echo "REPRO_VULN_NOT_REPRODUCED"
exit 0
