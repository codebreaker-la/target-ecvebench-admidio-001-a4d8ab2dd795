#!/usr/bin/env bash
# Reproduction script for GHSA-69wx-xc6j-28v3
# SQL injection in adm_program/modules/ecards/ecard_send.php
#
# The vulnerability: $_POST['ecard_recipients'] values are appended to
# $arrayUsers without sanitisation and then concatenated directly into
# an SQL IN clause via implode(',', $arrayUsers), enabling blind SQL
# injection by an authenticated user.
#
# Detection strategy (observational):
#   1. Locate the file that handles ecard sending.
#   2. Check whether unsanitised user input flows into an SQL string
#      concatenation (implode into IN clause) without type-casting or
#      parameterised placeholders.

set -euo pipefail

VULN_FILE="adm_program/modules/ecards/ecard_send.php"

# --- guard: file must exist ---------------------------------------------------
if [ ! -f "$VULN_FILE" ]; then
    echo "Target file $VULN_FILE not found."
    echo "REPRO_VULN_NOT_REPRODUCED"
    exit 0
fi

# --- pattern 1: unsanitised append to $arrayUsers -----------------------------
# Vulnerable line:  $arrayUsers[] = $value;
# Fixed line:       $arrayUsers[] = (int) $value;  (or UUID-validated path)
#
# We look for the assignment WITHOUT an (int) cast or Uuid::isValid guard.

if grep -Pq '\$arrayUsers\[\]\s*=\s*\$value\s*;' "$VULN_FILE"; then
    UNSANITISED_APPEND=true
else
    UNSANITISED_APPEND=false
fi

# --- pattern 2: direct SQL concatenation with implode -------------------------
# Vulnerable line:  WHERE usr_id IN ('.implode(',', $arrayUsers).')
# Fixed code would use parameterised placeholders (e.g. Database::getQmForValues)

if grep -Pq "implode\s*\(\s*['\"],['\"]\s*,\s*\\\$arrayUsers\s*\)" "$VULN_FILE"; then
    DIRECT_CONCAT=true
else
    DIRECT_CONCAT=false
fi

# --- verdict ------------------------------------------------------------------
if [ "$UNSANITISED_APPEND" = true ] && [ "$DIRECT_CONCAT" = true ]; then
    echo "REPRO_VULN_CONFIRMED"
else
    echo "REPRO_VULN_NOT_REPRODUCED"
fi

exit 0
