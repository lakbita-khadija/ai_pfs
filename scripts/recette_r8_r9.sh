#!/usr/bin/env bash
# Recette R8/R9 : contrôle d'accès par rôle. Usage : BASE=http://localhost:3000 PASSWORD=... bash scripts/recette_r8_r9.sh
set -u
BASE="${BASE:-http://localhost:3000}"; PASSWORD="${PASSWORD:?définir PASSWORD}"
login() { # $1 = utilisateur ; écrit le cookie jar /tmp/jar_$1
  local jar="/tmp/jar_$1"; rm -f "$jar"
  curl -s -o /dev/null -c "$jar" "$BASE/api/auth/me"            # pose XSRF-TOKEN
  local x; x=$(awk '$6=="XSRF-TOKEN"{print $7}' "$jar")
  curl -s -o /dev/null -b "$jar" -c "$jar" -H "X-XSRF-TOKEN: $x" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$1\",\"password\":\"$PASSWORD\"}" "$BASE/api/auth/login"
}
code() { # $1 user, $2 méthode, $3 chemin
  local jar="/tmp/jar_$1"; local x; x=$(awk '$6=="XSRF-TOKEN"{print $7}' "$jar")
  curl -s -o /dev/null -w '%{http_code}' -X "$2" -b "$jar" -H "X-XSRF-TOKEN: $x" -H 'Content-Type: application/json' -d '{}' "$BASE$3"
}
for u in analyst approver admin; do login "$u"; done
echo "R8  analyst  approve (attendu 403) : $(code analyst POST /api/approvals/00000000-0000-0000-0000-000000000000/approve)"
echo "R9  analyst  export  (attendu 403) : $(code analyst GET /api/audit/events/export)"
echo "R9  admin    export  (attendu 200) : $(code admin GET /api/audit/events/export)"
