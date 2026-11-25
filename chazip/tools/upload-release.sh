#!/bin/bash
# Uploads a signed update package (latest.json + Zzip-<ver>.exe) to Supabase Storage
# through the zzip-upload edge function. The function checks the Ed25519 signature,
# the exe's size and SHA-256 and that the version is newer before storing anything,
# so this script needs no secret: the key below is the project's public anon key.
#
#   tools/upload-release.sh <folder with latest.json and Zzip-<ver>.exe>
set -euo pipefail
DIR=${1:?folder with latest.json and Zzip-<ver>.exe}
URL="https://jvdjxywtpztyvzovbssj.supabase.co/functions/v1/zzip-upload"
ANON="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Imp2ZGp4eXd0cHp0eXZ6b3Zic3NqIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTI3MDAwMzAsImV4cCI6MjEwODI3NjAzMH0.IoilSItznMbSMHvvuWWq8pSG8NKBOP9UQP-4z-mkQQA"
EXE=$(ls "$DIR"/Zzip-*.exe | head -1)
curl -sS --fail-with-body --max-time 600 -X POST "$URL" \
  -H "Authorization: Bearer $ANON" -H "apikey: $ANON" \
  -F "manifest=@$DIR/latest.json;type=application/json" \
  -F "exe=@$EXE;type=application/octet-stream"
echo
