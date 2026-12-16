#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"
JAR="target/sentinel-nids-4.1.0.jar"

if [[ ! -f "$JAR" ]]; then
  bash scripts/build-and-test.sh
fi

exec java -jar "$JAR"
