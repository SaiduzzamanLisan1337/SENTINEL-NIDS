#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf target
mkdir -p target/classes target/test-classes
main_sources=()
while IFS= read -r f; do main_sources+=("$f"); done < <(find src/main/java -name '*.java' -print | sort)
test_sources=()
while IFS= read -r f; do test_sources+=("$f"); done < <(find src/test/java -name '*.java' -print | sort)
javac --release 17 -encoding UTF-8 -Xlint:all -d target/classes "${main_sources[@]}"
cp -R src/main/resources/. target/classes/
cp -R src/test/resources/. target/test-classes/
javac --release 17 -encoding UTF-8 -Xlint:all -cp target/classes -d target/test-classes "${test_sources[@]}"
java -cp target/classes:target/test-classes org.sentinelhitl.SentinelSmokeTest
java -cp target/classes:target/test-classes org.sentinelhitl.ProposalWorkflowTest
java -cp target/classes:target/test-classes org.sentinelhitl.TrafficAnalysisTest
java -cp target/classes:target/test-classes org.sentinelhitl.NidsWorkflowTest
jar --create --file target/sentinel-nids-4.1.0.jar --main-class org.sentinelhitl.MainApp -C target/classes .
echo "Build complete: target/sentinel-nids-4.1.0.jar"
