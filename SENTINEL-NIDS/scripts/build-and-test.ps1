$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (Test-Path target) { Remove-Item target -Recurse -Force }
New-Item -ItemType Directory -Force target/classes, target/test-classes | Out-Null
$main = @(Get-ChildItem src/main/java -Recurse -Filter *.java | ForEach-Object { $_.FullName })
$test = @(Get-ChildItem src/test/java -Recurse -Filter *.java | ForEach-Object { $_.FullName })
& javac --release 17 -encoding UTF-8 -Xlint:all -d target/classes @main
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Copy-Item src/main/resources/* target/classes -Recurse -Force
Copy-Item src/test/resources/* target/test-classes -Recurse -Force
& javac --release 17 -encoding UTF-8 -Xlint:all -cp target/classes -d target/test-classes @test
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& java -cp "target/classes;target/test-classes" org.sentinelhitl.SentinelSmokeTest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& java -cp "target/classes;target/test-classes" org.sentinelhitl.ProposalWorkflowTest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& java -cp "target/classes;target/test-classes" org.sentinelhitl.TrafficAnalysisTest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& java -cp "target/classes;target/test-classes" org.sentinelhitl.NidsWorkflowTest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& jar --create --file target/sentinel-nids-4.1.0.jar --main-class org.sentinelhitl.MainApp -C target/classes .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Build complete: target/sentinel-nids-4.1.0.jar"
