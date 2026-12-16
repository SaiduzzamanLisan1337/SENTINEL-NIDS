# GitHub publication

Use the lightweight GitHub-ready release (not the full local archive). Create an empty repository named `SENTINEL-NIDS` (private if required by your course). From the extracted source directory:

```bash
git init -b main
git add .
git status
git commit -m "SENTINEL-NIDS 4.1.0: dataset-independent Java intrusion detection"
git remote add origin https://github.com/YOUR_USERNAME/SENTINEL-NIDS.git
git push -u origin main
```

If you already have a repository, copy the project into a new branch of your existing checkout instead of initializing another Git repository. Do not force-push. Review `git status` and the staged files before publishing. `.gitignore` excludes private state, full dataset, archives, JARs, generated reports and IDE settings. The learned parameters and test fixtures are included. Check dataset redistribution terms before publicly publishing even the small training sample supplied in the earlier project. No student identity or passwords are included in application defaults. The GitHub Actions workflow builds on JDK 17, runs all tests through the Bash script and Maven, and uploads the JAR. GitHub-hosted execution was not verified here; check the Actions tab after pushing. Optionally create a GitHub release and attach the separately built JAR.
