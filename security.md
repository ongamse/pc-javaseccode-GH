# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-pin-workflow-actions -->
### sec-pin-workflow-actions — Pin GitHub Actions to commit SHAs

Workflow actions in this repo (for example actions/checkout and github/codeql-action/upload-sarif in trivy.yml) are referenced by full 40-character commit SHA, with the tag kept as a trailing comment. Pin any new action the same way, resolving the commit with git ls-remote (use the peeled commit for annotated tags).
<!-- /harness-remediation -->
