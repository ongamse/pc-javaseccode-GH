# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-pin-actions-sha -->
### sec-pin-actions-sha — Pin GitHub Actions to commit SHAs

Workflow `uses:` references in this repo are pinned to full 40-character commit SHAs with a trailing version comment, not mutable tags like @v4. For annotated tags, resolve the peeled commit SHA via git ls-remote.
<!-- /harness-remediation -->
