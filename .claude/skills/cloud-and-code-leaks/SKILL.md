---
name: cloud-and-code-leaks
description: Triage supplied cloud and authorized local repository findings.
---

Use reviewed cloud_enum text or JSONL logs such as `-l` output. Keep reported open storage in unverified triage. Use `scan-github --org ORG` for public inventory. For authorized local code, use `scan-repo` or pipe the scanner stream directly into intake.

~~~bash
python ghostrecon.py collect --tool cloud_enum --target "$DOMAIN" --stdin < reviewed-cloud.log
trufflehog --no-verification --no-update --json git "file://$APPROVED_CHECKOUT" |
  python ghostrecon.py collect --tool trufflehog --target "$DOMAIN" --stdin
python ghostrecon.py scan-repo --target "$APPROVED_CHECKOUT"
~~~

The local scan-repo command uses Gitleaks. Keep scanner output out of model transcripts. Review the masked preview, repository, commit, file, and evidence digest. Never validate detected credentials.
