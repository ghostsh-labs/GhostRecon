---
name: kali-passive-enum
description: Review historical asset evidence without contacting the target.
---

Use `collect --tool subfinder|amass|harvester|gau --target DOMAIN` to run the installed enumerators; subfinder and gau fall back to GhostRecon's CT and archive-index collectors when missing. Use `--stdin` to import reviewed Subfinder JSONL, gau URL lists, or theHarvester JSON or JSONL. Keep hostnames and standard public documentation references. Record contact counts only. Treat imported observations as evidence of what the source reported and ownership links as inferred.
