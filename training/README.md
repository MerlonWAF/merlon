# WAF dataset builder

**This is a builder, not the merged dataset.** This environment could access the source documentation but could not retrieve the binary archives. The script has been exercised on synthetic format fixtures, not the full publisher datasets.

## Run on your machine
Python 3.10+ (no external Python packages needed). From the extracted directory in WSL, Linux, macOS or Windows PowerShell:

```sh
python build.py
```

On WSL, use `python3 build.py` if `python` is unavailable. The script downloads the three recommended sources to `waf_cache/`, checks the published ModSecurity archive MD5 and records SHA-256 hashes of all archives, merges them offline with a disk-backed SQLite index, and creates `waf_merged.zip`. Allow several GB of disk space, potentially much more depending on the uncompressed corpus; the largest individual OpenAppSec JSON member is read into memory. No traffic is replayed or sent to targets. Downloads are the only network operations.

If downloads fail, fetch the archives from the links in SOURCES.md and pass their local paths:

```sh
python build.py --wamm DS_Augmented_v2.db.xz --legitimate legitimate.zip --modsecurity owasp.zip
```

If you want OpenAppSec's malicious benchmark included too, add `--include-openappsec-attacks` (mixed upstream licenses; normally hold out for testing). The other datasets discussed in the earlier survey are not included in this build.

The ZIP contains `waf_requests.jsonl`, `manifest.json`, `SCHEMA.md`, and `SOURCES.md`. Use `status=supervised_candidate` for your initial clean supervised run; `weak_only` for separate weak-label experiments. Conflicts have null labels. There is no random train/test split: independently group by application/template and evaluate out-of-source. The manifest records actual counts, duplicates removed, source hashes and discrepancies vs published counts. Unexpected formats fail explicitly rather than silently fabricating data. Inspect the result for potentially sensitive values before redistribution.

## Smoke test

```sh
python test_build.py
```

This uses small harmless synthetic requests to test all three parsers, the optional benchmark parser, exact duplicate collapse, conflict handling, weak labels, byte recovery, and ZIP creation. It does not test source archive availability or their full contents.
