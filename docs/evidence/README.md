# Recorded evidence

Two machine-written outputs from the project build, kept so the numbers in the
top-level README can be checked against the harness that produced them.

| File | Produced by | Result |
|---|---|---|
| `evidence_results.json` | `python tests/qa_evidence.py` | 48 of 48 test cases pass, one screenshot per case |
| `dast_results.json` | `python tests/qa_dast.py` | 166 of 166 authenticated checks pass |

Both were written by the harness against a local instance of this code. The
test case names (`TC-01` to `TC-48`) match the register in
[`../vulnerability-register.md`](../vulnerability-register.md).

Two edits were made to `evidence_results.json` after it was written, and
neither changes a result:

1. The truncated value of the planted lab secret in the `TC-33` row is replaced
   with `<planted lab secret, redacted>`.
2. The case labels were renamed when the catalogue moved from numbered groups to
   named areas (`mechanism` strings and the `evidence` folder name only).
   Every `status` and `actual` value is exactly what the harness recorded.
