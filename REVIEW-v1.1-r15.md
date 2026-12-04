# Review re-run round 15 — pqc-scan v1.1 (the watch)

**Verdict: READY — 0 blockers, 0 majors, 2 minors (both ship-step).**

Build reviewed: `main` @ `d94353e` ("v1.1 watch: correct residual (d) phantom lifetime; fix corroboratedByHistory comment (judge r12 SHIP-WITH-FIXES fix)"), on top of `8a46b88`. Judge report answered: `JUDGE-v1.1-r12.md` (SHIP-WITH-FIXES, 0 Critical, 0 Major, 3 Minor). Spec: `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`.

This round is doc-only confirmation: fix round 14 changed no behavior. Verified by diff, by reading the code paths the wording describes, and by the full suite — not by taking the fixer's word.

## What was checked

### 1. No behavior change — diff is doc-only
`git diff 8a46b88..d94353e --stat` shows exactly four files:
- `README.md` — 9 lines (residual (d) sentence)
- `internal/watch/alerts.go` — 14 lines, comment-only (the `corroboratedByHistory` comment)
- `JUDGE-v1.1-r12.md`, `REVIEW-v1.1-r14.md` — committed gate reports

No executable line changed. The judge r12 verdict on the code at `8a46b88` therefore still stands for the code at `d94353e`.

### 2. m1 — residual (d) phantom lifetime, now correct
README residual (d) now says a file-only current-version phantom "stands until the next version advance (superseded on a version-advancing write, or dropped by the span bound on a gap run) — repeat runs preserve the file as-is, and re-scan clearing does not touch it, since the stale-drop only drops alerts older than the recorded version — but is never named by the gap text and manufactures no silence."

Each clause checked against the code:
- **Superseded on a version-advancing write:** `WriteAlerts` overwrites the file whenever a run advances the recorded version (`alerts.go:17-20`); a prior alert not in `newAlerts` and not span-preserved is dropped. The fixer verified live: advance to 2.0.3 exits 0 with `[]`.
- **Dropped by the span bound on a gap run:** `corroboratedInSpan` keeps only alerts corroborated by history; a file-only phantom has no history entry. Reviewer r14 verified live that the phantom is dropped on the version-advancing write while the genuine alert stands.
- **Repeat runs preserve the file as-is:** a pure no-op re-run against the same version leaves the file untouched (`alerts.go:22-24`).
- **Re-scan clearing does not touch it:** `ClearVerificationGapAlerts` drops only alerts recorded for a version *strictly older* than the given version; "Alerts at the current version stand" (`alerts.go:310-319`). The phantom is recorded at the current version, so the stale-drop does not touch it. The fixer verified live: re-scan exits 0 with the phantom standing.
- **Never named by the gap text, manufactures no silence:** the gap text names only corroborated alerts (r9 m1 / r11 fix); exit 1 while the gap stands.

The old sentence ("stands until re-scan") is gone; the corrected sentence matches the live behavior the judge r12 established.

### 3. Observation — `corroboratedByHistory` comment, now accurate
The comment now states a re-raise appends a history entry at the later version too, and that the range match exists because a re-derived prefix-step alert's file version (the step's version, e.g. 2.0.1) differs from its history version (the raising run's version, e.g. 2.0.2).

Confirmed against the code: history entries are recorded at `activeReg.Version`, the raising run's version (`cmd/pqc/run_watch.go:661-668`), and `AlreadyAlerted` compares exact dedup keys including version (`internal/watch/watch.go:176-188`), so a re-derived alert whose version differs from the history entry is *not* "already alerted" and a new history entry is appended at the later version. That is exactly what judge r12 verified live (history `[@2.0.2, @2.0.3]`). The old comment's claim — that the history still holds only the original entry — was wrong, and is corrected. The run_watch.go comment at 655-657 ("a re-raised alert is already in the history... do not append a duplicate entry") describes the same-dedup-key case and does not contradict the corrected comment.

## Suite and build
- `go test -race -count=1 ./...`: **282 PASS**, all packages green.
- `go vet ./...`: clean. `gofmt -l cmd internal scripts`: no output (clean).
- Fresh-clone build works; `pqc version` reports **1.1.0**.
- W-0 scope: unchanged by this commit (no code touched).

## Gate-report completeness
On disk: `REVIEW-v1.1.md` (r1) through `REVIEW-v1.1-r14.md`, and `JUDGE-v1.1.md` (r1) through `JUDGE-v1.1-r12.md`. This report is `REVIEW-v1.1-r15.md` (uncommitted — it ships with the next commit, per the gate-reports-ship rule).

## Open minors (ship-step, unchanged)
- Stale `baseline.json` (1 finding missing; `pqc check` passes) — refresh at ship time.
- Pages demo still lacks v1.1 watch content — update at ship time.

## Conclusion
**The v1.1 watch is gate-clear for ship**, pending the two ship-step items (baseline refresh, demo content) and P's push go-ahead. The code at `d94353e` carries judge r12's SHIP-WITH-FIXES verdict with its m1 now fixed in the only place it lived — one README sentence — and the remaining minors are ship-step work, not gate work.
