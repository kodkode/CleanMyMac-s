# Spruce audit — December 2026

A review of the app for bugs, safety and room for improvement, in two passes. Branch:
`claude/lucid-noether-csn66y`, pull request kodkode/CleanMyMac-s#3.

## How it was checked

- `SpruceCore` was built and its tests run on Linux (Docker, Swift 6.1): **730 tests,
  2 skipped, 0 failures** after both passes (721 before; 9 added).
- The YARA parser and evaluator were fuzzed with 1.2 million mutated rules: no crash or
  hang after the fix below.
- `SpruceMac` and `Spruce` cannot be compiled on Linux. Changes there are validated
  only by the macOS job in GitHub Actions — check the run for the branch head.
- Nothing was run on a real Mac. "Confirmed" below means traced through the code.
- **First pass, read in full:** the shared safety layer (`PathGuard`, `FileRemover`,
  `PrivilegedRunner`, `TrashLedger`, `AppleScriptExecutor`, stores, `FileWalker`,
  `Persistence`), `CleanupEngine` and most of `CleanupScanner`, the Clutter
  duplicate/removal path, `ToolboxShredder`, `PerformanceStartupManager`, link handling in
  `AppModel`, `ScanFlowModel`, the build script, entitlements and CI workflow, and the
  Protection system layer and UI.
- **Second pass:** the Sparkle update installer and its rules, the uninstaller, the
  leftover matcher and the removed-app (orphan) scan; SpaceMap removal; CloudStorage
  eviction and its eligibility policy; the YARA evaluator (arithmetic, loops, hashing
  limits) plus fuzzing; Performance root/shell commands and the Mail database compaction;
  Monitor counter and formatting maths; the Cleanup catalog rules; a crash-construct sweep
  of Settings, Onboarding and Activity.
- **Read only in part:** Monitor's C probes, the Applications catalog reader and Mach-O
  parser, SpaceMap's scanner and layout, the CloudStorage scanner, the YARA regex engine
  and parser (fuzzed, not read line by line), and most SwiftUI views.

## Fixed

| # | Area | Problem | Fix |
|---|------|---------|-----|
| 1 | PathGuard | Protected paths could be spelled with characters macOS folds to ASCII on a case-insensitive volume (`ſ`, `ß`, `ﬁ`…), slipping past the lowercase comparison. Kernel alias prefixes (`/.vol`, `/.nofollow`, `/.resolve`, `/.file`) were not refused. | Keys are folded to ASCII before comparison; the four prefixes are denied for normal and privileged checks. |
| 2 | Clutter | A duplicate copy edited in place after the scan (same path, same inode) was still trashed as a "redundant copy", and an edited keeper still counted as the surviving copy. | Size and modification time are compared before removal; a changed member is skipped with "Changed or moved since the scan", even when "remove every copy" was confirmed. |
| 3 | Protection (real-time) | New `com.apple.*` plists in the watched LaunchAgents/LaunchDaemons folders were ignored — the name an impostor would pick, and one the scanner itself scores as suspicious. | The filter is gone; the scanner decides. |
| 4 | Protection (removal) | A crontab that could not be read (timeout, denied) was reported as "removed". | Only "no crontab for …" counts as gone; anything else is a failure. |
| 5 | Cleanup | Before trashing broken launch agents, the unload check used a different remover, different options and no ignore list — a plist ignored after the scan was unloaded and then left in place. | Same remover, options and settings as the batch. |
| 6 | Scan flow | `ScanFlowModel.run` called while a run was in flight cancelled it half-way and started a second one. | Ignored while running. |
| 7 | CI | The workflow token had the default scope. | `permissions: contents: read`. |
| 8 | YARA | A loop over a range exactly `Int64.max` wide trapped on `span + 1`: one such rule in the downloaded feed would crash every malware scan. | Refused like any other overlong loop. |
| 9 | Protection (scanner) | A launch job whose program is a symlink skipped the hash, rule and signature checks (`lstat` sees neither a file nor a folder). | Checks run on the link's target; the link is still what is removed. |
| 10 | Protection (real-time) | Only new file names were noticed; an existing agent's plist overwritten with a new program went unseen. | Inode, size and date are compared; a changed plist alerts only when the scanner flags it. |
| 11 | App updates | The new version's signature was checked for validity and team ID, but not for a chain to Apple. | Requires `anchor apple generic and certificate leaf[subject.OU] = <team>`; malformed team IDs are refused. |
| 12 | Formatting | `DurationFormat.short` trapped on NaN/∞; a NaN progress fraction passed the clamp. | Shown as "0 s" and as indeterminate progress. |
| 13 | Protection (removal) | A flagged startup job put on the ignore list after the scan was still stopped, and switched off for good, although its file was then kept. | Ignored items are set aside before anything is stopped. |

## Open — confirmed by reading the code, not changed

- **One notification per new startup item**, with no coalescing for bursts.
- **Unused root surface.** `PrivilegedRunner.allowedExecutables` lists 12 tools; only
  `/bin/launchctl` is used. The validators for `profiles`, `log` and `pkgutil` check the
  first verb only and accept arbitrary trailing arguments. Trim the list to what is used.
- **Removing a system daemon** stops and disables it as root, but its root-owned plist is
  trashed without escalation, so the file usually stays. Documented behaviour; worth
  finishing.
- **Ignore list:** an empty-string entry in `ignoredPaths` makes every path "ignored"
  (fail-safe, but hides everything). Not checked whether the Settings UI can produce one.
- **`xcode.products` deletes permanently by default.** `~/Library/Developer/Xcode/Products`
  holds Xcode Cloud build artifacts, archives and dSYMs among them, which may not always
  be downloadable again. Consider `safety: .review, deletion: .trash`, as for Archives.
- **Unknown upload state counts as uploaded.** CloudStorage blocks eviction when a file
  is known not to be uploaded, but providers that don't report the state pass, leaving the
  provider to refuse. File Provider does refuse, so this is hardening, not a live bug.
- **Leftover names that collide with Apple's folders.** A third-party app named after a
  folder macOS keeps in `~/Library/Application Support` (`MobileSync`, `Knowledge`,
  `CallHistoryDB`…) would match it by name with "strong" confidence. Unlikely, but an
  exclusion list for those folders would make it impossible.
- **Minor:** CI actions are pinned by tag, not commit. `ActivityLogLine.parse` creates an
  `ISO8601DateFormatter` per line (slow for long logs).

## Open — reported by a review pass, not independently verified

Treat these as leads to confirm on a Mac.

- `ProtectionMacSystemProbe`: "signed" is granted with no Apple-anchor requirement and no
  revocation check, and `.signed` exempts a file from hash and rule matching.
- `ProtectionMacSystemProbe`: bundles are validated without their resources.
- `ProtectionThreatRemoval`: a launch job whose plist *changed* since the scan is still
  stopped and disabled, then its file is refused. (The ignore-list case is fixed, #13.)
  For real malware stopping it is right; for a false positive it is not. A product call.
- `rules.yara` has no downgrade protection (only `feed.json` is version-checked);
  redirects to any HTTPS host are followed.
- An automatic Quick scan can start during a user scan and cancels its VirusTotal lookups.
- Resetting one Automation permission row resets all of that app's Automation grants.
- VirusTotal: the response size cap applies after the full download; the key header
  would follow a redirect.
- A crontab with non-UTF-8 bytes is rewritten with replacement characters.

## Found sound

Second pass:

- **App updates:** HTTPS only (redirects to plain HTTP refused); EdDSA signature over
  the exact downloaded bytes checked against the key inside the installed app; same bundle
  id and a newer version required; installer packages, deltas and major upgrades handed
  to the app; the old version goes to the Trash and is put back if the swap fails.
- **Uninstaller:** apps are asked to quit (never force-quit) and skipped if still open;
  only launch jobs whose plists will really go are stopped; Apple's jobs never are; Dock
  tiles are removed only for apps that really left.
- **Leftover matching:** bundle-id matches at dot boundaries, generic runtime ids only
  exactly, names only when distinctive, never inside or above an app bundle, shared files
  never pre-selected. Removed-app leftovers are review-only, skip Apple and shared runtime
  ids, and skip anything modified in the last day.
- **SpaceMap** removes only what the user picks, through `FileRemover`, with no
  app-bundle or launch-item allowance. **CloudStorage** never deletes: it only asks
  macOS or the provider to evict, re-checks the file first and measures afterwards.
- **YARA:** wrapping arithmetic, division by zero and `Int64.min / -1` give "undefined",
  shifts are bounded, percentages capped, a scan-wide work budget, and a cap on bytes
  hashed.
- **Performance:** root work is a fixed command list; Mail's database is compacted only
  with Mail closed, after an integrity check and a free-space check. **Monitor:** CPU and
  network counters use wrapping deltas and treat resets as zero; formatters guard NaN.

First pass:

- Every deletion goes through `FileRemover.dispose` (ignore list, PathGuard, inode
  re-check, mount check, Trash ledger). Deletions outside it touch only the app's own
  temporary and cache files.
- Root commands are fixed strings or allowlisted argument arrays; root scripts pin the
  parent folder and the item by device and inode.
- `spruce://` links, Finder Services and drops only navigate or stage files — none of
  them removes anything or starts a destructive action.
- Duplicate detection requires a full SHA-256 match; placeholders, packages and hard
  links are excluded.
- No `try!`, `fatalError` or forced casts on live paths; number conversions are guarded.
- Threat feed: HTTPS only, size caps while streaming, atomic writes, no downgrade of
  `feed.json`. The VirusTotal key lives only in the Keychain.
