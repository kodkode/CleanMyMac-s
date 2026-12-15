# Spruce audit — December 2026

A review of the app for bugs, safety and room for improvement. Branch:
`claude/lucid-noether-csn66y` (two commits on top of `main` 95dc2c2).

## How it was checked

- `SpruceCore` was built and its tests run on Linux (Docker, Swift 6.1): **724 tests,
  2 skipped, 0 failures** after the changes (721 before; 3 added).
- `SpruceMac` and `Spruce` cannot be compiled on Linux. Changes there are validated
  only by the macOS job in GitHub Actions — check the run for the branch head.
- Nothing was run on a real Mac. "Confirmed" below means traced through the code.
- **Coverage is partial.** Read in full: the shared safety layer (`PathGuard`,
  `FileRemover`, `PrivilegedRunner`, `TrashLedger`, `AppleScriptExecutor`, stores,
  `FileWalker`, `Persistence`), `CleanupEngine` and most of `CleanupScanner`, the Clutter
  duplicate/removal path, `ToolboxShredder`, `PerformanceStartupManager`, link handling in
  `AppModel`, `ScanFlowModel`, the build script, entitlements and CI workflow, and the
  Protection system layer and UI. **Not reviewed:** Applications (Sparkle installer,
  uninstaller, leftovers), SpaceMap, CloudStorage, the YARA engine, Monitor probes,
  Activity, most of Performance, Settings and Onboarding UI, the Cleanup catalog rules.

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

## Open — confirmed by reading the code, not changed

- **A symlinked launch program skips the strong checks.**
  `ProtectionMalwareScanner.evaluateLaunchPlist` uses `lstat`; when a job's program is a
  symlink, it is neither hashed, rule-scanned nor signature-checked. Resolve the link for
  the checks and keep the link itself as the thing to remove.
- **Real-time protection sees new names only.** A plist overwritten in place (or created
  empty and filled later) is never re-evaluated. Snapshot name → (inode, mtime, size).
- **One notification per new startup item**, with no coalescing for bursts.
- **Unused root surface.** `PrivilegedRunner.allowedExecutables` lists 12 tools; only
  `/bin/launchctl` is used. The validators for `profiles`, `log` and `pkgutil` check the
  first verb only and accept arbitrary trailing arguments. Trim the list to what is used.
- **Removing a system daemon** stops and disables it as root, but its root-owned plist is
  trashed without escalation, so the file usually stays. Documented behaviour; worth
  finishing.
- **Ignore list:** an empty-string entry in `ignoredPaths` makes every path "ignored"
  (fail-safe, but hides everything). Not checked whether the Settings UI can produce one.
- **Minor:** `ScanProgress` lets a NaN fraction through; `DurationFormat.short` traps on
  NaN/∞. CI actions are pinned by tag, not commit.

## Open — reported by a review pass, not independently verified

Treat these as leads to confirm on a Mac.

- `ProtectionMacSystemProbe`: "signed" is granted with no Apple-anchor requirement and no
  revocation check, and `.signed` exempts a file from hash and rule matching.
- `ProtectionMacSystemProbe`: bundles are validated without their resources.
- `ProtectionThreatRemoval`: a launch job is booted out and disabled even when
  `FileRemover` then declines its file (changed since the scan, or ignored).
- `rules.yara` has no downgrade protection (only `feed.json` is version-checked);
  redirects to any HTTPS host are followed.
- An automatic Quick scan can start during a user scan and cancels its VirusTotal lookups.
- Resetting one Automation permission row resets all of that app's Automation grants.
- VirusTotal: the response size cap applies after the full download; the key header
  would follow a redirect.
- A crontab with non-UTF-8 bytes is rewritten with replacement characters.

## Found sound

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
