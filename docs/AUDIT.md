# Spruce audit — December 2026

A review of the app for bugs, safety and room for improvement, in two passes, then a
round fixing the open items, then a third pass over the code read only in part. Branch: `claude/lucid-noether-csn66y`; the first two passes
were merged with pull request kodkode/CleanMyMac-s#3.

## How it was checked

- `SpruceCore` was built and its tests run on Linux (Docker, Swift 6.1): **738 tests,
  2 skipped, 0 failures** after the third pass (721 before the audit; 17 added).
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
- **Third pass, the parts read only in part before:** the Monitor's Mach, IOKit, sysctl
  and process probes; the Applications catalog reader and Mach-O parser; Space Map's
  scanner and layout; the CloudStorage scanner; the YARA regex and hex matchers (stack
  depth measured on a 512 KB thread); and a crash-construct sweep of the remaining SwiftUI
  views (force unwraps, indexing, ranges, Double-to-Int conversions). SwiftUI layout and
  behaviour were not reviewed screen by screen.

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
| 14 | Cleanup catalog | "Build Products" (`~/Library/Developer/Xcode/Products`, which holds Xcode Cloud artifacts with their dSYMs) was pre-selected and deleted permanently. | Review only, and it goes to the Trash, as Archives do. |
| 15 | Ignore list | An empty, relative or bare "/" entry in `ignoredPaths` matched every path, so everything was silently "ignored". | Only absolute entries other than "/" count; malformed ones match nothing. |
| 16 | Applications (leftovers) | A third-party app named after a folder macOS keeps in `~/Library/Application Support` (`MobileSync`, `Knowledge`, `CallHistoryDB`…) would claim it by name. | Those Apple folder names never match by name; bundle-ID matches still work. |
| 17 | Root commands | `PrivilegedRunner.allowedExecutables` listed 12 tools, only `/bin/launchctl` was used, and the `profiles`/`log`/`pkgutil` validators accepted any trailing arguments. | The allowlist is `/bin/launchctl` only; the unused validators are gone. |
| 18 | Activity | `ActivityLogLine.parse` built an `ISO8601DateFormatter` for every log line. | One shared parser. |
| 19 | Protection (signing) | Any intact signature counted as a developer identity, self-signed ones included, and "signed" files skip hash and rule matching. A self-made certificate could name any developer. | "Signed" needs a chain to Apple (`anchor apple generic`: Developer ID, App Store, Apple Development); anything else is treated as ad-hoc and its self-chosen name is not shown. Code signed by a company's own CA now counts as ad-hoc too. |
| 20 | Threat list | The download followed redirects to any HTTPS host. | Only the list's own host (`raw.githubusercontent.com`), no credentials in the address. |
| 21 | VirusTotal | The size cap was checked after the whole answer was in memory, and a redirect would have carried the `x-apikey` header to another address. | Redirects are refused; the cap applies while the answer downloads. |
| 22 | Protection (removal) | Removing a flagged cron line rewrote the crontab as UTF-8, replacing bytes that aren't with U+FFFD. | The crontab is edited as bytes; every other line is written back exactly. |
| 23 | Protection (automatic scan) | The hourly Quick scan could start during the user's scan, cancel its VirusTotal lookups and replace the results being reviewed. | It waits while any scan runs; if the user starts one meanwhile, the automatic report is kept apart and the user's results and lookups are left alone. |
| 24 | Protection (permissions) | Each Automation target was its own row, but `tccutil reset AppleEvents <app>` clears all of that app's targets. | One row per app listing every target it can control, with a note saying they reset together. |
| 25 | Protection (real-time) | One notification per new item, even for an installer writing many at once. | Up to three findings (two plain items) alert one by one; a bigger burst gives one summary per kind, findings never folded into plain items. |
| 26 | Performance (startup items) | Removing a daemon or an all-users agent stopped it as root, then tried to trash its root-owned plist as the user, so the file usually stayed. | Those plists are moved with the administrator (a second prompt after the stop); if that is declined, the job stays switched off as before. |
| 27 | CI | Actions were pinned by tag. | Pinned by commit (`checkout` v4.4.0, `upload-artifact` v4.6.2, what `v4` pointed at). |
| 28 | Applications, Performance, Clutter | Info.plist files, app executables and launch agents were opened with a plain blocking open. A named pipe in their place (`mkfifo ~/Library/LaunchAgents/x.plist`, or inside an app bundle) hung the Applications or startup-items scan for good, and Stop couldn't end it. Protection already guarded against this; these readers didn't. | They read through `ProtectionFileSniffer`'s regular-file reader; the installer reader, Cleanup's plist checks, the Homebrew cask reader and Clutter's hasher refuse anything that isn't a regular file when they open it. Reproduced first as a hung test. |
| 29 | Activity | The month-over-month change trapped on a non-finite value, or on a change beyond `Int.max` percent. | Non-finite values show no change; the percentage is capped at a million. |

## Open — looked at, deliberately not changed

- **Unknown upload state counts as uploaded** (CloudStorage). Eviction is blocked when a
  file is known not to be uploaded; providers that don't report the state pass and the
  provider itself refuses to evict data it doesn't have. Treating unknown as "not uploaded"
  would demote every File Provider file to review. No change.
- **Bundles are validated without their resources** (`kSecCSDoNotValidateResources`). The
  executable and the signature are fully checked; a full resource check of a multi-gigabyte
  app would make scans crawl. Hardened-runtime library validation already refuses dylibs
  from other teams at launch. Accepted trade-off.
- **No online revocation check** for signatures. It would contact Apple for every file
  scanned; Gatekeeper and XProtect already block revoked Developer IDs at launch.
- **`rules.yara` has no version.** `feed.json` can't go backwards; the rules file can, to an
  older copy. That only loses newer rules (rules add detections, they never exempt files).
  Binding it to the feed would need a new feed field and lock-step publishing.
- **A launch job whose plist changed since the scan** is still stopped and disabled, then
  its file is refused. Right for real malware, wrong for a false positive. A product call.
- **Ignoring a folder in Space Map also silences Protection alerts under it** (the ignore
  list is shared). Consistent with "ignore means ignore", so the list stays shared. Space
  Map's "Never Offer for Removal…" now asks first and says that Protection won't report
  threats there, and Settings › Ignore List says the same under Files & Folders.

## Found sound

Third pass:

- **Monitor probes:** `host_processor_info`'s buffer is freed with the right size, IOKit
  objects are released, Core Foundation objects are taken as retained only from Copy and
  Create calls, `getifaddrs` is freed, `proc_listallpids` gets a byte size, and the host
  port is taken once (`mach_host_self()` adds a reference per call). The formatters check
  for non-finite values.
- **Space Map scanner:** never follows symlinks or crosses devices, counts hard links
  once, keeps all shared state under one lock, and Stop wakes every worker. `opendir`
  can't hang on a pipe (it opens with `O_DIRECTORY`). The layout guards every division.
- **CloudStorage scanner:** no links, one device, online-only folders counted but never
  entered, ignore list applied.
- **YARA matchers:** the regex matcher's step budget and 300-level recursion cap fit a
  512 KB worker thread with room to spare (a test now pins this); hex strings allow at
  most 64 jumps and alternatives, so their walker stays shallower.
- **Mach-O parser:** bounds-checked; Java class files (same magic) are rejected.
- **Leftovers:** an embedded helper claiming another app's bundle id can't take Apple's
  files, and files another installed app also matches are marked shared.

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
