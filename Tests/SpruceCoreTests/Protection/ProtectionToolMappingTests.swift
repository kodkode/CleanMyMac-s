import Foundation
import XCTest
@testable import SpruceCore

final class ProtectionToolMappingTests: XCTestCase {

    // MARK: Privacy groups

    private func trace(_ kind: ProtectionTraceKind, source: String = "chrome", safety: SafetyLevel? = nil) -> ProtectionTrace {
        ProtectionTrace(id: "privacy.\(source).\(kind.rawValue)", sourceID: source, kind: kind, title: kind.title,
                        detail: kind.detail(engine: .chromium), safety: safety ?? kind.defaultSafety,
                        files: [ProtectionTraceFile(path: "/tmp/\(source)/\(kind.rawValue)", size: 100, deletion: .trash)])
    }

    func testPrivacyGroupOrdersTracesAndKeepsDefaultSelection() throws {
        let browser = try XCTUnwrap(ProtectionPrivacyCatalog.browser(.chrome))
        let source = ProtectionTraceSource(id: "chrome", title: "Google Chrome", browser: browser, profiles: ["Work", "Home"],
                                           traces: [trace(.cookies), trace(.history), trace(.cache)], isUnreadable: false)
        let group = try XCTUnwrap(source.scanGroup(isRunning: false))
        XCTAssertEqual(group.id, "protection.privacy.chrome")
        XCTAssertEqual(ProtectionPrivacyGroup.sourceID(groupID: group.id), "chrome")
        XCTAssertEqual(group.items.map { $0.metadata[ProtectionPrivacyMetaKey.kind] }, ["history", "cookies", "cache"])
        XCTAssertEqual(group.safety, .review, "Cookies make the whole group a review group")
        XCTAssertTrue(group.items[0].isSelected, "History is safe and pre-selected")
        XCTAssertFalse(group.items[1].isSelected, "Cookies sign you out, so they're never pre-selected")
        XCTAssertTrue(group.detail.contains("Work, Home"))
        XCTAssertFalse(group.items.contains { $0.protectionBrowserWasRunning })
        XCTAssertTrue(group.items.allSatisfy { $0.deletion == .custom && $0.url == nil })
    }

    func testPrivacyGroupMarksRunningBrowser() throws {
        let browser = try XCTUnwrap(ProtectionPrivacyCatalog.browser(.firefox))
        let source = ProtectionTraceSource(id: "firefox", title: "Firefox", browser: browser, profiles: ["default-release"],
                                           traces: [trace(.cache, source: "firefox")], isUnreadable: false)
        let group = try XCTUnwrap(source.scanGroup(isRunning: true))
        XCTAssertTrue(group.items.allSatisfy(\.protectionBrowserWasRunning))
        XCTAssertTrue(group.detail.contains("is open"))
        XCTAssertEqual(group.symbol, "flame")
        let plan = try XCTUnwrap(ProtectionPrivacyPlan(item: group.items[0]))
        XCTAssertEqual(plan.sourceID, "firefox")
        XCTAssertEqual(plan.files.map(\.path), ["/tmp/firefox/cache"])
    }

    func testEmptyPrivacySourceHasNoGroup() {
        let source = ProtectionTraceSource(id: "safari", title: "Safari", browser: ProtectionPrivacyCatalog.browser(.safari),
                                           profiles: [], traces: [], isUnreadable: true)
        XCTAssertNil(source.scanGroup(isRunning: false))
    }

    // MARK: Permissions

    private func grant(_ service: String, _ client: String, type: Int = 0, auth: ProtectionTCCAuth = .allowed,
                       db: ProtectionTCCDatabase = .user, indirect: String? = nil) -> ProtectionTCCGrant {
        ProtectionTCCGrant(service: service, client: client, clientType: type, auth: auth, authReason: 2,
                           lastModified: Date(timeIntervalSince1970: 1_700_000_000), indirectObject: indirect, database: db)
    }

    func testPermissionGroupsListOnlyGrantedAppsAndNeverPreselect() throws {
        let grants = [
            grant("kTCCServiceCamera", "us.zoom.xos"),
            grant("kTCCServiceCamera", "com.old.Gone"),
            grant("kTCCServiceCamera", "com.denied.App", auth: .denied),
            grant("kTCCServiceScreenCapture", "/usr/local/bin/recorder", type: 1, db: .system),
            grant("kTCCServiceMicrophone", "com.denied.App", auth: .denied),
            grant("kTCCServiceSomethingInternal", "com.apple.x"),
        ]
        let groups = ProtectionPermissionGroup.scanGroups(grants) { grant in
            if grant.client == "com.old.Gone" {
                return ProtectionPermissionClient(displayName: grant.client, appPath: nil, isMissing: true)
            }
            return ProtectionPermissionClient(displayName: grant.client == "us.zoom.xos" ? "zoom.us" : grant.client,
                                              appPath: "/Applications/x.app", isMissing: false)
        }
        XCTAssertEqual(groups.map(\.title), ["Screen & System Audio Recording", "Camera"], "Catalog order, empty services dropped")
        XCTAssertTrue(groups.allItems.allSatisfy { !$0.isSelected && $0.safety == .review && $0.deletion == .custom })

        let camera = try XCTUnwrap(groups.first { $0.id == "protection.permissions.kTCCServiceCamera" })
        XCTAssertEqual(camera.items.map(\.title), ["com.old.Gone", "zoom.us"], "Leftover grants first, denied grants hidden")
        XCTAssertEqual(camera.items[0].metadata[ProtectionPermissionMetaKey.missing], "1")
        XCTAssertTrue(camera.items[0].subtitle?.contains("App not found") == true)

        let zoomPlan = try XCTUnwrap(ProtectionPermissionPlan(item: camera.items[1]))
        XCTAssertEqual(zoomPlan.resetArguments, ["reset", "Camera", "us.zoom.xos"])
        XCTAssertEqual(zoomPlan.settingsURL, "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera")

        let screen = try XCTUnwrap(groups.first { $0.title == "Screen & System Audio Recording" })
        let pathPlan = try XCTUnwrap(ProtectionPermissionPlan(item: screen.items[0]))
        XCTAssertNil(pathPlan.resetArguments, "Path clients can't be reset with tccutil")
        XCTAssertEqual(screen.items[0].subtitle, "/usr/local/bin/recorder")
    }

    func testAutomationGrantShowsTarget() throws {
        let groups = ProtectionPermissionGroup.scanGroups([grant("kTCCServiceAppleEvents", "com.example.Tool",
                                                                 indirect: "com.apple.finder")]) { _ in
            ProtectionPermissionClient(displayName: "Tool", appPath: nil, isMissing: false)
        }
        let item = try XCTUnwrap(groups.first?.items.first)
        XCTAssertEqual(item.subtitle, "Can control com.apple.finder")
        XCTAssertEqual(ProtectionPermissionPlan(item: item)?.resetArguments, ["reset", "AppleEvents", "com.example.Tool"])
    }

    func testAutomationTargetsOfOneAppAreOneRowBecauseTheyResetTogether() throws {
        let grants = [
            grant("kTCCServiceAppleEvents", "com.example.Tool", indirect: "com.apple.systemevents"),
            grant("kTCCServiceAppleEvents", "com.example.Other", indirect: "com.apple.finder"),
            grant("kTCCServiceAppleEvents", "com.example.Tool", indirect: "com.apple.finder"),
            grant("kTCCServiceAppleEvents", "com.example.Tool", db: .system, indirect: "com.apple.finder"),
        ]
        let groups = ProtectionPermissionGroup.scanGroups(grants) { grant in
            ProtectionPermissionClient(displayName: grant.client, appPath: nil, isMissing: false)
        }
        let items = try XCTUnwrap(groups.first?.items)
        XCTAssertEqual(items.count, 2, "One row per app, not per controlled app")
        let tool = try XCTUnwrap(items.first { $0.title == "com.example.Tool" })
        XCTAssertEqual(tool.subtitle, "Can control com.apple.finder, com.apple.systemevents")
        XCTAssertTrue(tool.note?.contains("every app listed") == true)
        XCTAssertEqual(ProtectionPermissionPlan(item: tool)?.resetArguments, ["reset", "AppleEvents", "com.example.Tool"])
        // Grants without a target are untouched.
        let camera = [grant("kTCCServiceCamera", "us.zoom.xos"), grant("kTCCServiceCamera", "us.zoom.xos", db: .system)]
        XCTAssertEqual(ProtectionPermissionGroup.mergingTargets(camera), camera)
    }

    func testBundleIDValidationRejectsInjectionAndBareForms() {
        XCTAssertTrue(ProtectionTCCGrant.isValidBundleID("com.google.Chrome"))
        XCTAssertTrue(ProtectionTCCGrant.isValidBundleID("org.mozilla.firefox_beta"))
        XCTAssertFalse(ProtectionTCCGrant.isValidBundleID(""))
        XCTAssertFalse(ProtectionTCCGrant.isValidBundleID("-all"))
        XCTAssertFalse(ProtectionTCCGrant.isValidBundleID("com.x; rm -rf ~"))
        XCTAssertFalse(ProtectionTCCGrant.isValidBundleID("/Applications/X.app"))
        XCTAssertNil(ProtectionPermissionPlan(item: ScanItem(id: "x", title: "x")))
    }

    func testAccessDeniedDetection() {
        XCTAssertTrue(ProtectionTCCParser.isAccessDenied("Error: unable to open database \"TCC.db\": authorization denied"))
        XCTAssertFalse(ProtectionTCCParser.isAccessDenied(""))
    }

    // MARK: Checkup

    private func finding(_ id: String, category: ThreatCategory, evidence: ThreatEvidence) -> ProtectionThreatFinding {
        ProtectionThreatFinding(id: "/Users/me/\(id)", name: id, family: evidence == .heuristic ? nil : "Adload",
                                category: category, severity: .high, evidence: evidence, reasons: ["Reason"],
                                kind: .launchAgent, path: "/Users/me/\(id)", score: 60)
    }

    func testCheckupTileStates() {
        let clear = ProtectionCheckupSummary.tile(for: [])
        XCTAssertEqual(clear.status, .clear)
        XCTAssertFalse(clear.isSelected)
        XCTAssertEqual(ProtectionCheckupSummary.tile(for: [], unreadableLocations: 2).detail.contains("Full Disk Access"), true)

        let known = ProtectionThreatFinding.scanGroups([finding("a", category: .adware, evidence: .knownIndicator),
                                                        finding("b", category: .suspicious, evidence: .heuristic)])
        let critical = ProtectionCheckupSummary.tile(for: known)
        XCTAssertEqual(critical.status, .critical)
        XCTAssertTrue(critical.isSelected)
        XCTAssertEqual(critical.actionCount, 1)
        XCTAssertEqual(critical.headline, "2 threats")

        let suspicious = ProtectionThreatFinding.scanGroups([finding("c", category: .suspicious, evidence: .heuristic)])
        let attention = ProtectionCheckupSummary.tile(for: suspicious)
        XCTAssertEqual(attention.status, .attention)
        XCTAssertFalse(attention.isSelected)
    }

    // MARK: Real-time

    func testLaunchWatchReportsNewPlistsIncludingAppleLookalikes() {
        let added = ProtectionLaunchWatch.addedItems(
            previous: ["com.vendor.updater.plist"],
            current: ["com.vendor.updater.plist", "com.apple.thing.plist", ".hidden.plist", "com.evil.agent.plist",
                      "notes.txt", "Com.Apple.Other.plist"])
        XCTAssertEqual(added, ["Com.Apple.Other.plist", "com.apple.thing.plist", "com.evil.agent.plist"])
    }

    func testLaunchWatchReportsReplacedOrRewrittenPlists() {
        typealias Stamp = ProtectionLaunchWatch.Stamp
        let t = Date(timeIntervalSince1970: 1_700_000_000)
        let previous: [String: Stamp] = [
            "com.vendor.updater.plist": Stamp(inode: 10, size: 400, modified: t),
            "com.vendor.sync.plist": Stamp(inode: 11, size: 300, modified: t),
            "com.vendor.same.plist": Stamp(inode: 12, size: 200, modified: t),
            ".hidden.plist": Stamp(inode: 13, size: 1, modified: t),
        ]
        let current: [String: Stamp] = [
            "com.vendor.updater.plist": Stamp(inode: 99, size: 400, modified: t),        // atomically replaced
            "com.vendor.sync.plist": Stamp(inode: 11, size: 300, modified: t + 60),      // rewritten in place
            "com.vendor.same.plist": Stamp(inode: 12, size: 200, modified: t),           // untouched
            ".hidden.plist": Stamp(inode: 13, size: 2, modified: t + 60),                // hidden: ignored
            "com.new.agent.plist": Stamp(inode: 14, size: 1, modified: t),               // new: addedItems' job
        ]
        XCTAssertEqual(ProtectionLaunchWatch.changedItems(previous: previous, current: current),
                       ["com.vendor.sync.plist", "com.vendor.updater.plist"])
    }

    func testRealtimeBurstsAreSummarizedButFewEventsAlertOneByOne() {
        func plain(_ n: Int) -> ProtectionRealtimeEvent {
            ProtectionRealtimeEvent(path: "/Users/me/Library/LaunchAgents/com.vendor.\(n).plist", label: "com.vendor.\(n)",
                                    domain: .user, kind: .launchAgent, finding: nil)
        }
        func flagged(_ n: Int) -> ProtectionRealtimeEvent {
            ProtectionRealtimeEvent(path: "/Library/LaunchDaemons/com.evil.\(n).plist", label: "com.evil.\(n)", domain: .system,
                                    kind: .launchDaemon, finding: finding("evil\(n)", category: .adware, evidence: .knownIndicator))
        }
        // Few: one alert each, with the per-event text.
        let few = ProtectionRealtimeEvent.alerts(for: [plain(1), flagged(1)])
        XCTAssertEqual(few.count, 2)
        XCTAssertEqual(Set(few.map(\.title)), [plain(1).notificationTitle, flagged(1).notificationTitle])

        // A burst: one summary per kind, findings never folded into the plain items.
        let burst = ProtectionRealtimeEvent.alerts(for: (1...6).map(plain) + (1...5).map(flagged))
        XCTAssertEqual(burst.count, 2)
        XCTAssertEqual(burst[0].title, "5 threats installed")
        XCTAssertTrue(burst[0].body.hasPrefix("com.evil.1, com.evil.2, com.evil.3 and 2 more"))
        XCTAssertEqual(burst[1].title, "6 new items installed")
        XCTAssertEqual(Set(burst.map(\.id)).count, 2)

        // Up to three findings stay separate even inside a burst of plain items.
        XCTAssertEqual(ProtectionRealtimeEvent.alerts(for: (1...9).map(plain) + (1...3).map(flagged)).count, 4)
        XCTAssertTrue(ProtectionRealtimeEvent.alerts(for: []).isEmpty)
    }

    func testRealtimeEventText() {
        let plain = ProtectionRealtimeEvent(path: "/Users/me/Library/LaunchAgents/com.vendor.sync.plist",
                                            label: "com.vendor.sync", domain: .user, kind: .launchAgent, finding: nil)
        XCTAssertFalse(plain.isThreat)
        XCTAssertEqual(plain.notificationTitle, "New startup item")
        XCTAssertTrue(plain.notificationBody.hasPrefix("com.vendor.sync will now run automatically"))

        let threat = ProtectionRealtimeEvent(path: "/Library/LaunchDaemons/com.evil.plist", label: "com.evil", domain: .system,
                                             kind: .launchDaemon,
                                             finding: finding("evil", category: .adware, evidence: .knownIndicator))
        XCTAssertTrue(threat.isThreat)
        XCTAssertEqual(threat.notificationTitle, "Threat added to startup items")
        XCTAssertTrue(threat.notificationBody.contains("Adload"))
        XCTAssertEqual(threat.location, "/Library/LaunchDaemons")
    }

    // MARK: XProtect

    func testXProtectVersionParsing() {
        let output = "Version: 5297\nInstalled: 2025-01-28 19:57:47 +0000\n"
        let parsed = ProtectionXProtectParser.parseVersionCommand(output)
        XCTAssertEqual(parsed.version, "5297")
        XCTAssertEqual(parsed.installed, Date(timeIntervalSince1970: 1_738_094_267))

        XCTAssertEqual(ProtectionXProtectParser.parseVersionCommand("XProtect version 5310").version, "5310")
        XCTAssertEqual(ProtectionXProtectParser.parseVersionCommand("Version: 2.1.10.\n").version, "2.1.10")
        let empty = ProtectionXProtectParser.parseVersionCommand("")
        XCTAssertNil(empty.version)
        XCTAssertNil(empty.installed)
    }
}
