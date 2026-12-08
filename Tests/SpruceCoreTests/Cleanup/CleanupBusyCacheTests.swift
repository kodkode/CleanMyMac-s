import Foundation
import XCTest
@testable import SpruceCore

/// App caches that are being written while they are scanned: one busy file must not
/// hide everything else in its folder (a browser's whole cache sits in one subfolder).
final class CleanupBusyCacheTests: XCTestCase {
    private var fx: CleanupFixture!
    private let day = CleanupFixture.day

    override func setUp() {
        super.setUp()
        fx = CleanupFixture()
    }

    override func tearDown() {
        fx.remove()
        super.tearDown()
    }

    private func size(_ path: String) throws -> Int64 {
        try XCTUnwrap(FileWalker.entry(at: path)).allocatedSize
    }

    /// Brave's layout: one product folder in the vendor folder, the cache three levels down.
    private func makeBraveCache() -> (old: [String], live: String) {
        let data = "Library/Caches/BraveSoftware/Brave-Browser/Default/Cache/Cache_Data/"
        let old = [
            fx.file(data + "a1b2_0", bytes: 400_000, age: 2 * day),
            fx.file(data + "c3d4_0", bytes: 300_000, age: 3 * 3_600),
            fx.file("Library/Caches/BraveSoftware/Brave-Browser/Default/Code Cache/js/e5f6_0", bytes: 200_000,
                    age: 5 * day),
        ]
        let live = fx.file(data + "index", bytes: 20_000, age: 10)
        return (old, live)
    }

    func testOpenBrowserCacheIsCountedApartFromWhatItIsWritingNow() throws {
        let (old, live) = makeBraveCache()
        let expected = try old.reduce(Int64(0)) { try $0 + size($1) }

        let (scanner, report) = fx.scan(fx.context(running: ["com.brave.Browser"]), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "Library/Caches/BraveSoftware"),
                                "an open browser's cache is listed")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.ruleID], "caches.user")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.quitToClean], "1")
        XCTAssertTrue(row.isSelected)
        XCTAssertGreaterThanOrEqual(row.size, expected, "everything but the file being written is counted")
        XCTAssertLessThan(row.size, expected + (try size(live)))
        XCTAssertNotNil(scanner.blockingReason(for: row), "never removed while the browser is open")

        // Once Brave quit, cleaning removes the old entries and leaves the fresh file.
        let (quitScanner, _) = fx.scan(fx.context(), sections: [.systemJunk])
        let targets = quitScanner.expand(row).targets.compactMap { $0.url?.path }
        XCTAssertFalse(targets.isEmpty)
        XCTAssertFalse(targets.contains { live == $0 || live.hasPrefix($0 + "/") }, "the live file stays")
        for path in old {
            XCTAssertTrue(targets.contains { path == $0 || path.hasPrefix($0 + "/") }, "\(path) is removed")
        }
    }

    func testRecentlyUsedBrowserCacheIsCountedWhileTheBrowserIsClosed() throws {
        // Closed a moment ago: the last hour's files stay, the rest is offered.
        let (old, live) = makeBraveCache()
        let expected = try old.reduce(Int64(0)) { try $0 + size($1) }
        let (scanner, report) = fx.scan(fx.context(), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "Library/Caches/BraveSoftware"))
        XCTAssertNil(row.metadata[CleanupMetadataKey.inUse])
        XCTAssertGreaterThanOrEqual(row.size, expected)
        XCTAssertLessThan(row.size, expected + (try size(live)))
        let targets = scanner.expand(row).targets.compactMap { $0.url?.path }
        XCTAssertFalse(targets.contains { live == $0 || live.hasPrefix($0 + "/") })
    }

    func testSandboxedAppCacheKeepsOnlyItsBusyFiles() throws {
        // Safari's layout: the container's cache folder holds one folder per component.
        let caches = "Library/Containers/com.apple.Safari/Data/Library/Caches/"
        let records = caches + "com.apple.Safari/WebKitCache/Version 17/Records/"
        let old = [
            fx.file(records + "AAAA", bytes: 500_000, age: 4 * day),
            fx.file(caches + "com.apple.Safari/TabSnapshots/tab.png", bytes: 100_000, age: day),
        ]
        let live = fx.file(records + "BBBB", bytes: 50_000, age: 30)
        let expected = try old.reduce(Int64(0)) { try $0 + size($1) }

        let (_, report) = fx.scan(fx.context(running: ["com.apple.Safari"]), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "com.apple.Safari/Data/Library/Caches"))
        XCTAssertEqual(row.metadata[CleanupMetadataKey.ruleID], "caches.containers")
        XCTAssertGreaterThanOrEqual(row.size, expected)
        XCTAssertLessThan(row.size, expected + (try size(live)))
    }

    func testDatabasesAndProtectedNamesInsideABusyFolderStayWhole() throws {
        let base = "Library/Caches/com.example.app/store/"
        fx.file(base + "Cache.db", bytes: 80_000, age: 2 * day)
        fx.file(base + "Cache.db-wal", bytes: 8_000, age: 20)
        fx.file(base + "blob.bin", bytes: 40_000, age: 2 * day)
        fx.file(base + "com.tailscale.ipn/state.bin", bytes: 40_000, age: 2 * day)
        fx.file(base + "Update.bundle/Contents/old.bin", bytes: 40_000, age: 2 * day)
        fx.file(base + "Update.bundle/Contents/new.bin", bytes: 40_000, age: 20)
        fx.ageFolders(fx.home + "/" + base + "com.tailscale.ipn", upTo: fx.home + "/Library/Caches/com.example.app/store",
                      age: 2 * day)

        let (scanner, report) = fx.scan(fx.context(), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "Library/Caches/com.example.app"))
        let names = scanner.expand(row).targets.compactMap { $0.url?.lastPathComponent }
        // The database goes or stays with its journal, a VPN's folder is never touched,
        // and a bundle that is being written is not taken apart.
        XCTAssertEqual(names, ["blob.bin"])
    }

    func testIgnoredFilesInsideABusyFolderStay() throws {
        let kept = fx.file("Library/Caches/com.example.app/store/keep.bin", bytes: 40_000, age: 2 * day)
        fx.file("Library/Caches/com.example.app/store/old.bin", bytes: 40_000, age: 2 * day)
        fx.file("Library/Caches/com.example.app/store/live.bin", bytes: 40_000, age: 20)
        var settings = SpruceSettings()
        settings.ignoredPaths = [kept]
        let (scanner, report) = fx.scan(fx.context(), settings: settings, sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "Library/Caches/com.example.app"))
        XCTAssertEqual(scanner.expand(row).targets.compactMap { $0.url?.lastPathComponent }, ["old.bin"])
    }

    func testOtherRulesStillLeaveABusyFolderWhole() throws {
        // Package-manager caches keep an index next to their data: all or nothing.
        fx.file("Library/Caches/pip/http/old.whl", bytes: 40_000, age: 2 * day)
        fx.file("Library/Caches/pip/http/new.whl", bytes: 40_000, age: 20)
        fx.file("Library/Caches/pip/selfcheck/state.json", bytes: 4_000, age: 2 * day)
        fx.ageFolders(fx.home + "/Library/Caches/pip/selfcheck", upTo: fx.home + "/Library/Caches/pip", age: 2 * day)
        let (scanner, report) = fx.scan(fx.context(), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "Library/Caches/pip"))
        XCTAssertEqual(row.metadata[CleanupMetadataKey.ruleID], "dev.pip")
        XCTAssertEqual(scanner.expand(row).targets.compactMap { $0.url?.lastPathComponent }, ["selfcheck"])
    }

    func testAppCacheRulesLookIntoBusyFolders() {
        let splitting = Set(CleanupCatalog.rules.filter(\.splitsRecentFolders).map(\.id))
        XCTAssertEqual(splitting, ["caches.user", "caches.containers", "caches.groupContainers", "caches.darwinApps"])
        for rule in CleanupCatalog.rules where rule.splitsRecentFolders {
            XCTAssertEqual(rule.target, .contents, rule.id)
            XCTAssertGreaterThan(rule.minAge, 0, rule.id)
        }
    }
}
