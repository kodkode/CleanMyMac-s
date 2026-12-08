import Foundation
import XCTest
@testable import SpruceCore

/// An app's background-only helpers (notification and share extensions, update agents)
/// keep running after the app quit. They must not make its caches "open": nothing can
/// quit them, so the rows would never be cleaned.
final class CleanupHelperProcessTests: XCTestCase {
    private var fx: CleanupFixture!
    private let day = CleanupFixture.day
    private let app = "net.whatsapp.WhatsApp"
    private let helper = "net.whatsapp.WhatsApp.ServiceExtension"

    override func setUp() {
        super.setUp()
        fx = CleanupFixture()
    }

    override func tearDown() {
        fx.remove()
        super.tearDown()
    }

    private func makeCaches() {
        let caches = "Library/Containers/net.whatsapp.WhatsApp/Data/Library/Caches/"
        fx.file(caches + "media/old.bin", bytes: 40_000, age: 2 * day)
        fx.file(caches + "media/warm.bin", bytes: 30_000, age: 20 * 60)
        fx.file(caches + "media/live.bin", bytes: 20_000, age: 30)
        fx.file("Library/Caches/net.whatsapp.WhatsApp/old.bin", bytes: 10_000, age: 2 * day)
    }

    private func names(_ expansion: CleanupExpansion) -> Set<String> {
        Set(expansion.targets.compactMap { $0.url?.lastPathComponent })
    }

    func testCachesAreCleanedWhileOnlyABackgroundHelperOfTheAppRuns() throws {
        makeCaches()
        let (scanner, report) = fx.scan(fx.context(running: [helper], quittable: []), sections: [.systemJunk])
        for suffix in ["Containers/net.whatsapp.WhatsApp/Data/Library/Caches", "Library/Caches/net.whatsapp.WhatsApp"] {
            let row = try XCTUnwrap(report.item(endingWith: suffix))
            XCTAssertTrue(row.isSelected, suffix)
            XCTAssertNil(row.metadata[CleanupMetadataKey.inUse], suffix)
            XCTAssertNil(row.metadata[CleanupMetadataKey.quitToClean], suffix)
            XCTAssertNil(scanner.blockingReason(for: row), suffix)
        }
        // The usual age limit applies, so what the helper wrote in the last hour stays.
        let container = try XCTUnwrap(report.item(endingWith: "Containers/net.whatsapp.WhatsApp/Data/Library/Caches"))
        XCTAssertEqual(names(scanner.expand(container)), ["old.bin"])
        // Checkup offers the row too.
        let (_, checkup) = fx.scan(fx.context(running: [helper], quittable: [], purpose: .checkup),
                                   sections: [.systemJunk])
        XCTAssertNotNil(checkup.item(endingWith: "Library/Caches/net.whatsapp.WhatsApp"))
    }

    func testOpenAppWithAHelperAsksToQuitTheAppAndCleansOnceOnlyTheHelperIsLeft() throws {
        makeCaches()
        let (openScanner, open) = fx.scan(fx.context(running: [app, helper], quittable: [app]), sections: [.systemJunk])
        let row = try XCTUnwrap(open.item(endingWith: "Containers/net.whatsapp.WhatsApp/Data/Library/Caches"))
        XCTAssertTrue(row.isSelected, "the helper doesn't turn the row into one that can't be cleaned")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.quitToClean], "1")
        XCTAssertNotNil(openScanner.blockingReason(for: row), "never removed while the app itself is open")
        XCTAssertEqual(CleanupOwnership.runningOwners(of: [row], running: [app]), [app], "the sheet offers to quit the app")

        // The app quit; its extension is still there.
        let (quitScanner, _) = fx.scan(fx.context(running: [helper], quittable: []), sections: [.systemJunk])
        XCTAssertNil(quitScanner.blockingReason(for: row))
        XCTAssertEqual(names(quitScanner.expand(row)), ["old.bin", "warm.bin"],
                       "what was written in the last few minutes stays")
    }

    func testHelperThatCanBeQuitStillHoldsTheRow() throws {
        makeCaches()
        // A menu bar companion the sheet can quit.
        let companion = "net.whatsapp.WhatsApp.MenuBar"
        let (scanner, report) = fx.scan(fx.context(running: [companion], quittable: [companion]), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "Library/Caches/net.whatsapp.WhatsApp"))
        XCTAssertEqual(row.metadata[CleanupMetadataKey.quitToClean], "1")
        XCTAssertNotNil(scanner.blockingReason(for: row))
    }

    func testHelperHoldsTheRowWhenNothingSaysWhichAppsCanBeQuit() throws {
        makeCaches()
        let (scanner, report) = fx.scan(fx.context(running: [helper]), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: "Library/Caches/net.whatsapp.WhatsApp"))
        XCTAssertEqual(row.metadata[CleanupMetadataKey.inUse], "1")
        XCTAssertNotNil(scanner.blockingReason(for: row))
    }

    func testSharedContainerCacheIsNotHeldByABackgroundHelper() throws {
        fx.file("Library/Group Containers/ABCDE12345.com.example.app/Library/Caches/blob.bin", age: 2 * day)
        let suffix = "ABCDE12345.com.example.app/Library/Caches"
        let (scanner, report) = fx.scan(fx.context(running: ["com.example.app.ShareExtension"], quittable: []),
                                        sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: suffix))
        XCTAssertTrue(row.isSelected)
        XCTAssertNil(scanner.blockingReason(for: row))
        // The app itself still does.
        let (openScanner, open) = fx.scan(fx.context(running: ["com.example.app", "com.example.app.ShareExtension"],
                                                     quittable: ["com.example.app"]), sections: [.systemJunk])
        let held = try XCTUnwrap(open.item(endingWith: suffix))
        XCTAssertFalse(held.isSelected)
        XCTAssertNotNil(openScanner.blockingReason(for: held))
    }

    func testWhatCountsAsAHelper() {
        XCTAssertTrue(CleanupOwnership.isHelper(bundleID: helper, of: app))
        XCTAssertTrue(CleanupOwnership.isHelper(bundleID: "NET.whatsapp.whatsapp.Intents", of: app), "case doesn't matter")
        XCTAssertFalse(CleanupOwnership.isHelper(bundleID: app, of: app), "the app itself")
        XCTAssertFalse(CleanupOwnership.isHelper(bundleID: app, of: helper), "the app is no helper of its own extension")
        XCTAssertFalse(CleanupOwnership.isHelper(bundleID: "net.whatsapp.WhatsAppBeta", of: app), "another app")
        XCTAssertFalse(CleanupOwnership.isHelper(bundleID: "com.example.app", of: "com"), "a bare domain owns nothing")
        // A folder several apps share: a helper of one of them, but not one of the apps.
        let shared = "org.mozilla.firefox|org.mozilla.nightly"
        XCTAssertTrue(CleanupOwnership.isHelper(bundleID: "org.mozilla.firefox.agent", of: shared))
        XCTAssertFalse(CleanupOwnership.isHelper(bundleID: "org.mozilla.nightly", of: shared))
    }
}
