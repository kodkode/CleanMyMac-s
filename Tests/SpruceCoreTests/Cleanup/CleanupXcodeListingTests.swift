import Foundation
import XCTest
@testable import SpruceCore

/// Xcode Junk that takes space but used to be missing from the list: simulated devices,
/// and the Derived Data of a project built within the last hour.
final class CleanupXcodeListingTests: XCTestCase {
    private var fx: CleanupFixture!
    private let day = CleanupFixture.day
    private let devices = "Library/Developer/CoreSimulator/Devices/"

    override func setUp() {
        super.setUp()
        fx = CleanupFixture()
    }

    override func tearDown() {
        fx.remove()
        super.tearDown()
    }

    private func makeDevice(_ udid: String, plist: [String: Any]?, bytes: Int = 300_000) {
        fx.file(devices + udid + "/data/Containers/Bundle/app.bin", bytes: bytes, age: 3 * day)
        if let plist {
            let data = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            fx.file(devices + udid + "/device.plist", age: 3 * day, contents: data)
        }
    }

    // MARK: Simulators

    func testSimulatedDevicesAreListedForReviewAndRemovedWithSimctl() throws {
        let phone = "11111111-2222-4333-8444-555555555555"
        makeDevice(phone, plist: ["UDID": phone, "name": "iPhone 15", "state": 1,
                                  "runtime": "com.apple.CoreSimulator.SimRuntime.iOS-17-5"])
        let (scanner, report) = fx.scan(fx.context(), sections: [.systemJunk])
        let row = try XCTUnwrap(report.item(endingWith: phone))
        XCTAssertTrue(report.items(in: CleanupCategory.xcodeJunk.rawValue).contains(row))
        XCTAssertEqual(row.title, "iPhone 15 (iOS 17.5)")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.ruleID], "xcode.simulatorDevices")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.mode], "simulatorDevice")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.simulatorDevice], phone)
        XCTAssertGreaterThanOrEqual(row.size, 300_000)
        XCTAssertEqual(row.safety, .review)
        XCTAssertFalse(row.isSelected, "a simulator is never ticked for you")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.recommended], "0")
        XCTAssertNil(scanner.blockingReason(for: row))
        // Its files are never handed to the remover.
        let expansion = scanner.expand(row)
        XCTAssertNotNil(expansion.failure)
        XCTAssertTrue(expansion.targets.isEmpty)
    }

    func testOnlyFoldersCoreSimulatorDescribesAreListed() {
        let known = "AAAAAAAA-0000-4000-8000-000000000001"
        let orphan = "AAAAAAAA-0000-4000-8000-000000000002"
        let deleted = "AAAAAAAA-0000-4000-8000-000000000003"
        let mismatch = "AAAAAAAA-0000-4000-8000-000000000004"
        makeDevice(known, plist: ["UDID": known, "name": "Apple Vision Pro",
                                  "runtime": "com.apple.CoreSimulator.SimRuntime.xrOS-2-0"])
        makeDevice(orphan, plist: nil)
        makeDevice(deleted, plist: ["UDID": deleted, "name": "Gone", "isDeleted": true])
        makeDevice(mismatch, plist: ["UDID": known, "name": "Copy"])
        makeDevice("not-a-device", plist: ["name": "Stray"])
        fx.file(devices + "device_set.plist", age: day)

        let (_, report) = fx.scan(fx.context(), sections: [.systemJunk])
        let rows = report.groups.allItems.filter { $0.metadata[CleanupMetadataKey.ruleID] == "xcode.simulatorDevices" }
        XCTAssertEqual(rows.map(\.title), ["Apple Vision Pro (visionOS 2.0)"])
    }

    func testSimulatorsStayOutOfCheckupAndAreBlockedWhileOneRuns() throws {
        let udid = "BBBBBBBB-0000-4000-8000-000000000001"
        makeDevice(udid, plist: ["UDID": udid, "name": "iPad Air"])
        let (_, checkup) = fx.scan(fx.context(purpose: .checkup), sections: [.systemJunk])
        XCTAssertNil(checkup.item(endingWith: udid))

        let (scanner, busy) = fx.scan(fx.context(processes: ["launchd_sim"]), sections: [.systemJunk])
        let row = try XCTUnwrap(busy.item(endingWith: udid))
        XCTAssertEqual(row.title, "iPad Air")
        XCTAssertEqual(row.metadata[CleanupMetadataKey.inUse], "1")
        XCTAssertNotNil(scanner.blockingReason(for: row))
    }

    func testRuntimeIdentifiersBecomeSystemNames() {
        let name = CleanupSimulatorRuntimes.systemName(runtimeIdentifier:)
        XCTAssertEqual(name("com.apple.CoreSimulator.SimRuntime.iOS-17-5"), "iOS 17.5")
        XCTAssertEqual(name("com.apple.CoreSimulator.SimRuntime.watchOS-11-0"), "watchOS 11.0")
        XCTAssertEqual(name("com.apple.CoreSimulator.SimRuntime.xrOS-2-0"), "visionOS 2.0")
        XCTAssertNil(name("com.apple.CoreSimulator.SimRuntime.iOS"))
        XCTAssertNil(name("iOS-17-beta"))
        XCTAssertNil(name(""))
    }

    // MARK: Derived Data

    func testDerivedDataBuiltWithinTheHourIsListedButNotSelected() throws {
        let derived = "Library/Developer/Xcode/DerivedData/"
        fx.file(derived + "Idle-abcdefghijklmnopqrstuvwxyzab/Build/x.o", bytes: 50_000, age: 3 * day)
        fx.ageFolders(fx.home + "/" + derived + "Idle-abcdefghijklmnopqrstuvwxyzab/Build", age: 3 * day)
        fx.file(derived + "Busy-abcdefghijklmnopqrstuvwxyzab/Build/y.o", bytes: 90_000, age: 10 * 60)

        let (scanner, report) = fx.scan(fx.context(), sections: [.systemJunk])
        let idle = try XCTUnwrap(report.item(endingWith: "Idle-abcdefghijklmnopqrstuvwxyzab"))
        XCTAssertTrue(idle.isSelected)
        XCTAssertEqual(idle.safety, .safe)

        let busy = try XCTUnwrap(report.item(endingWith: "Busy-abcdefghijklmnopqrstuvwxyzab"),
                                 "the project built this hour still takes space, so it is listed")
        XCTAssertEqual(busy.title, "Busy")
        XCTAssertGreaterThanOrEqual(busy.size, 90_000)
        XCTAssertFalse(busy.isSelected)
        XCTAssertEqual(busy.safety, .review)
        XCTAssertEqual(busy.metadata[CleanupMetadataKey.recommended], "0")
        XCTAssertTrue(busy.note?.hasPrefix("Changed recently") ?? false)
        // Ticking it is the user's call; it is then removed like any other project.
        XCTAssertEqual(scanner.expand(busy).targets.map(\.id), [busy.id])

        // Checkup only takes what is safe and selected.
        let (_, checkup) = fx.scan(fx.context(purpose: .checkup), sections: [.systemJunk])
        XCTAssertNotNil(checkup.item(endingWith: "Idle-abcdefghijklmnopqrstuvwxyzab"))
        XCTAssertNil(checkup.item(endingWith: "Busy-abcdefghijklmnopqrstuvwxyzab"))
    }

    func testOnlyDerivedDataListsRecentRows() {
        XCTAssertEqual(CleanupCatalog.rules.filter(\.listsRecentForReview).map(\.id), ["xcode.derivedData"])
    }
}
