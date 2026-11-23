// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden capabilities fixture, replayed through the C door from Swift.
///
/// `mls/fixtures/capabilities.json` is the code point table the core compiles
/// in (`mls/core/src/capabilities.rs`) and its cases: what an app may
/// declare, coverage over a group's leaves and over key packages, a floor, a
/// leaf's drift from its build and the last-resort republish. The other
/// replays are `mls/core/tests/capabilities_fixture.rs`,
/// `mls/wasm/tests/node/capabilities.test.mjs` and
/// the Android binding's `CapabilitiesFixtureTest` (not in this repository). It
/// also drives the product doors an app calls:
/// ``MLSClient/declareAppCapabilities(_:)``,
/// ``MLSClient/advertisedCapabilities()``,
/// ``MLSClient/groupSupports(groupID:capability:)``,
/// ``MLSClient/adoptRemoteFlags(_:)``,
/// ``MLSClient/keyPackagesSupport(_:capability:)`` and
/// ``MLSClient/ownLeafCapabilityDrift(groupID:)``.
final class CapabilitiesFixtureTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/capabilities.json")
    }

    private func root() throws -> [String: Any] {
        let url = Self.fixtureURL
        guard let data = try? Data(contentsOf: url),
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw RulesFixture.Failure.fixtureUnreadable(url.path)
        }
        return root
    }

    func testEveryCaseGetsTheVerdictItExpectsThroughTheCDoor() throws {
        let root = try root()
        XCTAssertEqual(root["version"] as? Int, 1)
        let all = try XCTUnwrap(root["cases"] as? [[String: Any]])
        let reached = Set(all.compactMap { $0["call"] as? String })
        for call in ["table", "declare", "group", "key_packages", "drift", "judge", "last_resort"] {
            XCTAssertTrue(reached.contains(call), "no case calls \(call)")
        }
        var ids = Set<String>()
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertTrue(ids.insert(id).inserted, "two cases share the id \(id)")
            XCTAssertEqual(testCase["kind"] as? String, "capabilities", "case \(id)")
            let expected = try XCTUnwrap(testCase["expect"] as? [String: Any])
            do {
                let text = try RulesFixture.evaluate(case: testCase)
                let verdict = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
                )
                if NSDictionary(dictionary: verdict) != NSDictionary(dictionary: expected) {
                    failures.append("  \(id)\n    expected \(expected)\n    actual   \(verdict)")
                }
            } catch {
                failures.append("  \(id)\n    refused: \(error)")
            }
        }
        XCTAssertTrue(
            failures.isEmpty,
            "\(failures.count) capabilities cases disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// Two of three members declare the probe: the room does not cover it
    /// until its floor flag is adopted, two capable key packages do and a
    /// package of the third does not, and the core's own 0xF1AB (bot_aware) is refused.
    func testTheCapabilityDoorsDecideCoverageAndTakeAFloorFlag() throws {
        let probe: UInt16 = 0xF1AC
        let issuer = try TestIssuer(seed: 7)
        let ada = try issuer.client(actorId: "actor-ada", deviceId: "device-ada", tag: 0x11)
        let bo = try issuer.client(actorId: "actor-bo", deviceId: "device-bo", tag: 0x22)
        let cy = try issuer.client(actorId: "actor-cy", deviceId: "device-cy", tag: 0x33)
        try ada.declareAppCapabilities([probe])
        try bo.declareAppCapabilities([probe])
        XCTAssertEqual(try ada.advertisedCapabilities(), [0xF1A9, 0xF1AA, 0xF1AB, probe, 0xF1B0, 0xF1B2, 0xF1B6, 0xF1B7])
        XCTAssertEqual(try cy.advertisedCapabilities(), [0xF1A9, 0xF1AA, 0xF1AB, 0xF1B0, 0xF1B2, 0xF1B6, 0xF1B7])
        XCTAssertThrowsError(try ada.declareAppCapabilities([0xF1AB]), "the core's own 0xF1AB (bot_aware) is refused")
        XCTAssertEqual(try ada.advertisedCapabilities(), [0xF1A9, 0xF1AA, 0xF1AB, probe, 0xF1B0, 0xF1B2, 0xF1B6, 0xF1B7], "nothing changed")

        let group = Data("capabilities-room".utf8)
        try ada.createGroup(id: group)
        for joiner in [bo, cy] {
            let bundle = try ada.addMember(groupID: group, keyPackage: try joiner.generateKeyPackage())
            _ = try ada.mergePendingCommit(groupID: group)
            XCTAssertEqual(try joiner.join(welcome: try XCTUnwrap(bundle.welcome)), group)
        }
        XCTAssertFalse(try ada.groupSupports(groupID: group, capability: probe), "Cy's leaf does not list it")
        try ada.adoptRemoteFlags(#"{"peachy_probe.floor":true}"#)
        XCTAssertTrue(try ada.groupSupports(groupID: group, capability: probe), "the floor flag holds")
        try ada.adoptRemoteFlags("{}")
        XCTAssertTrue(
            try ada.groupSupports(groupID: group, capability: probe),
            "a floor stays for the life of the client")

        let capable = [try ada.generateKeyPackage().data, try bo.generateKeyPackage().data]
        XCTAssertTrue(try MLSClient.keyPackagesSupport(capable, capability: probe))
        let mixed = [try ada.generateKeyPackage().data, try cy.generateKeyPackage().data]
        XCTAssertFalse(try MLSClient.keyPackagesSupport(mixed, capability: probe))
        XCTAssertFalse(try MLSClient.keyPackagesSupport([], capability: probe), "no evidence is never coverage")

        // Cy's build now reads the probe: his leaf in the room lacks it.
        try cy.declareAppCapabilities([probe])
        let drift = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(try cy.ownLeafCapabilityDrift(groupID: group).utf8))
                as? [String: Any])
        XCTAssertEqual(drift["missing"] as? [Int], [Int(probe)])
        XCTAssertEqual(drift["unknown"] as? [Int], [])
        XCTAssertEqual(drift["requiredMissing"] as? [Int], [])
        let none = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(try ada.ownLeafCapabilityDrift(groupID: group).utf8))
                as? [String: Any])
        XCTAssertTrue(none["renewalDueAt"] is NSNull)
        XCTAssertEqual(none["renewalDue"] as? Bool, false)
        XCTAssertEqual(none["missing"] as? [Int], [])
    }
}
