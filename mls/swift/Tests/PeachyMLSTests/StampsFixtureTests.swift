// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden commit-stamp fixture, replayed through the C door from Swift.
///
/// `mls/fixtures/stamps.json` pins a device's stamp key for a group, the
/// handle, the stamp set's digest, the message a stamp signs and the check
/// (`mls/core/src/stamps.rs`; docs/delivery.md §Commit stamps). The
/// other replays are `mls/core/tests/stamps_fixture.rs`,
/// `mls/wasm/tests/node/stamps.test.mjs` and
/// the Android binding's `StampsFixtureTest` (not in this repository).
final class StampsFixtureTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/stamps.json")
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

    func testEveryCaseGetsTheVerdictItExpectsThroughTheFixtureDoor() throws {
        let root = try root()
        XCTAssertEqual(root["version"] as? Int, 1)
        let all = try XCTUnwrap(root["cases"] as? [[String: Any]])
        let reached = Set(all.compactMap { $0["call"] as? String })
        for call in ["key", "handle", "setDigest", "stamp", "verify", "link"] {
            XCTAssertTrue(reached.contains(call), "no case calls \(call)")
        }
        var ids = Set<String>()
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertTrue(ids.insert(id).inserted, "two cases share the id \(id)")
            XCTAssertEqual(testCase["kind"] as? String, "stamp", "case \(id)")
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
            "\(failures.count) stamp cases disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// The door takes a set only as the spec writes it, strictly ascending:
    /// the caller sorts.
    func testASetOutOfOrderIsRefused() throws {
        let all = try XCTUnwrap(try root()["cases"] as? [[String: Any]])
        let three = try XCTUnwrap(all.first { $0["id"] as? String == "set-digest/three" })
        let keys = try XCTUnwrap(three["keys"] as? [String])
        let reversed: [String: Any] = ["kind": "stamp", "call": "setDigest", "keys": Array(keys.reversed())]
        XCTAssertThrowsError(try RulesFixture.evaluate(case: reversed))
    }
}
