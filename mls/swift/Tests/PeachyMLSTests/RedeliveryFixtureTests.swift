// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden sent-record table, replayed through the C door from Swift.
///
/// `mls/fixtures/formats/redelivery.json` pins what a device keeps about its
/// own transcript messages and how each record is judged
/// (`mls/core/src/sent.rs`, docs/mls-core.md §The sent record). The
/// other replays are `mls/core/tests/redelivery.rs`,
/// `mls/wasm/tests/node/redelivery.test.mjs` and
/// the Android binding's `RedeliveryFixtureTest` (not in this repository).
final class RedeliveryFixtureTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/formats/redelivery.json")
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
        XCTAssertEqual(root["sentKept"] as? Int, 2000)
        XCTAssertEqual(root["commitTimesKept"] as? Int, 64)
        XCTAssertEqual(root["sentDueMax"] as? Int, 100)
        XCTAssertEqual(root["sentResendsMax"] as? Int, 3)
        let all = try XCTUnwrap(root["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(all.count, 30, "the table has its cases")
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertEqual(testCase["kind"] as? String, "redelivery", "case \(id)")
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
            "\(failures.count) redelivery cases disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// A step the door does not know is refused, never answered.
    func testAStepTheDoorDoesNotKnowIsRefused() {
        let unknown: [String: Any] = [
            "kind": "redelivery",
            "steps": [["resend": ["group": "g"]]],
            "read": [String: Any](),
        ]
        XCTAssertThrowsError(try RulesFixture.evaluate(case: unknown))
    }
}
