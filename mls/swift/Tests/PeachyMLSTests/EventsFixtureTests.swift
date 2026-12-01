// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden encrypted-events fixture, replayed through the C door from
/// Swift.
///
/// `mls/fixtures/events.json` pins the event codec (`mls/core/src/event.rs`;
/// docs/events.md): the `ee` key of a group's state, the answer a
/// hello carries and the invitation a link holder reads. Each case is
/// replayed twice: through the fixture door, and through `EventCodec.call`,
/// the wrapper the apps call. The other replays are
/// `mls/core/tests/events_fixture.rs`, `mls/wasm/tests/node/events.test.mjs`
/// and the Android binding's `EventsFixtureTest` (not in this repository).
final class EventsFixtureTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/events.json")
    }

    private func cases() throws -> [[String: Any]] {
        let url = Self.fixtureURL
        guard let data = try? Data(contentsOf: url),
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw RulesFixture.Failure.fixtureUnreadable(url.path)
        }
        XCTAssertEqual(root["version"] as? Int, 1)
        return try XCTUnwrap(root["cases"] as? [[String: Any]])
    }

    func testEveryCaseGetsTheAnswerItExpectsThroughTheFixtureDoor() throws {
        let all = try cases()
        XCTAssertGreaterThanOrEqual(all.count, 150)
        let reached = Set(all.compactMap { ($0["request"] as? [String: Any])?["op"] as? String })
        for op in ["readState", "checkFoundingState", "readAnswer", "writeAnswer", "readPreview", "writePreview"] {
            XCTAssertTrue(reached.contains(op), "no case calls \(op)")
        }
        var ids = Set<String>()
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertTrue(ids.insert(id).inserted, "two cases share the id \(id)")
            XCTAssertEqual(testCase["kind"] as? String, "event", "case \(id)")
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
            "\(failures.count) event cases disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// `EventCodec.call`, the wrapper the apps call, answers what the fixture
    /// says, and throws where it says the codec refuses.
    func testTheWrapperTheAppsCallAnswersTheSame() throws {
        for testCase in try cases() {
            let id = testCase["id"] as? String ?? "<no id>"
            var args = try XCTUnwrap(testCase["request"] as? [String: Any])
            let op = try XCTUnwrap(args.removeValue(forKey: "op") as? String)
            let expected = try XCTUnwrap(testCase["expect"] as? [String: Any])
            if expected["error"] as? Bool == true {
                XCTAssertThrowsError(try EventCodec.call(op, args), "case \(id)")
            } else {
                let want = try XCTUnwrap(expected["response"] as? [String: Any])
                let got = try EventCodec.call(op, args)
                XCTAssertEqual(NSDictionary(dictionary: got), NSDictionary(dictionary: want), "case \(id)")
            }
        }
    }
}
