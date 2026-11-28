// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden key transparency fixture, replayed through the C door from Swift.
///
/// `mls/fixtures/keytrans.json` pins `peachy-keytrans`, the verifier the core's
/// key transparency doors run: encodings, proofs, the log's responses and the
/// wire (the rpc envelope, gates, bundles and sets). Each case goes through the
/// one fixture door (kind `keytrans`) with the file's `verifier` beside it,
/// and the answer must be the case's own `{expect}` or `{expectError}`;
/// `prefix_tree` cases build a log's tree, which no client does, and are
/// skipped by the door. The other replays are
/// `mls/core/tests/keytrans_fixture.rs`,
/// `mls/wasm/tests/node/keytrans-fixture.test.mjs` and
/// the Android binding's `KeyTransparencyFixtureTest` (not in this repository).
final class KeyTransparencyFixtureTests: XCTestCase {
    /// The cases a build must answer before it may hold the production set
    /// while a second auditor signs (docs/transparency.md §Tree heads): a
    /// head that also names an auditor this build does not carry is judged as
    /// the same head without it, under the development set and under the
    /// production shape (one live slot), and a new live auditor instance's
    /// key is still read and checked as before. Each must be in the fixture
    /// and replayed, not only pass when present.
    private static let unknownAuditorCases = [
        "head/unknown-auditor-skipped",
        "head/unknown-auditor-skipped-live",
        "head/unknown-auditor-skipped-live-new-instance",
        "head/unknown-auditor-skipped-live-new-instance-check",
        "head/unknown-auditor-skipped-live-new-instance-accepted",
    ]

    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/keytrans.json")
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

    func testTheFixtureIsTheFormatThisBuildReads() throws {
        let root = try root()
        XCTAssertEqual(root["version"] as? Int, 1)
        XCTAssertNotNil(root["verifier"] as? [String: Any])
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        // A floor, under today's count, so a replay that stopped finding
        // cases cannot read as a clean pass over nothing.
        XCTAssertGreaterThanOrEqual(cases.count, 150, "the fixture shrank or stopped parsing")
        for testCase in cases {
            XCTAssertEqual(testCase["kind"] as? String, "keytrans", "case \(testCase["id"] ?? "<no id>") has no kind")
        }
    }

    func testEveryCaseGetsTheAnswerItExpectsThroughTheCDoor() throws {
        let root = try root()
        let verifier = try XCTUnwrap(root["verifier"] as? [String: Any])
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        var failures: [String] = []
        var ids = Set<String>()
        var replayedIds = Set<String>()
        var replayed = 0
        var skipped = 0
        var responses = 0
        var wire = 0
        for testCase in cases {
            let id = testCase["id"] as? String ?? "<no id>"
            let call = testCase["call"] as? String ?? "<no call>"
            XCTAssertFalse(ids.contains(id), "two cases share the id \(id)")
            ids.insert(id)
            var asked = testCase
            asked["verifier"] = verifier
            let got: [String: Any]
            do {
                let text = try RulesFixture.evaluate(case: asked)
                got = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
            } catch {
                failures.append("  \(id) (\(call))\n    refused: \(error)")
                continue
            }
            if got.count == 1, got["skipped"] as? Bool == true {
                XCTAssertEqual(call, "prefix_tree", "\(id): only prefix_tree is skipped")
                skipped += 1
                continue
            }
            var want: [String: Any] = [:]
            if let expect = testCase["expect"] {
                want["expect"] = expect
            } else if let error = testCase["expectError"] {
                want["expectError"] = error
            }
            if NSDictionary(dictionary: got) != NSDictionary(dictionary: want) {
                failures.append("  \(id) (\(call))\n    expected \(want)\n    actual   \(got)")
            }
            replayedIds.insert(id)
            replayed += 1
            if call.hasPrefix("verify_") { responses += 1 }
            if call.hasPrefix("kt_") || call.hasPrefix("proof_") || call == "check_gate" { wire += 1 }
        }
        XCTAssertTrue(failures.isEmpty, "\(failures.count) cases disagree:\n\(failures.joined(separator: "\n"))")
        for id in Self.unknownAuditorCases {
            XCTAssertTrue(replayedIds.contains(id), "\(id) was not replayed")
        }
        XCTAssertGreaterThan(replayed, 100, "only \(replayed) cases replayed")
        XCTAssertGreaterThan(responses, 30, "the fixture lost its response cases")
        XCTAssertGreaterThan(wire, 80, "the fixture lost its wire cases")
        XCTAssertGreaterThan(skipped, 0, "no prefix_tree case was skipped")
    }

    func testACaseWithoutItsVerifierIsRefused() throws {
        let cases = try XCTUnwrap(try root()["cases"] as? [[String: Any]])
        let testCase = try XCTUnwrap(cases.first { $0["call"] as? String == "verify_distinguished" })
        XCTAssertThrowsError(try RulesFixture.evaluate(case: testCase))
    }
}
