// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The roots door (``MLSClient/evaluateRoots(_:)``, `peachy_mls_roots_evaluate`)
/// replays the bot approval rule (`mls/fixtures/formats/bot-ask.json`:
/// approvedHere and sendPath) from Swift, as `mls/core/tests/roots_fixtures.rs`
/// does in Rust.
final class RootsFixtureTests: XCTestCase {
    private static var repo: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .deletingLastPathComponent()  // the repository
    }

    private func load(_ path: String) throws -> [String: Any] {
        let url = Self.repo.appendingPathComponent(path)
        guard let data = try? Data(contentsOf: url),
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw RulesFixture.Failure.fixtureUnreadable(url.path)
        }
        return root
    }

    private func ask(_ request: [String: Any]) throws -> Any {
        let text = try MLSClient.evaluateRoots(
            String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        )
        return try JSONSerialization.jsonObject(with: Data(text.utf8), options: [.fragmentsAllowed])
    }

    private func same(_ a: Any?, _ b: Any?) -> Bool {
        NSArray(array: [a ?? NSNull()]).isEqual(to: [b ?? NSNull()])
    }

    func testTheBotApprovalRuleIsTheCoreOne() throws {
        let root = try load("mls/fixtures/formats/bot-ask.json")
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        let approved = cases.filter { $0["call"] as? String == "approvedHere" }
        XCTAssertFalse(approved.isEmpty)
        for c in approved {
            XCTAssertTrue(same(try ask(c), c["expect"]), c["id"] as? String ?? "?")
        }
        for var c in try XCTUnwrap(root["sendPath"] as? [[String: Any]]) {
            c["call"] = "sendPath"
            XCTAssertTrue(same(try ask(c), c["expect"]), c["id"] as? String ?? "?")
        }
    }
}
