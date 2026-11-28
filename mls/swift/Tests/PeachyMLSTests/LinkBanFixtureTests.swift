// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden refusal-list fixture, replayed through the C door from Swift.
///
/// `mls/fixtures/link-ban.json` pins the link's refusal list
/// (`mls/core/src/link_ban.rs`; docs/sealed-messages.md §The refusal list). The
/// other replays are `mls/core/tests/link_ban_fixture.rs`,
/// `mls/wasm/tests/node/link-ban.test.mjs` and
/// the Android binding's `LinkBanFixtureTest` (not in this repository).
final class LinkBanFixtureTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/link-ban.json")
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

    func testEveryCaseGetsTheVerdictItExpectsThroughTheFixtureDoor() throws {
        let all = try cases()
        let reached = Set(all.compactMap { $0["call"] as? String })
        for call in ["public", "beacon", "entry", "live", "block", "previewWithBlock", "test", "afterBan"] {
            XCTAssertTrue(reached.contains(call), "no case calls \(call)")
        }
        var ids = Set<String>()
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertTrue(ids.insert(id).inserted, "two cases share the id \(id)")
            XCTAssertEqual(testCase["kind"] as? String, "link_ban", "case \(id)")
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
            "\(failures.count) link_ban cases disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// The binding's own doors agree with the table.
    func testTheDoorsTheAppCallsAgreeWithTheTable() throws {
        let byID = Dictionary(uniqueKeysWithValues: try cases().map { ($0["id"] as? String ?? "", $0) })
        let group = Data("0f0e0d0c-0b0a-4908-8706-050403020100".utf8)
        let withList = try XCTUnwrap(byID["preview/with-list"])
        let preview = try MLSClient.linkPreviewWithBlock(
            Data(try XCTUnwrap(withList["inner"] as? String).utf8),
            meta: Data(try XCTUnwrap(withList["meta"] as? String).utf8))
        XCTAssertEqual(preview.count, 1792)
        for id in ["test/banned-one-key-form", "test/banned-two-key-form", "test/a-stranger"] {
            let c = try XCTUnwrap(byID[id])
            let expect = try XCTUnwrap((c["expect"] as? [String: Any])?["banned"] as? Bool)
            let key = try XCTUnwrap(Self.hex(try XCTUnwrap(c["accountKeyHex"] as? String)))
            XCTAssertEqual(
                try MLSClient.linkBanTest(accountKey: key, groupID: group, previewInner: preview), expect, id)
        }
        let none = try XCTUnwrap(byID["preview/no-list"])
        let inner = try XCTUnwrap(none["inner"] as? String)
        let untouched = try MLSClient.linkPreviewWithBlock(
            Data(inner.utf8), meta: Data(try XCTUnwrap(none["meta"] as? String).utf8))
        XCTAssertEqual(String(decoding: untouched, as: UTF8.self), inner)
    }

    private static func hex(_ s: String) -> Data? {
        var out = Data()
        var index = s.startIndex
        while index < s.endIndex {
            let next = s.index(index, offsetBy: 2)
            guard let byte = UInt8(s[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        return out
    }
}
