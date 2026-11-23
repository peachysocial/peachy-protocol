// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden remote-flags fixture, replayed through the C door from Swift.
///
/// `mls/fixtures/remote-flags.json` pins the bucket hash, every rule of the
/// evaluation and the protobuf reader (`mls/core/src/remote_flags.rs`). The
/// other replays are `mls/core/tests/remote_flags_fixture.rs`,
/// `mls/wasm/tests/node/remote-flags.test.mjs` and
/// the Android binding's `RemoteFlagsFixtureTest` (not in this repository). Every
/// `evaluate` case also goes through the product door an app calls,
/// ``MLSClient/evaluateRemoteFlags(registryJSON:config:contextJSON:heldJSON:)``,
/// with the case's `documentHex` as the served bytes.
final class RemoteFlagsFixtureTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/remote-flags.json")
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

    private static func hex(_ text: String) -> Data {
        var out = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            out.append(UInt8(text[index..<next], radix: 16) ?? 0)
            index = next
        }
        return out
    }

    private static func json(_ value: Any) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]), as: UTF8.self)
    }

    func testEveryCaseGetsTheVerdictItExpectsThroughTheFixtureDoorAndTheProductDoor() throws {
        let root = try root()
        XCTAssertEqual(root["version"] as? Int, 1)
        let registry = try XCTUnwrap(root["registry"] as? [[String: Any]])
        let all = try XCTUnwrap(root["cases"] as? [[String: Any]])
        let reached = Set(all.compactMap { $0["call"] as? String })
        for call in ["bucket", "evaluate", "decode"] {
            XCTAssertTrue(reached.contains(call), "no case calls \(call)")
        }
        var ids = Set<String>()
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertTrue(ids.insert(id).inserted, "two cases share the id \(id)")
            XCTAssertEqual(testCase["kind"] as? String, "remote_flags", "case \(id)")
            let expected = try XCTUnwrap(testCase["expect"] as? [String: Any])
            let evaluate = testCase["call"] as? String == "evaluate"
            var input = testCase
            if evaluate { input["registry"] = registry }
            do {
                let text = try RulesFixture.evaluate(case: input)
                let verdict = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
                )
                if NSDictionary(dictionary: verdict) != NSDictionary(dictionary: expected) {
                    failures.append("  \(id)\n    expected \(expected)\n    actual   \(verdict)")
                }
            } catch {
                failures.append("  \(id)\n    refused: \(error)")
            }
            guard evaluate else { continue }
            do {
                let documentHex = try XCTUnwrap(testCase["documentHex"] as? String, "case \(id)")
                let text = try MLSClient.evaluateRemoteFlags(
                    registryJSON: try Self.json(registry),
                    config: Self.hex(documentHex),
                    contextJSON: try Self.json(try XCTUnwrap(testCase["context"])),
                    heldJSON: try Self.json(try XCTUnwrap(testCase["held"]))
                )
                let verdict = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
                )
                if NSDictionary(dictionary: verdict) != NSDictionary(dictionary: expected) {
                    failures.append("  \(id) (product door)\n    expected \(expected)\n    actual   \(verdict)")
                }
            } catch {
                failures.append("  \(id) (product door)\n    refused: \(error)")
            }
        }
        XCTAssertTrue(
            failures.isEmpty,
            "\(failures.count) remote-flags cases disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// The product door refuses a document it cannot read rather than guess.
    func testTheProductDoorRefusesADocumentItCannotRead() throws {
        let registry = try Self.json(try XCTUnwrap(try root()["registry"]))
        let context = #"{"platform":"ios","build":"1","channel":"app_store","serverNow":"2026-11-20T12:00:00Z"}"#
        let empty = try MLSClient.evaluateRemoteFlags(
            registryJSON: registry, config: Data(), contextJSON: context, heldJSON: "[]")
        XCTAssertTrue(empty.contains("\"values\""))
        XCTAssertThrowsError(
            try MLSClient.evaluateRemoteFlags(
                registryJSON: registry, config: Data([0x12, 0x05]), contextJSON: context, heldJSON: "[]")
        )
    }
}
