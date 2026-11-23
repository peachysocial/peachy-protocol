// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The golden listing-inbox fixture, replayed through the C door from Swift.
///
/// `mls/fixtures/listing-inbox.json` pins where a listed group's asks go and
/// what opens its head (`mls/core/src/listing_inbox.rs`). The other
/// replays are `mls/core/tests/listing_inbox_fixture.rs`,
/// `mls/wasm/tests/node/listing-inbox.test.mjs` and
/// the Android binding's `ListingInboxFixtureTest` (not in this repository).
final class ListingInboxFixtureTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/listing-inbox.json")
    }

    func testEveryCaseDerivesWhatItExpectsThroughTheCDoor() throws {
        let url = Self.fixtureURL
        guard let data = try? Data(contentsOf: url),
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw RulesFixture.Failure.fixtureUnreadable(url.path)
        }
        XCTAssertEqual(root["version"] as? Int, 1)
        let all = try XCTUnwrap(root["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(all.count, 10)
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            let joinKey = try XCTUnwrap(testCase["joinKey"] as? String)
            let readerKey = testCase["readerKey"] as? String
            let expected = testCase["expect"] as? [String: Any]
            do {
                let text = try MLSClient.listingInbox(joinKey: joinKey, readerKey: readerKey)
                let got = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
                )
                if let expected {
                    if NSDictionary(dictionary: got) != NSDictionary(dictionary: expected) {
                        failures.append("  \(id)\n    expected \(expected)\n    actual   \(got)")
                    }
                } else {
                    failures.append("  \(id)\n    expected a refusal, got \(got)")
                }
            } catch {
                if expected != nil {
                    failures.append("  \(id)\n    refused: \(error)")
                }
            }
        }
        XCTAssertTrue(failures.isEmpty, "listing-inbox.json:\n" + failures.joined(separator: "\n"))
    }
}
