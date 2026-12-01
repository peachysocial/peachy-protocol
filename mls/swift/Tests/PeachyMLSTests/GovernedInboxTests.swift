// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// A GOVERNED INBOX from Swift (docs/sealed-messages.md §A governed
/// inbox; `mls/core/src/listing_inbox.rs`).
///
/// The `governed` cases of `mls/fixtures/listing-inbox.json` replayed through
/// the fixture door and through ``GovernedInboxCodec``, the call the apps
/// make; then the client's own doors an admin's and an asker's devices use:
/// ``MLSClient/askKey(listingID:)``, ``MLSClient/openAsk(listingID:sealed:)``,
/// ``MLSClient/inboxProof(groupID:inbox:op:)``,
/// ``MLSClient/seatOpenedBy(groupID:keyPackage:)`` and
/// ``MLSClient/keyPackageSpent(groupID:keyPackage:)``. The other replays are
/// `mls/core/tests/listing_inbox_fixture.rs`,
/// `mls/wasm/tests/node/listing-inbox.test.mjs` and
/// the Android binding's `GovernedInboxTest` (not in this repository).
final class GovernedInboxTests: XCTestCase {
    private static var fixtureURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/listing-inbox.json")
    }

    private func cases() throws -> [[String: Any]] {
        let url = Self.fixtureURL
        guard let data = try? Data(contentsOf: url),
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw RulesFixture.Failure.fixtureUnreadable(url.path)
        }
        return try XCTUnwrap(root["governed"] as? [[String: Any]])
    }

    func testEveryGovernedCaseGetsTheAnswerItExpectsThroughTheFixtureDoor() throws {
        let all = try cases()
        XCTAssertGreaterThanOrEqual(all.count, 20)
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertEqual(testCase["kind"] as? String, "governed_inbox", "case \(id)")
            let expected = try XCTUnwrap(testCase["expect"] as? [String: Any])
            do {
                let text = try RulesFixture.evaluate(case: testCase)
                let verdict = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
                if NSDictionary(dictionary: verdict) != NSDictionary(dictionary: expected) {
                    failures.append("  \(id)\n    expected \(expected)\n    actual   \(verdict)")
                }
            } catch {
                failures.append("  \(id)\n    refused: \(error)")
            }
        }
        XCTAssertTrue(failures.isEmpty, "\(failures.count) governed cases disagree:\n" + failures.joined(separator: "\n"))
    }

    /// ``GovernedInboxCodec/call(_:_:)`` answers what the fixture says, and
    /// throws where it says the codec refuses.
    func testTheCodecTheAppsCallAnswersTheSame() throws {
        for testCase in try cases() {
            let id = testCase["id"] as? String ?? "<no id>"
            // An admin's case is asked as that admin, through the fixture door only.
            if testCase["accountKey"] != nil || testCase["sealWith"] != nil { continue }
            var args = try XCTUnwrap(testCase["request"] as? [String: Any])
            let op = try XCTUnwrap(args.removeValue(forKey: "op") as? String)
            let expected = try XCTUnwrap(testCase["expect"] as? [String: Any])
            if expected["error"] as? Bool == true {
                XCTAssertThrowsError(try GovernedInboxCodec.call(op, args), "case \(id)")
            } else {
                let want = try XCTUnwrap(expected["response"] as? [String: Any])
                let got = try GovernedInboxCodec.call(op, args)
                XCTAssertEqual(NSDictionary(dictionary: got), NSDictionary(dictionary: want), "case \(id)")
            }
        }
    }

    /// An admin's ask key opens what an asker sealed to it, and nobody
    /// else's does; the proof is a 64-byte stamp and the group's 32-byte send
    /// key; a Welcome built from an ask's own package is told apart, and the
    /// package is spent once it seated somebody.
    func testTheClientsDoors() throws {
        let ada = "aaaaaaaa-0000-4000-8000-0000000000a1"
        let bo = "bbbbbbbb-0000-4000-8000-0000000000b2"
        let issuer = try TestIssuer(seed: 91)
        let admin = try issuer.client(actorId: ada, deviceId: "device-ada-phone", tag: 51)
        let asker = try issuer.client(actorId: bo, deviceId: "device-bo-phone", tag: 52)
        try admin.setAccountKey(TestIssuer.testAccountKey(actorId: ada))
        try asker.setAccountKey(TestIssuer.testAccountKey(actorId: bo))

        let listing = Data("e65eb28b-e9ab-4a01-96e3-cd051cff7523".utf8)
        let askKey = try admin.askKey(listingID: listing)
        XCTAssertEqual(askKey.count, 32)
        XCTAssertEqual(try admin.askKey(listingID: listing), askKey, "derived, so the same every time")
        XCTAssertNotEqual(try asker.askKey(listingID: listing), askKey, "per account")
        let sealed = try XCTUnwrap(
            GovernedInboxCodec.call(
                "sealAsk",
                ["keys": [base64url(askKey)], "ask": base64url(Data("a signed seat ask".utf8))]
            )["sealed"] as? String)
        let bytes = try XCTUnwrap(Data(base64urlEncoded: sealed))
        XCTAssertEqual(try admin.openAsk(listingID: listing, sealed: bytes), Data("a signed seat ask".utf8))
        XCTAssertNil(try asker.openAsk(listingID: listing, sealed: bytes), "not sealed to a member who is no admin")
        XCTAssertNil(try admin.openAsk(listingID: Data("another listing".utf8), sealed: bytes))

        let group = Data("group-governed-inbox".utf8)
        try admin.createGroup(id: group)
        let inbox = Data(repeating: 7, count: 32)
        let proof = try admin.inboxProof(groupID: group, inbox: inbox, op: Data("peachy inbox fetch v2".utf8))
        XCTAssertEqual(proof.stamp.count, 64)
        XCTAssertEqual(proof.sendKey.count, 32)

        let package = try asker.generateKeyPackage()
        let published = try asker.generateKeyPackage()
        XCTAssertFalse(try admin.keyPackageSpent(groupID: group, keyPackage: package.data))
        let add = try admin.addMember(groupID: group, keyPackage: package)
        try admin.mergePendingCommit(groupID: group)
        _ = try asker.join(welcome: try XCTUnwrap(add.welcome))
        XCTAssertTrue(try admin.keyPackageSpent(groupID: group, keyPackage: package.data), "a key package seats once")
        XCTAssertTrue(try asker.seatOpenedBy(groupID: group, keyPackage: package.data), "the ask's own package")
        XCTAssertFalse(try asker.seatOpenedBy(groupID: group, keyPackage: published.data))
        XCTAssertFalse(try admin.seatOpenedBy(groupID: group, keyPackage: package.data), "the founder was seated by none")
    }

    private func base64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

extension Data {
    fileprivate init?(base64urlEncoded text: String) {
        var b64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        self.init(base64Encoded: b64)
    }
}
