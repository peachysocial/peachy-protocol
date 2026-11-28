// SPDX-License-Identifier: MIT
import Foundation
import PeachyMLSCore
import XCTest

@testable import PeachyMLS

/// The key transparency doors across the C door
/// (docs/transparency.md §The core's doors). What they verify is the core's
/// (`mls/core/tests/keytrans_*.rs`); this holds that each door is reachable
/// from Swift, the mode crosses and comes back, the read doors answer while
/// key transparency is off, and the request and apply doors throw then with
/// their code.
final class KeyTransparencyDoorsTests: XCTestCase {
    private func client() throws -> MLSClient {
        try TestIssuer(seed: 84).client(actorId: "actor-ada", deviceId: "device-ada-phone", tag: 41)
    }

    func testTheModeCodesAreTheHeaders() {
        XCTAssertEqual(KtMode.off.rawValue, UInt32(PEACHY_MLS_KT_MODE_OFF))
        XCTAssertEqual(KtMode.compare.rawValue, UInt32(PEACHY_MLS_KT_MODE_COMPARE))
        XCTAssertEqual(KtMode.require.rawValue, UInt32(PEACHY_MLS_KT_MODE_REQUIRE))
        XCTAssertEqual(KtMode.allCases.map(\.name), ["off", "compare", "require"])
    }

    func testTheModeCrossesAndComesBack() throws {
        let client = try client()
        XCTAssertEqual(try client.ktMode(), .off, "off until the build says")

        try client.setKtMode(.compare, server: "development")
        // What was asked, or off when this build carries no log for the
        // server (the development set needs `development-keys`): never
        // another mode.
        XCTAssertTrue([KtMode.compare, .off].contains(try client.ktMode()))

        try client.setKtMode(.off, server: "development")
        XCTAssertEqual(try client.ktMode(), .off)
    }

    func testTheReadDoorsAnswerWhileOff() throws {
        let client = try client()
        let status = try client.ktStatus(
            actorId: "actor-bo", accountKey: Data(repeating: 3, count: 32),
            deviceId: "device-bo-phone", deviceKey: Data(repeating: 4, count: 32))
        let parsed = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(status.utf8)) as? [String: Any])
        XCTAssertEqual(parsed["state"] as? String, "not_ready")

        // Empty keys cross as the sentinel pointer and a zero length.
        let empty = try client.ktStatus(actorId: "actor-bo", accountKey: Data(), deviceId: "device-bo", deviceKey: Data())
        XCTAssertNotNil(try JSONSerialization.jsonObject(with: Data(empty.utf8)) as? [String: Any])

        XCTAssertEqual(try client.ktOwnProof(), Data(), "no proof is empty data")
    }

    func testEveryDoorIsReachableAndOffRefusesWithItsCode() throws {
        let client = try client()
        let bytes = Data([1, 2, 3])
        let doors: [(String, () throws -> Void)] = [
            ("ktHeadRequest", { _ = try client.ktHeadRequest() }),
            ("ktApplyHead", { _ = try client.ktApplyHead(request: bytes, response: bytes) }),
            ("ktAcceptAuditorKey", { try client.ktAcceptAuditorKey(Data(repeating: 5, count: 32)) }),
            ("ktAuditorCheckRequest", { _ = try client.ktAuditorCheckRequest() }),
            ("ktApplyAuditorCheck", { _ = try client.ktApplyAuditorCheck(request: bytes, response: bytes) }),
            ("ktSelfCheckRequest", { _ = try client.ktSelfCheckRequest(inputJSON: "{}") }),
            ("ktApplySelfCheck", { _ = try client.ktApplySelfCheck(inputJSON: "{}", exchangeJSON: "{}") }),
            ("ktProofRequest", { _ = try client.ktProofRequest() }),
            ("ktApplyProof", { _ = try client.ktApplyProof(request: bytes, response: bytes) }),
            ("ktReceiveProof", { _ = try client.ktReceiveProof(bytes) }),
            ("ktReceiveProofSet", { _ = try client.ktReceiveProofSet(bytes) }),
            ("ktSearchRequest", { _ = try client.ktSearchRequest(labelJSON: #"{"actorId":"actor-bo"}"#) }),
            ("ktApplySearch", { _ = try client.ktApplySearch(request: bytes, response: bytes) }),
            ("ktPendingChecks", { _ = try client.ktPendingChecks() }),
            ("ktCountsTake", { _ = try client.ktCountsTake() }),
            ("ktEvidence", { _ = try client.ktEvidence() }),
            ("ktWipe", { try client.ktWipe() }),
        ]
        for (name, call) in doors {
            do {
                try call()
            } catch let error as MLSError {
                XCTAssertEqual(error.code, .unsupported, "\(name): \(error)")
            }
        }

        // The head request is the one every client sends first: off, it
        // throws `.unsupported` and says why.
        XCTAssertThrowsError(try client.ktHeadRequest()) { error in
            let failure = error as? MLSError
            XCTAssertEqual(failure?.code, .unsupported)
            XCTAssertTrue(failure?.message.contains("key transparency") ?? false, "\(error)")
        }

        // The whole-client reads answer JSON when they answer.
        let reads: [() throws -> String] = [
            { try client.ktPendingChecks() }, { try client.ktCountsTake() }, { try client.ktEvidence() },
        ]
        for read in reads {
            guard let text = try? read() else { continue }
            XCTAssertNoThrow(try JSONSerialization.jsonObject(with: Data(text.utf8)))
        }
    }

    /// The attested auditor's key crosses as pending: on the production set
    /// (an attested auditor) the check request is a `KtSearch` for its `k`
    /// label, and bytes that are not the log's answer throw.
    func testTheAuditorKeyIsCheckedBeforeItIsTrusted() throws {
        let client = try client()
        try client.setKtMode(.compare, server: "production")
        XCTAssertEqual(try client.ktAuditorCheckRequest(), Data(), "nothing pending yet")

        let key = try MLSClient.signingKeyPublicKey(seed: Data(repeating: 7, count: 32))
        try client.ktAcceptAuditorKey(key)
        let request = try client.ktAuditorCheckRequest()
        XCTAssertNotNil(request.range(of: Data([0x6B]) + key), "the request names the key's k label")

        XCTAssertThrowsError(try client.ktApplyAuditorCheck(request: request, response: Data([1, 2, 3]))) { error in
            XCTAssertEqual((error as? MLSError)?.code, .invalidArgument, "\(error)")
        }
        XCTAssertThrowsError(try client.ktAcceptAuditorKey(Data(repeating: 5, count: 31)))
    }

    /// The wipe crosses: the mode is off after it, a pending auditor key is
    /// gone, and a second wipe and a wipe while off both answer.
    func testTheWipeForgetsWhatKeyTransparencyKept() throws {
        let client = try client()
        try client.setKtMode(.compare, server: "production")
        let key = try MLSClient.signingKeyPublicKey(seed: Data(repeating: 7, count: 32))
        try client.ktAcceptAuditorKey(key)
        XCTAssertNotEqual(try client.ktAuditorCheckRequest(), Data(), "a key is pending")

        try client.ktWipe()
        XCTAssertEqual(try client.ktMode(), .off, "key transparency stops")
        try client.setKtMode(.compare, server: "production")
        XCTAssertEqual(try client.ktAuditorCheckRequest(), Data(), "nothing pending after the wipe")

        try client.ktWipe()
        try client.ktWipe()
    }

    /// The in-band doors cross: off, a held group gets `{}` and writes
    /// nothing, the mark is accepted and changes nothing, and a group this
    /// client does not hold is refused by the reads and ignored by the mark.
    func testTheInBandDoorsAnswerForAHeldGroup() throws {
        let client = try client()
        let group = Data("group-kt-in-band".utf8)
        try client.createGroup(id: group)
        XCTAssertEqual(try client.ktFrameProofs(groupID: group), "{}")
        let stateJSON = try client.ktInBandState(groupID: group)
        let state = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(stateJSON.utf8)) as? [String: Any])
        XCTAssertEqual(state["writes"] as? Bool, false)
        XCTAssertEqual(state["why"] as? String, "off")
        try client.ktFrameProofsSent(groupID: group, kt: "not base64")
        try client.ktFrameProofsSent(groupID: group, kt: "")
        try client.ktFrameProofsSent(groupID: group, kt: "AAAA", recipients: ["device-bo-phone"])
        XCTAssertEqual(try client.ktFrameProofs(groupID: group), "{}")

        let unknown = Data("group-nobody-holds".utf8)
        XCTAssertThrowsError(try client.ktFrameProofs(groupID: unknown))
        XCTAssertThrowsError(try client.ktInBandState(groupID: unknown))
        try client.ktFrameProofsSent(groupID: unknown, kt: "AAAA")
    }
}

