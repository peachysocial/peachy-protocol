// SPDX-License-Identifier: MIT
//! The envelope of the five client-facing log rpcs, and the search gates.
//!
//! The rpcs carry one opaque request and one opaque response each. Both are
//! defined here, once, for the client that builds and reads them and for the
//! log that answers them, so a change to a gate or to what an answer carries
//! never changes the rpc's schema.
//!
//! ```text
//! enum {
//!   distinguished(1), search(2), contact_monitor(3), owner_init(4),
//!   owner_monitor(5), update(6), proof(7), proof_update(8), (255)
//! } KtOp;
//!
//! enum { none(0), one(1), all(2), (255) } KtDeviceAskType;
//! struct {
//!   KtDeviceAskType type;
//!   select (KtDeviceAsk.type) {
//!     case none: struct {};
//!     case one:  opaque device_key[32];
//!     case all:  struct {};
//!   };
//! } KtDeviceAsk;
//!
//! struct {
//!   opaque label<0..2^8-1>;             // an account label
//!   uint64 position;                    // the distinguished entry to anchor at
//!   opaque device_key[32];              // whose DeviceProof to return
//! } ProofRequest;
//!
//! struct {
//!   opaque label<0..2^8-1>;
//!   uint32 version;                     // the provisional proof's version
//!   uint64 tree_size;                   // its tree head's size
//! } ProofUpdateRequest;
//!
//! enum {
//!   none(0), account_key(1), device_signature(2), actor(3),
//!   commitment_index(4), (255)
//! } KtGateType;
//! struct {
//!   KtGateType type;
//!   select (KtGate.type) {
//!     case none:             struct {};
//!     case account_key:      opaque account_identity_key[32];
//!     case device_signature: opaque device_key[32];
//!                            uint64 signed_at;          // milliseconds
//!                            opaque signature[64];
//!     case actor:            opaque actor_id[16];
//!     case commitment_index: uint32 version;
//!                            opaque index[32];          // that version's VRF output
//!   };
//! } KtGate;
//!
//! struct {
//!   uint32 config_version;              // always the first four bytes
//!   KtOp op;
//!   select (KtRequest.op) {
//!     case distinguished:   DistinguishedRequest request;       // draft §13.6
//!     case search:          SearchRequest request;              // draft §13.1
//!                           KtDeviceAsk devices;
//!     case contact_monitor: ContactMonitorRequest request;      // draft §13.2
//!     case owner_init:      OwnerInitRequest request;           // draft §13.3
//!     case owner_monitor:   OwnerMonitorRequest request;        // draft §13.4
//!     case update:          UpdateRequest request;              // draft §13.5
//!     case proof:           ProofRequest request;               // draft §14
//!     case proof_update:    ProofUpdateRequest request;         // draft §14.2
//!   };
//!   KtGate gate;
//! } KtRequest;
//!
//! struct {
//!   KtDeviceAskType type;
//!   select (KtDevices.type) {
//!     case none: struct {};
//!     case one:  DeviceProof proof;
//!     case all:  DeviceEntry entries<0..1024>;   // ascending device key
//!   };
//! } KtDevices;
//!
//! enum { ok(1), not_found(2), unsupported_config(3), no_log(4), (255) } KtStatus;
//! struct {
//!   uint32 config_version;              // always the first four bytes
//!   KtStatus status;
//!   select (KtResponse.status) {
//!     case ok:
//!       KtOp op;                        // the request's
//!       select (KtResponse.op) {
//!         case distinguished:   DistinguishedResponse response;
//!         case search:          KtDevices devices;
//!                               SearchResponse response;
//!         case contact_monitor: ContactMonitorResponse response;
//!         case owner_init:      OwnerInitResponse response;
//!         case owner_monitor:   OwnerMonitorResponse response;
//!         case update:          UpdateResponse responses<0..2^8-1>;
//!         case proof:           Credential credential;
//!                               optional<DeviceProof> device;
//!         case proof_update:    optional<CredentialUpdate> update;
//!       };
//!     case not_found:          struct {};
//!     case unsupported_config: struct {};
//!     case no_log:             struct {};
//!   };
//! } KtResponse;
//! ```
//!
//! Vectors count elements ([`crate::codec`]). A request is at most
//! [`MAX_REQUEST_BYTES`] long and a response [`MAX_RESPONSE_BYTES`].
//!
//! # Refused and absent answer the same
//!
//! `not_found` is one constant response ([`KtResponse::not_found`]): the
//! configuration version and one status byte. The log gives it for a label
//! that does not exist, a version that does not exist, a gate that did not
//! open ([`check_gate`]) and a request its trees cannot answer, so the bytes
//! never say which.
//!
//! # The gates
//!
//! A gate is what the requester already holds about the label it asks
//! about. [`check_gate`] is a pure function over the request and the facts
//! the log loads for it ([`GateFacts`]); it never reads a clock or a store.
//!
//! | Operation | Label kind | Gate that opens it |
//! |---|---|---|
//! | `distinguished` | (none) | `none` |
//! | `search` | account | `account_key`; `device_signature` (required for `devices = all`) |
//! | `search` | handle | `actor` |
//! | `search` | phone | `actor`, and the account is findable by number; or `device_signature` by a device of the account the number maps to, findable or not |
//! | `search` | auditor instance | `none` |
//! | `owner_init`, `update` | account | `account_key` or `device_signature` |
//! | `owner_init`, `update` | handle, phone | `actor` |
//! | `contact_monitor`, `owner_monitor` | any | `commitment_index` |
//! | `proof` | account | `account_key` or `device_signature` |
//! | `proof_update` | account | `account_key` |
//!
//! Every holder gate is judged at the version the request is about
//! ([`KtRequest::gate_version`]) or the version just before it.
//!
//! Findable by number limits other people's searches only: a phone search
//! signed by one of the account's own devices (its key in the latest or the
//! one before latest logged set of the account the number maps to at either
//! version, [`GateFacts::phone_owner_devices`]) is the owner checking its own
//! label, and opens whatever the account's setting. It returns no device
//! list. The log answers more than it did and refuses nothing new, and a
//! build that does not send it never asks, so it needs no phases.

use tls_codec::{Deserialize, Serialize, TlsDeserialize, TlsSerialize, TlsSize};

use subtle::ConstantTimeEq;

use crate::codec::{b8, decode, encode, v16, v8};
use crate::error::Error;
use crate::profile::device_set::DeviceEntry;
use crate::profile::labels::{KIND_ACCOUNT, KIND_AUDITOR_INSTANCE, KIND_HANDLE, KIND_PHONE};
use crate::profile::params::{label_kind, CONFIG_VERSION};
use crate::profile::proof_bundle::{config_version_of, DeviceProof, ProofBundle, MAX_DEVICE_SET};
use crate::profile::values::{AccountValue, MappingValue};
use crate::suite::{PublicKey, VrfOutput, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::verify::PendingCredential;
use crate::wire::{
    ContactMonitorRequest, ContactMonitorResponse, Credential, CredentialUpdate,
    DistinguishedRequest, DistinguishedResponse, OwnerInitRequest, OwnerInitResponse,
    OwnerMonitorRequest, OwnerMonitorResponse, SearchRequest, SearchResponse, UpdateRequest,
    UpdateResponse,
};

/// The longest request, in bytes.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// The longest response, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// How far a device signature's `signed_at` may be from the log's clock, in
/// milliseconds, either way: five minutes.
pub const DEVICE_SIGNATURE_WINDOW_MS: u64 = 5 * 60 * 1000;

/// The domain string a device signature's message starts with.
pub const DEVICE_SIGNATURE_DOMAIN: &[u8] = b"peachy-kt-request-v1";

// ---------------------------------------------------------------------------
// Operations and rpcs
// ---------------------------------------------------------------------------

/// `enum KtOp`: which operation a request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum KtOp {
    /// `distinguished(1)`, draft §13.6.
    Distinguished = 1,
    /// `search(2)`, draft §13.1.
    Search = 2,
    /// `contact_monitor(3)`, draft §13.2.
    ContactMonitor = 3,
    /// `owner_init(4)`, draft §13.3.
    OwnerInit = 4,
    /// `owner_monitor(5)`, draft §13.4.
    OwnerMonitor = 5,
    /// `update(6)`, draft §13.5, to learn of versions only.
    Update = 6,
    /// `proof(7)`, draft §14.
    Proof = 7,
    /// `proof_update(8)`, draft §14.2.
    ProofUpdate = 8,
}

/// The five rpcs. Not on the wire: the rpc is the method called, and the
/// log refuses a request whose operation its method does not serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtRpc {
    /// `KtDistinguished`: `distinguished`.
    Distinguished,
    /// `KtSearch`: `search`.
    Search,
    /// `KtMonitor`: `contact_monitor`, `owner_init`, `owner_monitor`, `update`.
    Monitor,
    /// `KtProof`: `proof`.
    Proof,
    /// `KtProofUpdate`: `proof_update`.
    ProofUpdate,
}

impl KtRpc {
    /// The rpc's method name on `ChatService`.
    pub fn name(self) -> &'static str {
        match self {
            KtRpc::Distinguished => "KtDistinguished",
            KtRpc::Search => "KtSearch",
            KtRpc::Monitor => "KtMonitor",
            KtRpc::Proof => "KtProof",
            KtRpc::ProofUpdate => "KtProofUpdate",
        }
    }

    /// The rpc that serves `op`.
    pub fn of(op: KtOp) -> Self {
        match op {
            KtOp::Distinguished => KtRpc::Distinguished,
            KtOp::Search => KtRpc::Search,
            KtOp::ContactMonitor | KtOp::OwnerInit | KtOp::OwnerMonitor | KtOp::Update => {
                KtRpc::Monitor
            }
            KtOp::Proof => KtRpc::Proof,
            KtOp::ProofUpdate => KtRpc::ProofUpdate,
        }
    }

    /// Whether this rpc serves `op`.
    pub fn allows(self, op: KtOp) -> bool {
        KtRpc::of(op) == self
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// `struct KtDeviceAsk`: which devices of an account a search also asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum KtDeviceAsk {
    /// `none`: the value only.
    #[tls_codec(discriminant = 0)]
    None,
    /// `one`: this device's entry and inclusion path, if it is in the set.
    #[tls_codec(discriminant = 1)]
    One {
        /// `opaque device_key[32]`.
        device_key: [u8; PUBLIC_KEY_LEN],
    },
    /// `all`: the full device list. Owner only (`device_signature` gate).
    #[tls_codec(discriminant = 2)]
    All,
}

/// `struct ProofRequest`: a transparency proof for an account label's
/// greatest version, anchored at a distinguished entry the requester holds,
/// with one device's proof of membership.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ProofRequest {
    /// `opaque label<0..2^8-1>`: an account label.
    #[tls_codec(with = "b8")]
    pub label: Vec<u8>,
    /// `uint64 position`: the distinguished entry to anchor at.
    pub position: u64,
    /// `opaque device_key[32]`: whose [`DeviceProof`] to return.
    pub device_key: [u8; PUBLIC_KEY_LEN],
}

/// `struct ProofUpdateRequest`: the update that completes a provisional
/// proof, named by what the log needs of it.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ProofUpdateRequest {
    /// `opaque label<0..2^8-1>`.
    #[tls_codec(with = "b8")]
    pub label: Vec<u8>,
    /// `uint32 version`: the provisional proof's version.
    pub version: u32,
    /// `uint64 tree_size`: its tree head's size.
    pub tree_size: u64,
}

impl ProofUpdateRequest {
    /// The request for the update of a verified provisional proof.
    pub fn for_pending(pending: &PendingCredential) -> Self {
        ProofUpdateRequest {
            label: pending.label.clone(),
            version: pending.version,
            tree_size: pending.tree_size,
        }
    }
}

/// The `op` of a [`KtRequest`] and its select.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum KtQuery {
    /// `distinguished`.
    #[tls_codec(discriminant = 1)]
    Distinguished {
        /// The draft's request.
        request: DistinguishedRequest,
    },
    /// `search`.
    #[tls_codec(discriminant = 2)]
    Search {
        /// The draft's request.
        request: SearchRequest,
        /// Which devices of an account label to return with the value.
        devices: KtDeviceAsk,
    },
    /// `contact_monitor`.
    #[tls_codec(discriminant = 3)]
    ContactMonitor {
        /// The draft's request.
        request: ContactMonitorRequest,
    },
    /// `owner_init`.
    #[tls_codec(discriminant = 4)]
    OwnerInit {
        /// The draft's request.
        request: OwnerInitRequest,
    },
    /// `owner_monitor`.
    #[tls_codec(discriminant = 5)]
    OwnerMonitor {
        /// The draft's request.
        request: OwnerMonitorRequest,
    },
    /// `update`.
    #[tls_codec(discriminant = 6)]
    Update {
        /// The draft's request. The log creates no version on request, so
        /// one that carries values is not answered.
        request: UpdateRequest,
    },
    /// `proof`.
    #[tls_codec(discriminant = 7)]
    Proof {
        /// The request.
        request: ProofRequest,
    },
    /// `proof_update`.
    #[tls_codec(discriminant = 8)]
    ProofUpdate {
        /// The request.
        request: ProofUpdateRequest,
    },
}

impl KtQuery {
    /// The operation.
    pub fn op(&self) -> KtOp {
        match self {
            KtQuery::Distinguished { .. } => KtOp::Distinguished,
            KtQuery::Search { .. } => KtOp::Search,
            KtQuery::ContactMonitor { .. } => KtOp::ContactMonitor,
            KtQuery::OwnerInit { .. } => KtOp::OwnerInit,
            KtQuery::OwnerMonitor { .. } => KtOp::OwnerMonitor,
            KtQuery::Update { .. } => KtOp::Update,
            KtQuery::Proof { .. } => KtOp::Proof,
            KtQuery::ProofUpdate { .. } => KtOp::ProofUpdate,
        }
    }

    /// The label asked about; `None` for `distinguished`, which names none.
    pub fn label(&self) -> Option<&[u8]> {
        match self {
            KtQuery::Distinguished { .. } => None,
            KtQuery::Search { request, .. } => Some(&request.label),
            KtQuery::ContactMonitor { request } => Some(&request.label),
            KtQuery::OwnerInit { request } => Some(&request.label),
            KtQuery::OwnerMonitor { request } => Some(&request.label),
            KtQuery::Update { request } => Some(&request.label),
            KtQuery::Proof { request } => Some(&request.label),
            KtQuery::ProofUpdate { request } => Some(&request.label),
        }
    }
}

/// `struct KtGate`: what the requester holds about the label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum KtGate {
    /// `none`.
    #[tls_codec(discriminant = 0)]
    None,
    /// `account_key`: the account identity key the requester holds.
    #[tls_codec(discriminant = 1)]
    AccountKey {
        /// `opaque account_identity_key[32]`.
        account_identity_key: [u8; PUBLIC_KEY_LEN],
    },
    /// `device_signature`: a fresh signature over the request by one of the
    /// account's own device keys ([`KtRequest::device_signature_message`]).
    #[tls_codec(discriminant = 2)]
    DeviceSignature {
        /// `opaque device_key[32]`: the signing device's key.
        device_key: [u8; PUBLIC_KEY_LEN],
        /// `uint64 signed_at`: when it signed, milliseconds since the epoch.
        signed_at: u64,
        /// `opaque signature[64]`.
        signature: [u8; SIGNATURE_LEN],
    },
    /// `actor`: the actor the requester believes a handle or number maps to.
    #[tls_codec(discriminant = 3)]
    Actor {
        /// `opaque actor_id[16]`.
        actor_id: [u8; 16],
    },
    /// `commitment_index`: the VRF output of one version of the label, which
    /// only an earlier answer about the label gave.
    #[tls_codec(discriminant = 4)]
    CommitmentIndex {
        /// `uint32 version`: a version the request monitors.
        version: u32,
        /// `opaque index[32]`: that version's VRF output.
        index: VrfOutput,
    },
}

/// Why a request or response was not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RpcError {
    /// Bytes that are not the structure, or one outside its bounds.
    #[error("malformed: {0}")]
    Malformed(Error),
    /// A configuration version this build does not carry. A log answers a
    /// request under one with [`KtResponse::unsupported_config`].
    #[error("configuration version {version} is not carried")]
    UnsupportedConfig {
        /// The version named.
        version: u32,
    },
    /// A response that is not an answer to the request it came back for.
    #[error("the response does not fit the request: {0}")]
    Mismatch(&'static str),
}

fn malformed(what: &'static str) -> RpcError {
    RpcError::Malformed(Error::Decode(what.into()))
}

/// `struct KtRequest`: one request to the log.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct KtRequest {
    /// `uint32 config_version`.
    pub config_version: u32,
    /// `KtOp op` and its select.
    pub query: KtQuery,
    /// `KtGate gate`.
    pub gate: KtGate,
}

impl KtRequest {
    /// A request under this build's configuration version.
    pub fn new(query: KtQuery, gate: KtGate) -> Self {
        KtRequest {
            config_version: CONFIG_VERSION,
            query,
            gate,
        }
    }

    /// The operation.
    pub fn op(&self) -> KtOp {
        self.query.op()
    }

    /// The request's bytes, refused past [`MAX_REQUEST_BYTES`].
    pub fn to_bytes(&self) -> crate::Result<Vec<u8>> {
        let bytes = encode(self)?;
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(Error::Encode("request longer than its bound"));
        }
        Ok(bytes)
    }

    /// Parses a request: exactly these bytes, within the bound, under a
    /// configuration version this build carries, about a label of a kind the
    /// profile has.
    pub fn from_bytes(bytes: &[u8]) -> core::result::Result<Self, RpcError> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(malformed("request longer than its bound"));
        }
        let version = config_version_of(bytes).map_err(RpcError::Malformed)?;
        if version != CONFIG_VERSION {
            return Err(RpcError::UnsupportedConfig { version });
        }
        let request: KtRequest = decode(bytes).map_err(RpcError::Malformed)?;
        if let Some(label) = request.query.label() {
            label_kind(label).map_err(RpcError::Malformed)?;
        }
        Ok(request)
    }

    /// The message a device signs for the `device_signature` gate:
    ///
    /// ```text
    /// "peachy-kt-request-v1" || 0x00 || uint32 config_version || KtOp op ||
    /// the op's select || opaque device_key[32] || uint64 signed_at
    /// ```
    ///
    /// that is, the request's own bytes up to its gate, then the signing key
    /// and time. The signature is Ed25519 under the device key of the
    /// signer's [`DeviceEntry`].
    pub fn device_signature_message(
        &self,
        device_key: &[u8; PUBLIC_KEY_LEN],
        signed_at: u64,
    ) -> crate::Result<Vec<u8>> {
        let mut out = DEVICE_SIGNATURE_DOMAIN.to_vec();
        out.push(0);
        out.extend(encode(&self.config_version)?);
        out.extend(encode(&self.query)?);
        out.extend_from_slice(device_key);
        out.extend_from_slice(&signed_at.to_be_bytes());
        Ok(out)
    }

    /// The version a holder gate is judged at, given the label's greatest
    /// version in the log (`None`: the label does not exist). The log loads
    /// [`GateFacts`] for this version and the one before it.
    ///
    /// - `search`: the version asked, else the greatest;
    /// - `owner_init`, `proof`: the greatest;
    /// - `update`: the version after the owner's greatest, the first it
    ///   would learn (0 when the owner knows none);
    /// - `proof_update`: the proof's version;
    /// - `contact_monitor`, `owner_monitor`: the version the
    ///   `commitment_index` gate names;
    /// - `distinguished`: none.
    pub fn gate_version(&self, greatest: Option<u32>) -> Option<u32> {
        match &self.query {
            KtQuery::Distinguished { .. } => None,
            KtQuery::Search { request, .. } => request.version.or(greatest),
            KtQuery::OwnerInit { .. } | KtQuery::Proof { .. } => greatest,
            KtQuery::Update { request } => {
                Some(request.greatest_version.map_or(0, |g| g.saturating_add(1)))
            }
            KtQuery::ProofUpdate { request } => Some(request.version),
            KtQuery::ContactMonitor { .. } | KtQuery::OwnerMonitor { .. } => match self.gate {
                KtGate::CommitmentIndex { version, .. } => Some(version),
                _ => None,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Gates
// ---------------------------------------------------------------------------

/// What the log loads to judge a request's gate. Everything is about the
/// request's label at [`KtRequest::gate_version`] ("asked") and at the
/// version just before it ("before"); a version that does not exist is
/// `None` or empty.
#[derive(Debug, Clone, Copy, Default)]
pub struct GateFacts<'a> {
    /// The log's clock, milliseconds since the epoch.
    pub now: u64,
    /// The value at the gate version.
    pub asked: Option<&'a [u8]>,
    /// The value at the version before it.
    pub before: Option<&'a [u8]>,
    /// An account label's device set at the gate version.
    pub devices_asked: &'a [DeviceEntry],
    /// An account label's device set at the version before it.
    pub devices_before: &'a [DeviceEntry],
    /// The VRF output of the label at the gate version, for the
    /// `commitment_index` gate.
    pub index: Option<VrfOutput>,
    /// For a phone label: whether the account the value maps to lets itself
    /// be found by number.
    pub findable_by_phone: bool,
    /// For a phone label: the device sets of the accounts the value maps to
    /// at the gate version and the version before it, each at its account
    /// label's greatest version and the one before (a just-removed device
    /// included, as for an account search). Empty for any other label.
    pub phone_owner_devices: &'a [DeviceEntry],
}

/// What an open gate allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// Whether the full device list may be returned: the requester proved
    /// it is one of the account's own devices.
    pub device_list: bool,
}

/// Why a gate stayed shut. For the log's own counters only: every one of
/// these is answered with [`KtResponse::not_found`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateRefusal {
    /// The gate type does not open this operation on this kind of label.
    WrongGate,
    /// The requester does not hold the account key at either version.
    AccountKey,
    /// The address does not map to the actor named at either version.
    Actor,
    /// The account does not let itself be found by number.
    NotFindable,
    /// The signing key is in neither device set.
    NotADevice,
    /// The signature is older or newer than the window allows.
    Stale,
    /// The signature does not verify.
    BadSignature,
    /// The commitment index is not the label's at that version, or the
    /// request does not monitor that version.
    CommitmentIndex,
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

fn holds_account_key(key: &[u8; PUBLIC_KEY_LEN], facts: &GateFacts<'_>) -> bool {
    [facts.asked, facts.before].into_iter().flatten().any(|v| {
        matches!(
            AccountValue::from_bytes(v),
            Ok(AccountValue::Live { account_identity_key, .. }) if eq(&account_identity_key, key)
        )
    })
}

fn maps_to_actor(actor: &[u8; 16], facts: &GateFacts<'_>) -> bool {
    [facts.asked, facts.before].into_iter().flatten().any(|v| {
        matches!(
            MappingValue::from_bytes(v),
            Ok(MappingValue { actor_id: Some(id) }) if eq(&id, actor)
        )
    })
}

fn device_signed(
    request: &KtRequest,
    device_key: &[u8; PUBLIC_KEY_LEN],
    signed_at: u64,
    signature: &[u8; SIGNATURE_LEN],
    facts: &GateFacts<'_>,
) -> core::result::Result<(), GateRefusal> {
    let in_set = facts
        .devices_asked
        .iter()
        .chain(facts.devices_before)
        .any(|e| eq(&e.device_key, device_key));
    signed_by(request, in_set, device_key, signed_at, signature, facts)
}

/// The rest of a device signature's check, once the set it must be in was
/// read: in it, fresh, and verifying over the request.
fn signed_by(
    request: &KtRequest,
    in_set: bool,
    device_key: &[u8; PUBLIC_KEY_LEN],
    signed_at: u64,
    signature: &[u8; SIGNATURE_LEN],
    facts: &GateFacts<'_>,
) -> core::result::Result<(), GateRefusal> {
    if !in_set {
        return Err(GateRefusal::NotADevice);
    }
    if signed_at.abs_diff(facts.now) > DEVICE_SIGNATURE_WINDOW_MS {
        return Err(GateRefusal::Stale);
    }
    let message = request
        .device_signature_message(device_key, signed_at)
        .map_err(|_| GateRefusal::BadSignature)?;
    PublicKey::from_bytes(device_key)
        .and_then(|k| k.verify(&message, signature))
        .map_err(|_| GateRefusal::BadSignature)
}

/// Whether `request` monitors `version`: a map entry names it, or (for the
/// owner) it is the greatest version advertised.
fn monitors(request: &KtRequest, version: u32) -> bool {
    match &request.query {
        KtQuery::ContactMonitor { request } => request.entries.iter().any(|e| e.version == version),
        KtQuery::OwnerMonitor { request } => {
            request.greatest_version == Some(version)
                || request.entries.iter().any(|e| e.version == version)
        }
        _ => false,
    }
}

/// Judges a request's gate against the facts the log loaded for it (module
/// docs). `Ok` says what may be answered; any `Err` is answered with
/// [`KtResponse::not_found`], exactly as an absent label is.
pub fn check_gate(
    request: &KtRequest,
    facts: &GateFacts<'_>,
) -> core::result::Result<Grant, GateRefusal> {
    let plain = Grant { device_list: false };
    let kind = match request.query.label() {
        None => {
            return match request.gate {
                KtGate::None => Ok(plain),
                _ => Err(GateRefusal::WrongGate),
            }
        }
        Some(label) => label_kind(label).map_err(|_| GateRefusal::WrongGate)?,
    };
    let op = request.op();
    match request.gate {
        KtGate::None => match (op, kind) {
            (KtOp::Search, KIND_AUDITOR_INSTANCE) => match request.query {
                KtQuery::Search {
                    devices: KtDeviceAsk::None,
                    ..
                } => Ok(plain),
                _ => Err(GateRefusal::WrongGate),
            },
            _ => Err(GateRefusal::WrongGate),
        },
        KtGate::AccountKey {
            account_identity_key,
        } => {
            let opens = match (&request.query, kind) {
                (KtQuery::Search { devices, .. }, KIND_ACCOUNT) => *devices != KtDeviceAsk::All,
                (
                    KtQuery::OwnerInit { .. }
                    | KtQuery::Update { .. }
                    | KtQuery::Proof { .. }
                    | KtQuery::ProofUpdate { .. },
                    KIND_ACCOUNT,
                ) => true,
                _ => false,
            };
            if !opens {
                return Err(GateRefusal::WrongGate);
            }
            if !holds_account_key(&account_identity_key, facts) {
                return Err(GateRefusal::AccountKey);
            }
            Ok(plain)
        }
        KtGate::DeviceSignature {
            device_key,
            signed_at,
            signature,
        } => {
            // The owner's own search of its phone label (module docs).
            if let (
                KtQuery::Search {
                    devices: KtDeviceAsk::None,
                    ..
                },
                KIND_PHONE,
            ) = (&request.query, kind)
            {
                let in_set = facts
                    .phone_owner_devices
                    .iter()
                    .any(|e| eq(&e.device_key, &device_key));
                signed_by(request, in_set, &device_key, signed_at, &signature, facts)?;
                return Ok(plain);
            }
            let opens = matches!(
                (op, kind),
                (
                    KtOp::Search | KtOp::OwnerInit | KtOp::Update | KtOp::Proof,
                    KIND_ACCOUNT
                )
            );
            if !opens {
                return Err(GateRefusal::WrongGate);
            }
            device_signed(request, &device_key, signed_at, &signature, facts)?;
            Ok(Grant { device_list: true })
        }
        KtGate::Actor { actor_id } => {
            let opens = match (&request.query, kind) {
                (KtQuery::Search { devices, .. }, KIND_HANDLE | KIND_PHONE) => {
                    *devices == KtDeviceAsk::None
                }
                (KtQuery::OwnerInit { .. } | KtQuery::Update { .. }, KIND_HANDLE | KIND_PHONE) => {
                    true
                }
                _ => false,
            };
            if !opens {
                return Err(GateRefusal::WrongGate);
            }
            if !maps_to_actor(&actor_id, facts) {
                return Err(GateRefusal::Actor);
            }
            if op == KtOp::Search && kind == KIND_PHONE && !facts.findable_by_phone {
                return Err(GateRefusal::NotFindable);
            }
            Ok(plain)
        }
        KtGate::CommitmentIndex { version, index } => {
            if !matches!(op, KtOp::ContactMonitor | KtOp::OwnerMonitor) {
                return Err(GateRefusal::WrongGate);
            }
            let known = facts.index.is_some_and(|i| eq(&i, &index));
            if !known || !monitors(request, version) {
                return Err(GateRefusal::CommitmentIndex);
            }
            Ok(plain)
        }
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

/// `struct KtDevices`: the devices returned with a search.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum KtDevices {
    /// `none`: none asked for, the device asked for is not in the set, or
    /// the account is closed.
    #[tls_codec(discriminant = 0)]
    None,
    /// `one`: the device asked for.
    #[tls_codec(discriminant = 1)]
    One {
        /// `DeviceProof proof`.
        proof: DeviceProof,
    },
    /// `all`: the full device list, in the set's order.
    #[tls_codec(discriminant = 2)]
    All {
        /// `DeviceEntry entries<0..1024>`.
        #[tls_codec(with = "v16")]
        entries: Vec<DeviceEntry>,
    },
}

/// What an `ok` response carries, by operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtAnswer {
    /// `distinguished`.
    Distinguished(DistinguishedResponse),
    /// `search`.
    Search {
        /// The devices asked for.
        devices: KtDevices,
        /// The draft's response.
        response: SearchResponse,
    },
    /// `contact_monitor`.
    ContactMonitor(ContactMonitorResponse),
    /// `owner_init`.
    OwnerInit(OwnerInitResponse),
    /// `owner_monitor`.
    OwnerMonitor(OwnerMonitorResponse),
    /// `update`: one response per later entry that created versions, oldest
    /// first; none when the owner is up to date.
    Update(Vec<UpdateResponse>),
    /// `proof`.
    Proof {
        /// The transparency proof.
        credential: Credential,
        /// The device asked for, if it is in the set at that version.
        device: Option<DeviceProof>,
    },
    /// `proof_update`: absent while no distinguished entry covers the
    /// proof's version yet.
    ProofUpdate(Option<CredentialUpdate>),
}

impl KtAnswer {
    /// The operation this answers.
    pub fn op(&self) -> KtOp {
        match self {
            KtAnswer::Distinguished(_) => KtOp::Distinguished,
            KtAnswer::Search { .. } => KtOp::Search,
            KtAnswer::ContactMonitor(_) => KtOp::ContactMonitor,
            KtAnswer::OwnerInit(_) => KtOp::OwnerInit,
            KtAnswer::OwnerMonitor(_) => KtOp::OwnerMonitor,
            KtAnswer::Update(_) => KtOp::Update,
            KtAnswer::Proof { .. } => KtOp::Proof,
            KtAnswer::ProofUpdate(_) => KtOp::ProofUpdate,
        }
    }

    /// The bundle a `proof` answer makes: `None` for any other answer, and
    /// when the device is not in the set (a device publishes no key package
    /// until it is).
    pub fn into_bundle(self) -> Option<ProofBundle> {
        match self {
            KtAnswer::Proof {
                credential,
                device: Some(device),
            } => Some(ProofBundle::new(credential, device)),
            _ => None,
        }
    }
}

/// The `status` of a [`KtResponse`] and its select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtOutcome {
    /// `ok(1)`.
    Ok(Box<KtAnswer>),
    /// `not_found(2)`: nothing to say, whatever the reason (module docs).
    NotFound,
    /// `unsupported_config(3)`: the log does not serve the request's
    /// configuration version; the response names the one it serves.
    UnsupportedConfig,
    /// `no_log(4)`: the log holds no entry yet, so there is no tree head to
    /// answer under. Every rpc gives it for every request until the first
    /// entry is appended; it says nothing about any label.
    NoLog,
}

const STATUS_OK: u8 = 1;
const STATUS_NOT_FOUND: u8 = 2;
const STATUS_UNSUPPORTED_CONFIG: u8 = 3;
const STATUS_NO_LOG: u8 = 4;

/// `struct KtResponse`: one response from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KtResponse {
    /// `uint32 config_version`: the version the log answered under.
    pub config_version: u32,
    /// `KtStatus status` and its select.
    pub outcome: KtOutcome,
}

type Tls<T> = core::result::Result<T, tls_codec::Error>;

impl KtResponse {
    /// The response of a log that holds no entry yet.
    pub fn no_log() -> Self {
        KtResponse {
            config_version: CONFIG_VERSION,
            outcome: KtOutcome::NoLog,
        }
    }

    /// An answer under this build's configuration version.
    pub fn ok(answer: KtAnswer) -> Self {
        KtResponse {
            config_version: CONFIG_VERSION,
            outcome: KtOutcome::Ok(Box::new(answer)),
        }
    }

    /// The one response for an absent label, an absent version, a shut gate
    /// and a request the log's trees cannot answer.
    pub fn not_found() -> Self {
        KtResponse {
            config_version: CONFIG_VERSION,
            outcome: KtOutcome::NotFound,
        }
    }

    /// The response to a request under a configuration version the log does
    /// not serve.
    pub fn unsupported_config() -> Self {
        KtResponse {
            config_version: CONFIG_VERSION,
            outcome: KtOutcome::UnsupportedConfig,
        }
    }

    /// The response's bytes, refused past [`MAX_RESPONSE_BYTES`] or with a
    /// device list or proof outside its bounds.
    pub fn to_bytes(&self) -> crate::Result<Vec<u8>> {
        let mut out = self.config_version.to_be_bytes().to_vec();
        let too_long = |_| Error::Encode("response does not fit its length prefixes");
        match &self.outcome {
            KtOutcome::NotFound => out.push(STATUS_NOT_FOUND),
            KtOutcome::UnsupportedConfig => out.push(STATUS_UNSUPPORTED_CONFIG),
            KtOutcome::NoLog => out.push(STATUS_NO_LOG),
            KtOutcome::Ok(answer) => {
                out.push(STATUS_OK);
                check_answer_bounds(answer).map_err(|_| Error::Encode("device bounds"))?;
                let w = &mut out;
                let written: Tls<usize> = (|| {
                    answer.op().tls_serialize(w)?;
                    match &**answer {
                        KtAnswer::Distinguished(r) => r.tls_serialize(w),
                        KtAnswer::Search { devices, response } => {
                            devices.tls_serialize(w)?;
                            let bytes = response
                                .encode()
                                .map_err(|_| tls_codec::Error::InvalidVectorLength)?;
                            w.extend_from_slice(&bytes);
                            Ok(bytes.len())
                        }
                        KtAnswer::ContactMonitor(r) => r.tls_serialize(w),
                        KtAnswer::OwnerInit(r) => r.tls_serialize(w),
                        KtAnswer::OwnerMonitor(r) => r.tls_serialize(w),
                        KtAnswer::Update(rs) => v8::tls_serialize(rs, w),
                        KtAnswer::Proof { credential, device } => {
                            credential.tls_serialize(w)?;
                            device.tls_serialize(w)
                        }
                        KtAnswer::ProofUpdate(u) => u.tls_serialize(w),
                    }
                })();
                written.map_err(too_long)?;
            }
        }
        if out.len() > MAX_RESPONSE_BYTES {
            return Err(Error::Encode("response longer than its bound"));
        }
        Ok(out)
    }

    /// Parses the response to `request`: exactly these bytes, within every
    /// bound, answering the request's own operation and what it asked for.
    ///
    /// A status of `unsupported_config` is returned whatever version the
    /// response names; any other response under a version the request did
    /// not ask in is refused.
    pub fn from_bytes(bytes: &[u8], request: &KtRequest) -> core::result::Result<Self, RpcError> {
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(malformed("response longer than its bound"));
        }
        let config_version = config_version_of(bytes).map_err(RpcError::Malformed)?;
        let (status, rest) = bytes
            .get(4..)
            .and_then(|b| b.split_first())
            .ok_or_else(|| malformed("no status"))?;
        let empty = |outcome| {
            if rest.is_empty() {
                Ok(KtResponse {
                    config_version,
                    outcome,
                })
            } else {
                Err(malformed("trailing bytes"))
            }
        };
        if *status == STATUS_UNSUPPORTED_CONFIG {
            return empty(KtOutcome::UnsupportedConfig);
        }
        if config_version != request.config_version {
            return Err(RpcError::UnsupportedConfig {
                version: config_version,
            });
        }
        match *status {
            STATUS_NOT_FOUND => return empty(KtOutcome::NotFound),
            STATUS_NO_LOG => return empty(KtOutcome::NoLog),
            STATUS_OK => {}
            _ => return Err(malformed("unknown status")),
        }
        let mut r = rest;
        let tls = |e: tls_codec::Error| RpcError::Malformed(Error::from(e));
        let op = KtOp::tls_deserialize(&mut r).map_err(tls)?;
        if op != request.op() {
            return Err(RpcError::Mismatch("another operation's answer"));
        }
        let answer = match &request.query {
            KtQuery::Distinguished { .. } => {
                KtAnswer::Distinguished(Deserialize::tls_deserialize(&mut r).map_err(tls)?)
            }
            KtQuery::Search {
                request: search, ..
            } => {
                let devices = KtDevices::tls_deserialize(&mut r).map_err(tls)?;
                let response = SearchResponse::decode(r, search.version.is_some())
                    .map_err(RpcError::Malformed)?;
                r = &[];
                KtAnswer::Search { devices, response }
            }
            KtQuery::ContactMonitor { .. } => {
                KtAnswer::ContactMonitor(Deserialize::tls_deserialize(&mut r).map_err(tls)?)
            }
            KtQuery::OwnerInit { .. } => {
                KtAnswer::OwnerInit(Deserialize::tls_deserialize(&mut r).map_err(tls)?)
            }
            KtQuery::OwnerMonitor { .. } => {
                KtAnswer::OwnerMonitor(Deserialize::tls_deserialize(&mut r).map_err(tls)?)
            }
            KtQuery::Update { .. } => KtAnswer::Update(v8::tls_deserialize(&mut r).map_err(tls)?),
            KtQuery::Proof { .. } => KtAnswer::Proof {
                credential: Deserialize::tls_deserialize(&mut r).map_err(tls)?,
                device: Deserialize::tls_deserialize(&mut r).map_err(tls)?,
            },
            KtQuery::ProofUpdate { .. } => {
                KtAnswer::ProofUpdate(Deserialize::tls_deserialize(&mut r).map_err(tls)?)
            }
        };
        if !r.is_empty() {
            return Err(malformed("trailing bytes"));
        }
        check_answer_bounds(&answer)?;
        check_answer_fits(&answer, request)?;
        Ok(KtResponse {
            config_version,
            outcome: KtOutcome::Ok(Box::new(answer)),
        })
    }
}

/// The device bounds of an answer: a proof within its bounds, a list of at
/// most [`MAX_DEVICE_SET`] entries.
fn check_answer_bounds(answer: &KtAnswer) -> core::result::Result<(), RpcError> {
    match answer {
        KtAnswer::Search {
            devices: KtDevices::One { proof },
            ..
        }
        | KtAnswer::Proof {
            device: Some(proof),
            ..
        } => proof.check().map_err(RpcError::Malformed),
        KtAnswer::Search {
            devices: KtDevices::All { entries },
            ..
        } if entries.len() > MAX_DEVICE_SET => Err(malformed("device list longer than its bound")),
        _ => Ok(()),
    }
}

/// An answer carries the devices its request asked for, or none.
fn check_answer_fits(answer: &KtAnswer, request: &KtRequest) -> core::result::Result<(), RpcError> {
    match (&request.query, answer) {
        (KtQuery::Search { devices: ask, .. }, KtAnswer::Search { devices, .. }) => {
            match (ask, devices) {
                (_, KtDevices::None) => Ok(()),
                (KtDeviceAsk::One { device_key }, KtDevices::One { proof })
                    if proof.entry.device_key == *device_key =>
                {
                    Ok(())
                }
                (KtDeviceAsk::All, KtDevices::All { .. }) => Ok(()),
                _ => Err(RpcError::Mismatch("devices that were not asked for")),
            }
        }
        (
            KtQuery::Proof { request },
            KtAnswer::Proof {
                device: Some(proof),
                credential,
            },
        ) => {
            if proof.entry.device_key != request.device_key {
                return Err(RpcError::Mismatch("another device's proof"));
            }
            if credential.label != request.label || credential.position != request.position {
                return Err(RpcError::Mismatch("another label's or anchor's proof"));
            }
            Ok(())
        }
        (KtQuery::Proof { request }, KtAnswer::Proof { credential, .. }) => {
            if credential.label != request.label || credential.position != request.position {
                return Err(RpcError::Mismatch("another label's or anchor's proof"));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::device_set::DeviceSet;
    use crate::profile::labels::Label;
    use crate::suite::SecretKey;
    use crate::wire::{
        CombinedTreeProof, CredentialBody, FullTreeHead, MonitorMapEntry, PrefixProof, UpdateValue,
    };

    const NOW: u64 = 1_800_000_000_000;

    fn account_label() -> Vec<u8> {
        Label::account([7; 16]).to_bytes().unwrap()
    }

    fn handle_label() -> Vec<u8> {
        Label::handle("ada").unwrap().to_bytes().unwrap()
    }

    fn phone_label() -> Vec<u8> {
        Label::phone([3; 32]).to_bytes().unwrap()
    }

    fn auditor_label() -> Vec<u8> {
        Label::auditor_instance([4; 32]).to_bytes().unwrap()
    }

    fn search(
        label: Vec<u8>,
        version: Option<u32>,
        devices: KtDeviceAsk,
        gate: KtGate,
    ) -> KtRequest {
        KtRequest::new(
            KtQuery::Search {
                request: SearchRequest {
                    last: Some(40),
                    label,
                    version,
                },
                devices,
            },
            gate,
        )
    }

    fn live(key: u8) -> Vec<u8> {
        AccountValue::Live {
            account_identity_key: [key; 32],
            device_set_root: [0; 32],
        }
        .to_bytes()
    }

    fn mapping(actor: Option<u8>) -> Vec<u8> {
        MappingValue {
            actor_id: actor.map(|a| [a; 16]),
        }
        .to_bytes()
    }

    fn account_key(key: u8) -> KtGate {
        KtGate::AccountKey {
            account_identity_key: [key; 32],
        }
    }

    fn actor(a: u8) -> KtGate {
        KtGate::Actor { actor_id: [a; 16] }
    }

    fn facts<'a>(asked: Option<&'a [u8]>, before: Option<&'a [u8]>) -> GateFacts<'a> {
        GateFacts {
            now: NOW,
            asked,
            before,
            findable_by_phone: true,
            ..GateFacts::default()
        }
    }

    fn device(seed: u8) -> (SecretKey, DeviceEntry) {
        let key = SecretKey::from_seed(&[seed; 32]);
        let entry = DeviceEntry {
            device_id: format!("device-{seed}").into_bytes(),
            device_key: key.public_key().to_bytes(),
            account_sig: [seed; 64],
        };
        (key, entry)
    }

    fn signed(mut request: KtRequest, key: &SecretKey, signed_at: u64) -> KtRequest {
        let device_key = key.public_key().to_bytes();
        let message = request
            .device_signature_message(&device_key, signed_at)
            .unwrap();
        request.gate = KtGate::DeviceSignature {
            device_key,
            signed_at,
            signature: key.sign(&message),
        };
        request
    }

    fn all_requests() -> Vec<KtRequest> {
        let label = account_label();
        vec![
            KtRequest::new(
                KtQuery::Distinguished {
                    request: DistinguishedRequest {
                        last: None,
                        stop: Some(9),
                    },
                },
                KtGate::None,
            ),
            search(label.clone(), None, KtDeviceAsk::None, account_key(1)),
            search(
                label.clone(),
                Some(3),
                KtDeviceAsk::One {
                    device_key: [9; 32],
                },
                account_key(1),
            ),
            search(
                label.clone(),
                Some(3),
                KtDeviceAsk::All,
                KtGate::DeviceSignature {
                    device_key: [5; 32],
                    signed_at: NOW,
                    signature: [6; 64],
                },
            ),
            search(handle_label(), None, KtDeviceAsk::None, actor(7)),
            KtRequest::new(
                KtQuery::ContactMonitor {
                    request: ContactMonitorRequest {
                        last: Some(8),
                        label: label.clone(),
                        entries: vec![MonitorMapEntry {
                            position: 5,
                            version: 2,
                        }],
                    },
                },
                KtGate::CommitmentIndex {
                    version: 2,
                    index: [8; 32],
                },
            ),
            KtRequest::new(
                KtQuery::OwnerInit {
                    request: OwnerInitRequest {
                        last: None,
                        label: label.clone(),
                        start: 16,
                    },
                },
                account_key(1),
            ),
            KtRequest::new(
                KtQuery::OwnerMonitor {
                    request: OwnerMonitorRequest {
                        last: Some(20),
                        label: label.clone(),
                        entries: Vec::new(),
                        start: 16,
                        greatest_version: Some(4),
                    },
                },
                KtGate::CommitmentIndex {
                    version: 4,
                    index: [8; 32],
                },
            ),
            KtRequest::new(
                KtQuery::Update {
                    request: UpdateRequest {
                        last: Some(20),
                        label: label.clone(),
                        greatest_version: Some(4),
                        values: Vec::new(),
                    },
                },
                account_key(1),
            ),
            KtRequest::new(
                KtQuery::Proof {
                    request: ProofRequest {
                        label: label.clone(),
                        position: 16,
                        device_key: [9; 32],
                    },
                },
                account_key(1),
            ),
            KtRequest::new(
                KtQuery::ProofUpdate {
                    request: ProofUpdateRequest {
                        label,
                        version: 4,
                        tree_size: 22,
                    },
                },
                account_key(1),
            ),
        ]
    }

    #[test]
    fn requests_round_trip_and_start_with_the_version() {
        for request in all_requests() {
            let bytes = request.to_bytes().unwrap();
            assert_eq!(&bytes[..4], &CONFIG_VERSION.to_be_bytes());
            assert_eq!(bytes[4], request.op() as u8);
            assert_eq!(KtRequest::from_bytes(&bytes).unwrap(), request);
            assert!(KtRpc::of(request.op()).allows(request.op()));
        }
    }

    #[test]
    fn a_request_encodes_as_the_spec_says() {
        let request = search(
            account_label(),
            Some(3),
            KtDeviceAsk::One {
                device_key: [9; 32],
            },
            account_key(1),
        );
        let want = [
            "00000001",           // config_version
            "02",                 // op = search
            "010000000000000028", // last = 40
            "11",                 // label length 17
            "61",                 // "a"
            &"07".repeat(16),     // actor id
            "0100000003",         // version = 3
            "01",                 // devices = one
            &"09".repeat(32),     // device key
            "01",                 // gate = account_key
            &"01".repeat(32),     // account identity key
        ]
        .concat();
        assert_eq!(hex::encode(request.to_bytes().unwrap()), want);
    }

    #[test]
    fn malformed_requests_are_refused() {
        let good = all_requests().remove(1).to_bytes().unwrap();
        // Truncated at every length, and with a trailing byte.
        for n in 0..good.len() {
            assert!(KtRequest::from_bytes(&good[..n]).is_err(), "prefix {n}");
        }
        let mut long = good.clone();
        long.push(0);
        assert!(matches!(
            KtRequest::from_bytes(&long),
            Err(RpcError::Malformed(_))
        ));
        // An unknown operation, gate type and device ask.
        let mut bad = good.clone();
        bad[4] = 9;
        assert!(matches!(
            KtRequest::from_bytes(&bad),
            Err(RpcError::Malformed(_))
        ));
        let gate_at = good.len() - 33;
        let mut bad = good.clone();
        bad[gate_at] = 5;
        assert!(KtRequest::from_bytes(&bad).is_err());
        let mut bad = good.clone();
        bad[gate_at - 1] = 3;
        assert!(KtRequest::from_bytes(&bad).is_err());
        // A version this build does not carry is named, not just refused.
        let mut other = good.clone();
        other[3] = 2;
        assert_eq!(
            KtRequest::from_bytes(&other),
            Err(RpcError::UnsupportedConfig { version: 2 })
        );
        // A label of no kind the profile has, and an empty one.
        let unknown = search(vec![0x7a, 1, 2], None, KtDeviceAsk::None, KtGate::None);
        assert!(KtRequest::from_bytes(&unknown.to_bytes().unwrap()).is_err());
        let empty = search(Vec::new(), None, KtDeviceAsk::None, KtGate::None);
        assert!(KtRequest::from_bytes(&empty.to_bytes().unwrap()).is_err());
        // Past the bound.
        assert!(KtRequest::from_bytes(&vec![0; MAX_REQUEST_BYTES + 1]).is_err());
        let huge = KtRequest::new(
            KtQuery::Update {
                request: UpdateRequest {
                    last: None,
                    label: account_label(),
                    greatest_version: None,
                    values: vec![crate::wire::LabelValue {
                        value: vec![0; MAX_REQUEST_BYTES],
                    }],
                },
            },
            account_key(1),
        );
        assert!(huge.to_bytes().is_err());
    }

    #[test]
    fn each_rpc_serves_its_own_operations() {
        use KtOp::*;
        let table = [
            (KtRpc::Distinguished, vec![Distinguished]),
            (KtRpc::Search, vec![Search]),
            (
                KtRpc::Monitor,
                vec![ContactMonitor, OwnerInit, OwnerMonitor, Update],
            ),
            (KtRpc::Proof, vec![Proof]),
            (KtRpc::ProofUpdate, vec![ProofUpdate]),
        ];
        for (rpc, ops) in &table {
            for op in [
                Distinguished,
                Search,
                ContactMonitor,
                OwnerInit,
                OwnerMonitor,
                Update,
                Proof,
                ProofUpdate,
            ] {
                assert_eq!(rpc.allows(op), ops.contains(&op), "{} {op:?}", rpc.name());
            }
        }
    }

    #[test]
    fn gate_versions() {
        let reqs = all_requests();
        // distinguished
        assert_eq!(reqs[0].gate_version(Some(5)), None);
        // search: greatest when none asked, else the one asked
        assert_eq!(reqs[1].gate_version(Some(5)), Some(5));
        assert_eq!(reqs[1].gate_version(None), None);
        assert_eq!(reqs[2].gate_version(Some(5)), Some(3));
        // contact and owner monitor: the gate's version
        assert_eq!(reqs[5].gate_version(Some(5)), Some(2));
        assert_eq!(reqs[7].gate_version(Some(5)), Some(4));
        // owner_init and proof: the greatest
        assert_eq!(reqs[6].gate_version(Some(5)), Some(5));
        assert_eq!(reqs[9].gate_version(Some(5)), Some(5));
        // update: the first version it would learn
        assert_eq!(reqs[8].gate_version(Some(9)), Some(5));
        let mut fresh = reqs[8].clone();
        if let KtQuery::Update { request } = &mut fresh.query {
            request.greatest_version = None;
        }
        assert_eq!(fresh.gate_version(Some(9)), Some(0));
        // proof_update: the proof's version
        assert_eq!(reqs[10].gate_version(Some(9)), Some(4));
    }

    #[test]
    fn distinguished_takes_no_gate() {
        let request = all_requests().remove(0);
        assert_eq!(
            check_gate(&request, &GateFacts::default()),
            Ok(Grant { device_list: false })
        );
        let mut gated = request;
        gated.gate = account_key(1);
        assert_eq!(
            check_gate(&gated, &GateFacts::default()),
            Err(GateRefusal::WrongGate)
        );
    }

    #[test]
    fn the_account_key_gate_opens_at_the_version_asked_or_the_one_before() {
        let request = search(account_label(), Some(3), KtDeviceAsk::None, account_key(1));
        let (k1, k2) = (live(1), live(2));
        let closed = AccountValue::Closed.to_bytes();
        let open = Ok(Grant { device_list: false });
        // The key at the version asked.
        assert_eq!(check_gate(&request, &facts(Some(&k1), Some(&k2))), open);
        // A stale pin: the key at the version before.
        assert_eq!(check_gate(&request, &facts(Some(&k2), Some(&k1))), open);
        // A closed account, by its last key.
        assert_eq!(check_gate(&request, &facts(Some(&closed), Some(&k1))), open);
        // Neither.
        assert_eq!(
            check_gate(&request, &facts(Some(&k2), Some(&k2))),
            Err(GateRefusal::AccountKey)
        );
        assert_eq!(
            check_gate(&request, &facts(Some(&closed), None)),
            Err(GateRefusal::AccountKey)
        );
        // An absent label refuses like a wrong key.
        assert_eq!(
            check_gate(&request, &facts(None, None)),
            Err(GateRefusal::AccountKey)
        );
        // One device's proof is the same gate; the full list is not.
        let one = search(
            account_label(),
            None,
            KtDeviceAsk::One {
                device_key: [9; 32],
            },
            account_key(1),
        );
        assert_eq!(check_gate(&one, &facts(Some(&k1), None)), open);
        let all = search(account_label(), None, KtDeviceAsk::All, account_key(1));
        assert_eq!(
            check_gate(&all, &facts(Some(&k1), None)),
            Err(GateRefusal::WrongGate)
        );
        // The account key opens no handle, phone or auditor label.
        for label in [handle_label(), phone_label(), auditor_label()] {
            let r = search(label, None, KtDeviceAsk::None, account_key(1));
            assert_eq!(
                check_gate(&r, &facts(Some(&k1), None)),
                Err(GateRefusal::WrongGate)
            );
        }
        // It opens the owner's operations and the proofs on an account label.
        for i in [6, 8, 9, 10] {
            let r = all_requests().remove(i);
            assert_eq!(check_gate(&r, &facts(None, Some(&k1))), open, "{i}");
            assert_eq!(
                check_gate(&r, &facts(Some(&k2), None)),
                Err(GateRefusal::AccountKey),
                "{i}"
            );
        }
    }

    #[test]
    fn the_device_signature_gate_opens_the_full_list_to_the_accounts_devices() {
        let (key, entry) = device(11);
        let (_, sibling) = device(12);
        let (stranger, _) = device(13);
        let set = DeviceSet::new(vec![entry.clone(), sibling.clone()]).unwrap();
        let without = [sibling];
        let base = search(account_label(), Some(3), KtDeviceAsk::All, KtGate::None);
        let request = signed(base.clone(), &key, NOW - 1000);
        let with =
            |asked: &'static [DeviceEntry], before: &'static [DeviceEntry], now: u64| GateFacts {
                now,
                devices_asked: asked,
                devices_before: before,
                ..GateFacts::default()
            };
        let entries: &'static [DeviceEntry] = Box::leak(set.entries().to_vec().into_boxed_slice());
        let without: &'static [DeviceEntry] = Box::leak(without.to_vec().into_boxed_slice());
        let open = Ok(Grant { device_list: true });
        // In the set at the version asked.
        assert_eq!(check_gate(&request, &with(entries, &[], NOW)), open);
        // A device just removed: in the set before.
        assert_eq!(check_gate(&request, &with(without, entries, NOW)), open);
        // In neither.
        assert_eq!(
            check_gate(&request, &with(without, without, NOW)),
            Err(GateRefusal::NotADevice)
        );
        assert_eq!(
            check_gate(
                &signed(base.clone(), &stranger, NOW),
                &with(entries, &[], NOW)
            ),
            Err(GateRefusal::NotADevice)
        );
        // Fresh within five minutes, either way.
        let edge = DEVICE_SIGNATURE_WINDOW_MS;
        assert_eq!(
            check_gate(&request, &with(entries, &[], NOW - 1000 + edge)),
            open
        );
        assert_eq!(
            check_gate(&request, &with(entries, &[], NOW - 999 + edge)),
            Err(GateRefusal::Stale)
        );
        assert_eq!(
            check_gate(&request, &with(entries, &[], NOW - 1000 - edge)),
            open
        );
        assert_eq!(
            check_gate(&request, &with(entries, &[], NOW - 1001 - edge)),
            Err(GateRefusal::Stale)
        );
        // The signature covers the whole request, the key and the time.
        let mut other_version = request.clone();
        if let KtQuery::Search { request, .. } = &mut other_version.query {
            request.version = Some(4);
        }
        let mut other_time = request.clone();
        if let KtGate::DeviceSignature { signed_at, .. } = &mut other_time.gate {
            *signed_at += 1;
        }
        let mut other_bytes = request.clone();
        if let KtGate::DeviceSignature { signature, .. } = &mut other_bytes.gate {
            signature[0] ^= 1;
        }
        let mut other_config = request.clone();
        other_config.config_version = 2;
        for bad in [other_version, other_time, other_bytes, other_config] {
            assert_eq!(
                check_gate(&bad, &with(entries, &[], NOW)),
                Err(GateRefusal::BadSignature)
            );
        }
        // It opens the owner's operations on the account label, with no list
        // to give, and nothing on any other label.
        for i in [6, 8, 9] {
            let r = signed(all_requests().remove(i), &key, NOW);
            assert_eq!(check_gate(&r, &with(entries, &[], NOW)), open, "{i}");
        }
        let update = signed(all_requests().remove(10), &key, NOW);
        assert_eq!(
            check_gate(&update, &with(entries, &[], NOW)),
            Err(GateRefusal::WrongGate)
        );
        let handle = signed(
            search(handle_label(), None, KtDeviceAsk::None, KtGate::None),
            &key,
            NOW,
        );
        assert_eq!(
            check_gate(&handle, &with(entries, &[], NOW)),
            Err(GateRefusal::WrongGate)
        );
    }

    #[test]
    fn the_actor_gate_opens_handles_and_findable_numbers() {
        let (to7, to8, released) = (mapping(Some(7)), mapping(Some(8)), mapping(None));
        let open = Ok(Grant { device_list: false });
        for label in [handle_label(), phone_label()] {
            let request = search(label.clone(), None, KtDeviceAsk::None, actor(7));
            assert_eq!(check_gate(&request, &facts(Some(&to7), None)), open);
            // Released or moved since: the mapping just before still opens it.
            assert_eq!(
                check_gate(&request, &facts(Some(&released), Some(&to7))),
                open
            );
            assert_eq!(check_gate(&request, &facts(Some(&to8), Some(&to7))), open);
            assert_eq!(
                check_gate(&request, &facts(Some(&to8), Some(&released))),
                Err(GateRefusal::Actor)
            );
            assert_eq!(
                check_gate(&request, &facts(None, None)),
                Err(GateRefusal::Actor)
            );
            // No devices ride on a mapping.
            let devices = search(label.clone(), None, KtDeviceAsk::All, actor(7));
            assert_eq!(
                check_gate(&devices, &facts(Some(&to7), None)),
                Err(GateRefusal::WrongGate)
            );
            // The owner's operations.
            let init = KtRequest::new(
                KtQuery::OwnerInit {
                    request: OwnerInitRequest {
                        last: None,
                        label,
                        start: 4,
                    },
                },
                actor(7),
            );
            assert_eq!(check_gate(&init, &facts(Some(&to7), None)), open);
        }
        // A number whose account is not findable answers no search.
        let request = search(phone_label(), None, KtDeviceAsk::None, actor(7));
        let hidden = GateFacts {
            findable_by_phone: false,
            ..facts(Some(&to7), None)
        };
        assert_eq!(check_gate(&request, &hidden), Err(GateRefusal::NotFindable));
        // Findability is a phone rule only.
        let handle = search(handle_label(), None, KtDeviceAsk::None, actor(7));
        assert_eq!(check_gate(&handle, &hidden), open);
        // The actor gate opens no account label.
        let account = search(account_label(), None, KtDeviceAsk::None, actor(7));
        assert_eq!(
            check_gate(&account, &facts(Some(&to7), None)),
            Err(GateRefusal::WrongGate)
        );
    }

    #[test]
    fn the_commitment_index_gate_opens_monitoring() {
        let reqs = all_requests();
        let open = Ok(Grant { device_list: false });
        let known = GateFacts {
            index: Some([8; 32]),
            ..GateFacts::default()
        };
        let other = GateFacts {
            index: Some([9; 32]),
            ..GateFacts::default()
        };
        for i in [5, 7] {
            assert_eq!(check_gate(&reqs[i], &known), open);
            assert_eq!(
                check_gate(&reqs[i], &other),
                Err(GateRefusal::CommitmentIndex)
            );
            // A version that does not exist has no index.
            assert_eq!(
                check_gate(&reqs[i], &GateFacts::default()),
                Err(GateRefusal::CommitmentIndex)
            );
            // The index of a version the request does not monitor.
            let mut off = reqs[i].clone();
            if let KtGate::CommitmentIndex { version, .. } = &mut off.gate {
                *version = 1;
            }
            assert_eq!(check_gate(&off, &known), Err(GateRefusal::CommitmentIndex));
            // No holder gate opens monitoring.
            let mut held = reqs[i].clone();
            held.gate = account_key(1);
            let k1 = live(1);
            assert_eq!(
                check_gate(&held, &facts(Some(&k1), None)),
                Err(GateRefusal::WrongGate)
            );
        }
        // And the index opens nothing else.
        let mut s = reqs[1].clone();
        s.gate = KtGate::CommitmentIndex {
            version: 0,
            index: [8; 32],
        };
        assert_eq!(check_gate(&s, &known), Err(GateRefusal::WrongGate));
    }

    #[test]
    fn auditor_instances_are_public_and_nothing_else_is() {
        let open = Ok(Grant { device_list: false });
        let request = search(auditor_label(), None, KtDeviceAsk::None, KtGate::None);
        assert_eq!(check_gate(&request, &GateFacts::default()), open);
        for label in [account_label(), handle_label(), phone_label()] {
            let r = search(label, None, KtDeviceAsk::None, KtGate::None);
            assert_eq!(
                check_gate(&r, &GateFacts::default()),
                Err(GateRefusal::WrongGate)
            );
        }
        // Only its search: the owner's operations are the auditor's own.
        for mut r in [all_requests().remove(6), all_requests().remove(8)] {
            match &mut r.query {
                KtQuery::OwnerInit { request } => request.label = auditor_label(),
                KtQuery::Update { request } => request.label = auditor_label(),
                _ => unreachable!(),
            }
            for gate in [KtGate::None, account_key(1), actor(1)] {
                r.gate = gate;
                assert_eq!(
                    check_gate(&r, &GateFacts::default()),
                    Err(GateRefusal::WrongGate)
                );
            }
        }
    }

    #[test]
    fn refused_and_absent_are_one_response() {
        // Whatever shut the gate, and whether or not the label exists, the
        // log has one thing to send.
        let bytes = KtResponse::not_found().to_bytes().unwrap();
        assert_eq!(hex::encode(&bytes), "0000000102");
        let k2 = live(2);
        let request = search(account_label(), None, KtDeviceAsk::None, account_key(1));
        let refused = check_gate(&request, &facts(Some(&k2), None)).map(|_| ());
        let absent = check_gate(&request, &facts(None, None)).map(|_| ());
        let answer = |gate: core::result::Result<(), GateRefusal>| match gate {
            Ok(()) => unreachable!(),
            Err(_) => KtResponse::not_found().to_bytes().unwrap(),
        };
        assert_eq!(answer(refused), bytes);
        assert_eq!(answer(absent), bytes);
        for request in all_requests() {
            let back = KtResponse::from_bytes(&bytes, &request).unwrap();
            assert_eq!(back, KtResponse::not_found());
        }
        // not_found carries nothing.
        let mut extra = bytes;
        extra.push(0);
        assert!(KtResponse::from_bytes(&extra, &all_requests()[0]).is_err());
    }

    fn proof() -> CombinedTreeProof {
        CombinedTreeProof {
            timestamps: vec![1, 2],
            prefix_proofs: vec![PrefixProof::default()],
            prefix_roots: vec![[1; 32]],
            inclusion: Default::default(),
        }
    }

    fn search_response(version: Option<u32>) -> SearchResponse {
        SearchResponse {
            full_tree_head: FullTreeHead::Same,
            version,
            opening: [2; 16],
            value: UpdateValue { value: live(1) },
            binary_ladder: Vec::new(),
            search: proof(),
        }
    }

    fn credential() -> Credential {
        Credential {
            label: account_label(),
            version: 4,
            opening: [2; 16],
            value: UpdateValue { value: live(1) },
            binary_ladder: Vec::new(),
            position: 16,
            body: CredentialBody::Standard {
                distinguished: PrefixProof::default(),
            },
        }
    }

    fn device_proof(key: u8) -> DeviceProof {
        DeviceProof {
            entry: DeviceEntry {
                device_id: b"device".to_vec(),
                device_key: [key; 32],
                account_sig: [1; 64],
            },
            index: 0,
            size: 2,
            path: vec![[5; 32]],
        }
    }

    /// One answer for each request of [`all_requests`], in its order.
    fn all_answers() -> Vec<KtAnswer> {
        vec![
            KtAnswer::Distinguished(DistinguishedResponse {
                full_tree_head: FullTreeHead::Same,
                distinguished: proof(),
            }),
            KtAnswer::Search {
                devices: KtDevices::None,
                response: search_response(Some(5)),
            },
            KtAnswer::Search {
                devices: KtDevices::One {
                    proof: device_proof(9),
                },
                response: search_response(None),
            },
            KtAnswer::Search {
                devices: KtDevices::All {
                    entries: vec![device_proof(1).entry, device_proof(2).entry],
                },
                response: search_response(None),
            },
            KtAnswer::Search {
                devices: KtDevices::None,
                response: search_response(Some(0)),
            },
            KtAnswer::ContactMonitor(ContactMonitorResponse {
                full_tree_head: FullTreeHead::Same,
                monitor: proof(),
            }),
            KtAnswer::OwnerInit(OwnerInitResponse {
                full_tree_head: FullTreeHead::Same,
                greatest_versions: vec![1, 4],
                binary_ladder: Vec::new(),
                init: proof(),
            }),
            KtAnswer::OwnerMonitor(OwnerMonitorResponse {
                full_tree_head: FullTreeHead::Same,
                monitor: proof(),
            }),
            KtAnswer::Update(vec![
                UpdateResponse {
                    full_tree_head: FullTreeHead::Same,
                    position: 30,
                    values: Vec::new(),
                    info: Vec::new(),
                    binary_ladder: Vec::new(),
                    update: proof(),
                };
                2
            ]),
            KtAnswer::Proof {
                credential: credential(),
                device: Some(device_proof(9)),
            },
            KtAnswer::ProofUpdate(Some(CredentialUpdate {
                position: 40,
                monitor: proof(),
            })),
        ]
    }

    #[test]
    fn responses_round_trip_against_their_requests() {
        let requests = all_requests();
        let answers = all_answers();
        assert_eq!(requests.len(), answers.len());
        for (request, answer) in requests.iter().zip(answers) {
            assert_eq!(answer.op(), request.op());
            let response = KtResponse::ok(answer);
            let bytes = response.to_bytes().unwrap();
            assert_eq!(&bytes[..6], &[0, 0, 0, 1, 1, request.op() as u8]);
            assert_eq!(KtResponse::from_bytes(&bytes, request).unwrap(), response);
            // Truncated anywhere, or with a trailing byte.
            for n in 0..bytes.len() {
                assert!(
                    KtResponse::from_bytes(&bytes[..n], request).is_err(),
                    "{:?} prefix {n}",
                    request.op()
                );
            }
            let mut long = bytes.clone();
            long.push(0);
            assert!(KtResponse::from_bytes(&long, request).is_err());
            // Read against another operation's request.
            let other = requests.iter().find(|r| r.op() != request.op()).unwrap();
            assert!(KtResponse::from_bytes(&bytes, other).is_err());
        }
        // The empty answers of update and proof_update, and a proof without
        // its device.
        for (i, answer) in [
            (8, KtAnswer::Update(Vec::new())),
            (10, KtAnswer::ProofUpdate(None)),
            (
                9,
                KtAnswer::Proof {
                    credential: credential(),
                    device: None,
                },
            ),
        ] {
            let response = KtResponse::ok(answer);
            let bytes = response.to_bytes().unwrap();
            assert_eq!(
                KtResponse::from_bytes(&bytes, &requests[i]).unwrap(),
                response
            );
        }
    }

    #[test]
    fn a_response_must_fit_what_was_asked() {
        let requests = all_requests();
        let answers = all_answers();
        let bytes = |a: &KtAnswer| KtResponse::ok(a.clone()).to_bytes().unwrap();
        // Devices nobody asked for.
        assert!(matches!(
            KtResponse::from_bytes(&bytes(&answers[3]), &{
                let mut r = requests[1].clone();
                if let KtQuery::Search { request, .. } = &mut r.query {
                    request.version = Some(3);
                }
                r
            }),
            Err(RpcError::Mismatch(_))
        ));
        // Another device's proof.
        let other = KtAnswer::Search {
            devices: KtDevices::One {
                proof: device_proof(8),
            },
            response: search_response(None),
        };
        assert!(matches!(
            KtResponse::from_bytes(&bytes(&other), &requests[2]),
            Err(RpcError::Mismatch(_))
        ));
        let other = KtAnswer::Proof {
            credential: credential(),
            device: Some(device_proof(8)),
        };
        assert!(matches!(
            KtResponse::from_bytes(&bytes(&other), &requests[9]),
            Err(RpcError::Mismatch(_))
        ));
        // A proof for another label or anchor.
        let mut moved = credential();
        moved.position = 17;
        let other = KtAnswer::Proof {
            credential: moved,
            device: None,
        };
        assert!(matches!(
            KtResponse::from_bytes(&bytes(&other), &requests[9]),
            Err(RpcError::Mismatch(_))
        ));
        // None is always a fitting answer about devices.
        let none = KtAnswer::Search {
            devices: KtDevices::None,
            response: search_response(None),
        };
        KtResponse::from_bytes(&bytes(&none), &requests[2]).unwrap();
        KtResponse::from_bytes(&bytes(&none), &requests[3]).unwrap();
        // Device bounds hold on both sides.
        let mut wide = device_proof(9);
        wide.size = MAX_DEVICE_SET as u32 + 1;
        let out_of_bounds = KtAnswer::Proof {
            credential: credential(),
            device: Some(wide),
        };
        assert!(KtResponse::ok(out_of_bounds).to_bytes().is_err());
        let entries: Vec<DeviceEntry> = (0..=MAX_DEVICE_SET)
            .map(|_| device_proof(1).entry)
            .collect();
        let too_many = KtAnswer::Search {
            devices: KtDevices::All { entries },
            response: search_response(None),
        };
        assert!(KtResponse::ok(too_many).to_bytes().is_err());
    }

    #[test]
    fn configuration_versions_on_responses() {
        let request = all_requests().remove(0);
        // The log does not serve the request's version: it says which it does.
        let bytes = KtResponse::unsupported_config().to_bytes().unwrap();
        assert_eq!(hex::encode(&bytes), "0000000103");
        let mut newer = request.clone();
        newer.config_version = 2;
        let back = KtResponse::from_bytes(&bytes, &newer).unwrap();
        assert_eq!(back.outcome, KtOutcome::UnsupportedConfig);
        assert_eq!(back.config_version, 1);
        // Any other response under a version that was not asked is refused.
        let mut other = KtResponse::not_found().to_bytes().unwrap();
        other[3] = 2;
        assert_eq!(
            KtResponse::from_bytes(&other, &request),
            Err(RpcError::UnsupportedConfig { version: 2 })
        );
        // An empty log is its own answer, not "not found".
        let none = KtResponse::no_log().to_bytes().unwrap();
        assert_eq!(hex::encode(&none), "0000000104");
        assert_eq!(
            KtResponse::from_bytes(&none, &request).unwrap(),
            KtResponse::no_log()
        );
        // An unknown status.
        assert!(KtResponse::from_bytes(&[0, 0, 0, 1, 5], &request).is_err());
        assert!(KtResponse::from_bytes(&[0, 0, 0, 1], &request).is_err());
    }

    #[test]
    fn a_proof_answer_makes_a_bundle_only_with_its_device() {
        let with = KtAnswer::Proof {
            credential: credential(),
            device: Some(device_proof(9)),
        };
        let bundle = with.into_bundle().unwrap();
        assert_eq!(bundle.config_version, CONFIG_VERSION);
        assert!(bundle.is_standard());
        let bytes = bundle.to_bytes().unwrap();
        assert_eq!(ProofBundle::from_bytes(&bytes).unwrap(), bundle);
        let without = KtAnswer::Proof {
            credential: credential(),
            device: None,
        };
        assert!(without.into_bundle().is_none());
        assert!(KtAnswer::ProofUpdate(None).into_bundle().is_none());
    }
}
