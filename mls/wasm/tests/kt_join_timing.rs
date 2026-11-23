// SPDX-License-Identifier: MIT
//! How long a joiner takes, on wasm under Node, to join a 1,024-member group
//! whose Welcome carries a full proofs block (128 accounts), beside the same
//! join without one: the figure `WELCOME_PROOFS_MAX_ACCOUNTS` is held to.
//! Behind its own feature, so `wasm-pack test --node mls/wasm` never builds
//! the log's prover; run with
//! `wasm-pack test --node --release mls/wasm --features kt-timing --test kt_join_timing -- --nocapture`.

#![cfg(all(target_arch = "wasm32", feature = "kt-timing"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

#[path = "../../core/tests/kt_large/mod.rs"]
mod kt_large;
#[path = "../../core/tests/kt_support/mod.rs"]
mod kt_support;
// The shared test support names features this crate does not have.
#[allow(unexpected_cfgs)]
#[path = "../../core/tests/support/mod.rs"]
mod support;

use wasm_bindgen_test::{console_log, wasm_bindgen_test};

fn now_ms() -> f64 {
    js_sys::Date::now()
}

#[wasm_bindgen_test]
fn a_1024_member_join_with_a_full_proofs_block_on_wasm() {
    let mut without = Vec::new();
    let mut with = Vec::new();
    let (mut plain, mut framed) = (0, 0);
    for _ in 0..3 {
        let (ms, len) = kt_large::join_1024(false, now_ms);
        without.push(ms);
        plain = len;
        let (ms, len) = kt_large::join_1024(true, now_ms);
        with.push(ms);
        framed = len;
    }
    let (without, with) = (kt_large::median(&mut without), kt_large::median(&mut with));
    console_log!(
        "wasm join_1024 median of 3: without_block={without:.0}ms ({plain} B) with_block={with:.0}ms ({framed} B)"
    );
}
