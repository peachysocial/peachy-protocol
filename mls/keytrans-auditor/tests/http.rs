// SPDX-License-Identifier: MIT
//! The HTTPS client's handling of each door's answers, against a small HTTP
//! server on this machine's loopback address.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use peachy_kt_auditor::api::{ApiError, HttpApi, LogApi, Submitted};

/// One request as the server saw it.
#[derive(Debug)]
struct Seen {
    line: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

/// One answer: the status, extra headers and the body.
type Answer = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// Serves `answers` in order, one connection each, reporting each request.
fn serve(answers: Vec<Answer>) -> (String, mpsc::Receiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for (status, headers, body) in answers {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut authorization = None;
            let mut length = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                let (name, value) = h.split_once(':').unwrap();
                match name.to_ascii_lowercase().as_str() {
                    "authorization" => authorization = Some(value.trim().to_string()),
                    "content-length" => length = value.trim().parse().unwrap(),
                    _ => {}
                }
            }
            let mut req_body = vec![0u8; length];
            reader.read_exact(&mut req_body).unwrap();
            tx.send(Seen {
                line: line.trim_end().to_string(),
                authorization,
                body: req_body,
            })
            .unwrap();
            let mut out = stream;
            let mut head = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n",
                body.len()
            );
            for (n, v) in headers {
                head.push_str(&format!("{n}: {v}\r\n"));
            }
            head.push_str("\r\n");
            out.write_all(head.as_bytes()).unwrap();
            out.write_all(&body).unwrap();
            out.flush().unwrap();
        }
    });
    (base, rx)
}

fn json(v: &str) -> Vec<u8> {
    v.as_bytes().to_vec()
}

#[test]
fn each_door_is_asked_with_the_token_and_each_answer_is_read() {
    let ct = || vec![("content-type", "application/json".to_string())];
    let (base, rx) = serve(vec![
        (200, ct(), json(r#"{"treeSize": 3}"#)),
        (200, vec![], vec![1, 2, 3]),
        (204, vec![], vec![]),
        (409, ct(), json(r#"{"error":"stale"}"#)),
        (403, ct(), json(r#"{"error":"not_your_key"}"#)),
        (
            429,
            vec![("retry-after", "7".to_string())],
            json(r#"{"error":"rate_limited"}"#),
        ),
        (401, vec![], vec![]),
        (503, ct(), json(r#"{"error":"unavailable"}"#)),
        (200, vec![], vec![9; 40]),
    ]);
    let mut api = HttpApi::new(&base, "tok");

    assert_eq!(api.config().unwrap(), r#"{"treeSize": 3}"#);
    let seen = rx.recv().unwrap();
    assert_eq!(seen.line, "GET /kt/audit/v1/config HTTP/1.1");
    assert_eq!(seen.authorization.as_deref(), Some("Bearer tok"));

    assert_eq!(
        api.entries(5, 256, 30, Some(&[0xab; 32])).unwrap(),
        vec![1, 2, 3]
    );
    let seen = rx.recv().unwrap();
    assert_eq!(
        seen.line,
        format!(
            "GET /kt/audit/v1/entries?from=5&limit=256&wait=30&key={} HTTP/1.1",
            "ab".repeat(32)
        )
    );

    assert_eq!(api.submit(&[4, 5]).unwrap(), Submitted::Kept);
    let seen = rx.recv().unwrap();
    assert_eq!(seen.line, "POST /kt/audit/v1/heads HTTP/1.1");
    assert_eq!(seen.body, vec![4, 5]);
    assert_eq!(
        api.submit(&[4, 5]).unwrap(),
        Submitted::Refused("stale".into())
    );
    assert_eq!(
        api.submit(&[4, 5]).unwrap(),
        Submitted::Refused("not_your_key".into())
    );
    rx.recv().unwrap();
    rx.recv().unwrap();

    assert_eq!(api.entries(0, 1, 0, None), Err(ApiError::RateLimited(7)));
    assert_eq!(
        api.entries(0, 1, 0, None),
        Err(ApiError::Refused {
            status: 401,
            code: None
        })
    );
    assert!(matches!(api.config(), Err(ApiError::Transient(_))));
    for _ in 0..3 {
        rx.recv().unwrap();
    }

    // A peer's file is fetched without the token.
    let peer = format!("{base}/kt/head.bin");
    assert_eq!(api.fetch_peer(&peer).unwrap(), vec![9; 40]);
    let seen = rx.recv().unwrap();
    assert_eq!(seen.line, "GET /kt/head.bin HTTP/1.1");
    assert_eq!(seen.authorization, None);
}

#[test]
fn a_redirect_is_not_followed() {
    let (base, rx) = serve(vec![(
        302,
        vec![("location", "https://elsewhere.example/x".to_string())],
        vec![],
    )]);
    let mut api = HttpApi::new(&base, "tok");
    assert_eq!(
        api.config(),
        Err(ApiError::Refused {
            status: 302,
            code: None
        })
    );
    rx.recv().unwrap();
}
