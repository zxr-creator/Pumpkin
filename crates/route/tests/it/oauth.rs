//! An upstream that takes an OAuth token of the Messages API's, against a stand-in model provider
//! that refuses a token as the provider does once it expires, with a 401. The test is the
//! session's owner, and renews the token in its file as a token's owner would.

use std::io::{BufReader, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::mpsc;
use std::{fs, thread};

use expect_test::expect;
use gateway::Session;
use route::{Admission, Answer, Auth, Key, ReadIdle, Route, Upstream, UpstreamUrl};
use schema::ir::Api;
use stdx::time::Machine;
use test_support::http::read_request;
use test_support::{HUNG, TestDir, hung};

use super::{Dropped, Request, fake_sandbox, listed, messages, models, next_model_request};

/// What the stand-in does with a request: answers with a status, after writing a token to the
/// key's file if one is given, as a token's owner renews it while a request is in flight.
type Act = (u16, Option<&'static str>);

const REFUSED: &str = r#"{"type":"error","error":{"type":"authentication_error","message":"OAuth token has expired."}}"#;

/// `request` with its `anthropic-beta` header set to `value`, or removed for none.
fn beta(value: Option<&str>) -> Request {
    let (method, path, mut headers, body) = messages(|_| {});
    headers.retain(|(name, _)| name != "anthropic-beta");
    if let Some(value) = value {
        headers.push(("anthropic-beta".to_owned(), value.to_owned()));
    }
    (method, path, headers, body)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "it runs a session, a stand-in and each exchange in one place"
)]
fn renews_a_refused_token() {
    let scratch = TestDir::new();
    let key_path = scratch.path().join("token");
    fs::write(&key_path, "tok-1\n").unwrap();
    let stand_in = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = stand_in.local_addr().unwrap().to_string();
    // Each request in turn, and what the stand-in does with each try of it.
    let cases: [(&str, Request, &[Act]); 6] = [
        (
            "a fresh token",
            beta(Some("interleaved-thinking-2025-05-14")),
            &[(204, None)],
        ),
        ("no beta of the client's", beta(None), &[(204, None)]),
        (
            "the beta listed already",
            beta(Some("oauth-2025-04-20, x")),
            &[(204, None)],
        ),
        (
            "renewed while refused",
            beta(None),
            &[(401, Some("tok-2\n")), (204, None)],
        ),
        ("the renewed token", beta(None), &[(204, None)]),
        ("refused and not renewed", beta(None), &[(401, None)]),
    ];
    let acts: Vec<Act> = cases
        .iter()
        .flat_map(|(_, _, acts)| acts.iter().copied())
        .collect();
    let (heads, received) = mpsc::channel();
    let path = key_path.clone();
    thread::spawn(move || {
        for (connection, (status, renewed)) in stand_in.incoming().zip(acts) {
            let mut connection = connection.unwrap();
            let (_, headers, _) = read_request(&mut BufReader::new(&connection));
            let shown: Vec<String> = (headers.iter())
                .filter(|(name, _)| {
                    ["authorization", "x-api-key", "anthropic-beta"].contains(&name.as_str())
                })
                .map(|(name, value)| format!("{name}: {value}"))
                .collect();
            if let Some(token) = renewed {
                fs::write(&path, token).unwrap();
            }
            let answer = if status == 401 {
                format!(
                    "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{REFUSED}",
                    REFUSED.len()
                )
            } else {
                "HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_owned()
            };
            connection.write_all(answer.as_bytes()).unwrap();
            // The owner may have finished.
            let _ = heads.send(format!("{status} to {}", shown.join(", ")));
        }
    });
    let url = UpstreamUrl::try_from(format!("http://{address}/v1/messages")).unwrap();
    let route = Route::new(Api::Messages, models(&["m-large"]), &listed(Api::Messages));
    let key = Key::read(&key_path).unwrap();
    let upstream = Upstream::new(Api::Messages, &url, &key, Auth::OAuth, ReadIdle::default());
    let entries = [(route, upstream)];
    let (carried, connection) = test_support::carried_pair();
    let requests: Vec<Request> = cases
        .iter()
        .map(|(_, request, _)| request.clone())
        .collect();
    let sandbox = thread::spawn(move || fake_sandbox(connection, requests, None, None));
    let (sender, arrivals) = mpsc::channel();
    let accepted = Session::open(
        carried,
        (&Machine, hung()),
        None,
        true,
        sender,
        |a| a,
        || false,
    );
    let session = accepted.unwrap();
    let mut lines = Vec::new();
    for (name, _, acts) in &cases {
        let incoming = next_model_request(&arrivals);
        let mut told = String::new();
        route::serve(
            &entries,
            incoming,
            |_| Admission::Open,
            (&Machine, hung()),
            &Dropped::default(),
            || {},
            |_, answer| {
                told = match answer {
                    Answer::Forwarded { status, .. } => format!("forwarded {status}"),
                    Answer::Refused {
                        status,
                        upstream_status,
                        ..
                    } => {
                        format!("refused {status} for the upstream's {upstream_status:?}")
                    }
                    other => format!("{other:?}"),
                };
            },
        );
        let tries: Vec<String> = acts
            .iter()
            .map(|_| received.recv_timeout(HUNG).unwrap())
            .collect();
        lines.push(format!(
            "{name}: the stand-in got {}; told: {told}; key refused: {}",
            tries.join(", then "),
            entries[0].1.key_was_refused()
        ));
    }
    let heard = sandbox.join().unwrap();
    lines.push(format!("the sandbox heard last: {}", heard.last().unwrap()));
    drop(session);
    expect![[r#"
        a fresh token: the stand-in got 204 to anthropic-beta: interleaved-thinking-2025-05-14,oauth-2025-04-20, authorization: Bearer tok-1; told: forwarded 204; key refused: false
        no beta of the client's: the stand-in got 204 to anthropic-beta: oauth-2025-04-20, authorization: Bearer tok-1; told: forwarded 204; key refused: false
        the beta listed already: the stand-in got 204 to anthropic-beta: oauth-2025-04-20, x, authorization: Bearer tok-1; told: forwarded 204; key refused: false
        renewed while refused: the stand-in got 401 to anthropic-beta: oauth-2025-04-20, authorization: Bearer tok-1, then 204 to anthropic-beta: oauth-2025-04-20, authorization: Bearer tok-2; told: forwarded 204; key refused: false
        the renewed token: the stand-in got 204 to anthropic-beta: oauth-2025-04-20, authorization: Bearer tok-2; told: forwarded 204; key refused: false
        refused and not renewed: the stand-in got 401 to anthropic-beta: oauth-2025-04-20, authorization: Bearer tok-2; told: refused 400 for the upstream's Some(401); key refused: true
        the sandbox heard last: 400 [("content-type", "application/json")] {"error":{"message":"the model provider refused the route's key, which ends the model route: make no more model requests","type":"invalid_request_error"},"type":"error"}"#]]
    .assert_eq(&lines.join("\n"));
}
