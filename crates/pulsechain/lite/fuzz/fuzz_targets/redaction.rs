//! A URL secret never reaches a host label or a log line of the upstream client.
//!
//! * The fuzzer builds a URL with a secret in its userinfo, a subdomain, the path, the query or the
//!   fragment. Its [`host_label`] names the scheme and the last two domain labels only.
//! * The fuzzer builds an upstream batch answer: its own bytes with the secret spliced in, or
//!   well-formed replies that echo the secret in the error code, message and data or in a result.
//!   The echo is whole, in two pieces, percent-encoded or JSON-escaped. No log line the client
//!   writes while it reads the answer, and no error it returns, holds 8 characters of the secret in
//!   a row, decoded or not.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use reth_pulsechain_lite::{beacon::host_label, fuzz_api::upstream_answers};
use std::{
    io::Write,
    sync::{Mutex, Once},
};

/// Every log line written so far.
static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Sink;

impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn init_logs() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        tracing_subscriber::fmt()
            .with_writer(|| Sink)
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .init();
    });
}

#[derive(Debug, Arbitrary)]
enum Echo {
    Whole,
    Pieces,
    Percent,
    JsonEscaped,
}

#[derive(Debug, Arbitrary)]
enum Answer {
    /// The fuzzer's bytes, the echo spliced in at `at`.
    Raw { bytes: Vec<u8>, at: u16 },
    /// One reply per id, each a JSON-RPC error carrying the echo.
    Errors { ids: Vec<u8> },
    /// One reply per id, each a result carrying the echo.
    Results { ids: Vec<u8> },
}

#[derive(Debug, Arbitrary)]
struct Input {
    /// Mapped to 16 capitals from `G` to `Z`: no hex digit and no lower-case name holds them.
    secret: [u8; 16],
    place: u8,
    domain: u8,
    echo: Echo,
    answer: Answer,
    calls: u8,
}

const DOMAINS: [&str; 3] = ["provider.example", "eu.rpc.example", "127.0.0.1:8545"];

/// JSON text of strings that carry `secret`.
fn echoed(secret: &str, echo: &Echo) -> Vec<String> {
    let half = secret.len() / 2;
    match echo {
        Echo::Whole => vec![format!("\"{secret}\"")],
        Echo::Pieces => {
            vec![format!("\"{}\"", &secret[..half]), format!("\"{}\"", &secret[half..])]
        }
        Echo::Percent => {
            vec![format!("\"{}\"", secret.bytes().map(|b| format!("%{b:02X}")).collect::<String>())]
        }
        Echo::JsonEscaped => vec![format!(
            "\"{}\"",
            secret.chars().map(|c| format!("\\u{:04x}", c as u32)).collect::<String>()
        )],
    }
}

/// `text` with debug-doubled backslashes undone and percent and `\u` escapes decoded.
fn decoded(text: &str) -> String {
    let mut text = text.to_owned();
    while text.contains("\\\\") {
        text = text.replace("\\\\", "\\");
    }
    let hex = |s: &[u8]| std::str::from_utf8(s).ok().and_then(|s| u32::from_str_radix(s, 16).ok());
    let b = text.as_bytes();
    let (mut out, mut i) = (String::new(), 0);
    while i < b.len() {
        if b[i] == b'%' &&
            i + 3 <= b.len() &&
            let Some(c) = hex(&b[i + 1..i + 3])
        {
            out.push(char::from_u32(c).unwrap_or('?'));
            i += 3;
        } else if b[i..].starts_with(b"\\u") &&
            i + 6 <= b.len() &&
            let Some(c) = hex(&b[i + 2..i + 6])
        {
            out.push(char::from_u32(c).unwrap_or('?'));
            i += 6;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

fn assert_hidden(what: &str, shown: &str, secret: &str) {
    let plain = decoded(&decoded(shown)).to_uppercase();
    for w in secret.as_bytes().windows(8) {
        let w = std::str::from_utf8(w).unwrap();
        if let Some(line) = plain.lines().find(|l| l.contains(w)) {
            panic!("{w} of the secret leaked in {what}: {line}");
        }
    }
}

fuzz_target!(|input: Input| {
    init_logs();
    let secret: String = input.secret.iter().map(|b| (b'G' + b % 20) as char).collect();
    let domain = DOMAINS[usize::from(input.domain) % DOMAINS.len()];
    let url = match input.place % 6 {
        0 => format!("https://{secret}@{domain}/"),
        1 => format!("https://user:{secret}@{domain}/"),
        2 if !domain.starts_with("127") => format!("https://{secret}.{domain}/"),
        3 => format!("https://{domain}/v1/{secret}/369"),
        4 => format!("https://{domain}/?apikey={secret}&x=1"),
        _ => format!("https://{domain}/#{secret}"),
    };
    let url: url::Url = url.parse().expect("a valid URL");
    let label = host_label(&url);
    assert_hidden("the host label", &label, &secret);
    // The scheme, then an IP whole, or the last two labels of a domain, `*.` before them when
    // there are more.
    let host = domain.split(':').next().unwrap();
    let want = if host.starts_with("127") {
        format!("https://{host}")
    } else {
        let full = if input.place % 6 == 2 { format!("{secret}.{host}") } else { host.to_owned() };
        let labels: Vec<&str> = full.split('.').collect();
        match labels.len() {
            n if n > 2 => format!("https://*.{}", labels[n - 2..].join(".")),
            _ => format!("https://{full}"),
        }
    };
    assert_eq!(label, want, "{url}");

    let echo = echoed(&secret, &input.echo);
    let (first, all) = (&echo[0], echo.join(","));
    let body = match &input.answer {
        Answer::Raw { bytes, at } => {
            let mut b = bytes.clone();
            let at = usize::from(*at).min(b.len());
            b.splice(at..at, all.bytes());
            b
        }
        Answer::Errors { ids } => {
            let replies: Vec<String> = ids
                .iter()
                .map(|id| {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{first},"message":{first},"data":[{all}]}}}}"#
                    )
                })
                .collect();
            format!("[{}]", replies.join(",")).into_bytes()
        }
        Answer::Results { ids } => {
            let replies: Vec<String> = ids
                .iter()
                .map(|id| format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{first},"x":[{all}]}}"#))
                .collect();
            format!("[{}]", replies.join(",")).into_bytes()
        }
    };
    let methods = vec!["eth_getProof"; usize::from(input.calls % 8) + 1];
    LOGS.lock().unwrap().clear();
    let got = upstream_answers(&label, &methods, &body);
    let logs = String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned();
    assert_hidden("a log line", &logs, &secret);
    if let Err(e) = &got {
        assert_hidden("the error", &format!("{e} {e:?}"), &secret);
    }
    // The answers themselves are data for the verifier, never logged; one per call.
    if let Ok(answers) = got {
        assert_eq!(answers.len(), methods.len());
    }
});
