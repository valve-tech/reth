//! Hostile beacon answers cannot exhaust memory or hang a request. Each test serves one bomb
//! from a thread of its own and bounds both the heap the client holds while it reads the answer
//! ([`heap::peak`]) and the time it takes.

use super::*;
use crate::testing::{heap, hostile_server};
use std::{io::Write, net::TcpStream, time::Duration};

const MIB: usize = 1 << 20;

/// Runs `f` on a fresh runtime of this thread; returns its output, peak heap and time.
fn measured<T>(f: impl std::future::Future<Output = T>) -> (T, usize, Duration) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    heap::peak(|| rt.block_on(f))
}

fn client(addr: std::net::SocketAddr) -> BeaconClient {
    BeaconClient::new(format!("http://{addr}").parse().unwrap())
}

/// Writes `head`, then `chunk` until the client hangs up.
fn endless(head: &'static str, chunk: &'static [u8]) -> std::net::SocketAddr {
    hostile_server(move |_, sock: &mut TcpStream| {
        sock.write_all(head.as_bytes())?;
        loop {
            sock.write_all(chunk)?;
        }
    })
}

static SPACES: [u8; 64 << 10] = [b' '; 64 << 10];

#[test]
fn a_huge_declared_length_is_refused_before_a_byte_is_read() {
    let addr = endless("HTTP/1.1 200 OK\r\ncontent-length: 1073741824\r\n\r\n", &SPACES);
    let c = client(addr);
    let (got, held, took) = measured(c.block("finalized"));
    assert_eq!(got, Err(SourceError::TooLarge));
    assert!(held < MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[test]
fn an_endless_body_is_cut_at_the_cap_of_its_call() {
    // A first chunk of an odd size, then a steady stream: the buffer does not grow by powers of
    // two that happen to land on the cap.
    let addr = hostile_server(|_, sock: &mut TcpStream| {
        sock.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")?;
        sock.write_all(&SPACES[..24_577])?;
        std::thread::sleep(Duration::from_millis(50));
        loop {
            sock.write_all(&SPACES)?;
        }
    });
    let c = client(addr);
    // headers/head: a 64 KiB cap.
    let (got, held, took) = measured(c.head_root());
    assert_eq!(got, Err(SourceError::TooLarge));
    assert!(held < MIB, "{held} bytes held for headers/head");
    assert!(took < Duration::from_secs(2), "{took:?}");
    // A block: a 32 MiB cap, and no more than that held.
    let (got, held, took) = measured(c.block("finalized"));
    assert_eq!(got, Err(SourceError::TooLarge));
    assert!(held < MAX_BEACON_BODY + 4 * MIB, "{held} bytes held for a block");
    assert!(took < Duration::from_secs(10), "{took:?}");
}

#[test]
fn deep_nesting_is_refused_without_a_deep_parse() {
    static DEEP: [u8; 100_000] = [b'['; 100_000];
    let addr = hostile_server(|_, sock: &mut TcpStream| {
        sock.write_all(
            format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", DEEP.len()).as_bytes(),
        )?;
        sock.write_all(&DEEP)
    });
    let c = client(addr);
    for (what, got) in [
        ("block", measured(async { c.block("finalized").await.map(|_| ()) })),
        ("headers/head", measured(async { c.head_root().await.map(|_| ()) })),
        ("block root", measured(async { c.block_root("finalized").await.map(|_| ()) })),
        ("genesis", measured(async { c.genesis().await.map(|_| ()) })),
    ] {
        let (got, held, took) = got;
        // A small call's cap (64 KiB) refuses it before any parse.
        assert!(matches!(got, Err(SourceError::Body | SourceError::TooLarge)), "{what}: {got:?}");
        assert!(held < 2 * MIB, "{what}: {held} bytes held");
        assert!(took < Duration::from_secs(2), "{what}: {took:?}");
    }
}

/// The client asks for no compression and decompresses nothing: a gzip bomb is read as its
/// compressed bytes, and is no JSON.
#[test]
fn a_gzip_bomb_is_never_inflated() {
    use flate2::{write::GzEncoder, Compression};
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&vec![b' '; 256 * MIB]).unwrap();
    let bomb: &'static [u8] = Vec::leak(gz.finish().unwrap());
    assert!(bomb.len() < MIB, "{}", bomb.len());
    // The negative control: inflating it here holds the whole 256 MiB.
    let (_, inflated, _) = heap::peak(|| {
        let mut out = Vec::new();
        std::io::copy(&mut flate2::read::GzDecoder::new(bomb), &mut out).unwrap();
        out.len()
    });
    assert!(inflated >= 256 * MIB, "{inflated}");

    let addr = hostile_server(move |head, sock: &mut TcpStream| {
        // reqwest would send `accept-encoding` if it could decompress.
        assert!(!head.to_ascii_lowercase().contains("accept-encoding"), "{head}");
        sock.write_all(
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-encoding: gzip\r\n\
                 content-length: {}\r\n\r\n",
                bomb.len()
            )
            .as_bytes(),
        )?;
        sock.write_all(bomb)
    });
    let c = client(addr);
    let (got, held, took) = measured(c.block("finalized"));
    assert_eq!(got, Err(SourceError::Body));
    assert!(held < 4 * MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

/// A body sent a byte at a time ends at the small timeout: it earns no time past it.
#[test]
fn an_endless_slow_body_ends_at_the_small_timeout() {
    let addr = hostile_server(|_, sock: &mut TcpStream| {
        sock.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")?;
        loop {
            sock.write_all(b" ")?;
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let c = client(addr);
    for (what, got) in [
        ("headers/head", measured(async { c.head_root().await.map(|_| ()) })),
        ("block", measured(async { c.block("finalized").await.map(|_| ()) })),
    ] {
        let (got, held, took) = got;
        assert_eq!(got, Err(SourceError::Timeout), "{what}");
        assert!(held < MIB, "{what}: {held} bytes held");
        assert!(took < SMALL_TIMEOUT + Duration::from_secs(2), "{what}: {took:?}");
    }
}

/// An event that never ends its line is dropped at the event cap: the stream ends, holding no
/// more than about one event.
#[test]
fn an_sse_line_that_never_ends_ends_the_stream_at_the_event_cap() {
    let addr = endless("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\ndata: ", &SPACES);
    let c = client(addr);
    let (got, held, took) = measured(async {
        let mut events = c.events(Duration::from_secs(5)).await.unwrap();
        events.next_event().await
    });
    assert_eq!(got, None);
    assert!(held < MAX_SSE_EVENT + 2 * SPACES.len() + MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(5), "{took:?}");
}
