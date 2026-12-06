//! Hostile upstream answers cannot exhaust memory or hang a batch. Each test serves one bomb from
//! a thread of its own and bounds the heap the client holds while it reads the answer
//! ([`heap::peak`]) and the time it takes.

use super::*;
use crate::testing::{heap, hostile_server};
use std::{io::Write, net::TcpStream};

const MIB: usize = 1 << 20;

/// One `eth_blockNumber` batch to the endpoint at `addr`, on a fresh runtime of this thread.
fn ask(addr: std::net::SocketAddr) -> (Result<Vec<Option<Value>>, SourceError>, usize, Duration) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let ups = Upstreams::new(vec![format!("http://{addr}/rpc").parse().unwrap()]);
    heap::peak(|| rt.block_on(ups.batch(&ups.endpoints[0], &[("eth_blockNumber", json!([]))])))
}

static SPACES: [u8; 64 << 10] = [b' '; 64 << 10];

fn endless(head: &'static str) -> std::net::SocketAddr {
    hostile_server(move |_, sock: &mut TcpStream| {
        sock.write_all(head.as_bytes())?;
        loop {
            sock.write_all(&SPACES)?;
        }
    })
}

#[test]
fn a_huge_declared_length_is_refused_before_a_byte_is_read() {
    let (got, held, took) = ask(endless("HTTP/1.1 200 OK\r\ncontent-length: 1073741824\r\n\r\n"));
    assert_eq!(got, Err(SourceError::TooLarge));
    assert!(held < MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[test]
fn an_endless_body_is_cut_at_the_cap() {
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
    let (got, held, took) = ask(addr);
    assert_eq!(got, Err(SourceError::TooLarge));
    assert!(held < MAX_UPSTREAM_BODY + 2 * MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(5), "{took:?}");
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
    let (got, held, took) = ask(addr);
    assert_eq!(got, Err(SourceError::Body));
    assert!(held < 2 * MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

/// The client decompresses nothing: a gzip bomb is read as its compressed bytes.
#[test]
fn a_gzip_bomb_is_never_inflated() {
    use flate2::{write::GzEncoder, Compression};
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&vec![b' '; 256 * MIB]).unwrap();
    let bomb: &'static [u8] = Vec::leak(gz.finish().unwrap());
    let addr = hostile_server(move |head, sock: &mut TcpStream| {
        assert!(!head.to_ascii_lowercase().contains("accept-encoding"), "{head}");
        sock.write_all(
            format!(
                "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                bomb.len()
            )
            .as_bytes(),
        )?;
        sock.write_all(bomb)
    });
    let (got, held, took) = ask(addr);
    assert_eq!(got, Err(SourceError::Body));
    assert!(held < 4 * MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[test]
fn an_endless_slow_body_ends_at_the_timeout() {
    let addr = hostile_server(|_, sock: &mut TcpStream| {
        sock.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")?;
        loop {
            sock.write_all(b" ")?;
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let (got, held, took) = ask(addr);
    assert_eq!(got, Err(SourceError::Timeout));
    assert!(held < MIB, "{held} bytes held");
    assert!(took < UPSTREAM_TIMEOUT + Duration::from_secs(2), "{took:?}");
}
