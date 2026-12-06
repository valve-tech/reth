//! Hostile `snap/1` frames cannot exhaust memory: a huge declared RLP length, a reply of millions
//! of one-byte items, and a snappy frame that inflates far past its size. Each test bounds the
//! heap held while the frame is read ([`heap::peak`]) and shows the bound bites: without it the
//! same frame holds far more.

use super::*;
use crate::testing::heap;
use alloy_primitives::bytes::{BufMut, Bytes};
use futures::{channel::mpsc as fmpsc, TryStreamExt};
use reth_eth_wire::{
    capability::SharedCapabilities, errors::P2PStreamError, multiplex::RlpxProtocolMultiplexer,
    Capability, P2PStream,
};
use reth_eth_wire_types::snap::SnapMessageId;
use std::{collections::VecDeque, io};

const MIB: usize = 1 << 20;

/// Feeds `frame` to a client connection and polls it once.
fn read_frame(frame: BytesMut) -> Poll<Option<BytesMut>> {
    let (to_conn, inbound) = fmpsc::unbounded::<BytesMut>();
    let mut conn =
        ClientConnection::new(Snap1Client::default().shared, PeerId::repeat_byte(9), inbound);
    to_conn.unbounded_send(frame).unwrap();
    conn.poll_next_unpin(&mut Context::from_waker(futures::task::noop_waker_ref()))
}

/// An RLP list header for a payload of `len` bytes.
fn list_header(out: &mut BytesMut, len: usize) {
    alloy_rlp::Header { list: true, payload_length: len }.encode(out);
}

#[test]
fn a_huge_declared_rlp_length_ends_the_connection_cheaply() {
    let mut frame = BytesMut::new();
    frame.put_u8(SnapMessageId::ByteCodes as u8);
    // A list that claims 2^64 - 1 bytes, then one byte.
    frame.put_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    let (polled, held, took) = heap::peak(|| read_frame(frame));
    assert!(matches!(polled, Poll::Ready(None)), "{polled:?}");
    assert!(held < 64 << 10, "{held} bytes held");
    assert!(took < Duration::from_secs(1), "{took:?}");
}

/// A `ByteCodes` reply as large as a frame may be, of empty codes: one byte each, so millions.
fn million_codes() -> (BytesMut, BytesMut, usize) {
    let n = MAX_FRAME_BYTES - 32;
    let mut inner = BytesMut::new();
    list_header(&mut inner, n);
    inner.put_bytes(0x80, n);
    let mut frame = BytesMut::new();
    frame.put_u8(SnapMessageId::ByteCodes as u8);
    list_header(&mut frame, 1 + inner.len());
    frame.put_u8(0x01);
    frame.put_slice(&inner);
    assert!(frame.len() <= MAX_FRAME_BYTES, "{}", frame.len());
    (frame, inner, n)
}

#[test]
fn a_reply_of_millions_of_tiny_items_is_refused_before_it_is_decoded() {
    let (frame, inner, n) = million_codes();
    assert!(n > 4_000_000, "{n}");
    // The negative control: a plain decode of the list holds a 32-byte handle per item.
    let (decoded, held, _) = heap::peak(|| {
        <Vec<alloy_primitives::Bytes> as alloy_rlp::Decodable>::decode(&mut &inner[..])
            .map(|v| v.len())
    });
    assert_eq!(decoded.unwrap(), n);
    assert!(held > 100 * MIB, "{held}");
    // The snap/1 decode refuses it as well.
    assert!(Snap1Message::decode(&frame).is_err());

    let (polled, held, took) = heap::peak(|| read_frame(frame));
    assert!(matches!(polled, Poll::Ready(None)), "{polled:?}");
    assert!(held < MIB, "{held} bytes held");
    assert!(took < Duration::from_secs(1), "{took:?}");
}

/// The wire as the network delivers it: frames already read, writes dropped.
struct Inbound(VecDeque<BytesMut>);

impl Stream for Inbound {
    type Item = io::Result<BytesMut>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }
}

impl futures::Sink<Bytes> for Inbound {
    type Error = io::Error;
    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn start_send(self: Pin<&mut Self>, _: Bytes) -> io::Result<()> {
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Reads one snappy frame of a `snap/1` message that inflates to 16 MiB through a session with
/// `snap/1` installed under `limits`; returns what the session yields and the peak heap.
fn inflate(limits: ProtocolIngressLimits) -> (Option<Result<BytesMut, P2PStreamError>>, usize) {
    let eth = Capability::new_static("eth", 68);
    let snap = snap1_protocol();
    let shared = SharedCapabilities::try_new(
        vec![Protocol::new(eth.clone(), 17), snap.clone()],
        vec![eth.clone(), snap.cap.clone()],
    )
    .unwrap();
    let offset = shared.find(&snap.cap).unwrap().message_id_offset();
    // 16 MiB less a byte, the most the p2p layer takes: ByteCodes ids from here.
    let mut payload = vec![0u8; (16 << 20) - 1];
    payload[0] = 0xc0;
    let compressed = snap::raw::Encoder::new().compress_vec(&payload).unwrap();
    drop(payload);
    assert!(compressed.len() < MIB, "{}", compressed.len());
    let mut frame = BytesMut::new();
    frame.put_u8(offset + SnapMessageId::ByteCodes as u8);
    frame.put_slice(&compressed);

    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    let _in_rt = rt.enter();
    let mut mux = RlpxProtocolMultiplexer::new(P2PStream::new(Inbound([frame].into()), shared));
    mux.install_protocol_with_limits(&snap.cap, limits, |conn| conn).unwrap();
    let mut session =
        mux.into_satellite_stream(&eth, |proxy| proxy.map_err(P2PStreamError::Io)).unwrap();
    let (got, held, _) = heap::peak(|| rt.block_on(session.next()));
    (got, held)
}

#[test]
fn a_snappy_frame_that_inflates_past_the_cap_is_refused_before_it_is_inflated() {
    let (got, held) = inflate(Snap1Client::default().inbound_limits());
    assert!(
        matches!(got, Some(Err(P2PStreamError::SubprotocolMessageTooBig { max_size, .. })) if max_size == MAX_FRAME_BYTES),
        "{got:?}"
    );
    assert!(held < 2 * MIB, "{held} bytes held");
    // The negative control: with no frame cap the session inflates all 16 MiB.
    let (_, held) = inflate(ProtocolIngressLimits::default());
    assert!(held >= 16 * MIB, "{held}");
}
