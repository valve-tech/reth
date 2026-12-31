//! Peers that proved they serve state, remembered in the data directory across starts. They are
//! not trusted: each one goes through the same admission and verification as a discovered peer.
//! The file is untrusted input: it is read up to a size cap, bad lines are skipped, and nothing
//! in it stops a start.

use parking_lot::Mutex;
use reth_network_peers::{NodeRecord, PeerId};
use std::{
    collections::HashSet,
    io,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

/// The file name in the data directory.
pub const KNOWN_PEERS_FILE: &str = "known-peers.txt";
/// Most peers kept, the most recently proven first.
pub const MAX_KNOWN_PEERS: usize = 16;
/// Most bytes read from the file. A longer file is cut here, so a read is always bounded.
const MAX_FILE_BYTES: u64 = 8 * 1024;
/// A peer not proven for this long is forgotten.
pub const FORGET_AFTER_SECS: u64 = 3 * 24 * 60 * 60;
/// A peer proven again within this many seconds is not recorded again, so the file is not
/// rewritten on every answer.
const REFRESH_AFTER_SECS: u64 = 60;
/// A remembered peer is dialed again this long after start. go-pulse refuses a second inbound
/// connection from one address within 30 s, so a dial right after a quick restart can be refused.
pub const REDIAL_AFTER: Duration = Duration::from_secs(35);
/// How often the file is written when it changed, and stale peers are removed. Short, so a node
/// stopped soon after it proved a peer still keeps that peer.
pub const FLUSH_EVERY: Duration = Duration::from_secs(5);

/// A peer and the Unix second at which it last answered a fetch with a verified answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPeer {
    /// The peer's id and address.
    pub node: NodeRecord,
    /// The Unix second of its last verified answer.
    pub proven_at: u64,
}

const fn is_fresh(peer: &KnownPeer, now: u64) -> bool {
    peer.proven_at <= now && now - peer.proven_at < FORGET_AFTER_SECS
}

/// Most recent first, one entry per peer, at most [`MAX_KNOWN_PEERS`].
fn order(mut peers: Vec<KnownPeer>) -> Vec<KnownPeer> {
    peers.sort_by_key(|p| std::cmp::Reverse(p.proven_at));
    let mut seen = HashSet::new();
    peers.retain(|p| seen.insert(p.node.id));
    peers.truncate(MAX_KNOWN_PEERS);
    peers
}

fn parse_line(line: &str) -> Option<KnownPeer> {
    let mut fields = line.split_whitespace();
    let node = NodeRecord::from_str(fields.next()?).ok()?;
    let proven_at = fields.next()?.parse().ok()?;
    fields.next().is_none().then_some(KnownPeer { node, proven_at })
}

/// Parses the file's text at `now` (Unix seconds). A line is `<enode> <seconds>`; any other line
/// is skipped. Stale peers are dropped, and the rest come most recent first, at most
/// [`MAX_KNOWN_PEERS`].
pub fn parse(text: &str, now: u64) -> Vec<KnownPeer> {
    order(text.lines().filter_map(parse_line).filter(|p| is_fresh(p, now)).collect())
}

/// The file's text for `peers`: one `<enode> <seconds>` line each.
pub fn render(peers: &[KnownPeer]) -> String {
    peers.iter().map(|p| format!("{} {}\n", p.node, p.proven_at)).collect()
}

/// Reads the file at `path` at `now`, bounded. A missing or unreadable file gives no peers.
pub fn load(path: &Path, now: u64) -> Vec<KnownPeer> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES).read_to_end(&mut bytes));
    match read {
        Ok(_) => parse(&String::from_utf8_lossy(&bytes), now),
        Err(_) => Vec::new(),
    }
}

/// Writes `peers` to `path` atomically, with the node's private file mode.
pub fn save(path: &Path, peers: &[KnownPeer]) -> io::Result<()> {
    crate::net::wire::write_private(path, render(peers).as_bytes())
}

/// Records `node` as proven at `now`. Returns `false` and changes nothing when the peer was
/// proven within [`REFRESH_AFTER_SECS`]; otherwise it takes the first place and `true` comes back.
pub fn remember(peers: &mut Vec<KnownPeer>, node: NodeRecord, now: u64) -> bool {
    let recent = peers
        .iter()
        .any(|p| p.node.id == node.id && now.saturating_sub(p.proven_at) < REFRESH_AFTER_SECS);
    if recent {
        return false;
    }
    peers.retain(|p| p.node.id != node.id);
    peers.push(KnownPeer { node, proven_at: now });
    *peers = order(std::mem::take(peers));
    true
}

/// Drops peers not proven for [`FORGET_AFTER_SECS`] at `now`. Returns whether any was dropped.
pub fn prune(peers: &mut Vec<KnownPeer>, now: u64) -> bool {
    let before = peers.len();
    peers.retain(|p| is_fresh(p, now));
    peers.len() != before
}

/// The peers to dial at start: the most recent `max_peers` that are not in `statics`. Capped at the
/// discovered budget, so remembered peers never take a static peer's slot. reth dials the static
/// peers itself, and a dial from here would make one an ordinary peer.
pub fn dial_plan(
    peers: &[KnownPeer],
    statics: &HashSet<PeerId>,
    max_peers: usize,
) -> Vec<NodeRecord> {
    let nodes = peers.iter().map(|p| p.node).filter(|node| !statics.contains(&node.id));
    nodes.take(max_peers).collect()
}

#[derive(Debug, Default)]
struct State {
    peers: Vec<KnownPeer>,
    /// Changed since the file was last written.
    dirty: bool,
}

/// The remembered peers in memory, and the file they are kept in. With no path nothing is
/// written: tests run this way.
#[derive(Debug)]
pub struct Known {
    path: Option<PathBuf>,
    state: Mutex<State>,
}

impl Known {
    /// Loads the file at `path` (when given) as of `now`.
    pub fn open(path: Option<PathBuf>, now: u64) -> Self {
        let peers = path.as_deref().map_or_else(Vec::new, |p| load(p, now));
        Self { path, state: Mutex::new(State { peers, dirty: false }) }
    }

    /// The remembered peers, most recent first.
    pub fn peers(&self) -> Vec<KnownPeer> {
        self.state.lock().peers.clone()
    }

    /// Whether the file remembers `peer` as one that served state.
    pub fn remembers(&self, peer: PeerId) -> bool {
        self.state.lock().peers.iter().any(|p| p.node.id == peer)
    }

    /// Records that `node` answered with a verified answer at `now`.
    pub fn proven(&self, node: NodeRecord, now: u64) {
        let mut state = self.state.lock();
        if remember(&mut state.peers, node, now) {
            state.dirty = true;
        }
    }

    /// Forgets `peer`: it sent data that failed verification, or does not fit this chain.
    pub fn forget(&self, peer: PeerId) {
        let mut state = self.state.lock();
        let before = state.peers.len();
        state.peers.retain(|p| p.node.id != peer);
        state.dirty |= state.peers.len() != before;
    }

    /// Forgets stale peers and writes the file when it changed. A write error is logged and does
    /// not stop the node.
    pub fn flush(&self, now: u64) {
        let mut state = self.state.lock();
        let pruned = prune(&mut state.peers, now);
        if !pruned && !state.dirty {
            return;
        }
        state.dirty = false;
        let Some(path) = &self.path else { return };
        if let Err(e) = save(path, &state.peers) {
            state.dirty = true;
            tracing::warn!(%e, "could not write the remembered peers file");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn node(n: u8) -> NodeRecord {
        NodeRecord::new(
            SocketAddr::from(([203, 0, 113, n], 30303)),
            reth_network_peers::PeerId::repeat_byte(n),
        )
    }

    fn known(n: u8, proven_at: u64) -> KnownPeer {
        KnownPeer { node: node(n), proven_at }
    }

    #[test]
    fn a_rendered_list_reads_back_most_recent_first() {
        let text = render(&[known(1, 10), known(2, 30), known(3, 20)]);
        assert_eq!(parse(&text, 100), vec![known(2, 30), known(3, 20), known(1, 10)]);
    }

    #[test]
    fn bad_lines_are_skipped_and_the_good_ones_kept() {
        let text = format!("garbage\nenode://zz 5\n{}x y z w\n", render(&[known(1, 10)]));
        assert_eq!(parse(&text, 100), vec![known(1, 10)]);
    }

    #[test]
    fn a_peer_not_proven_for_the_forget_time_is_dropped_on_read_and_prune() {
        let now = FORGET_AFTER_SECS + 100;
        let stale = known(1, 99);
        let fresh = known(2, 101);
        assert_eq!(parse(&render(&[stale.clone(), fresh.clone()]), now), vec![fresh.clone()]);
        let mut peers = vec![stale, fresh.clone()];
        assert!(prune(&mut peers, now));
        assert_eq!(peers, vec![fresh]);
        assert!(!prune(&mut peers, now), "a second prune has nothing to drop");
    }

    #[test]
    fn at_most_sixteen_peers_are_kept_the_most_recent() {
        let peers: Vec<KnownPeer> = (1..=20).map(|n| known(n, 1000 + u64::from(n))).collect();
        let kept = parse(&render(&peers), 2000);
        assert_eq!(kept.len(), MAX_KNOWN_PEERS);
        assert_eq!(kept[0], known(20, 1020));
        assert_eq!(kept[MAX_KNOWN_PEERS - 1], known(5, 1005));
    }

    #[test]
    fn remember_keeps_one_entry_per_peer_and_waits_out_the_refresh_time() {
        let mut peers = Vec::new();
        assert!(remember(&mut peers, node(1), 1000));
        assert!(!remember(&mut peers, node(1), 1000 + REFRESH_AFTER_SECS - 1));
        assert!(remember(&mut peers, node(1), 1000 + REFRESH_AFTER_SECS));
        assert_eq!(peers, vec![known(1, 1000 + REFRESH_AFTER_SECS)]);
    }

    #[test]
    fn the_latest_proof_takes_the_first_place() {
        let mut peers = vec![known(1, 1000), known(2, 900)];
        assert!(remember(&mut peers, node(2), 2000));
        assert_eq!(peers, vec![known(2, 2000), known(1, 1000)]);
    }

    #[test]
    fn a_dial_plan_takes_the_most_recent_up_to_the_budget() {
        let peers = vec![known(1, 50), known(2, 40), known(3, 30)];
        assert_eq!(dial_plan(&peers, &HashSet::new(), 2), vec![node(1), node(2)]);
        assert!(dial_plan(&peers, &HashSet::new(), 0).is_empty());
    }

    #[test]
    fn a_saved_file_loads_back_and_a_missing_one_gives_nothing() {
        let dir = std::env::temp_dir().join(format!("known-peers-test-{}", std::process::id()));
        let path = dir.join(KNOWN_PEERS_FILE);
        assert!(load(&path, 100).is_empty());
        save(&path, &[known(1, 50), known(2, 60)]).unwrap();
        assert_eq!(load(&path, 100), vec![known(2, 60), known(1, 50)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_remembered_static_peer_is_left_to_the_static_dial() {
        let statics = HashSet::from([node(2).id]);
        let peers = [known(2, 30), known(1, 20), known(3, 10)];
        assert_eq!(dial_plan(&peers, &statics, 2), vec![node(1), node(3)]);
    }

    #[test]
    fn a_line_that_is_not_utf8_drops_only_itself() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KNOWN_PEERS_FILE);
        let mut bytes = render(&[known(1, 10)]).into_bytes();
        bytes.extend(b"\xff\n");
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(load(&path, 100), vec![known(1, 10)]);
    }

    #[test]
    fn a_change_whose_write_failed_is_written_later() {
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("blocked");
        std::fs::write(&blocked, "a file where the directory belongs").unwrap();
        let path = blocked.join(KNOWN_PEERS_FILE);
        let store = Known::open(Some(path.clone()), 100);
        store.proven(node(1), 100);
        store.flush(100);
        assert!(load(&path, 100).is_empty(), "the write did not fail");
        std::fs::remove_file(&blocked).unwrap();
        store.flush(101);
        assert_eq!(load(&path, 101), vec![known(1, 100)]);
    }

    #[test]
    fn a_forgotten_peer_leaves_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KNOWN_PEERS_FILE);
        let store = Known::open(Some(path.clone()), 100);
        store.proven(node(1), 100);
        store.proven(node(2), 100);
        store.flush(100);
        store.forget(node(1).id);
        store.flush(101);
        assert_eq!(load(&path, 101), vec![known(2, 100)]);
    }
}
