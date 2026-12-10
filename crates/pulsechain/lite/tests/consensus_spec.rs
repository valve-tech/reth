//! Runs the consensus-specs light-client test vectors against the sync-committee code reth-lite
//! uses (`reth-pulsechain-light-client`).
//!
//! `testdata/consensus-spec/` holds a small subset of release v1.6.1 in the release's own layout.
//! `consensus_spec_subset` runs it in every `cargo test`. To run a full extracted release, set
//! `CONSENSUS_SPEC_TESTS` to the directory that holds `tests/` and run
//! `cargo test -p reth-pulsechain-lite --test consensus_spec -- --ignored --nocapture`.
//!
//! Each case ends as one [`Outcome`]. The README in the subset lists which vector kinds apply.

use alloy_primitives::B256;
use reth_pulsechain_forks::network::{BeaconFork, BeaconForkActivation, PulsechainBeacon};
use reth_pulsechain_light_client::{
    capella,
    ssz_merkle::{container_root, Container, SszType},
};
use reth_pulsechain_lite::sync_committee::{
    fork_of_digest, is_valid_merkle_branch, BeaconBlockHeader, ExecutionPayloadHeader, Gindices,
    LightClientBootstrap, LightClientHeader, LightClientStore, LightClientUpdate, Preset,
    SyncAggregate, SyncCommittee,
};
use serde_json::{Map, Value};
use ssz::{Decode, Encode};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// The result of one vector case.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Every check of the case passed.
    Pass,
    /// Every step passed until a `force_update` whose checks expect the forced update. reth-lite
    /// makes no forced update, so that step and the ones after it do not apply.
    UntilForceUpdate,
    /// The case tests code reth-lite does not have.
    NotApplicable(String),
    /// A check failed.
    Fail(String),
}

impl Outcome {
    const fn column(&self) -> usize {
        match self {
            Self::Pass => 0,
            Self::UntilForceUpdate => 1,
            Self::NotApplicable(_) => 2,
            Self::Fail(_) => 3,
        }
    }
}

/// Changes a vector file's bytes before a case reads them. The negative tests use it to prove the
/// runner can fail.
type Tamper<'a> = &'a dyn Fn(&str, &mut Vec<u8>);

const NO_TAMPER: Tamper<'static> = &|_, _| {};

/// Reads a vector file, removes the raw snappy compression of `.ssz_snappy` and applies `tamper`.
fn read(dir: &Path, name: &str, tamper: Tamper<'_>) -> Result<Vec<u8>, String> {
    let mut bytes = fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
    if name.ends_with(".ssz_snappy") {
        bytes = snap::raw::Decoder::new()
            .decompress_vec(&bytes)
            .map_err(|e| format!("{name}: snappy: {e}"))?;
    }
    tamper(name, &mut bytes);
    Ok(bytes)
}

fn read_yaml(dir: &Path, name: &str, tamper: Tamper<'_>) -> Result<Value, String> {
    let bytes = read(dir, name, tamper)?;
    Ok(yaml(std::str::from_utf8(&bytes).map_err(|e| format!("{name}: {e}"))?))
}

// A YAML reader for the block style the spec-test generator writes. A YAML crate would be a new
// dependency for this one test.

/// Reads block-style YAML: mappings, sequences, and plain or quoted scalars. Every scalar stays a
/// string. It panics on anything else, such as flow collections, so a format change shows.
fn yaml(text: &str) -> Value {
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut content = line.trim_start();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        let mut indent = line.len() - content.len();
        content = content.trim_end();
        // `- x` is an item marker, then `x` as its own line two columns deeper.
        while content == "-" || content.starts_with("- ") {
            lines.push((indent, "-"));
            let rest = content[1..].trim_start();
            indent += content.len() - rest.len();
            content = rest;
        }
        if !content.is_empty() {
            lines.push((indent, content));
        }
    }
    if lines.is_empty() {
        return Value::Null;
    }
    let mut i = 0;
    let value = yaml_node(&lines, &mut i, lines[0].0);
    assert_eq!(i, lines.len(), "YAML line {i} is not part of the document: {:?}", lines[i]);
    value
}

fn yaml_node(lines: &[(usize, &str)], i: &mut usize, indent: usize) -> Value {
    if lines[*i] == (indent, "-") {
        let mut items = Vec::new();
        while *i < lines.len() && lines[*i] == (indent, "-") {
            *i += 1;
            items.push(if *i < lines.len() && lines[*i].0 > indent {
                yaml_node(lines, i, lines[*i].0)
            } else {
                Value::Null
            });
        }
        return Value::Array(items);
    }
    if yaml_key(lines[*i].1).is_none() {
        // A plain scalar, possibly folded over more lines.
        let mut parts = Vec::new();
        while *i < lines.len() && lines[*i].0 >= indent && yaml_key(lines[*i].1).is_none() {
            assert_ne!(lines[*i].1, "-", "a sequence inside a scalar");
            parts.push(lines[*i].1);
            *i += 1;
        }
        return yaml_scalar(&parts.join(" "));
    }
    let mut map = Map::new();
    while *i < lines.len() && lines[*i].0 == indent && lines[*i].1 != "-" {
        let (key, rest) =
            yaml_key(lines[*i].1).unwrap_or_else(|| panic!("not a mapping entry: {:?}", lines[*i]));
        *i += 1;
        let value = if !rest.is_empty() {
            yaml_scalar(rest)
        } else if *i < lines.len() && (lines[*i].0 > indent || lines[*i] == (indent, "-")) {
            yaml_node(lines, i, lines[*i].0)
        } else {
            Value::Null
        };
        map.insert(key.to_owned(), value);
    }
    Value::Object(map)
}

/// Splits `key: value` or `key:`. A quoted line is a scalar, not a key.
fn yaml_key(line: &str) -> Option<(&str, &str)> {
    if line.starts_with(['\'', '"']) {
        return None;
    }
    if let Some((key, rest)) = line.split_once(": ") {
        return Some((key, rest.trim()));
    }
    line.strip_suffix(':').map(|key| (key, ""))
}

fn yaml_scalar(s: &str) -> Value {
    let unquoted = if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_owned()
    } else {
        match s {
            "[]" => return Value::Array(Vec::new()),
            "{}" => return Value::Object(Map::new()),
            _ => {
                assert!(!s.starts_with(['[', '{']), "flow YAML is not supported: {s}");
                s.to_owned()
            }
        }
    };
    Value::String(unquoted)
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value.get(key).and_then(Value::as_str).ok_or_else(|| format!("no `{key}` in {value}"))
}

fn number(value: &Value, key: &str) -> Result<u64, String> {
    text(value, key)?.parse().map_err(|e| format!("`{key}`: {e}"))
}

fn root(value: &Value, key: &str) -> Result<B256, String> {
    text(value, key)?.parse().map_err(|e| format!("`{key}`: {e}"))
}

fn digest(value: &Value, key: &str) -> Result<[u8; 4], String> {
    let hex = text(value, key)?;
    let bytes = alloy_primitives::hex::decode(hex).map_err(|e| format!("`{key}`: {e}"))?;
    bytes.try_into().map_err(|_| format!("`{key}` is not 4 bytes: {hex}"))
}

/// The forks reth-lite has, by the name of their vector directory.
fn fork_of_dir(name: &str) -> Option<BeaconFork> {
    Some(match name {
        "phase0" => BeaconFork::Phase0,
        "altair" => BeaconFork::Altair,
        "bellatrix" => BeaconFork::Bellatrix,
        "capella" => BeaconFork::Capella,
        _ => return None,
    })
}

fn preset_of_dir(name: &str) -> Option<Preset> {
    match name {
        "minimal" => Some(Preset::MINIMAL),
        "mainnet" => Some(Preset::MAINNET),
        _ => None,
    }
}

const NO_LATER_FORKS: &str = "reth-lite has no light-client types after Capella";

/// Builds the pinned schedule from a case's `config.yaml`. A case that schedules a fork after
/// Capella does not apply: `BeaconFork` ends at Capella.
fn case_beacon(config: &Value, genesis_validators_root: B256) -> Result<PulsechainBeacon, Outcome> {
    let Value::Object(entries) = config else {
        return Err(Outcome::Fail(format!("config.yaml is not a mapping: {config}")))
    };
    for (key, value) in entries {
        let Some(name) = key.strip_suffix("_FORK_EPOCH") else { continue };
        if matches!(name, "ALTAIR" | "BELLATRIX" | "CAPELLA") {
            continue;
        }
        if value.as_str() != Some(&u64::MAX.to_string()) {
            return Err(Outcome::NotApplicable(format!(
                "{NO_LATER_FORKS}; the case schedules {name}"
            )));
        }
    }
    let fork = |fork, name: &str, placeholder: u8| -> Result<BeaconForkActivation, Outcome> {
        let version_key = format!("{name}_FORK_VERSION");
        let Some(version) = config.get(&version_key) else {
            // An unscheduled fork. No digest names it, so any distinct version does.
            return Ok(BeaconForkActivation {
                fork,
                version: [0xff, 0xff, 0xff, placeholder],
                epoch: u64::MAX,
            });
        };
        let epoch = if name == "GENESIS" {
            0
        } else {
            number(config, &format!("{name}_FORK_EPOCH")).map_err(Outcome::Fail)?
        };
        let version = alloy_primitives::hex::decode(version.as_str().unwrap_or_default())
            .ok()
            .and_then(|v| <[u8; 4]>::try_from(v).ok())
            .ok_or_else(|| Outcome::Fail(format!("bad {version_key}")))?;
        Ok(BeaconForkActivation { fork, version, epoch })
    };
    let forks = vec![
        fork(BeaconFork::Phase0, "GENESIS", 0)?,
        fork(BeaconFork::Altair, "ALTAIR", 1)?,
        fork(BeaconFork::Bellatrix, "BELLATRIX", 2)?,
        fork(BeaconFork::Capella, "CAPELLA", 3)?,
    ];
    Ok(PulsechainBeacon {
        genesis_validators_root,
        genesis_time: 0,
        seconds_per_slot: number(config, "SECONDS_PER_SLOT").map_err(Outcome::Fail)?,
        // The schedule lives for the life of the test process; a case builds one per run.
        forks: Box::leak(forks.into_boxed_slice()),
    })
}

/// The spec's `get_lc_execution_root`: the execution header root from Capella on, else zero.
fn execution_root(preset: Preset, beacon: &PulsechainBeacon, header: &LightClientHeader) -> B256 {
    let fork = beacon.fork_at_epoch(preset.epoch_at_slot(header.beacon.slot)).fork;
    if fork >= BeaconFork::Capella {
        header.execution.hash_tree_root()
    } else {
        B256::ZERO
    }
}

fn check_header(
    preset: Preset,
    beacon: &PulsechainBeacon,
    what: &str,
    header: &LightClientHeader,
    check: &Value,
) -> Result<(), String> {
    let slot = number(check, "slot")?;
    if header.beacon.slot != slot {
        return Err(format!("{what} slot {} != {slot}", header.beacon.slot));
    }
    let beacon_root = root(check, "beacon_root")?;
    if header.beacon.hash_tree_root() != beacon_root {
        return Err(format!("{what} beacon root != {beacon_root}"));
    }
    if check.get("execution_root").is_some() {
        let expected = root(check, "execution_root")?;
        let got = execution_root(preset, beacon, header);
        if got != expected {
            return Err(format!("{what} execution root {got} != {expected}"));
        }
    }
    Ok(())
}

fn check_store(
    store: &LightClientStore,
    beacon: &PulsechainBeacon,
    checks: &Value,
) -> Result<(), String> {
    let preset = store.preset();
    check_header(
        preset,
        beacon,
        "finalized",
        store.finalized_header(),
        &checks["finalized_header"],
    )?;
    check_header(
        preset,
        beacon,
        "optimistic",
        store.optimistic_header(),
        &checks["optimistic_header"],
    )
}

/// Runs one `light_client/sync` case: the bootstrap, then each step and its checks.
fn run_sync(dir: &Path, preset: Preset, tamper: Tamper<'_>) -> Outcome {
    let meta = match read_yaml(dir, "meta.yaml", tamper) {
        Ok(meta) => meta,
        Err(e) => return Outcome::Fail(e),
    };
    let beacon =
        match read_yaml(dir, "config.yaml", tamper).map_err(Outcome::Fail).and_then(|config| {
            case_beacon(&config, root(&meta, "genesis_validators_root").map_err(Outcome::Fail)?)
        }) {
            Ok(beacon) => beacon,
            Err(outcome) => return outcome,
        };
    match sync_steps(dir, preset, &meta, beacon, tamper) {
        Ok(outcome) => outcome,
        Err(e) => Outcome::Fail(e),
    }
}

fn sync_steps(
    dir: &Path,
    preset: Preset,
    meta: &Value,
    beacon: PulsechainBeacon,
    tamper: Tamper<'_>,
) -> Result<Outcome, String> {
    if let Some(store_digest) = meta.get("store_fork_digest") &&
        fork_of_digest(&beacon, digest(meta, "store_fork_digest")?).is_err()
    {
        return Ok(Outcome::NotApplicable(format!(
            "{NO_LATER_FORKS}; the store is in the form of digest {store_digest}"
        )));
    }
    let fork = fork_of_digest(&beacon, digest(meta, "bootstrap_fork_digest")?)
        .map_err(|e| format!("bootstrap: {e}"))?;
    let bootstrap = LightClientBootstrap::from_ssz_bytes(
        &read(dir, "bootstrap.ssz_snappy", tamper)?,
        preset,
        fork,
    )
    .map_err(|e| format!("bootstrap decode: {e:?}"))?;
    let mut store =
        LightClientStore::bootstrap(preset, beacon, root(meta, "trusted_block_root")?, &bootstrap)
            .map_err(|e| format!("bootstrap: {e}"))?;
    let steps = read_yaml(dir, "steps.yaml", tamper)?;
    for (n, step) in steps.as_array().ok_or("steps.yaml is not a list")?.iter().enumerate() {
        if let Some(step) = step.get("process_update") {
            let fork = fork_of_digest(&beacon, digest(step, "update_fork_digest")?)
                .map_err(|e| format!("step {n}: {e}"))?;
            let name = format!("{}.ssz_snappy", text(step, "update")?);
            let update =
                LightClientUpdate::from_ssz_bytes(&read(dir, &name, tamper)?, preset, fork)
                    .map_err(|e| format!("step {n}: decode: {e:?}"))?;
            store
                .process_update(&update, number(step, "current_slot")?)
                .map_err(|e| format!("step {n}: process_update: {e}"))?;
            check_store(&store, &beacon, &step["checks"]).map_err(|e| format!("step {n}: {e}"))?;
        } else if let Some(step) = step.get("upgrade_store") {
            // The store holds every header in the Capella form, so an upgrade changes nothing.
            fork_of_digest(&beacon, digest(step, "store_fork_digest")?)
                .map_err(|e| format!("step {n}: {e}"))?;
            check_store(&store, &beacon, &step["checks"]).map_err(|e| format!("step {n}: {e}"))?;
        } else if let Some(step) = step.get("force_update") {
            // reth-lite never forces an update. Where the spec's forced update changes nothing,
            // the checks still hold and the case goes on.
            if check_store(&store, &beacon, &step["checks"]).is_err() {
                return Ok(Outcome::UntilForceUpdate);
            }
        } else {
            return Err(format!("step {n}: unknown step {step}"));
        }
    }
    Ok(Outcome::Pass)
}

/// The `BeaconState` schema of `fork`. Altair and Bellatrix states are prefixes of the Capella
/// one, except that Bellatrix's payload header has no `withdrawals_root`.
fn state_schema(fork: BeaconFork, preset: Preset) -> Option<Container> {
    let capella = capella::beacon_state(preset);
    let fields = capella.fields();
    Some(match fork {
        BeaconFork::Phase0 => return None,
        BeaconFork::Altair => Container::new(fields[..24].to_vec()),
        BeaconFork::Bellatrix => {
            let SszType::Container(header) = &fields[24] else { return None };
            let header = header.fields();
            let mut bellatrix = fields[..24].to_vec();
            bellatrix.push(SszType::Container(Container::new(header[..header.len() - 1].to_vec())));
            Container::new(bellatrix)
        }
        BeaconFork::Capella => capella,
        // No vector directory names a fork after Capella (see `fork_of_dir`), so none reaches here.
        BeaconFork::Deneb | BeaconFork::Electra | BeaconFork::Fulu | BeaconFork::Gloas => {
            return None
        }
    })
}

/// Runs one `light_client/single_merkle_proof` case: the vector's gindex must be the one
/// reth-lite uses, and its branch must prove the leaf into the object's root.
fn run_proof(
    dir: &Path,
    fork: BeaconFork,
    preset: Preset,
    object: &str,
    case: &str,
    tamper: Tamper<'_>,
) -> Outcome {
    let Some(gindices) = Gindices::for_fork(fork) else {
        return Outcome::NotApplicable("no light-client proofs before Altair".into());
    };
    let (gindex, committee_field) = match case {
        "current_sync_committee_merkle_proof" => {
            (gindices.current_sync_committee, Some(capella::state_field::CURRENT_SYNC_COMMITTEE))
        }
        "next_sync_committee_merkle_proof" => {
            (gindices.next_sync_committee, Some(capella::state_field::NEXT_SYNC_COMMITTEE))
        }
        "finality_root_merkle_proof" => (gindices.finalized_root, None),
        "execution_merkle_proof" => match gindices.execution_payload {
            Some(gindex) => (gindex, None),
            None => return Outcome::Fail(format!("{fork:?} has an execution proof vector")),
        },
        _ => return Outcome::NotApplicable(format!("reth-lite checks no `{case}` branch")),
    };
    let schema = match object {
        "BeaconState" => state_schema(fork, preset),
        "BeaconBlockBody" if fork == BeaconFork::Capella => {
            Some(capella::beacon_block_body(preset))
        }
        _ => None,
    };
    let Some(schema) = schema else {
        return Outcome::Fail(format!("no {fork:?} {object} schema"));
    };
    let check = || -> Result<(), String> {
        let proof = read_yaml(dir, "proof.yaml", tamper)?;
        let leaf = root(&proof, "leaf")?;
        let leaf_index = number(&proof, "leaf_index")?;
        if leaf_index != gindex {
            return Err(format!("gindex {leaf_index}, reth-lite uses {gindex}"));
        }
        let branch = proof["branch"]
            .as_array()
            .ok_or("no branch")?
            .iter()
            .map(|node| node.as_str().unwrap_or_default().parse())
            .collect::<Result<Vec<B256>, _>>()
            .map_err(|e| format!("branch: {e}"))?;
        let bytes = read(dir, "object.ssz_snappy", tamper)?;
        let object_root = schema.hash_tree_root(&bytes).map_err(|e| format!("{object}: {e}"))?;
        if !is_valid_merkle_branch(leaf, &branch, gindex, object_root) {
            return Err(format!("the branch does not prove the leaf into {object_root}"));
        }
        if let Some(field) = committee_field {
            let fields = schema.split(&bytes).map_err(|e| format!("{object}: {e}"))?;
            let committee = SyncCommittee::from_ssz_bytes(fields[field], preset)
                .map_err(|e| format!("committee: {e:?}"))?;
            if committee.hash_tree_root() != leaf {
                return Err("the committee does not hash to the leaf".into());
            }
        }
        Ok(())
    };
    check().map_or_else(Outcome::Fail, |()| Outcome::Pass)
}

fn u64_root(value: u64) -> B256 {
    let mut root = B256::ZERO;
    root[..8].copy_from_slice(&value.to_le_bytes());
    root
}

/// `hash_tree_root` of a light-client header in the SSZ form of `fork`: before Capella the header
/// is a container of the beacon header alone, whose root is the beacon header's.
fn header_root(header: &LightClientHeader, fork: BeaconFork) -> B256 {
    if fork >= BeaconFork::Capella {
        header.hash_tree_root()
    } else {
        header.beacon.hash_tree_root()
    }
}

/// Runs one `ssz_static` case of a type reth-lite decodes: the type must decode, hash to the
/// spec's root and, in the Capella form it writes, encode back to the same bytes.
fn run_ssz_static(
    dir: &Path,
    fork: BeaconFork,
    preset: Preset,
    type_name: &str,
    tamper: Tamper<'_>,
) -> Outcome {
    let light_client =
        matches!(type_name, "LightClientHeader" | "LightClientBootstrap" | "LightClientUpdate");
    if (light_client || matches!(type_name, "SyncCommittee" | "SyncAggregate")) &&
        fork == BeaconFork::Phase0
    {
        return Outcome::NotApplicable("no sync committee before Altair".into());
    }
    let check = || -> Result<(), String> {
        let bytes = read(dir, "serialized.ssz_snappy", tamper)?;
        let expected = root(&read_yaml(dir, "roots.yaml", tamper)?, "root")?;
        let decode = |e| format!("decode: {e:?}");
        let (got, encoded) = match type_name {
            "BeaconBlockHeader" => {
                let header = BeaconBlockHeader::from_ssz_bytes(&bytes).map_err(decode)?;
                (header.hash_tree_root(), Some(header.as_ssz_bytes()))
            }
            "ExecutionPayloadHeader" => {
                let header = ExecutionPayloadHeader::from_ssz_bytes(&bytes).map_err(decode)?;
                (header.hash_tree_root(), Some(header.as_ssz_bytes()))
            }
            "SyncCommittee" => {
                let committee = SyncCommittee::from_ssz_bytes(&bytes, preset).map_err(decode)?;
                let mut encoded = Vec::new();
                committee.append_ssz(&mut encoded);
                (committee.hash_tree_root(), Some(encoded))
            }
            "SyncAggregate" => {
                let aggregate = SyncAggregate::from_ssz_bytes(&bytes, preset).map_err(decode)?;
                (aggregate.hash_tree_root(), None)
            }
            "LightClientHeader" => {
                let header = LightClientHeader::from_ssz_bytes_at(&bytes, fork).map_err(decode)?;
                (header_root(&header, fork), Some(header.as_ssz_bytes()))
            }
            "LightClientBootstrap" => {
                let bootstrap =
                    LightClientBootstrap::from_ssz_bytes(&bytes, preset, fork).map_err(decode)?;
                let root = container_root(&[
                    header_root(&bootstrap.header, fork),
                    bootstrap.current_sync_committee.hash_tree_root(),
                    container_root(&bootstrap.current_sync_committee_branch),
                ]);
                (root, Some(bootstrap.as_ssz_bytes()))
            }
            "LightClientUpdate" => {
                let update =
                    LightClientUpdate::from_ssz_bytes(&bytes, preset, fork).map_err(decode)?;
                let root = container_root(&[
                    header_root(&update.attested_header, fork),
                    update.next_sync_committee.hash_tree_root(),
                    container_root(&update.next_sync_committee_branch),
                    header_root(&update.finalized_header, fork),
                    container_root(&update.finality_branch),
                    update.sync_aggregate.hash_tree_root(),
                    u64_root(update.signature_slot),
                ]);
                (root, Some(update.as_ssz_bytes()))
            }
            other => return Err(format!("no runner for {other}")),
        };
        if got != expected {
            return Err(format!("root {got} != {expected}"));
        }
        // reth-lite writes light-client data only in the Capella form.
        if let Some(encoded) = encoded.filter(|_| !light_client || fork >= BeaconFork::Capella) &&
            encoded != bytes
        {
            return Err("encoding does not give back the spec bytes".into());
        }
        Ok(())
    };
    check().map_or_else(Outcome::Fail, |()| Outcome::Pass)
}

/// The `ssz_static` types reth-lite decodes. A fork-independent type runs at every fork it
/// exists in; `ExecutionPayloadHeader` exists in reth-lite only in its Capella form.
fn ssz_static_applies(type_name: &str, fork: BeaconFork) -> Result<(), String> {
    match type_name {
        "BeaconBlockHeader" |
        "SyncCommittee" |
        "SyncAggregate" |
        "LightClientHeader" |
        "LightClientBootstrap" |
        "LightClientUpdate" => Ok(()),
        "ExecutionPayloadHeader" if fork == BeaconFork::Capella => Ok(()),
        "ExecutionPayloadHeader" => Err("reth-lite has only the Capella payload header".into()),
        _ => Err(format!("reth-lite decodes no SSZ {type_name}; it reads blocks as JSON")),
    }
}

/// One row of the tally: preset, fork, vector kind.
type Row = (String, String, String);

/// Outcome counts per row and the details of every failure.
#[derive(Debug, Default)]
struct Tally {
    counts: BTreeMap<Row, [usize; 4]>,
    failures: Vec<String>,
    not_applicable: BTreeMap<String, usize>,
}

impl Tally {
    fn add(&mut self, row: (&str, &str, &str), case: &Path, outcome: Outcome) {
        let (preset, fork, kind) = row;
        self.counts.entry((preset.into(), fork.into(), kind.into())).or_default()
            [outcome.column()] += 1;
        match outcome {
            Outcome::Fail(reason) => self.failures.push(format!("{}: {reason}", case.display())),
            Outcome::NotApplicable(reason) => {
                *self.not_applicable.entry(format!("{kind}: {reason}")).or_default() += 1
            }
            _ => {}
        }
    }

    fn print(&self) {
        println!(
            "{:<8} {:<10} {:<20} {:>5} {:>6} {:>5} {:>5}",
            "preset", "fork", "kind", "pass", "untilF", "n/a", "fail"
        );
        for ((preset, fork, kind), [pass, until, na, fail]) in &self.counts {
            println!("{preset:<8} {fork:<10} {kind:<20} {pass:>5} {until:>6} {na:>5} {fail:>5}");
        }
        for (reason, count) in &self.not_applicable {
            println!("n/a {count:>4}  {reason}");
        }
        for failure in &self.failures {
            println!("FAIL {failure}");
        }
    }
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(dir)
        .map(|entries| {
            entries.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.is_dir()).collect()
        })
        .unwrap_or_default();
    dirs.sort();
    dirs
}

fn name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or_default()
}

/// Runs every light-client and `ssz_static` case under `<root>/tests`.
fn run_all(root: &Path) -> Tally {
    let mut tally = Tally::default();
    for preset_dir in subdirs(&root.join("tests")) {
        let Some(preset) = preset_of_dir(name(&preset_dir)) else { continue };
        for fork_dir in subdirs(&preset_dir) {
            let (preset_name, fork_name) = (name(&preset_dir), name(&fork_dir));
            let fork = fork_of_dir(name(&fork_dir));
            let light_client = fork_dir.join("light_client");
            for kind_dir in subdirs(&light_client) {
                let kind = name(&kind_dir);
                let cases: Vec<(String, PathBuf)> = if kind == "single_merkle_proof" {
                    subdirs(&kind_dir)
                        .iter()
                        .flat_map(|object| {
                            subdirs(object).into_iter().map(move |case| (name(object).into(), case))
                        })
                        .collect()
                } else {
                    subdirs(&kind_dir.join("pyspec_tests"))
                        .into_iter()
                        .map(|case| (String::new(), case))
                        .collect()
                };
                for (object, case) in cases {
                    let outcome = match (fork, kind) {
                        (None, _) => Outcome::NotApplicable(NO_LATER_FORKS.into()),
                        (Some(_), "sync") => run_sync(&case, preset, NO_TAMPER),
                        (Some(fork), "single_merkle_proof") => {
                            run_proof(&case, fork, preset, &object, name(&case), NO_TAMPER)
                        }
                        (Some(_), "update_ranking") => Outcome::NotApplicable(
                            "reth-lite keeps no best update, so it ranks none".into(),
                        ),
                        (Some(_), "data_collection") => Outcome::NotApplicable(
                            "reth-lite serves no light-client data; it only checks it".into(),
                        ),
                        (Some(_), other) => Outcome::NotApplicable(format!("unknown kind {other}")),
                    };
                    tally.add((preset_name, fork_name, kind), &case, outcome);
                }
            }
            for type_dir in subdirs(&fork_dir.join("ssz_static")) {
                let type_name = name(&type_dir);
                let applies = fork
                    .ok_or_else(|| NO_LATER_FORKS.to_owned())
                    .and_then(|fork| ssz_static_applies(type_name, fork).map(|()| fork));
                for handler in subdirs(&type_dir) {
                    for case in subdirs(&handler) {
                        let outcome = match &applies {
                            Ok(fork) => run_ssz_static(&case, *fork, preset, type_name, NO_TAMPER),
                            Err(reason) => Outcome::NotApplicable(reason.clone()),
                        };
                        tally.add((preset_name, fork_name, "ssz_static"), &case, outcome);
                    }
                }
            }
        }
    }
    tally
}

fn subset() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/consensus-spec")
}

#[test]
fn consensus_spec_subset() {
    let tally = run_all(&subset());
    tally.print();
    assert!(tally.failures.is_empty(), "{:#?}", tally.failures);
    let counts: Vec<(&str, &str, &str, [usize; 4])> = tally
        .counts
        .iter()
        .map(|((preset, fork, kind), counts)| {
            (preset.as_str(), fork.as_str(), kind.as_str(), *counts)
        })
        .collect();
    // pass, until a forced update, not applicable, fail
    assert_eq!(
        counts,
        [
            ("mainnet", "capella", "single_merkle_proof", [1, 0, 0, 0]),
            ("mainnet", "capella", "ssz_static", [7, 0, 0, 0]),
            ("minimal", "altair", "single_merkle_proof", [3, 0, 0, 0]),
            ("minimal", "altair", "ssz_static", [3, 0, 0, 0]),
            ("minimal", "altair", "sync", [0, 1, 0, 0]),
            ("minimal", "bellatrix", "single_merkle_proof", [3, 0, 0, 0]),
            ("minimal", "bellatrix", "sync", [1, 1, 0, 0]),
            ("minimal", "capella", "single_merkle_proof", [4, 0, 0, 0]),
            ("minimal", "capella", "sync", [1, 1, 1, 0]),
        ]
    );
}

// Each negative test changes one value in a subset case and expects that case to fail. They
// prove that a passing case means the check ran.

const CAPELLA_SYNC: &str = "tests/minimal/capella/light_client/sync/pyspec_tests/light_client_sync";

/// The minimal preset's `SyncCommittee`: 32 keys and the aggregate key, 48 bytes each.
const MINIMAL_COMMITTEE_LEN: usize = 33 * 48;

const fn flip(bytes: &mut [u8], at: usize) {
    bytes[at] ^= 1;
}

/// Changes one hex digit of a YAML value to another valid one.
fn flip_hex(bytes: &mut [u8], at: usize) {
    assert!(bytes[at].is_ascii_hexdigit());
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
}

fn expect_fail(outcome: Outcome, needle: &str) {
    match outcome {
        Outcome::Fail(reason) => assert!(reason.contains(needle), "{reason}"),
        other => panic!("expected a failure with `{needle}`, got {other:?}"),
    }
}

#[test]
fn a_flipped_bootstrap_branch_node_fails() {
    // The bootstrap's fixed part: the header offset, the committee, then its branch.
    let tamper: Tamper<'_> = &|name, bytes| {
        if name == "bootstrap.ssz_snappy" {
            flip(bytes, 4 + MINIMAL_COMMITTEE_LEN);
        }
    };
    let outcome = run_sync(&subset().join(CAPELLA_SYNC), Preset::MINIMAL, tamper);
    expect_fail(outcome, "current sync committee branch does not prove");
}

#[test]
fn a_flipped_participation_bit_fails_the_signature() {
    // The Capella update's fixed part, minimal preset: the attested header offset, the next
    // committee, its 5-node branch, the finalized header offset, the 6-node finality branch,
    // then the 4 bytes of participation bits.
    let bits = 4 + MINIMAL_COMMITTEE_LEN + 5 * 32 + 4 + 6 * 32;
    let tamper: Tamper<'_> = &|name, bytes| {
        if name.starts_with("update_") {
            flip(bytes, bits);
        }
    };
    let outcome = run_sync(&subset().join(CAPELLA_SYNC), Preset::MINIMAL, tamper);
    expect_fail(outcome, "step 0: process_update: the sync committee signature does not verify");
}

#[test]
fn a_changed_expected_root_fails_the_checks() {
    let tamper: Tamper<'_> = &|name, bytes| {
        if name == "steps.yaml" {
            let at = bytes.windows(15).position(|w| w == b"beacon_root: '0").unwrap() + 16;
            flip_hex(bytes, at);
        }
    };
    let outcome = run_sync(&subset().join(CAPELLA_SYNC), Preset::MINIMAL, tamper);
    expect_fail(outcome, "step 0: finalized beacon root");
}

#[test]
fn a_flipped_proof_branch_node_fails() {
    let dir = subset().join(
        "tests/minimal/capella/light_client/single_merkle_proof/BeaconState/\
         next_sync_committee_merkle_proof",
    );
    let tamper: Tamper<'_> = &|name, bytes| {
        if name == "proof.yaml" {
            let at = bytes.windows(9).position(|w| w == b"branch:\n-").unwrap() + 15;
            flip_hex(bytes, at);
        }
    };
    let outcome = run_proof(
        &dir,
        BeaconFork::Capella,
        Preset::MINIMAL,
        "BeaconState",
        "next_sync_committee_merkle_proof",
        tamper,
    );
    expect_fail(outcome, "the branch does not prove the leaf");
    // The same case passes untouched.
    assert_eq!(
        run_proof(
            &dir,
            BeaconFork::Capella,
            Preset::MINIMAL,
            "BeaconState",
            "next_sync_committee_merkle_proof",
            NO_TAMPER,
        ),
        Outcome::Pass
    );
}

#[test]
fn a_flipped_ssz_static_byte_fails_the_root() {
    let dir = subset().join("tests/mainnet/capella/ssz_static/LightClientUpdate/ssz_random/case_0");
    let tamper: Tamper<'_> = &|name, bytes| {
        if name == "serialized.ssz_snappy" {
            let last = bytes.len() - 1;
            flip(bytes, last);
        }
    };
    let outcome =
        run_ssz_static(&dir, BeaconFork::Capella, Preset::MAINNET, "LightClientUpdate", tamper);
    expect_fail(outcome, "root");
}

/// Runs a full extracted release. Set `CONSENSUS_SPEC_TESTS` to the directory that holds `tests/`.
#[test]
#[ignore = "needs an extracted consensus-specs release in CONSENSUS_SPEC_TESTS"]
fn consensus_spec_full() {
    let root = std::env::var_os("CONSENSUS_SPEC_TESTS").expect("set CONSENSUS_SPEC_TESTS");
    let tally = run_all(Path::new(&root));
    tally.print();
    assert!(tally.failures.is_empty(), "{} failures", tally.failures.len());
}
