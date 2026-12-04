"""Derive the light_client/sync fixtures from consensus-spec-tests (minimal preset).

Usage: python -I derive_sync.py <spec-tests-root> <out-dir> [release]

The release is v1.4.0 (the Altair to Capella cases) or v1.7.0-beta.5 (the Capella to Fulu cases
and the Gloas ones), and it picks the cases.

Each case becomes one JSON file: the meta values, the fork schedule from config.yaml, the
bootstrap and every update as hex SSZ, and the steps up to and including the first force_update.
The node makes no forced updates, so the steps after one do not apply to it.

It needs PyYAML only. It decompresses the raw snappy blocks itself.
"""

import json
import os
import sys
from hashlib import sha256

import yaml

CASES_V140 = [
    ("altair", "light_client_sync"),
    ("altair", "supply_sync_committee_from_past_update"),
    ("altair", "advance_finality_without_sync_committee"),
    ("altair", "capella_store_with_legacy_data"),
    ("bellatrix", "capella_fork"),
    ("capella", "light_client_sync"),
    ("capella", "supply_sync_committee_from_past_update"),
    ("capella", "advance_finality_without_sync_committee"),
]

CASES_V170 = [
    ("capella", "deneb_fork"),
    ("capella", "deneb_electra_fork"),
    ("capella", "deneb_store_with_legacy_data"),
    ("capella", "electra_store_with_legacy_data"),
    ("deneb", "light_client_sync"),
    ("deneb", "supply_sync_committee_from_past_update"),
    ("deneb", "advance_finality_without_sync_committee"),
    ("deneb", "electra_fork"),
    ("deneb", "electra_store_with_legacy_data"),
    ("electra", "light_client_sync"),
    ("electra", "supply_sync_committee_from_past_update"),
    ("electra", "advance_finality_without_sync_committee"),
    ("fulu", "light_client_sync"),
    ("fulu", "supply_sync_committee_from_past_update"),
    ("fulu", "advance_finality_without_sync_committee"),
    ("capella", "deneb_gloas_fork"),
    ("capella", "gloas_store_with_legacy_data"),
    ("deneb", "electra_gloas_fork"),
    ("deneb", "gloas_store_with_legacy_data"),
    ("electra", "gloas_store_with_legacy_data"),
    ("fulu", "gloas_fork"),
    ("fulu", "gloas_store_with_legacy_data"),
    ("gloas", "light_client_sync"),
    ("gloas", "supply_sync_committee_from_past_update"),
    ("gloas", "advance_finality_without_sync_committee"),
]

CASES = {"v1.4.0": CASES_V140, "v1.7.0-beta.5": CASES_V170}

FORKS = ["GENESIS", "ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU", "GLOAS"]

# The minimal config's versions, for a fork that a case's config.yaml leaves out. Such a fork is
# not scheduled: its epoch is FAR_FUTURE_EPOCH.
MINIMAL_VERSIONS = {
    "BELLATRIX": 0x02000001,
    "CAPELLA": 0x03000001,
    "DENEB": 0x04000001,
    "ELECTRA": 0x05000001,
    "FULU": 0x06000001,
    "GLOAS": 0x07000001,
}
FAR_FUTURE_EPOCH = 2**64 - 1


def version_hex(version):
    # YAML reads an unquoted 0x01000001 as an integer.
    return version if isinstance(version, str) else f"0x{version:08x}"


def fork_digests(config, gvr):
    """Each scheduled fork's digests. From Fulu on, compute_fork_digest mixes in the blob
    parameters of the epoch (get_blob_parameters), so a Fulu or later fork has one digest per
    BLOB_SCHEDULE entry it spans."""
    gvr = bytes.fromhex(gvr[2:])
    electra = (
        int(config.get("ELECTRA_FORK_EPOCH", FAR_FUTURE_EPOCH)),
        int(config.get("MAX_BLOBS_PER_BLOCK_ELECTRA", 9)),  # the minimal config's value
    )
    schedule = [(int(e["EPOCH"]), int(e["MAX_BLOBS_PER_BLOCK"])) for e in config.get("BLOB_SCHEDULE") or []]
    out = {}
    for name in FORKS:
        version = config.get(f"{name}_FORK_VERSION", MINIMAL_VERSIONS.get(name))
        if version is None:
            continue
        base = sha256(bytes.fromhex(version_hex(version)[2:]).ljust(32, b"\0") + gvr).digest()
        if FORKS.index(name) < FORKS.index("FULU"):
            params = [None]
        else:
            params = [electra] + schedule
        for param in params:
            root = base
            if param is not None:
                mask = sha256(param[0].to_bytes(8, "little") + param[1].to_bytes(8, "little")).digest()
                root = bytes(a ^ b for a, b in zip(base, mask))
            digest = "0x" + root[:4].hex()
            if digest in out:
                raise ValueError(f"digest {digest} of two forks")
            out[digest] = name.lower() if name != "GENESIS" else "phase0"
    return out


def snappy_decompress(data):
    """Decompresses one raw (unframed) snappy block."""
    pos, length, shift = 0, 0, 0
    while True:
        byte = data[pos]
        pos += 1
        length |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            break
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:
            size = tag >> 2
            if size >= 60:
                extra = size - 59
                size = int.from_bytes(data[pos : pos + extra], "little")
                pos += extra
            size += 1
            out += data[pos : pos + size]
            pos += size
            continue
        if kind == 1:
            size = 4 + ((tag >> 2) & 7)
            offset = ((tag >> 5) << 8) | data[pos]
            pos += 1
        elif kind == 2:
            size = (tag >> 2) + 1
            offset = int.from_bytes(data[pos : pos + 2], "little")
            pos += 2
        else:
            size = (tag >> 2) + 1
            offset = int.from_bytes(data[pos : pos + 4], "little")
            pos += 4
        if offset == 0 or offset > len(out):
            raise ValueError("bad snappy copy offset")
        for _ in range(size):
            out.append(out[-offset])
    if len(out) != length:
        raise ValueError(f"snappy length {len(out)}, header says {length}")
    return bytes(out)


def read_ssz(path):
    with open(path, "rb") as f:
        return snappy_decompress(f.read())


def derive(root, fork, case, release):
    src = os.path.join(root, "tests", "minimal", fork, "light_client", "sync", "pyspec_tests", case)
    with open(os.path.join(src, "meta.yaml")) as f:
        meta = yaml.safe_load(f)
    with open(os.path.join(src, "config.yaml")) as f:
        config = yaml.safe_load(f)
    with open(os.path.join(src, "steps.yaml")) as f:
        steps = yaml.safe_load(f)
    if config["PRESET_BASE"] != "minimal":
        raise ValueError(f"{src}: preset {config['PRESET_BASE']}")

    # v1.4.0 knows four forks; its files list four, as the tests that read them expect.
    names = FORKS[:4] if release == "v1.4.0" else FORKS
    forks = []
    for name in names:
        version = version_hex(config.get(f"{name}_FORK_VERSION", MINIMAL_VERSIONS.get(name)))
        epoch = 0 if name == "GENESIS" else int(config.get(f"{name}_FORK_EPOCH", FAR_FUTURE_EPOCH))
        forks.append({"version": version, "epoch": epoch})
    digests = fork_digests(config, meta["genesis_validators_root"])

    out_steps = []
    for step in steps:
        (kind, body), = step.items()
        if kind == "process_update":
            update = read_ssz(os.path.join(src, body["update"] + ".ssz_snappy"))
            body = dict(body, update="0x" + update.hex())
            if release != "v1.4.0":
                body["update_fork"] = digests[body["update_fork_digest"]]
        out_steps.append({kind: body})
        if kind == "force_update":
            break

    out = {
        "source": f"consensus-spec-tests {release} tests/minimal/{fork}/light_client/sync/pyspec_tests/{case}",
        "genesis_validators_root": meta["genesis_validators_root"],
        "trusted_block_root": meta["trusted_block_root"],
        "bootstrap_fork_digest": meta["bootstrap_fork_digest"],
        "forks": forks,
        "bootstrap": "0x" + read_ssz(os.path.join(src, "bootstrap.ssz_snappy")).hex(),
        "steps": out_steps,
    }
    if release != "v1.4.0":
        out["bootstrap_fork"] = digests[meta["bootstrap_fork_digest"]]
        out["store_fork_version"] = meta["store_fork_version"]
    return out


# The mainnet-preset vectors of the later forks: the single_merkle_proof gindices and branches,
# and ssz_static objects with their roots.
PROOF_FORKS = ["deneb", "electra", "fulu", "gloas"]
SSZ_STATIC = [
    ("deneb", "ExecutionPayloadHeader", [0, 1]),
    ("deneb", "LightClientHeader", [0, 1]),
    ("electra", "LightClientBootstrap", [0]),
    ("electra", "LightClientUpdate", [0]),
]


def derive_forks(root, release):
    out = {"source": f"consensus-spec-tests {release} tests/mainnet", "single_merkle_proof": {}, "ssz_static": []}
    for fork in PROOF_FORKS:
        base = os.path.join(root, "tests", "mainnet", fork, "light_client", "single_merkle_proof")
        proofs = {}
        for obj in sorted(os.listdir(base)):
            for case in sorted(os.listdir(os.path.join(base, obj))):
                with open(os.path.join(base, obj, case, "proof.yaml")) as f:
                    proof = yaml.safe_load(f)
                proofs[case] = {"leaf": proof["leaf"], "leaf_index": proof["leaf_index"], "branch": proof["branch"]}
        out["single_merkle_proof"][fork] = proofs
    for fork, kind, cases in SSZ_STATIC:
        for case in cases:
            src = os.path.join(root, "tests", "mainnet", fork, "ssz_static", kind, "ssz_random", f"case_{case}")
            with open(os.path.join(src, "roots.yaml")) as f:
                roots = yaml.safe_load(f)
            out["ssz_static"].append({
                "fork": fork,
                "type": kind,
                "case": case,
                "root": roots["root"],
                "ssz": "0x" + read_ssz(os.path.join(src, "serialized.ssz_snappy")).hex(),
            })
    return out


def main():
    root, out = sys.argv[1], sys.argv[2]
    release = sys.argv[3] if len(sys.argv) > 3 else "v1.4.0"
    os.makedirs(out, exist_ok=True)
    for fork, case in CASES[release]:
        data = derive(root, fork, case, release)
        path = os.path.join(out, f"sync_{fork}_{case}.json")
        with open(path, "w") as f:
            json.dump(data, f, indent=1)
            f.write("\n")
        print(path, os.path.getsize(path), len(data["steps"]))
    if release != "v1.4.0":
        path = os.path.join(out, "later_forks.json")
        with open(path, "w") as f:
            json.dump(derive_forks(root, release), f, indent=1)
            f.write("\n")
        print(path, os.path.getsize(path))


if __name__ == "__main__":
    main()
