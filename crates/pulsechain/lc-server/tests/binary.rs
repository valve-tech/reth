//! The binary's exits: each start failure prints one line and exits with a failure status.

use std::{
    net::TcpListener,
    process::{Command, Output},
};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_reth-pulsechain-lc-server")).args(args).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A loopback URL on which nothing listens.
fn closed_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{addr}")
}

#[test]
fn an_unknown_flag_exits_with_the_usage_status() {
    let output = run(&["--no-such-flag"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("--no-such-flag"), "{}", stderr(&output));
}

#[test]
fn a_bad_config_exits_with_its_error() {
    let output = run(&["--beacon.url", "http://192.0.2.1", "--state.url", "http://192.0.2.1"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "reth-pulsechain-lc-server: --beacon.url: plain http is allowed for a loopback host only\n"
    );
}

#[test]
fn a_metrics_address_in_use_exits() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();
    let url = closed_url();
    let output = run(&["--beacon.url", &url, "--state.url", &url, "--metrics.addr", &addr]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output)
            .contains(&format!("reth-pulsechain-lc-server: cannot serve metrics on {addr}: ")),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_state_url_that_is_down_exits() {
    let datadir = tempfile::tempdir().unwrap();
    let url = closed_url();
    let dir = datadir.path().to_str().unwrap();
    let output = run(&["--beacon.url", &url, "--state.url", &url, "--datadir", dir]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "reth-pulsechain-lc-server: the state URL did not answer its genesis: http://127.0.0.1: \
         /eth/v1/beacon/genesis: could not connect\n"
    );
}
