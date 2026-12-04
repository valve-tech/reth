//! The `reth-lite` binary: a start failure prints one line and exits with a failure status, and
//! a node that runs answers JSON-RPC and stops cleanly at SIGTERM.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

fn reth_lite() -> Command {
    Command::new(env!("CARGO_BIN_EXE_reth-lite"))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A loopback port on which nothing listens.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The flags of a node with no peers and beacons that refuse connections, in `datadir`.
fn offline_args(datadir: &str, http_port: u16, metrics: &str) -> Vec<String> {
    [
        "--datadir",
        datadir,
        "--http.port",
        &http_port.to_string(),
        "--metrics.addr",
        metrics,
        "--beacon.url",
        "http://127.0.0.1:1",
        "--head.confirm",
        "none",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The last line of the binary's stderr. The lines before it are the log.
fn last_line(output: &Output) -> String {
    stderr(output).lines().last().unwrap_or_default().to_owned()
}

/// Posts `eth_chainId` to `port`, and returns the body of the answer.
fn chain_id(port: u16) -> Option<String> {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).ok()?;
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(request.as_bytes()).ok()?;
    let mut answer = String::new();
    sock.read_to_string(&mut answer).ok()?;
    Some(answer.split_once("\r\n\r\n")?.1.to_owned())
}

fn wait_for_chain_id(child: &mut Child, port: u16) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some(body) = chain_id(port) {
            return body
        }
        assert!(child.try_wait().unwrap().is_none(), "reth-lite exited before it answered");
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("reth-lite did not answer on port {port}");
}

#[test]
fn a_bad_config_exits_with_its_error() {
    let output = reth_lite().args(["--chain", "56"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));

    let output = reth_lite().args(["--head.confirm", "none"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(last_line(&output).starts_with("reth-lite: "), "{}", stderr(&output));
}

#[test]
fn a_metrics_address_in_use_exits() {
    let dir = tempfile::tempdir().unwrap();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let metrics = taken.local_addr().unwrap().to_string();
    let args = offline_args(dir.path().to_str().unwrap(), free_port(), &metrics);
    let output = reth_lite().args(args).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        last_line(&output).starts_with("reth-lite: cannot serve metrics: "),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_rpc_address_in_use_exits() {
    let dir = tempfile::tempdir().unwrap();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let metrics = format!("127.0.0.1:{}", free_port());
    let output = reth_lite()
        .args(offline_args(dir.path().to_str().unwrap(), port, &metrics))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    // The error text after the cause is the platform's.
    assert!(
        last_line(&output).starts_with("reth-lite: Address already in use"),
        "{}",
        stderr(&output)
    );
}

/// The node answers `eth_chainId`, and SIGTERM stops it with a success status, with upstreams
/// in either mode.
#[cfg(unix)]
#[test]
fn the_node_runs_until_sigterm() {
    for mode in ["only", "fallback"] {
        let dir = tempfile::tempdir().unwrap();
        let port = free_port();
        let metrics = format!("127.0.0.1:{}", free_port());
        let mut args = offline_args(dir.path().to_str().unwrap(), port, &metrics);
        args.extend(
            ["--upstream.url", "http://127.0.0.1:1", "--upstream.mode", mode].map(str::to_owned),
        );
        let mut child =
            reth_lite().args(args).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let body = wait_for_chain_id(&mut child, port);
        // Stop the node before any check, so a failed check leaves no process behind.
        let sent = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
        assert!(sent.success());
        assert_eq!(body, r#"{"id":1,"jsonrpc":"2.0","result":"0x171"}"#, "{mode}");
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{mode}: {}", stderr(&output));
        assert!(stderr(&output).contains("shutting down"), "{mode}: {}", stderr(&output));
    }
}
