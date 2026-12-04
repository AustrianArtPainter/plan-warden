//! A separate Cargo test executable keeps the IPC stress suite off the latency sample.
pub mod support;

use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{
    io::Write,
    process::Stdio,
    time::{Duration, Instant},
};
use support::Ws;

#[test]
fn hook_process_round_trip_under_five_ms() -> Result<()> {
    let ws = Ws::new(vec![], &[], None)?;
    ws.cli(&["init"])?;
    let mut samples = Vec::new();
    for i in 0..50 {
        let payload = serde_json::to_vec(&json!({"hook_event_name":"PostToolUse","sample":i}))?;
        let mut command = ws.command(&["hook"]);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let start = Instant::now();
        let mut child = command.spawn()?;
        child
            .stdin
            .take()
            .context("hook stdin")?
            .write_all(&payload)?;
        let result = child.wait_with_output()?;
        samples.push(start.elapsed());
        ensure!(
            result.status.success(),
            "hook failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let count: i64 = ws.db()?.query_row(
        "SELECT count(DISTINCT json_extract(payload_json,'$.sample')) FROM events WHERE event_type='hook'",
        [], |r| r.get(0),
    )?;
    assert_eq!(count, 50);
    samples.sort_unstable();
    let (min, p50, p95, max) = (samples[0], samples[24], samples[47], samples[49]);
    println!(
        "hook spawn through commit, IPC ACK and exit (n=50): min={min:.3?} p50={p50:.3?} p95={p95:.3?} max={max:.3?}"
    );
    #[cfg(debug_assertions)]
    ensure!(
        p95 < Duration::from_millis(15),
        "debug hook p95 {p95:.3?} reached the 15 ms limit"
    );
    #[cfg(not(debug_assertions))]
    ensure!(
        p50 < Duration::from_millis(5)
            && p95 < Duration::from_millis(8)
            && max < Duration::from_millis(15),
        "release hook p50={p50:.3?}, p95={p95:.3?}, max={max:.3?}; limits are <5.0, <8.0 and <15.0 ms"
    );
    Ok(())
}
