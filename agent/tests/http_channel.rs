// SPDX-License-Identifier: Apache-2.0
//! HTTP channel against an in-process HTTP/1.1 server: release staged over
//! HTTP; connection drop mid-file recovered by retry (with Range); permanent
//! drop, tampered file and foreign signature refused, slot untouched; a channel that drips (F-010) ends the stage
//! with STAGE_ERROR_DEADLINE (minimum rate, overall deadline).
mod common;
use common::*;
use foil_agent::pb::{StageError, StagePhase};
use foil_agent::update::{self, HttpChannel};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default)]
struct Plan {
    drop_once: HashMap<String, bool>, // name -> already dropped
    drop_always: Vec<String>,
    drip: Vec<String>, // sent one byte every 200 ms
    requests: Vec<(String, Option<String>)>, // (name, range)
}

async fn serve(dir: PathBuf, plan: Arc<Mutex<Plan>>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (dir, plan) = (dir.clone(), plan.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/').to_string();
                let name = path.rsplit('/').next().unwrap_or("").to_string();
                let range = req.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("range: bytes=").map(|r| r.trim_end_matches('-').to_string()));
                let (drop, drip, data) = {
                    let mut p = plan.lock().unwrap();
                    p.requests.push((name.clone(), range.clone()));
                    let once = p.drop_once.get_mut(&name).map(|d| !std::mem::replace(d, true)).unwrap_or(false);
                    (once || p.drop_always.contains(&name), p.drip.contains(&name), std::fs::read(dir.join(&name)).ok())
                };
                let Some(data) = data else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                    return;
                };
                let from: usize = range.and_then(|r| r.parse().ok()).unwrap_or(0).min(data.len());
                let body = &data[from..];
                let head = if from > 0 {
                    format!("HTTP/1.1 206 Partial Content\r\ncontent-length: {}\r\ncontent-range: bytes {from}-{}/{}\r\nconnection: close\r\n\r\n", body.len(), data.len() - 1, data.len())
                } else {
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len())
                };
                let _ = s.write_all(head.as_bytes()).await;
                if drop {
                    let _ = s.write_all(&body[..body.len() / 2]).await;
                    return; // connection closed mid-body
                }
                if drip {
                    for b in body {
                        if s.write_all(&[*b]).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    return;
                }
                let _ = s.write_all(body).await;
            });
        }
    });
    port
}

fn stager_http(port: u16, staging: PathBuf, mock: Arc<Mock>) -> Arc<update::Stager> {
    let mut ch = HttpChannel::new(&format!("http://127.0.0.1:{port}/foilbird-deb/"), None).unwrap();
    ch.retries = 2;
    ch.idle_timeout = std::time::Duration::from_secs(3);
    let s = stager(PathBuf::new(), staging, "0", mock);
    Arc::new(update::Stager {
        channel: Some(Arc::new(ch)),
        channel_override: Default::default(),
        platform: s.platform.clone(),
        policy: s.policy.clone(),
        staging_root: s.staging_root.clone(),
        state: Default::default(),
    })
}

/// A channel with one retry, the given minimum rate over a 1 s window and the given download deadline.
fn stager_drip(port: u16, staging: PathBuf, mock: Arc<Mock>, min_rate: u64, deadline: std::time::Duration) -> Arc<update::Stager> {
    let mut ch = HttpChannel::new(&format!("http://127.0.0.1:{port}/foilbird-deb/"), None).unwrap();
    ch.retries = 1;
    ch.idle_timeout = std::time::Duration::from_secs(3);
    ch.min_rate = min_rate;
    ch.rate_window = std::time::Duration::from_secs(1);
    let s = stager(PathBuf::new(), staging, "0", mock);
    let mut policy = s.policy.clone();
    policy.download_deadline = deadline;
    Arc::new(update::Stager {
        channel: Some(Arc::new(ch)),
        channel_override: Default::default(),
        platform: s.platform.clone(),
        policy,
        staging_root: s.staging_root.clone(),
        state: Default::default(),
    })
}

/// settle() with room for retries (up to 20 s)
async fn settle_drip(s: &update::Stager) -> foil_agent::pb::StageStatus {
    for _ in 0..1000 {
        {
            let st = s.state.lock().await;
            if !st.busy() {
                return st.stage.clone().unwrap();
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("stage did not settle: {:?}", s.state.lock().await.stage);
}

fn err(s: &foil_agent::pb::StageStatus) -> StageError {
    StageError::try_from(s.error).unwrap()
}

#[tokio::test]
async fn stages_over_http_and_recovers_a_drop() {
    let root = tmp("http-ok");
    let plan = Arc::new(Mutex::new(Plan::default()));
    plan.lock().unwrap().drop_once.insert("foilbird_2.usr-x86-64.0f0f.raw.zst".into(), false);
    let port = serve(fixtures().join("channel"), plan.clone()).await;
    let mock = Arc::new(Mock::default());
    let s = stager_http(port, root.join("staging"), mock.clone());
    s.start("2").await.ok().expect("accepted");
    let st = settle(&s).await;
    assert_eq!(st.phase, StagePhase::Staged as i32, "{st:?}");
    assert_eq!(mock.installs.lock().unwrap().len(), 1);
    let reqs = plan.lock().unwrap().requests.clone();
    let usr: Vec<_> = reqs.iter().filter(|r| r.0 == "foilbird_2.usr-x86-64.0f0f.raw.zst").collect();
    assert_eq!(usr.len(), 2, "one drop, one retry: {reqs:?}");
    assert!(usr[1].1.is_some(), "retry resumes with Range: {usr:?}");
}

#[tokio::test]
async fn permanent_drop_tamper_and_foreign_key_are_refused() {
    let root = tmp("http-bad");
    // permanent drop
    let plan = Arc::new(Mutex::new(Plan::default()));
    plan.lock().unwrap().drop_always.push("foilbird_2.efi".into());
    let port = serve(fixtures().join("channel"), plan.clone()).await;
    let mock = Arc::new(Mock::default());
    let s = stager_http(port, root.join("staging"), mock.clone());
    s.start("2").await.ok().expect("accepted");
    let st = settle(&s).await;
    assert_eq!(err(&st), StageError::Download, "{st:?}");
    // tampered file (version 4 in the fixtures)
    s.start("4").await.ok().expect("accepted");
    assert_eq!(err(&settle(&s).await), StageError::HashMismatch);
    // foreign signature
    let ch = root.join("foreign");
    std::fs::create_dir_all(&ch).unwrap();
    for e in std::fs::read_dir(fixtures().join("channel")).unwrap().flatten() {
        std::fs::copy(e.path(), ch.join(e.file_name())).unwrap();
    }
    std::fs::copy(fixtures().join("SHA256SUMS.other.gpg"), ch.join("SHA256SUMS.gpg")).unwrap();
    let port2 = serve(ch, Arc::new(Mutex::new(Plan::default()))).await;
    let s2 = stager_http(port2, root.join("staging2"), mock.clone());
    s2.start("2").await.ok().expect("accepted");
    assert_eq!(err(&settle(&s2).await), StageError::BadSignature);
    // missing release file -> 404 is final, no retries
    assert!(mock.installs.lock().unwrap().is_empty(), "slot must not be touched");
    assert_eq!(std::fs::read_dir(root.join("staging")).unwrap().count(), 0, "staging cleaned");
}

/// F-010: one byte every 200 ms is below the minimum rate; after the retry the stage is FAILED with
/// STAGE_ERROR_DEADLINE, staging is cleaned, nothing was enrolled or installed and the stager is free again.
#[tokio::test]
async fn drip_below_min_rate_fails_typed_and_frees_busy() {
    let root = tmp("http-drip-rate");
    let plan = Arc::new(Mutex::new(Plan::default()));
    plan.lock().unwrap().drip.push("SHA256SUMS".into());
    let port = serve(fixtures().join("channel"), plan.clone()).await;
    let mock = Arc::new(Mock::default());
    let s = stager_drip(port, root.join("staging"), mock.clone(), 1 << 20, update::DOWNLOAD_DEADLINE);
    s.start("2").await.ok().expect("accepted");
    let st = settle_drip(&s).await;
    assert_eq!((st.phase, err(&st)), (StagePhase::Failed as i32, StageError::Deadline), "{st:?}");
    assert!(st.detail.contains("below minimum rate") && st.detail.contains("(after 1 retries)"), "{st:?}");
    let n = plan.lock().unwrap().requests.iter().filter(|r| r.0 == "SHA256SUMS").count();
    assert_eq!(n, 2, "one attempt and one retry");
    assert!(mock.installs.lock().unwrap().is_empty() && mock.key_ops.lock().unwrap().is_empty(), "nothing enrolled or installed");
    assert_eq!(std::fs::read_dir(root.join("staging")).unwrap().count(), 0, "staging cleaned");
    assert!(s.start("2").await.is_ok(), "not busy any more");
}

/// F-010: a drip that keeps above the minimum rate is ended by the download deadline: STAGE_ERROR_DEADLINE,
/// staging cleaned, nothing enrolled or installed, the stager free again.
#[tokio::test]
async fn overall_deadline_fails_typed() {
    let root = tmp("http-drip-deadline");
    let plan = Arc::new(Mutex::new(Plan::default()));
    plan.lock().unwrap().drip.push("SHA256SUMS".into());
    let port = serve(fixtures().join("channel"), plan.clone()).await;
    let mock = Arc::new(Mock::default());
    let s = stager_drip(port, root.join("staging"), mock.clone(), 0, std::time::Duration::from_secs(2));
    s.start("2").await.ok().expect("accepted");
    let st = settle_drip(&s).await;
    assert_eq!((st.phase, err(&st)), (StagePhase::Failed as i32, StageError::Deadline), "{st:?}");
    assert!(st.detail.contains("SHA256SUMS: download deadline 2 s exceeded"), "{st:?}");
    assert!(mock.installs.lock().unwrap().is_empty() && mock.key_ops.lock().unwrap().is_empty(), "nothing enrolled or installed");
    assert_eq!(std::fs::read_dir(root.join("staging")).unwrap().count(), 0, "staging cleaned");
    assert!(s.start("2").await.is_ok(), "not busy any more");
}

/// F-010: agent start removes `<v>.partial` left by an unfinished stage, keeps a staged release and `current`.
#[test]
fn agent_start_removes_unfinished_downloads() {
    let root = tmp("http-partial");
    let staging = root.join("staging");
    for d in ["3.partial", "2", "5.partial"] {
        std::fs::create_dir_all(staging.join(d)).unwrap();
        std::fs::write(staging.join(d).join("SHA256SUMS"), "x").unwrap();
    }
    std::os::unix::fs::symlink("5.partial", staging.join("current")).unwrap();
    let s = stager(PathBuf::new(), staging.clone(), "0", Arc::new(Mock::default()));
    s.remove_unfinished();
    let mut left: Vec<String> = std::fs::read_dir(&staging).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    assert_eq!(left, vec!["2", "5.partial", "current"]);
}

#[test]
fn channel_url_rules() {
    assert!(HttpChannel::new("http://192.0.2.1:8080/foilbird-deb/", None).is_ok());
    assert!(HttpChannel::new("https://updates.example.org/x/", None).is_err(), "https needs a CA");
    for bad in ["ftp://x/", "http://user@x/", "http:///x", "http://x/a b", "http://x/?q=1"] {
        assert!(HttpChannel::new(bad, None).is_err(), "{bad}");
    }
}
