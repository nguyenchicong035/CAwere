use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use vm_qmp::{QmpClient, QmpError, SnapshotTree, TypedEvent, VmLifecycleManager};

const GREETING: &str = r#"{"QMP":{"version":{"qemu":{"major":9,"minor":1,"micro":0},"package":""},"capabilities":["oob"]}}"#;

#[tokio::test]
async fn qmp_handshake_power_and_iso_hotplug() {
    let (client_io, server_io) = tokio::io::duplex(4096);

    let server = tokio::spawn(async move {
        let (r, mut w) = tokio::io::split(server_io);
        let mut lines = BufReader::new(r).lines();

        w.write_all(format!("{GREETING}\r\n").as_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();

        while let Ok(Some(line)) = lines.next_line().await {
            let req: Value = serde_json::from_str(&line).unwrap();
            let id = req["id"].as_u64().unwrap();
            let cmd = req["execute"].as_str().unwrap();

            let resp = match cmd {
                "qmp_capabilities" | "stop" | "cont" | "system_reset" | "eject" => {
                    json!({ "return": {}, "id": id })
                }
                "query-status" => json!({
                    "return": { "running": true, "singlestep": false, "status": "running" },
                    "id": id
                }),
                "blockdev-change-medium" => {
                    assert_eq!(req["arguments"]["device"], "cdrom0");
                    assert_eq!(req["arguments"]["filename"], "/isos/tools.iso");
                    json!({ "return": {}, "id": id })
                }
                other => json!({
                    "error": { "class": "CommandNotFound", "desc": format!("Unknown: {other}") },
                    "id": id
                }),
            };
            w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        }
    });

    let client = QmpClient::from_stream(client_io).await.unwrap();
    assert_eq!(client.greeting().qmp.version.qemu.major, 9);

    let status = client.query_status().await.unwrap();
    assert!(status.running);
    assert_eq!(status.status, "running");

    client.stop().await.unwrap();
    client.cont().await.unwrap();
    client.system_reset().await.unwrap();
    client
        .insert_iso("cdrom0", PathBuf::from("/isos/tools.iso"))
        .await
        .unwrap();
    client.eject_cdrom("cdrom0", false).await.unwrap();

    let err = client.execute_raw("nonexistent_cmd", None).await.unwrap_err();
    match err {
        QmpError::Remote { class, .. } => assert_eq!(class, "CommandNotFound"),
        other => panic!("unexpected error variant: {other:?}"),
    }

    drop(client);
    let _ = server.await;
}

#[tokio::test]
async fn qmp_live_snapshot_waits_for_job_completion_and_graceful_shutdown_receives_event() {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let temp_dir = std::env::temp_dir().join("cawere_qmp_snap_test");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let server = tokio::spawn(async move {
        let (r, mut w) = tokio::io::split(server_io);
        let mut lines = BufReader::new(r).lines();

        w.write_all(format!("{GREETING}\r\n").as_bytes())
            .await
            .unwrap();

        while let Ok(Some(line)) = lines.next_line().await {
            let req: Value = serde_json::from_str(&line).unwrap();
            let id = req["id"].as_u64().unwrap();
            let cmd = req["execute"].as_str().unwrap();

            match cmd {
                "qmp_capabilities" => {
                    let resp = json!({ "return": {}, "id": id });
                    w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
                }
                "query-block" => {
                    let resp = json!({
                        "return": [
                            {
                                "device": "drive0",
                                "type": "unknown",
                                "removable": false,
                                "locked": false,
                                "inserted": {
                                    "file": "/vms/win11/disk0.qcow2",
                                    "drv": "qcow2",
                                    "node-name": "#block123",
                                    "ro": false
                                }
                            },
                            {
                                "device": "cdrom0",
                                "type": "unknown",
                                "removable": true,
                                "locked": false
                            }
                        ],
                        "id": id
                    });
                    w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
                }
                "snapshot-save" => {
                    let job_id = req["arguments"]["job-id"].as_str().unwrap().to_string();
                    assert_eq!(req["arguments"]["vmstate"], "#block123");
                    let resp = json!({ "return": {}, "id": id });
                    w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();

                    let ev = json!({
                        "event": "JOB_STATUS_CHANGE",
                        "timestamp": { "seconds": 1764890100, "microseconds": 0 },
                        "data": { "id": job_id, "status": "concluded" }
                    });
                    w.write_all(format!("{ev}\r\n").as_bytes()).await.unwrap();
                }
                "query-jobs" => {
                    let resp = json!({ "return": [], "id": id });
                    w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
                }
                "system_powerdown" => {
                    let resp = json!({ "return": {}, "id": id });
                    w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
                    let ev = json!({
                        "event": "SHUTDOWN",
                        "timestamp": { "seconds": 1764890101, "microseconds": 0 },
                        "data": { "guest": true }
                    });
                    w.write_all(format!("{ev}\r\n").as_bytes()).await.unwrap();
                }
                _ => {
                    let resp = json!({ "return": {}, "id": id });
                    w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
                }
            }
            w.flush().await.unwrap();
        }
    });

    let client = QmpClient::from_stream(client_io).await.unwrap();
    let mut rx = client.subscribe_events();

    let node = VmLifecycleManager::take_live_snapshot(
        &client,
        &temp_dir,
        "Clean Baseline",
        "Fresh OS before sample detonation",
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(node.name, "Clean Baseline");
    assert!(node.includes_ram);

    let shutdown_ok = VmLifecycleManager::graceful_shutdown(&client, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(shutdown_ok);

    // Confirm broadcast channel delivered events
    let first_ev = rx.recv().await.unwrap();
    assert!(matches!(first_ev.classify(), TypedEvent::JobStatusChange { .. }));

    drop(client);
    let _ = server.await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn snapshot_tree_branching_and_reparenting() {
    let mut tree = SnapshotTree::default();
    let root = tree.record_snapshot("Clean OS", "Base install", true);
    let branch_a = tree.record_snapshot("Sample A", "Ran sample A", true);

    // Switch back to root and create branch B
    tree.set_current(root.id).unwrap();
    let branch_b = tree.record_snapshot("Sample B", "Ran sample B", true);

    assert_eq!(tree.children_of(None).len(), 1);
    assert_eq!(tree.children_of(Some(root.id)).len(), 2);
    assert_eq!(tree.resolve("Sample A").unwrap().id, branch_a.id);

    // Deleting root re-parents branch A and branch B to None
    tree.remove(root.id).unwrap();
    assert_eq!(tree.children_of(None).len(), 2);
    assert_eq!(tree.current_snapshot_id, Some(branch_b.id));
}

#[tokio::test]
async fn qmp_dump_guest_memory_and_query_dump() {
    let (client_io, server_io) = tokio::io::duplex(4096);

    let server = tokio::spawn(async move {
        let (r, mut w) = tokio::io::split(server_io);
        let mut lines = BufReader::new(r).lines();

        w.write_all(format!("{GREETING}\r\n").as_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();

        while let Ok(Some(line)) = lines.next_line().await {
            let req: Value = serde_json::from_str(&line).unwrap();
            let id = req["id"].as_u64().unwrap();
            let cmd = req["execute"].as_str().unwrap();

            let resp = match cmd {
                "qmp_capabilities" => json!({ "return": {}, "id": id }),
                "dump-guest-memory" => {
                    assert_eq!(req["arguments"]["protocol"], "file:/tmp/guest.elf");
                    assert_eq!(req["arguments"]["format"], "elf");
                    assert_eq!(req["arguments"]["paging"], false);
                    json!({ "return": {}, "id": id })
                }
                "query-dump" => json!({
                    "return": { "status": "completed", "completed": 8589934592u64, "total": 8589934592u64 },
                    "id": id
                }),
                _ => json!({ "return": {}, "id": id }),
            };
            w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        }
    });

    let client = QmpClient::from_stream(client_io).await.unwrap();
    client
        .dump_guest_memory(PathBuf::from("/tmp/guest.elf"), "elf", false, false)
        .await
        .unwrap();
    let status = client.query_dump().await.unwrap();
    assert_eq!(status.status, "completed");
    assert_eq!(status.completed, 8589934592);

    drop(client);
    let _ = server.await;
}

#[tokio::test]
async fn qmp_connect_endpoint_supports_tcp_for_windows_hosts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut lines = BufReader::new(r).lines();
        w.write_all(format!("{GREETING}\r\n").as_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();

        while let Ok(Some(line)) = lines.next_line().await {
            let req: Value = serde_json::from_str(&line).unwrap();
            let id = req["id"].as_u64().unwrap();
            let cmd = req["execute"].as_str().unwrap();
            let resp = match cmd {
                "query-status" => json!({
                    "return": { "running": true, "singlestep": false, "status": "running" },
                    "id": id
                }),
                _ => json!({ "return": {}, "id": id }),
            };
            w.write_all(format!("{resp}\r\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        }
    });

    let endpoint = PathBuf::from(format!("tcp:{addr}"));
    let client = QmpClient::connect_endpoint_with_retry(&endpoint, Duration::from_secs(2))
        .await
        .unwrap();
    let st = client.query_status().await.unwrap();
    assert!(st.running);

    drop(client);
    let _ = server.await;
}
