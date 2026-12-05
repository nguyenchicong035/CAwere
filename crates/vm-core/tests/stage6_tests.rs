use std::path::PathBuf;

use chrono::Utc;
use uuid::Uuid;
use vm_core::{build_tcpdump_args, DetonationReport, LabEventRecord};

#[test]
fn tcpdump_args_builder_and_detonation_bundle_work() {
    let args = build_tcpdump_args("cawere-ho0", std::path::Path::new("/tmp/cap.pcap"), 0);
    assert_eq!(
        args,
        vec!["-i", "cawere-ho0", "-s", "0", "-U", "-n", "-w", "/tmp/cap.pcap"]
    );

    let run_dir = std::env::temp_dir().join("cawere_detonation_bundle_test");
    let _ = std::fs::remove_dir_all(&run_dir);

    let report = DetonationReport {
        run_id: Uuid::new_v4(),
        vm_name: "Win11-Lab".into(),
        sample_label: "trojan-test".into(),
        started_at: Utc::now(),
        finished_at: Utc::now(),
        duration_secs: 30,
        stealth_score: 100,
        run_dir: run_dir.clone(),
        pcap_path: Some(PathBuf::from("/tmp/cap.pcap")),
        memdump_path: None,
        reverted_clean: true,
        events: vec![LabEventRecord {
            timestamp: Utc::now(),
            event: "RESET".into(),
            detail: "Reset { guest: true }".into(),
        }],
        warnings: Vec::new(),
    };

    report.save_bundle().unwrap();
    let md = std::fs::read_to_string(run_dir.join("report.md")).unwrap();
    let json = std::fs::read_to_string(run_dir.join("report.json")).unwrap();
    assert!(md.contains("trojan-test"));
    assert!(md.contains("RESET"));
    assert!(json.contains("Win11-Lab"));

    let _ = std::fs::remove_dir_all(&run_dir);
}
