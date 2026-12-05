use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vm_core::{GuestOs, HardwarePreset, StealthLevel, VmConfig};
use vm_gui_lib::console_bridge::normalize_vnc_tcp_addr;
use vm_gui_lib::state::scan_vm_library;
use vm_gui_lib::updater::{
    is_newer_version, parse_semver, AuthorContactInfo, GitHubUpdater, UpdateStatus,
};

#[test]
fn contact_info_contains_verified_github_metadata() {
    let info = AuthorContactInfo::default();
    assert_eq!(info.author_name, "CongDev");
    assert_eq!(info.github_login, "nguyenchicong035");
    assert_eq!(info.github_profile_url, "https://github.com/nguyenchicong035");
    assert_eq!(info.repo_url, "https://github.com/nguyenchicong035/CAwere");
    assert_eq!(info.hotline, "0333532607 - 0814923222");
}

#[test]
fn semver_comparison_handles_tags_and_prereleases() {
    assert_eq!(parse_semver("v0.2.1"), Some((0, 2, 1)));
    assert_eq!(parse_semver("1.4.0-beta.1"), Some((1, 4, 0)));
    assert!(is_newer_version("0.1.0", "v0.2.0"));
    assert!(is_newer_version("0.1.0", "0.1.1"));
    assert!(!is_newer_version("0.2.0", "v0.2.0"));
    assert!(!is_newer_version("0.3.0", "0.2.9"));
}

#[test]
fn vnc_endpoint_normalizer_converts_display_numbers() {
    assert_eq!(normalize_vnc_tcp_addr("127.0.0.1:0"), "127.0.0.1:5900");
    assert_eq!(normalize_vnc_tcp_addr(":2"), "127.0.0.1:5902");
    assert_eq!(normalize_vnc_tcp_addr("127.0.0.1:5910"), "127.0.0.1:5910");
}

#[test]
fn vm_library_scanner_discovers_nested_configs() {
    let root = std::env::temp_dir().join("cawere_gui_lib_scan");
    let _ = std::fs::remove_dir_all(&root);

    let vm_dir_a = root.join("Malware Lab").join("SampleA");
    let vm_dir_b = root.join("Windows Targets").join("Win11");
    let vm_a = VmConfig::new(
        "SampleA",
        &vm_dir_a,
        GuestOs::Windows10,
        HardwarePreset::DellXps15,
        StealthLevel::Paranoid,
    );
    let vm_b = VmConfig::new(
        "Win11",
        &vm_dir_b,
        GuestOs::Windows11,
        HardwarePreset::LenovoThinkPadX1,
        StealthLevel::Balanced,
    );

    vm_a.save_toml(vm_dir_a.join("vm.toml")).unwrap();
    vm_b.save_toml(vm_dir_b.join("vm.toml")).unwrap();

    let found = scan_vm_library(&root);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].1.name, "SampleA");
    assert_eq!(found[1].1.name, "Win11");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn github_updater_detects_new_release_and_handles_404() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Request 1: 200 OK with newer tag v0.2.5
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let body = r#"{
            "tag_name": "v0.2.5",
            "name": "CAwere v0.2.5",
            "body": "Added SPICE auto-resize",
            "html_url": "https://github.com/nguyenchicong035/CAwere/releases/tag/v0.2.5",
            "published_at": "2026-12-05T00:00:00Z",
            "assets": []
        }"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();

        // Request 2: 404 Not Found (no releases published yet)
        let (mut sock2, _) = listener.accept().await.unwrap();
        let _ = sock2.read(&mut buf).await;
        let resp2 = "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        sock2.write_all(resp2.as_bytes()).await.unwrap();
    });

    let updater = GitHubUpdater::new(
        format!("http://{addr}/repos/nguyenchicong035/CAwere/releases/latest"),
        "https://github.com/nguyenchicong035/CAwere/releases",
        "0.1.0",
    );

    let res1 = updater.check().await.unwrap();
    assert_eq!(res1.status, UpdateStatus::UpdateAvailable);
    assert_eq!(res1.latest_version.as_deref(), Some("0.2.5"));

    let res2 = updater.check().await.unwrap();
    assert_eq!(res2.status, UpdateStatus::NoReleasesYet);

    let _ = server.await;
}
