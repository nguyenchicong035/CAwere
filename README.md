# CAwere

Ứng dụng Desktop bằng **Rust** trên nền tảng **Linux**, mô phỏng trải nghiệm **VMware Workstation** chạy trực tiếp trên lõi **QEMU/KVM** (CLI + QMP Unix Socket), tích hợp **Stealth / Anti-Fingerprinting Engine** phục vụ nghiên cứu bảo mật và phân tích mã độc.

---

## Kiến trúc Workspace & Lựa chọn GUI trên Linux

```text
CAwere/
├── Cargo.toml
├── crates/
│   ├── vm-core/               # [Giai đoạn 1] Core engine, StealthProfile, QEMU args, qcow2, Linux env check
│   ├── vm-cli/                # [Giai đoạn 1] CLI `cawere` điều khiển trực tiếp vm-core
│   ├── vm-qmp/                # [Giai đoạn 2] Async QMP client qua Unix Socket (nguồn, hot-plug ISO, snapshot động)
│   └── vm-gui/                # [Giai đoạn 3] Desktop GUI (Tauri v2 + Frontend)
└── scripts/
    └── guest-audit/           # Script kiểm chứng chống phát hiện chạy bên trong Guest (Windows / Linux)
```

### Đề xuất Framework GUI cho Giai đoạn 3: **Tauri v2**
- **Tách lớp sạch:** `vm-core` và `vm-qmp` là thư viện Rust thuần, dùng chung cho cả `cawere` CLI và Tauri backend (`src-tauri`).
- **UI phức tạp chuẩn VMware:** Bố cục 3 vùng (Top Toolbar, VM Library Tree Sidebar, Multi-tab Main Viewport, Snapshot Tree Manager, bảng Stealth Settings) triển khai nhanh, sắc nét với Dark Mode.
- **Nhúng màn hình Guest:** Dễ dàng nhúng **noVNC** hoặc **SPICE** canvas trực tiếp vào từng tab VM (hỗ trợ auto-resize và khóa clipboard theo *Strict Sandbox Mode*), hoặc mở `remote-viewer` khi cần USB redirection tốc độ cao.

---

## Tính năng Giai đoạn 1 (Đã hoàn thành)

1. **`VmConfig` (`crates/vm-core/src/config.rs`)**: Lưu trữ cấu hình VM dưới dạng `.toml`, hỗ trợ đa đĩa (`NVMe`, `SATA`, `SCSI`, `VirtIO`), CD-ROM, mạng (`NAT`, `Host-Only`, `Isolated LAN`, `Bridged`), `SPICE`/`VNC`/`GTK`, USB & `vfio-pci` Passthrough, và `clone_metadata` cho Linked/Full Clone.
2. **`StealthProfile` (`crates/vm-core/src/stealth.rs`)**:
   - Preset OEM thật: `DellXps15`, `LenovoThinkPadX1`, `AsusRogStrix`, `MsiCreatorZ16`.
   - Spoof SMBIOS Types 0/1/2/3, ACPI OEM ID (`-acpitable` + `build_spoofed_ssdt_table`), Disk/CD-ROM Model & Serial, NIC MAC OUI (Intel/Realtek/Dell/Lenovo).
   - CPUID masking (`kvm=off`, `hv_vendor_id`, `pmu=off`, `l3-cache=on`), `vmport=off`, OVMF UEFI, `invtsc`.
   - **Strict Sandbox Mode** (khóa clipboard, file transfer SPICE, shared folder) và **Stealth Audit** chấm điểm 0–100.
3. **`QemuCommandBuilder` (`crates/vm-core/src/qemu.rs`)**: Sinh danh sách cờ `qemu-system-x86_64` hoàn chỉnh kèm QMP socket.
4. **`QemuImgManager` (`crates/vm-core/src/disk.rs`)**: Bọc `qemu-img` bất đồng bộ (tạo `qcow2`, Linked Clone dùng `-b`, Full Clone `convert`, đọc JSON info, snapshot create/apply/delete/list).
5. **`LinuxEnvChecker` (`crates/vm-core/src/env.rs`)**: Kiểm tra `/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, tự tìm OVMF CODE/VARS trên các distro Linux, kiểm tra IOMMU/VFIO, CPU và RAM.

---

## Kiểm thử & Chạy CLI (trên Linux có Rust + QEMU)

```bash
# Chạy unit tests
cargo test --workspace

# Kiểm tra môi trường Linux (KVM, OVMF, QEMU, IOMMU)
cargo run -p vm-cli -- env-check

# Khởi tạo VM Lab mới với preset Dell XPS 15, mức Stealth Paranoid
cargo run -p vm-cli -- init Win11-Sample01 --os win11 --preset dell-xps --stealth paranoid --ram 8192 --cores 4

# Kiểm tra điểm Stealth Audit
cargo run -p vm-cli -- audit vms/Win11-Sample01/vm.toml

# Xem câu lệnh qemu-system-x86_64 sinh ra
cargo run -p vm-cli -- cmdline vms/Win11-Sample01/vm.toml
```

---

## Tính năng Giai đoạn 2 (`vm-qmp` — Đã hoàn thành)

1. **`QmpClient` (`crates/vm-qmp/src/client.rs`)**:
   - Giao tiếp bất đồng bộ qua Unix Domain Socket (`connect_unix`, `connect_unix_with_retry`) với handshake `qmp_capabilities`.
   - Multiplex request/response theo `id` và phát sự kiện thời gian thực (`SHUTDOWN`, `STOP`, `RESUME`, `JOB_STATUS_CHANGE`, `DEVICE_TRAY_MOVED`, ...) qua `tokio::sync::broadcast`.
   - Điều khiển nguồn: `query_status`, `system_powerdown`, `quit`, `stop`, `cont`, `system_reset`.
   - Hot-plug: `insert_iso` (`blockdev-change-medium`), `eject_cdrom`, `device_add` / `device_del`.
   - Snapshot động (RAM + disk): `snapshot_save`, `snapshot_load`, `snapshot_delete` tự động dò `qcow2` node-name qua `query-block` và chờ `JOB_STATUS_CHANGE`.
2. **`SnapshotTree` & `VmLifecycleManager` (`snapshot_tree.rs`, `lifecycle.rs`)**:
   - Quản lý cây snapshot phân nhánh lưu tại `<vm_dir>/snapshots.toml`.
   - Lệnh CLI mới: `cawere start`, `cawere power`, `cawere iso`, `cawere snapshot-tree`, `cawere events`.

---

## Tính năng Giai đoạn 3 (`vm-gui` — Tauri v2 Desktop Workstation)

1. **Giao diện 3 vùng chuẩn VMware Workstation (`crates/vm-gui/ui/`)**:
   - **Top Toolbar**: Power On / Shut Down / Power Off / Pause-Resume / Reset, Take Snapshot, Revert Clean, Snapshot Tree, VM Settings, Clone, Fit Guest, Full Screen, **Cập nhật**, **GitHub / Liên hệ**.
   - **Left VM Library Sidebar**: Phân nhóm theo thư mục, hiển thị trạng thái, Stealth badge, nút `+ Create a New Virtual Machine` (Wizard tạo VM).
   - **Main Viewport**: Tab `Home` (Host status + Liên hệ & Cập nhật), Tab Summary + Notes, Tab Console VNC nhúng trực tiếp qua WebSocket bridge (`crates/vm-gui/src/console_bridge.rs` + `ui/vnc.js`) hỗ trợ `Ctrl+Alt` nhả chuột và Hot-plug/Eject ISO.
2. **Trình kiểm tra cập nhật & Thông tin liên hệ GitHub (`crates/vm-gui/src/updater.rs`)**:
   - Kiểm tra phiên bản mới từ GitHub Releases (`nguyenchicong035/CAwere`), so sánh SemVer, hiển thị Changelog và tải asset.
   - Hiển thị thông tin tác giả **CongDev** (`https://github.com/nguyenchicong035`), **Dịch vụ mạng xã hội Nguyễn Chí Công**, `Cong.Profile`, Hotline `0333532607 - 0814923222`.

### Chạy GUI trên Linux (Tauri v2)
```bash
# Cài các gói hệ thống cần thiết cho Tauri v2 trên Debian/Ubuntu:
sudo apt install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev

# Khởi chạy ứng dụng Desktop CAwere
cargo run -p vm-gui
```

---

## Tính năng Giai đoạn 4 (Virtual Network Editor, USB/VFIO & Release CI)

1. **Virtual Network Editor (`crates/vm-core/src/network.rs` + GUI Modal)**:
   - Quản lý các profile `vmnet0` (Bridged), `vmnet1` (Host-Only), `vmnet8` (NAT), `lab-isolated` lưu tại `networks.toml`.
   - Tự động sinh script `ip` / `tuntap` / `nftables` (`build_network_up_script`, `build_network_down_script`) và quét card mạng Host Linux (`/sys/class/net`).
2. **USB & VFIO / IOMMU Device Discovery (`crates/vm-core/src/devices.rs` + GUI & CLI)**:
   - Quét USB vật lý (`/sys/bus/usb/devices`) và hỗ trợ **Live Hot-Plug USB** vào VM đang chạy qua QMP `device_add` / `device_del` (`cawere usb-hotplug`, nút `Live Hot-Plug` trong VM Settings).
   - Quét PCI & nhóm IOMMU (`/sys/bus/pci/devices`, `/sys/kernel/iommu_groups`) kiểm tra trạng thái driver `vfio-pci`.
3. **Báo cáo Audit, CI/CD & Cài đặt Linux**:
   - Xuất báo cáo **Stealth Audit Markdown** trực tiếp từ GUI.
   - Workflow [ci-release.yml](.github/workflows/ci-release.yml) tự động chạy `cargo test --workspace`, build binary Linux và phát hành GitHub Release khi push tag `v*` (đồng bộ trực tiếp với trình kiểm tra cập nhật trong `vm-gui`).
   - Script cài đặt Linux Desktop: [scripts/install-linux.sh](scripts/install-linux.sh).

---

## Tính năng Giai đoạn 5 (OVMF Stealth Patcher, Guest RAM Forensics & Live Event Stream)

1. **OVMF Firmware String Auditor & Patcher (`crates/vm-core/src/ovmf_patch.rs`)**:
   - Quét cả chuỗi ASCII và UTF-16LE (`QEMU`, `BOCHS`, `BXPC`, `OVMF`, `EDK II`, `Red Hat`) trong `OVMF_CODE.fd` và tạo bản sao vá đồng độ dài (`OVMF_CODE_STEALTH.fd`) bảo toàn cấu trúc firmware.
   - Hỗ trợ cả qua GUI (tab Stealth Audit) lẫn CLI (`cawere ovmf-audit <ovmf_code.fd> --patch-to <out.fd>`).
2. **Guest RAM Forensics (`dump-guest-memory` & `query-dump`)**:
   - Thêm `QmpClient::dump_guest_memory` / `query_dump` (`elf`, `win-dmp`, `kdump-zlib`), nút **🧠 Dump RAM** trên thanh Console của GUI và lệnh `cawere memdump <vm.toml> <out.elf>`.
3. **Live Lab QMP Event Stream trong GUI**:
   - `vm-gui` stream sự kiện QMP (`SHUTDOWN`, `STOP`, `RESUME`, `RESET`, `JOB_STATUS_CHANGE`) theo thời gian thực tới frontend qua Tauri event `vm-event`, tự cập nhật trạng thái VM trên Sidebar.

---

## Tính năng Giai đoạn 6 (Malware Detonation Lab & PCAP Bundle Orchestrator)

1. **Automated Detonation Orchestrator (`crates/vm-core/src/lab.rs` + `VmLifecycleManager::execute_detonation`)**:
   - Quy trình khép kín 1-click: Revert snapshot sạch → Bắt gói tin mạng qua `tcpdump` (`capture.pcap`) → Thu thập luồng sự kiện QMP trong thời gian quan sát → Tùy chọn chụp RAM (`memdump.elf`) → Tự động Revert về snapshot sạch → Xuất bundle `report.json` + `report.md` tại `<vm_dir>/runs/<run_id>/`.
   - Hỗ trợ cả qua GUI (**☣ Detonation Lab** trên Top Toolbar) và CLI (`cawere detonate <vm.toml> --label sample01 --duration 60 --snapshot Clean-OS --pcap-iface cawere-ho0 --dump-ram --auto-revert`).
2. **`.gitignore` chuẩn hóa cho repo Rust + QEMU/KVM**: Loại trừ `/target/`, `*.qcow2`, `*.fd`, `*.elf`, `*.pcap`, `*.sock`, `vms/`.
