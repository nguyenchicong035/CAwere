use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Pair of OVMF UEFI firmware binaries (`CODE` read-only + `VARS` NVRAM template).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvmfPair {
    pub distro_hint: String,
    pub code_path: PathBuf,
    pub vars_template_path: PathBuf,
}

/// Diagnostic summary of the host Linux virtualization capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvReport {
    pub host_os: String,
    pub is_linux: bool,
    pub is_root: Option<bool>,
    pub kvm_available: bool,
    pub kvm_detail: String,
    pub qemu_system_x86_64: Option<PathBuf>,
    pub qemu_version: Option<String>,
    pub qemu_img: Option<PathBuf>,
    pub qemu_img_version: Option<String>,
    pub ovmf_candidates: Vec<OvmfPair>,
    pub iommu_enabled: bool,
    pub vfio_ready: bool,
    pub cpu_vendor: Option<String>,
    pub cpu_model: Option<String>,
    pub total_ram_mb: Option<u64>,
    pub recommendations: Vec<String>,
}

impl EnvReport {
    /// Returns `true` when the Linux host can launch hardware-accelerated QEMU/KVM VMs.
    pub fn ready_for_kvm_launch(&self) -> bool {
        self.is_linux
            && self.kvm_available
            && self.qemu_system_x86_64.is_some()
            && self.qemu_img.is_some()
    }

    /// Returns `true` when the current host (Linux KVM or Windows WHPX/TCG) can launch VMs.
    pub fn ready_for_launch(&self) -> bool {
        self.qemu_system_x86_64.is_some()
            && self.qemu_img.is_some()
            && (!self.is_linux || self.kvm_available)
    }
}

/// Resolves the `qemu-system-x86_64` executable path across `PATH` and standard install dirs.
pub fn resolve_qemu_system_binary() -> PathBuf {
    find_executable("qemu-system-x86_64").unwrap_or_else(|| PathBuf::from("qemu-system-x86_64"))
}

/// Resolves the `qemu-img` executable path across `PATH` and standard install dirs.
pub fn resolve_qemu_img_binary() -> PathBuf {
    find_executable("qemu-img").unwrap_or_else(|| PathBuf::from("qemu-img"))
}

/// Checks Linux host readiness for KVM, OVMF UEFI, QEMU CLI, IOMMU/VFIO, and CPU/RAM.
pub struct LinuxEnvChecker;

impl LinuxEnvChecker {
    pub fn check() -> EnvReport {
        let host_os = env::consts::OS.to_string();
        let is_linux = cfg!(target_os = "linux");

        let qemu_system_x86_64 = find_executable("qemu-system-x86_64");
        let qemu_version = qemu_system_x86_64.as_deref().and_then(probe_version);

        let qemu_img = find_executable("qemu-img");
        let qemu_img_version = qemu_img.as_deref().and_then(probe_version);

        if !is_linux {
            let ovmf_candidates = discover_windows_ovmf_pairs(qemu_system_x86_64.as_deref());
            let mut recommendations = Vec::new();
            if cfg!(target_os = "windows") {
                if qemu_system_x86_64.is_none() || qemu_img.is_none() {
                    recommendations.push(
                        "Cài QEMU for Windows (winget install SoftwareFreedomConservancy.QEMU hoặc tải từ https://qemu.weilnetz.de/w64/) vào C:\\Program Files\\qemu.".into(),
                    );
                }
                if ovmf_candidates.is_empty() {
                    recommendations.push(
                        "Không tìm thấy edk2-x86_64-code.fd / edk2-i386-vars.fd trong thư mục share\\ của QEMU; UEFI OVMF sẽ tạm tắt nếu thiếu.".into(),
                    );
                }
                recommendations.push(
                    "Trên Windows, CAwere dùng WHPX (nếu bật Windows Hypervisor Platform) hoặc TCG, và dùng QMP/VNC qua TCP 127.0.0.1 thay cho Unix socket.".into(),
                );
            } else {
                recommendations.push(
                    "Run CAwere on a Linux host with KVM enabled (or on Windows with QEMU installed).".into(),
                );
            }

            let cpu_model = env::var("PROCESSOR_IDENTIFIER").ok();

            return EnvReport {
                host_os: host_os.clone(),
                is_linux: false,
                is_root: None,
                kvm_available: false,
                kvm_detail: if cfg!(target_os = "windows") {
                    "Windows Host: dùng WHPX (Hyper-V Platform) hoặc TCG (không dùng /dev/kvm)".into()
                } else {
                    format!("Host OS is '{host_os}'; /dev/kvm and VFIO checks require Linux.")
                },
                qemu_system_x86_64,
                qemu_version,
                qemu_img,
                qemu_img_version,
                ovmf_candidates,
                iommu_enabled: false,
                vfio_ready: false,
                cpu_vendor: None,
                cpu_model,
                total_ram_mb: None,
                recommendations,
            };
        }

        let (is_root, kvm_available, kvm_detail) = check_kvm_and_user();
        let ovmf_candidates = discover_ovmf_pairs();
        let iommu_enabled = check_iommu_groups();
        let vfio_ready = Path::new("/dev/vfio/vfio").exists()
            || Path::new("/sys/module/vfio_pci").exists();
        let (cpu_vendor, cpu_model) = read_cpu_info();
        let total_ram_mb = read_total_ram_mb();

        let mut recommendations = Vec::new();
        if !kvm_available {
            recommendations.push(
                "Ensure hardware virtualization (VT-x/AMD-V) is enabled in BIOS and your user belongs to the 'kvm' group (`sudo usermod -aG kvm $USER`).".into(),
            );
        }
        if qemu_system_x86_64.is_none() {
            recommendations.push(
                "Install QEMU x86_64 system emulator (e.g., `qemu-system-x86` on Ubuntu/Debian or `qemu-desktop` on Arch).".into(),
            );
        }
        if qemu_img.is_none() {
            recommendations.push("Install `qemu-utils` / `qemu-img` for qcow2 & snapshot management.".into());
        }
        if ovmf_candidates.is_empty() {
            recommendations.push(
                "Install OVMF UEFI firmware (`ovmf` on Debian/Ubuntu, `edk2-ovmf` on Arch/Fedora) for stealth UEFI booting.".into(),
            );
        }
        if !iommu_enabled {
            recommendations.push(
                "IOMMU groups not detected; add `intel_iommu=on` or `amd_iommu=on` + `iommu=pt` to kernel parameters if you plan to use VFIO PCI passthrough.".into(),
            );
        }

        EnvReport {
            host_os,
            is_linux: true,
            is_root: Some(is_root),
            kvm_available,
            kvm_detail,
            qemu_system_x86_64,
            qemu_version,
            qemu_img,
            qemu_img_version,
            ovmf_candidates,
            iommu_enabled,
            vfio_ready,
            cpu_vendor,
            cpu_model,
            total_ram_mb,
            recommendations,
        }
    }

    /// Copies the distro's read-only OVMF VARS template into `vm_dir/OVMF_VARS.fd`
    /// so each VM maintains isolated UEFI variables.
    pub fn provision_vm_ovmf_vars(pair: &OvmfPair, vm_dir: impl AsRef<Path>) -> Result<PathBuf> {
        let vm_dir = vm_dir.as_ref();
        fs::create_dir_all(vm_dir)?;
        let dst = vm_dir.join("OVMF_VARS.fd");
        if !pair.vars_template_path.exists() {
            return Err(CoreError::InvalidConfig(format!(
                "OVMF VARS template does not exist: {}",
                pair.vars_template_path.display()
            )));
        }
        fs::copy(&pair.vars_template_path, &dst)?;
        Ok(dst)
    }
}

#[cfg(target_os = "linux")]
fn check_kvm_and_user() -> (bool, bool, String) {
    use nix::unistd::{access, geteuid, AccessFlags};

    let is_root = geteuid().is_root();
    let kvm_path = Path::new("/dev/kvm");
    if !kvm_path.exists() {
        return (
            is_root,
            false,
            "/dev/kvm does not exist (KVM kernel module not loaded or CPU virtualization disabled)".into(),
        );
    }

    match access(kvm_path, AccessFlags::R_OK | AccessFlags::W_OK) {
        Ok(()) => (is_root, true, "/dev/kvm is present and read/write accessible".into()),
        Err(err) => (
            is_root,
            false,
            format!("/dev/kvm exists but lacks R/W permission for current user: {err}"),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn check_kvm_and_user() -> (bool, bool, String) {
    (false, false, "Not running on Linux".into())
}

fn discover_ovmf_pairs() -> Vec<OvmfPair> {
    const CANDIDATES: &[(&str, &str, &str)] = &[
        (
            "Arch / Manjaro (4M)",
            "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
            "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
        ),
        (
            "Arch / Manjaro",
            "/usr/share/edk2/x64/OVMF_CODE.fd",
            "/usr/share/edk2/x64/OVMF_VARS.fd",
        ),
        (
            "Debian / Ubuntu (4M)",
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/OVMF/OVMF_VARS_4M.fd",
        ),
        (
            "Debian / Ubuntu",
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/OVMF/OVMF_VARS.fd",
        ),
        (
            "Fedora / RHEL",
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        ),
        (
            "openSUSE",
            "/usr/share/qemu/ovmf-x86_64-code.bin",
            "/usr/share/qemu/ovmf-x86_64-vars.bin",
        ),
    ];

    CANDIDATES
        .iter()
        .filter_map(|(hint, code, vars)| {
            let code_path = PathBuf::from(code);
            let vars_path = PathBuf::from(vars);
            if code_path.exists() && vars_path.exists() {
                Some(OvmfPair {
                    distro_hint: (*hint).to_string(),
                    code_path,
                    vars_template_path: vars_path,
                })
            } else {
                None
            }
        })
        .collect()
}

fn check_iommu_groups() -> bool {
    let dir = Path::new("/sys/kernel/iommu_groups");
    fs::read_dir(dir)
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
}

fn read_cpu_info() -> (Option<String>, Option<String>) {
    let Ok(raw) = fs::read_to_string("/proc/cpuinfo") else {
        return (None, None);
    };
    parse_cpuinfo(&raw)
}

pub fn parse_cpuinfo(raw: &str) -> (Option<String>, Option<String>) {
    let mut vendor = None;
    let mut model = None;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key == "vendor_id" && vendor.is_none() {
                vendor = Some(val.to_string());
            } else if key == "model name" && model.is_none() {
                model = Some(val.to_string());
            }
            if vendor.is_some() && model.is_some() {
                break;
            }
        }
    }
    (vendor, model)
}

fn read_total_ram_mb() -> Option<u64> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    parse_meminfo_total_mb(&raw)
}

pub fn parse_meminfo_total_mb(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

fn discover_windows_ovmf_pairs(qemu_bin: Option<&Path>) -> Vec<OvmfPair> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(bin) = qemu_bin {
        if let Some(parent) = bin.parent() {
            dirs.push(parent.join("share"));
            dirs.push(parent.to_path_buf());
        }
    }
    dirs.push(PathBuf::from(r"C:\Program Files\qemu\share"));
    dirs.push(PathBuf::from(r"C:\Program Files (x86)\qemu\share"));

    let pairs = [
        ("QEMU Windows EDK2", "edk2-x86_64-code.fd", "edk2-i386-vars.fd"),
        ("QEMU Windows EDK2 (OVMF)", "OVMF_CODE.fd", "OVMF_VARS.fd"),
    ];

    let mut out = Vec::new();
    for dir in dirs {
        for (hint, code_name, vars_name) in pairs {
            let code_path = dir.join(code_name);
            let vars_path = dir.join(vars_name);
            if code_path.is_file()
                && vars_path.is_file()
                && !out.iter().any(|p: &OvmfPair| p.code_path == code_path)
            {
                out.push(OvmfPair {
                    distro_hint: hint.to_string(),
                    code_path,
                    vars_template_path: vars_path,
                });
            }
        }
    }
    out
}

fn find_executable(name: &str) -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
            #[cfg(windows)]
            {
                let exe_candidate = dir.join(format!("{name}.exe"));
                if exe_candidate.is_file() {
                    return Some(exe_candidate);
                }
            }
        }
    }

    #[cfg(windows)]
    {
        for dir in [
            r"C:\Program Files\qemu",
            r"C:\Program Files (x86)\qemu",
            r"C:\msys64\ucrt64\bin",
            r"C:\msys64\mingw64\bin",
        ] {
            let exe_candidate = Path::new(dir).join(format!("{name}.exe"));
            if exe_candidate.is_file() {
                return Some(exe_candidate);
            }
        }
    }

    None
}

fn probe_version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .map(|s| s.trim().to_string())
}
