import { EmbeddedVncClient } from "./vnc.js";

const { invoke } = window.__TAURI__.core;
const listenEvent = window.__TAURI__?.event?.listen;
const openUrl = window.__TAURI__?.opener?.openUrl;

const state = {
  hostEnv: null,
  contact: null,
  updateInfo: null,
  libraryRoot: "",
  vms: [],
  openTabs: ["home"],
  activeTab: "home",
  selectedVmId: null,
  vncClients: new Map(),
  activeSettingsTab: "hardware",
  editingVm: null,
  eventLog: [],
};

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 8000);
}

function getSelectedVm() {
  return state.vms.find((v) => v.id === state.selectedVmId) || null;
}

function openExternal(url) {
  if (openUrl) {
    openUrl(url).catch(() => window.open(url, "_blank"));
  } else {
    window.open(url, "_blank");
  }
}

async function init() {
  bindEvents();
  if (listenEvent) {
    listenEvent("vm-event", async ({ payload }) => {
      state.eventLog.unshift({
        time: new Date().toLocaleTimeString(),
        vmId: payload.vm_id,
        event: payload.event,
        detail: payload.detail,
      });
      if (state.eventLog.length > 40) state.eventLog.pop();
      if (["SHUTDOWN", "STOP", "RESUME", "RESET"].includes(payload.event)) {
        await refreshLibrary();
      } else if (state.activeTab === "home") {
        renderViewport();
      }
    });
  }
  await Promise.all([refreshHostEnv(), refreshContact(), refreshLibrary()]);
  renderAll();
}

async function refreshHostEnv() {
  try {
    state.hostEnv = await invoke("get_host_env");
  } catch (e) {
    showToast(`Lỗi kiểm tra host: ${e}`);
  }
}

async function refreshContact() {
  try {
    state.contact = await invoke("get_contact_info");
  } catch (e) {
    showToast(`Lỗi nạp thông tin liên hệ: ${e}`);
  }
}

async function refreshLibrary(customRoot = null) {
  try {
    const res = await invoke("list_vms", { libraryRoot: customRoot });
    state.libraryRoot = res.library_root;
    state.vms = res.vms;
    if (state.selectedVmId && !state.vms.some((v) => v.id === state.selectedVmId)) {
      state.selectedVmId = null;
    }
    renderAll();
  } catch (e) {
    showToast(`Lỗi tải VM Library: ${e}`);
  }
}

function renderAll() {
  renderSidebar();
  renderTabs();
  renderViewport();
  renderToolbarAndStatus();
}

function renderToolbarAndStatus() {
  const vm = getSelectedVm();
  const running = vm && vm.status === "running";
  const paused = vm && vm.status === "paused";
  const active = running || paused;

  document.getElementById("btn-power-on").disabled = !vm || active;
  document.getElementById("btn-shutdown").disabled = !active;
  document.getElementById("btn-power-off").disabled = !active;
  document.getElementById("btn-suspend").disabled = !active;
  document.getElementById("btn-reset").disabled = !active;
  document.getElementById("btn-take-snap").disabled = !active;
  document.getElementById("btn-revert-clean").disabled = !active;
  document.getElementById("btn-snap-tree").disabled = !vm;
  document.getElementById("btn-settings").disabled = !vm;
  document.getElementById("btn-clone").disabled = !vm;
  document.getElementById("btn-detonate").disabled = !active;

  const pills = document.getElementById("status-pills");
  if (!vm) {
    pills.innerHTML = `<span>Library: <strong class="mono">${escapeHtml(state.libraryRoot)}</strong></span><span>Tổng VM: <strong>${state.vms.length}</strong></span>`;
    return;
  }

  const net = vm.config.networks[0];
  const netLabel = net ? `${net.mode.type.toUpperCase()} (${net.mac_address})` : "No NIC";
  const strict = vm.config.stealth.strict_sandbox.enabled ? "LOCKED" : "OPEN";
  pills.innerHTML = `
    <span>VM: <strong>${escapeHtml(vm.name)}</strong> (${vm.status})</span>
    <span>Disk: <strong>${vm.config.disks[0]?.bus?.toUpperCase() || "None"}</strong></span>
    <span>NIC: <strong class="mono">${escapeHtml(netLabel)}</strong></span>
    <span>Stealth: <strong>${vm.stealth_level.toUpperCase()} (${vm.audit_score}/100)</strong></span>
    <span>Strict Sandbox: <strong>${strict}</strong></span>
  `;
}

function renderSidebar() {
  const list = document.getElementById("vm-library-list");
  if (state.vms.length === 0) {
    list.innerHTML = `<div style="padding:12px;color:var(--text-secondary);">Chưa có VM nào trong <span class="mono">${escapeHtml(state.libraryRoot)}</span>.<br/><br/>Nhấn <b>+ Create a New Virtual Machine</b> để tạo lab mới.</div>`;
    return;
  }

  const groups = new Map();
  for (const vm of state.vms) {
    if (!groups.has(vm.folder)) groups.set(vm.folder, []);
    groups.get(vm.folder).push(vm);
  }

  let html = "";
  for (const [folder, items] of groups.entries()) {
    html += `<div class="folder-group"><div class="folder-label">📁 ${escapeHtml(folder)} (${items.length})</div>`;
    for (const vm of items) {
      const activeCls = vm.id === state.selectedVmId ? "active" : "";
      html += `
        <div class="vm-item ${activeCls}" data-vm-id="${vm.id}">
          <div class="vm-item-top">
            <span class="status-dot ${vm.status}"></span>
            <span>${escapeHtml(vm.name)}</span>
          </div>
          <div class="vm-item-meta">
            <span>${escapeHtml(vm.os_type)} • ${vm.config.memory.size_mb} MB</span>
            <span class="badge ${vm.stealth_level}">${vm.stealth_level}</span>
          </div>
        </div>
      `;
    }
    html += `</div>`;
  }
  list.innerHTML = html;

  list.querySelectorAll(".vm-item").forEach((el) => {
    el.addEventListener("click", () => selectVm(el.dataset.vmId));
  });
}

function selectVm(vmId) {
  state.selectedVmId = vmId;
  if (!state.openTabs.includes(vmId)) {
    state.openTabs.push(vmId);
  }
  state.activeTab = vmId;
  renderAll();
}

function renderTabs() {
  const bar = document.getElementById("tab-bar");
  bar.innerHTML = state.openTabs
    .map((tabId) => {
      const isHome = tabId === "home";
      const vm = isHome ? null : state.vms.find((v) => v.id === tabId);
      const label = isHome ? "🏠 Home" : vm ? vm.name : "VM";
      const active = state.activeTab === tabId ? "active" : "";
      const closeBtn = isHome ? "" : `<span class="tab-close" data-close-tab="${tabId}">×</span>`;
      return `<div class="tab ${active}" data-tab="${tabId}"><span>${escapeHtml(label)}</span>${closeBtn}</div>`;
    })
    .join("");

  bar.querySelectorAll(".tab").forEach((el) => {
    el.addEventListener("click", (e) => {
      if (e.target.dataset.closeTab) {
        const id = e.target.dataset.closeTab;
        state.openTabs = state.openTabs.filter((t) => t !== id);
        if (state.activeTab === id) {
          state.activeTab = state.openTabs[state.openTabs.length - 1] || "home";
        }
        renderAll();
        return;
      }
      state.activeTab = el.dataset.tab;
      if (state.activeTab !== "home") state.selectedVmId = state.activeTab;
      renderAll();
    });
  });
}

function renderViewport() {
  const view = document.getElementById("tab-content");
  if (state.activeTab === "home") {
    renderHomeView(view);
    return;
  }

  const vm = state.vms.find((v) => v.id === state.activeTab);
  if (!vm) {
    view.innerHTML = "<p>Không tìm thấy máy ảo.</p>";
    return;
  }

  if (vm.status === "running" || vm.status === "paused") {
    renderConsoleView(view, vm);
  } else {
    renderSummaryView(view, vm);
  }
}

function renderHomeView(container) {
  const env = state.hostEnv;
  const c = state.contact;
  const upd = state.updateInfo;

  let updateSummary = `<span style="color:var(--text-secondary)">Chưa kiểm tra cập nhật trong phiên này.</span>`;
  if (upd) {
    if (upd.status === "update_available") {
      updateSummary = `<span style="color:var(--green)">Có bản mới: <b>v${escapeHtml(upd.latest_version)}</b> (hiện tại v${escapeHtml(upd.current_version)})</span>`;
    } else if (upd.status === "up_to_date") {
      updateSummary = `<span style="color:#93c5fd">Đang ở phiên bản mới nhất (v${escapeHtml(upd.current_version)})</span>`;
    } else {
      updateSummary = `<span style="color:var(--amber)">Repository chưa có release tag (v${escapeHtml(upd.current_version)})</span>`;
    }
  }

  container.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <h3>Tổng quan Host (${escapeHtml(env?.host_os || "...")}) &amp; QEMU</h3>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">Host OS</span><span class="kv-val mono">${escapeHtml(env?.host_os || "...")}</span></div>
          <div class="kv-row"><span class="kv-key">Tăng tốc ảo hóa</span><span class="kv-val">${env?.kvm_available ? "✅ KVM sẵn sàng" : env?.is_linux === false ? "⚡ " + escapeHtml(env?.kvm_detail || "WHPX/TCG") : "⚠ " + escapeHtml(env?.kvm_detail || "N/A")}</span></div>
          <div class="kv-row"><span class="kv-key">QEMU x86_64</span><span class="kv-val mono">${escapeHtml(env?.qemu_version || "Chưa cài")}</span></div>
          <div class="kv-row"><span class="kv-key">OVMF UEFI Firmware</span><span class="kv-val">${env?.ovmf_candidates?.length || 0} cặp tìm thấy</span></div>
          <div class="kv-row"><span class="kv-key">IOMMU / VFIO</span><span class="kv-val">IOMMU=${Boolean(env?.iommu_enabled)} | VFIO=${Boolean(env?.vfio_ready)}</span></div>
          <div class="kv-row"><span class="kv-key">Host CPU / RAM</span><span class="kv-val">${escapeHtml(env?.cpu_model || "N/A")} (${env?.total_ram_mb || "?"} MB)</span></div>
        </div>
        <div style="display:flex;gap:8px;margin-top:6px;">
          <button id="home-new-vm" class="primary">+ Tạo VM Lab mới</button>
          <button id="home-refresh-env">↻ Kiểm tra lại Host</button>
        </div>
      </div>

      <div class="card">
        <h3>Thông tin liên hệ GitHub &amp; Cập nhật</h3>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">Tác giả</span><span class="kv-val"><strong>${escapeHtml(c?.author_name || "CongDev")}</strong> (@${escapeHtml(c?.github_login || "nguyenchicong035")})</span></div>
          <div class="kv-row"><span class="kv-key">GitHub Profile</span><span class="kv-val"><a href="#" id="link-gh-profile" style="color:#60a5fa">${escapeHtml(c?.github_profile_url || "")}</a></span></div>
          <div class="kv-row"><span class="kv-key">Repository</span><span class="kv-val"><a href="#" id="link-gh-repo" style="color:#60a5fa">${escapeHtml(c?.repo_url || "")}</a></span></div>
          <div class="kv-row"><span class="kv-key">Đơn vị</span><span class="kv-val">${escapeHtml(c?.company || "")}</span></div>
          <div class="kv-row"><span class="kv-key">Website / Profile</span><span class="kv-val">${escapeHtml(c?.website || "")}</span></div>
          <div class="kv-row"><span class="kv-key">Hotline hỗ trợ</span><span class="kv-val mono">${escapeHtml(c?.hotline || "")}</span></div>
          <div class="kv-row"><span class="kv-key">Trạng thái phiên bản</span><span class="kv-val">${updateSummary}</span></div>
        </div>
        <div style="display:flex;gap:8px;margin-top:6px;">
          <button id="home-check-update" class="primary">⬇ Kiểm tra cập nhật</button>
          <button id="home-open-about">Chi tiết &amp; Changelog</button>
        </div>
      </div>

      <div class="card" style="grid-column: 1 / -1;">
        <h3>Live Lab QMP Event Stream (${state.eventLog.length})</h3>
        <div class="kv-list" style="max-height:140px;overflow-y:auto;">
          ${
            state.eventLog.length
              ? state.eventLog
                  .map(
                    (ev) =>
                      `<div class="kv-row"><span class="kv-key mono">${escapeHtml(ev.time)} • ${escapeHtml(ev.event)}</span><span class="kv-val mono">${escapeHtml(ev.detail)}</span></div>`
                  )
                  .join("")
              : `<span style="color:var(--text-secondary);">Chưa có sự kiện QMP nào (khởi động VM để theo dõi SHUTDOWN, RESET, JOB_STATUS_CHANGE theo thời gian thực).</span>`
          }
        </div>
      </div>
    </div>
  `;

  document.getElementById("home-new-vm").onclick = () => openModal("modal-new-vm");
  document.getElementById("home-refresh-env").onclick = async () => {
    await refreshHostEnv();
    renderViewport();
    showToast("Đã cập nhật thông tin Host");
  };
  document.getElementById("home-check-update").onclick = () => runUpdateCheck(true);
  document.getElementById("home-open-about").onclick = () => openAboutModal();
  document.getElementById("link-gh-profile").onclick = (e) => {
    e.preventDefault();
    openExternal(c.github_profile_url);
  };
  document.getElementById("link-gh-repo").onclick = (e) => {
    e.preventDefault();
    openExternal(c.repo_url);
  };
}

function renderSummaryView(container, vm) {
  const cfg = vm.config;
  const net = cfg.networks[0];
  container.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <h3>Thông số phần cứng — ${escapeHtml(vm.name)}</h3>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">UUID</span><span class="kv-val mono">${vm.id}</span></div>
          <div class="kv-row"><span class="kv-key">Guest OS</span><span class="kv-val">${vm.os_type}</span></div>
          <div class="kv-row"><span class="kv-key">CPU</span><span class="kv-val">${cfg.cpu.sockets} socket × ${cfg.cpu.cores} cores × ${cfg.cpu.threads} threads</span></div>
          <div class="kv-row"><span class="kv-key">Memory</span><span class="kv-val">${cfg.memory.size_mb} MB</span></div>
          <div class="kv-row"><span class="kv-key">Disk 0</span><span class="kv-val mono">${escapeHtml(cfg.disks[0]?.path || "None")} (${cfg.disks[0]?.bus})</span></div>
          <div class="kv-row"><span class="kv-key">Network</span><span class="kv-val mono">${net ? `${net.mode.type} / ${net.model} / ${net.mac_address}` : "None"}</span></div>
          <div class="kv-row"><span class="kv-key">Display</span><span class="kv-val mono">${vm.display_backend} (${escapeHtml(vm.display_endpoint)})</span></div>
        </div>
        <div style="display:flex;gap:8px;margin-top:6px;">
          <button id="sum-power-on" class="success">▶ Power On Virtual Machine</button>
          <button id="sum-open-settings">⚙ Edit VM Settings</button>
        </div>
      </div>

      <div class="card">
        <h3>Anti-Fingerprinting &amp; Ghi chú (Notes)</h3>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">Stealth Preset</span><span class="kv-val">${vm.preset} (${vm.stealth_level})</span></div>
          <div class="kv-row"><span class="kv-key">Điểm Stealth Audit</span><span class="kv-val"><strong>${vm.audit_score} / 100</strong></span></div>
          <div class="kv-row"><span class="kv-key">SMBIOS Spoof</span><span class="kv-val">${escapeHtml(cfg.stealth.smbios.manufacturer)} ${escapeHtml(cfg.stealth.smbios.product_name)}</span></div>
          <div class="kv-row"><span class="kv-key">CPUID / Hyper-V</span><span class="kv-val">kvm=off: ${cfg.stealth.cpu.hide_hypervisor_bit} | vendor=${escapeHtml(cfg.stealth.cpu.hv_vendor_id)}</span></div>
          <div class="kv-row"><span class="kv-key">Strict Sandbox</span><span class="kv-val">${cfg.stealth.strict_sandbox.enabled ? "🔒 Đã khóa Clipboard & Shared Folders" : "🔓 Mở"}</span></div>
        </div>
        <div class="form-field" style="margin-top:4px;">
          <label>Ghi chú Lab (Notes)</label>
          <textarea id="vm-notes-input" rows="4">${escapeHtml(cfg.notes || "")}</textarea>
        </div>
        <div>
          <button id="btn-save-notes" class="primary">💾 Lưu Notes</button>
        </div>
      </div>
    </div>
  `;

  document.getElementById("sum-power-on").onclick = () => runPowerAction("start");
  document.getElementById("sum-open-settings").onclick = () => openSettingsModal();
  document.getElementById("btn-save-notes").onclick = async () => {
    const updated = structuredClone(vm.config);
    updated.notes = document.getElementById("vm-notes-input").value;
    await invoke("save_vm_config", { configPath: vm.config_path, vm: updated });
    await refreshLibrary();
    showToast("Đã lưu ghi chú VM");
  };
}

async function renderConsoleView(container, vm) {
  container.innerHTML = `
    <div class="console-wrap">
      <div class="console-bar">
        <span id="console-status" style="color:var(--text-secondary);">Đang khởi tạo console (${vm.display_backend})...</span>
        <div style="flex:1"></div>
        <input id="hotplug-iso-path" placeholder="/path/to/sample_tools.iso" style="width:240px;" />
        <button id="btn-hotplug-iso">💿 Mount ISO</button>
        <button id="btn-eject-iso">⏏ Eject</button>
        <button id="btn-dump-ram" title="Chụp RAM Guest ra file ELF (Volatility3)">🧠 Dump RAM</button>
        <button id="btn-reconnect-console">🔄 Reconnect</button>
      </div>
      <div class="console-stage">
        <canvas id="vnc-canvas" tabindex="0"></canvas>
      </div>
    </div>
  `;

  document.getElementById("btn-dump-ram").onclick = async () => {
    try {
      showToast("Đang dump RAM Guest (dump-guest-memory)...");
      const path = await invoke("dump_vm_memory", {
        vmId: vm.id,
        outputPath: null,
        format: "elf",
        paging: false,
      });
      showToast(`Đã lưu RAM dump tại: ${path}`);
    } catch (e) {
      showToast(`Lỗi dump RAM: ${e}`);
    }
  };

  document.getElementById("btn-hotplug-iso").onclick = async () => {
    const isoPath = document.getElementById("hotplug-iso-path").value.trim();
    if (!isoPath) return showToast("Nhập đường dẫn file .iso trước");
    try {
      await invoke("hotplug_iso", { vmId: vm.id, isoPath });
      showToast("Đã gắn ISO vào ổ đĩa ảo cdrom0");
    } catch (e) {
      showToast(`Lỗi hot-plug ISO: ${e}`);
    }
  };

  document.getElementById("btn-eject-iso").onclick = async () => {
    try {
      await invoke("eject_iso", { vmId: vm.id });
      showToast("Đã tháo đĩa ISO");
    } catch (e) {
      showToast(`Lỗi eject ISO: ${e}`);
    }
  };

  const connect = async () => {
    try {
      const info = await invoke("open_console_bridge", { vmId: vm.id });
      document.getElementById("console-status").textContent = info.note;
      if (info.backend === "vnc" && info.ws_url) {
        const canvas = document.getElementById("vnc-canvas");
        const prevClient = state.vncClients.get(vm.id);
        if (prevClient) prevClient.disconnect();
        const client = new EmbeddedVncClient(
          canvas,
          (msg) => {
            const st = document.getElementById("console-status");
            if (st) st.textContent = msg;
          },
          () => showToast("Đã nhả chuột/bàn phím (Ctrl+Alt)")
        );
        state.vncClients.set(vm.id, client);
        client.connect(info.ws_url);
      }
    } catch (e) {
      const st = document.getElementById("console-status");
      if (st) st.textContent = `Console: ${e}`;
    }
  };

  document.getElementById("btn-reconnect-console").onclick = connect;
  await connect();
}

async function runPowerAction(action) {
  const vm = getSelectedVm();
  if (!vm) return;
  let actual = action;
  if (action === "suspend") {
    actual = vm.status === "paused" ? "cont" : "stop";
  }
  try {
    await invoke("power_action", { vmId: vm.id, action: actual });
    await refreshLibrary();
    showToast(`Đã gửi lệnh '${actual}' tới ${vm.name}`);
  } catch (e) {
    showToast(`Lỗi điều khiển nguồn: ${e}`);
  }
}

async function openSnapshotModal() {
  const vm = getSelectedVm();
  if (!vm) return;
  openModal("modal-snap-tree");
  await renderSnapshotTree(vm.id);
}

async function renderSnapshotTree(vmId) {
  const container = document.getElementById("snap-tree-container");
  try {
    const tree = await invoke("get_snapshot_tree", { vmId });
    if (!tree.nodes.length) {
      container.innerHTML = `<p style="color:var(--text-secondary)">Chưa có snapshot nào. Khởi động VM và bấm nút chụp phía trên.</p>`;
      return;
    }

    const renderBranch = (parentId, depth) => {
      const children = tree.nodes.filter((n) => n.parent_id === parentId);
      return children
        .map((n) => {
          const isCur = tree.current_snapshot_id === n.id;
          return `
            <div class="snap-node ${isCur ? "current" : ""}" style="margin-left:${depth * 22}px;">
              <div>
                <div><strong>${escapeHtml(n.name)}</strong> ${isCur ? '<span class="badge paranoid">CURRENT</span>' : ""}</div>
                <div style="font-size:11px;color:var(--text-secondary);">${escapeHtml(n.notes || "No notes")} • <span class="mono">${escapeHtml(n.qcow2_tag)}</span></div>
              </div>
              <div style="display:flex;gap:6px;">
                <button data-revert="${n.id}" class="success">⏪ Revert</button>
                <button data-del="${n.id}" class="danger">🗑</button>
              </div>
            </div>
            ${renderBranch(n.id, depth + 1)}
          `;
        })
        .join("");
    };

    container.innerHTML = renderBranch(null, 0);
    container.querySelectorAll("[data-revert]").forEach((btn) => {
      btn.onclick = async () => {
        try {
          await invoke("revert_snapshot", { vmId, snapshotId: btn.dataset.revert });
          await renderSnapshotTree(vmId);
          showToast("Đã khôi phục về snapshot đã chọn");
        } catch (e) {
          showToast(`Lỗi revert: ${e}`);
        }
      };
    });
    container.querySelectorAll("[data-del]").forEach((btn) => {
      btn.onclick = async () => {
        try {
          await invoke("delete_snapshot", { vmId, snapshotId: btn.dataset.del });
          await renderSnapshotTree(vmId);
          showToast("Đã xóa snapshot");
        } catch (e) {
          showToast(`Lỗi xóa snapshot: ${e}`);
        }
      };
    });
  } catch (e) {
    container.innerHTML = `<p style="color:var(--red)">Lỗi tải Snapshot Tree: ${escapeHtml(String(e))}</p>`;
  }
}

async function openSettingsModal() {
  const vm = getSelectedVm();
  if (!vm) return;
  state.editingVm = structuredClone(vm.config);
  openModal("modal-settings");
  await renderSettingsTab();
}

async function renderSettingsTab() {
  const panel = document.getElementById("settings-panel");
  const cfg = state.editingVm;
  const tab = state.activeSettingsTab;

  document.querySelectorAll(".settings-tab").forEach((b) => {
    b.classList.toggle("primary", b.dataset.stab === tab);
  });

  if (tab === "hardware") {
    const net = cfg.networks[0] || { mode: { type: "host_only" }, mac_address: "" };
    panel.innerHTML = `
      <div class="form-grid">
        <div class="form-field"><label>Tên VM</label><input id="set-name" value="${escapeHtml(cfg.name)}" /></div>
        <div class="form-field"><label>Thư mục</label><input id="set-folder" value="${escapeHtml(cfg.folder)}" /></div>
        <div class="form-field"><label>RAM (MB)</label><input id="set-ram" type="number" value="${cfg.memory.size_mb}" /></div>
        <div class="form-field"><label>vCPU Cores</label><input id="set-cores" type="number" value="${cfg.cpu.cores}" /></div>
        <div class="form-field">
          <label>Chế độ mạng ảo (Virtual Network)</label>
          <select id="set-net-mode">
            <option value="host_only" ${net.mode.type === "host_only" ? "selected" : ""}>Host-Only (Cô lập Lab)</option>
            <option value="nat" ${net.mode.type === "nat" ? "selected" : ""}>NAT (Internet qua Host)</option>
            <option value="isolated_lan" ${net.mode.type === "isolated_lan" ? "selected" : ""}>Isolated LAN Segment</option>
            <option value="bridged" ${net.mode.type === "bridged" ? "selected" : ""}>Bridged (Card vật lý)</option>
            <option value="disabled" ${net.mode.type === "disabled" ? "selected" : ""}>Disconnected</option>
          </select>
        </div>
        <div class="form-field"><label>MAC Address</label><input id="set-mac" class="mono" value="${escapeHtml(net.mac_address)}" /></div>
      </div>
    `;
  } else if (tab === "stealth") {
    const st = cfg.stealth;
    panel.innerHTML = `
      <div class="form-grid">
        <div class="form-field">
          <label>Mức độ Stealth</label>
          <select id="set-stealth-level">
            <option value="paranoid" ${st.level === "paranoid" ? "selected" : ""}>Paranoid</option>
            <option value="balanced" ${st.level === "balanced" ? "selected" : ""}>Balanced</option>
            <option value="disabled" ${st.level === "disabled" ? "selected" : ""}>Disabled</option>
          </select>
        </div>
        <div class="form-field"><label>SMBIOS Manufacturer</label><input id="set-smbios-mfg" value="${escapeHtml(st.smbios.manufacturer)}" /></div>
        <div class="form-field"><label>SMBIOS Product</label><input id="set-smbios-prod" value="${escapeHtml(st.smbios.product_name)}" /></div>
        <div class="form-field"><label>Hyper-V Vendor ID (12 ký tự)</label><input id="set-hv-vendor" class="mono" value="${escapeHtml(st.cpu.hv_vendor_id)}" /></div>
        <div class="form-field"><label>ACPI OEM ID (6 ký tự)</label><input id="set-acpi-oem" class="mono" value="${escapeHtml(st.acpi.oem_id)}" /></div>
        <div class="form-field"><label>Disk Model Spoof</label><input id="set-disk-model" value="${escapeHtml(st.peripherals.disk_model)}" /></div>
      </div>
      <div style="display:flex;flex-direction:column;gap:6px;margin-top:8px;">
        <label class="checkbox-row"><input id="set-hide-hv" type="checkbox" ${st.cpu.hide_hypervisor_bit ? "checked" : ""} /><span>Ẩn CPUID Hypervisor bit (kvm=off)</span></label>
        <label class="checkbox-row"><input id="set-vmport" type="checkbox" ${st.timing_firmware.disable_vmport ? "checked" : ""} /><span>Tắt VMware Backdoor Port 0x5658 (vmport=off)</span></label>
        <label class="checkbox-row"><input id="set-strict" type="checkbox" ${st.strict_sandbox.enabled ? "checked" : ""} /><span>Strict Sandbox Mode (khóa clipboard, file transfer &amp; shared folder)</span></label>
      </div>
    `;
  } else if (tab === "devices") {
    const [usbs, pcis] = await Promise.all([
      invoke("list_host_usb_devices"),
      invoke("list_host_pci_devices"),
    ]);
    const vm = getSelectedVm();
    const isRunning = vm && vm.status === "running";
    const usbHtml = usbs.length
      ? usbs
          .map(
            (u, i) => `
          <div class="snap-node">
            <div>
              <div><strong>${escapeHtml(u.manufacturer)} — ${escapeHtml(u.product)}</strong></div>
              <div class="mono" style="font-size:11px;color:var(--text-secondary);">${escapeHtml(u.vendor_id)}:${escapeHtml(u.product_id)} (sysfs ${escapeHtml(u.sysfs_id)})</div>
            </div>
            <div style="display:flex;gap:6px;">
              <button class="usb-add-cfg" data-vid="${escapeHtml(u.vendor_id)}" data-pid="${escapeHtml(u.product_id)}" data-desc="${escapeHtml(u.product)}">+ Config</button>
              <button class="usb-hotplug primary" ${isRunning ? "" : "disabled"} data-vid="${escapeHtml(u.vendor_id)}" data-pid="${escapeHtml(u.product_id)}" data-devid="usbhot${i}">🔌 Live Hot-Plug</button>
            </div>
          </div>`
          )
          .join("")
      : `<p style="color:var(--text-secondary)">Không phát hiện thiết bị USB vật lý nào (hoặc đang chạy trên non-Linux).</p>`;

    const pciHtml = pcis.length
      ? pcis
          .slice(0, 15)
          .map(
            (p) => `
          <div class="snap-node">
            <div>
              <div class="mono"><strong>${escapeHtml(p.bdf)}</strong> (${escapeHtml(p.vendor_id)}:${escapeHtml(p.device_id)})</div>
              <div style="font-size:11px;color:var(--text-secondary);">Driver: ${escapeHtml(p.driver || "none")} • IOMMU group: ${p.iommu_group ?? "N/A"} (${p.group_device_count} dev) • VFIO: ${p.vfio_ready ? "✅" : "❌"}</div>
            </div>
            <button class="pci-add-cfg" data-bdf="${escapeHtml(p.bdf)}">+ VFIO Config</button>
          </div>`
          )
          .join("")
      : `<p style="color:var(--text-secondary)">Chưa có thông tin PCI/IOMMU (chỉ khả dụng trên Linux Host).</p>`;

    panel.innerHTML = `
      <div class="card">
        <h3>USB Host Passthrough (${cfg.usb_devices.length} trong config)</h3>
        ${usbHtml}
      </div>
      <div class="card">
        <h3>PCI / VFIO &amp; IOMMU Groups (${cfg.pci_passthrough.length} trong config)</h3>
        ${pciHtml}
      </div>
    `;

    panel.querySelectorAll(".usb-add-cfg").forEach((b) => {
      b.onclick = () => {
        cfg.usb_devices.push({
          vendor_id: b.dataset.vid,
          product_id: b.dataset.pid,
          description: b.dataset.desc,
        });
        showToast(`Đã thêm USB ${b.dataset.vid}:${b.dataset.pid} vào config (bấm Lưu để ghi)`);
      };
    });
    panel.querySelectorAll(".usb-hotplug").forEach((b) => {
      b.onclick = async () => {
        try {
          await invoke("hotplug_usb_device", {
            vmId: vm.id,
            vendorId: b.dataset.vid,
            productId: b.dataset.pid,
            deviceId: b.dataset.devid,
          });
          showToast(`Đã hot-plug USB ${b.dataset.vid}:${b.dataset.pid} vào VM`);
        } catch (e) {
          showToast(`Lỗi hot-plug USB: ${e}`);
        }
      };
    });
    panel.querySelectorAll(".pci-add-cfg").forEach((b) => {
      b.onclick = () => {
        cfg.pci_passthrough.push({
          bdf: b.dataset.bdf,
          multifunction: false,
          rombar: true,
        });
        showToast(`Đã thêm VFIO PCI ${b.dataset.bdf} vào config (bấm Lưu để ghi)`);
      };
    });
  } else if (tab === "audit") {
    const report = await invoke("audit_vm", { vm: cfg });
    panel.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <strong>Stealth Audit Score: ${report.score} / 100</strong>
        <div style="display:flex;gap:6px;">
          <button id="btn-audit-ovmf">🔍 Audit OVMF</button>
          <button id="btn-patch-ovmf" class="primary">🩹 Patch OVMF Stealth</button>
          <button id="btn-export-audit-md">📄 Xuất báo cáo Markdown</button>
        </div>
      </div>
      <div id="ovmf-audit-result" style="font-size:12px;color:var(--text-secondary);"></div>
      ${report.findings
        .map((f) => {
          const icon = f.status === "pass" ? "✅" : f.status === "warn" ? "⚠" : "❌";
          return `<div class="audit-row"><span>${icon}</span><div><strong>${escapeHtml(f.category)}</strong>: ${escapeHtml(f.message)}</div></div>`;
        })
        .join("")}
      <textarea id="audit-md-preview" class="mono" rows="7" style="display:none;" readonly></textarea>
    `;
    const runOvmf = async (applyPatch) => {
      const vm = getSelectedVm();
      if (!vm) return;
      try {
        const res = await invoke("audit_or_patch_ovmf", { vmId: vm.id, applyPatch });
        const hits = res.report.findings.map((f) => `${f.pattern}(${f.encoding})×${f.count}`).join(", ");
        document.getElementById("ovmf-audit-result").innerHTML = res.patched_path
          ? `✅ Đã vá ${res.replacements_applied} chuỗi → <span class="mono">${escapeHtml(res.patched_path)}</span> (Clean=${res.report.clean})`
          : `OVMF (${escapeHtml(res.report.binary_path)}): ${res.report.clean ? "✅ Clean" : "⚠ Phát hiện: " + escapeHtml(hits)}`;
        if (res.patched_path) await refreshLibrary();
      } catch (e) {
        document.getElementById("ovmf-audit-result").textContent = `OVMF: ${e}`;
      }
    };
    document.getElementById("btn-audit-ovmf").onclick = () => runOvmf(false);
    document.getElementById("btn-patch-ovmf").onclick = () => runOvmf(true);
    document.getElementById("btn-export-audit-md").onclick = async () => {
      const md = await invoke("export_stealth_audit_markdown", { vm: cfg });
      const box = document.getElementById("audit-md-preview");
      box.style.display = "block";
      box.value = md;
      showToast("Đã xuất báo cáo Stealth Audit Markdown");
    };
  } else if (tab === "cmdline") {
    try {
      const cmd = await invoke("preview_qemu_cmdline", { vm: cfg });
      panel.innerHTML = `<textarea class="mono" rows="12" readonly>${escapeHtml(cmd)}</textarea>`;
    } catch (e) {
      panel.innerHTML = `<p style="color:var(--red)">${escapeHtml(String(e))}</p>`;
    }
  }
}

function syncSettingsFromDom() {
  const cfg = state.editingVm;
  if (!cfg) return;
  if (document.getElementById("set-name")) {
    cfg.name = document.getElementById("set-name").value;
    cfg.folder = document.getElementById("set-folder").value;
    cfg.memory.size_mb = Number(document.getElementById("set-ram").value);
    cfg.cpu.cores = Number(document.getElementById("set-cores").value);
    if (cfg.networks[0]) {
      const m = document.getElementById("set-net-mode").value;
      cfg.networks[0].mac_address = document.getElementById("set-mac").value;
      if (m === "isolated_lan") cfg.networks[0].mode = { type: "isolated_lan", segment_name: "lab-lan-1" };
      else if (m === "bridged") cfg.networks[0].mode = { type: "bridged", bridge_name: "br0" };
      else cfg.networks[0].mode = { type: m };
    }
  }
  if (document.getElementById("set-stealth-level")) {
    cfg.stealth.level = document.getElementById("set-stealth-level").value;
    cfg.stealth.smbios.manufacturer = document.getElementById("set-smbios-mfg").value;
    cfg.stealth.smbios.product_name = document.getElementById("set-smbios-prod").value;
    cfg.stealth.cpu.hv_vendor_id = document.getElementById("set-hv-vendor").value;
    cfg.stealth.acpi.oem_id = document.getElementById("set-acpi-oem").value;
    cfg.stealth.peripherals.disk_model = document.getElementById("set-disk-model").value;
    cfg.stealth.cpu.hide_hypervisor_bit = document.getElementById("set-hide-hv").checked;
    cfg.stealth.timing_firmware.disable_vmport = document.getElementById("set-vmport").checked;
    const strict = document.getElementById("set-strict").checked;
    cfg.stealth.strict_sandbox.enabled = strict;
    cfg.stealth.strict_sandbox.disable_clipboard = strict;
    cfg.stealth.strict_sandbox.disable_file_transfer = strict;
    cfg.stealth.strict_sandbox.disable_shared_folders = strict;
  }
}

async function runUpdateCheck(openDialog = false) {
  showToast("Đang kiểm tra bản cập nhật trên GitHub...");
  try {
    state.updateInfo = await invoke("check_for_updates");
    if (state.activeTab === "home") renderViewport();
    if (openDialog) openAboutModal();
    else showToast("Kiểm tra cập nhật hoàn tất");
  } catch (e) {
    showToast(`Lỗi kiểm tra cập nhật: ${e}`);
    if (openDialog) openAboutModal();
  }
}

function openAboutModal() {
  const c = state.contact;
  const u = state.updateInfo;
  const body = document.getElementById("about-modal-body");

  let updBlock = `<p style="color:var(--text-secondary)">Bấm <b>Kiểm tra bản cập nhật mới</b> để truy vấn GitHub Releases (${escapeHtml(c?.repo_url || "")}).</p>`;
  if (u) {
    const assetsHtml = (u.assets || [])
      .map(
        (a) => `<button class="dl-asset" data-url="${escapeHtml(a.browser_download_url)}" data-name="${escapeHtml(a.name)}">⬇ Tải ${escapeHtml(a.name)} (${Math.round(a.size / 1024)} KB)</button>`
      )
      .join(" ");
    updBlock = `
      <div class="kv-list">
        <div class="kv-row"><span class="kv-key">Phiên bản hiện tại</span><span class="kv-val mono">v${escapeHtml(u.current_version)}</span></div>
        <div class="kv-row"><span class="kv-key">Phiên bản mới nhất</span><span class="kv-val mono">${u.latest_version ? "v" + escapeHtml(u.latest_version) : "Chưa có tag"}</span></div>
        <div class="kv-row"><span class="kv-key">Trạng thái</span><span class="kv-val"><strong>${escapeHtml(u.status)}</strong></span></div>
      </div>
      ${u.release_notes ? `<textarea rows="4" readonly>${escapeHtml(u.release_notes)}</textarea>` : ""}
      <div style="display:flex;flex-wrap:wrap;gap:6px;">
        <button id="btn-open-releases">🌐 Mở trang GitHub Releases</button>
        ${assetsHtml}
      </div>
    `;
  }

  body.innerHTML = `
    <div class="card">
      <h3>Thông tin liên hệ GitHub</h3>
      <div class="kv-list">
        <div class="kv-row"><span class="kv-key">Tác giả</span><span class="kv-val"><strong>${escapeHtml(c?.author_name)}</strong> (${escapeHtml(c?.github_login)})</span></div>
        <div class="kv-row"><span class="kv-key">GitHub</span><span class="kv-val"><a href="#" id="about-gh" style="color:#60a5fa">${escapeHtml(c?.github_profile_url)}</a></span></div>
        <div class="kv-row"><span class="kv-key">Dự án CAwere</span><span class="kv-val"><a href="#" id="about-repo" style="color:#60a5fa">${escapeHtml(c?.repo_url)}</a></span></div>
        <div class="kv-row"><span class="kv-key">Đơn vị</span><span class="kv-val">${escapeHtml(c?.company)}</span></div>
        <div class="kv-row"><span class="kv-key">Website / Profile</span><span class="kv-val">${escapeHtml(c?.website)}</span></div>
        <div class="kv-row"><span class="kv-key">Giới thiệu</span><span class="kv-val">${escapeHtml(c?.bio)}</span></div>
        <div class="kv-row"><span class="kv-key">Hotline</span><span class="kv-val mono">${escapeHtml(c?.hotline)}</span></div>
      </div>
    </div>
    <div class="card">
      <h3>Trình kiểm tra cập nhật (GitHub Releases)</h3>
      ${updBlock}
    </div>
  `;

  document.getElementById("about-gh").onclick = (e) => {
    e.preventDefault();
    openExternal(c.github_profile_url);
  };
  document.getElementById("about-repo").onclick = (e) => {
    e.preventDefault();
    openExternal(c.repo_url);
  };
  const relBtn = document.getElementById("btn-open-releases");
  if (relBtn) relBtn.onclick = () => openExternal(u.release_url);

  body.querySelectorAll(".dl-asset").forEach((btn) => {
    btn.onclick = async () => {
      try {
        showToast(`Đang tải ${btn.dataset.name}...`);
        const saved = await invoke("download_update", {
          assetUrl: btn.dataset.url,
          filename: btn.dataset.name,
        });
        showToast(`Đã tải về: ${saved}`);
      } catch (e) {
        showToast(`Lỗi tải cập nhật: ${e}`);
      }
    };
  });

  openModal("modal-about");
}

function openModal(id) {
  document.getElementById(id).classList.add("open");
}

function closeModal(id) {
  document.getElementById(id).classList.remove("open");
}

function bindEvents() {
  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => closeModal(btn.dataset.close));
  });

  document.getElementById("btn-refresh-lib").onclick = () => refreshLibrary();
  document.getElementById("btn-new-vm").onclick = () => openModal("modal-new-vm");
  document.getElementById("btn-power-on").onclick = () => runPowerAction("start");
  document.getElementById("btn-shutdown").onclick = () => runPowerAction("shutdown");
  document.getElementById("btn-power-off").onclick = () => runPowerAction("poweroff");
  document.getElementById("btn-suspend").onclick = () => runPowerAction("suspend");
  document.getElementById("btn-reset").onclick = () => runPowerAction("reset");

  document.getElementById("btn-take-snap").onclick = async () => {
    const vm = getSelectedVm();
    if (!vm) return;
    try {
      const node = await invoke("take_snapshot", {
        vmId: vm.id,
        name: `Snapshot-${new Date().toISOString().slice(11, 19)}`,
        notes: "Quick toolbar snapshot",
      });
      showToast(`Đã chụp snapshot '${node.name}'`);
    } catch (e) {
      showToast(`Lỗi chụp snapshot: ${e}`);
    }
  };

  document.getElementById("btn-revert-clean").onclick = async () => {
    const vm = getSelectedVm();
    if (!vm) return;
    try {
      const tree = await invoke("get_snapshot_tree", { vmId: vm.id });
      const target = tree.nodes.find((n) => n.name.toLowerCase().includes("clean")) || tree.nodes[0];
      if (!target) return showToast("Chưa có snapshot nào để revert");
      await invoke("revert_snapshot", { vmId: vm.id, snapshotId: target.id });
      showToast(`Đã revert về '${target.name}'`);
    } catch (e) {
      showToast(`Lỗi revert: ${e}`);
    }
  };

  document.getElementById("btn-snap-tree").onclick = openSnapshotModal;
  document.getElementById("btn-settings").onclick = openSettingsModal;
  document.getElementById("btn-net-editor").onclick = openNetworkEditorModal;
  document.getElementById("btn-detonate").onclick = () => {
    const out = document.getElementById("det-report-md");
    out.style.display = "none";
    openModal("modal-detonate");
  };
  document.getElementById("btn-run-detonate").onclick = async () => {
    const vm = getSelectedVm();
    if (!vm) return;
    const btn = document.getElementById("btn-run-detonate");
    btn.disabled = true;
    showToast("Đang chạy phiên Detonation Lab...");
    try {
      const outcome = await invoke("run_detonation_workflow", {
        vmId: vm.id,
        config: {
          sample_label: document.getElementById("det-label").value.trim() || "sample",
          baseline_snapshot: document.getElementById("det-snapshot").value.trim() || null,
          duration_secs: Number(document.getElementById("det-duration").value) || 30,
          capture_pcap: document.getElementById("det-pcap").checked,
          capture_interface: document.getElementById("det-iface").value.trim() || null,
          dump_ram: document.getElementById("det-ram").checked,
          auto_revert: document.getElementById("det-revert").checked,
        },
      });
      const out = document.getElementById("det-report-md");
      out.style.display = "block";
      out.value = outcome.markdown;
      showToast(`Hoàn tất Detonation! Bundle lưu tại ${outcome.report.run_dir}`);
    } catch (e) {
      showToast(`Lỗi Detonation Lab: ${e}`);
    } finally {
      btn.disabled = false;
    }
  };
  document.getElementById("btn-clone").onclick = () => {
    const vm = getSelectedVm();
    if (!vm) return;
    document.getElementById("clone-new-name").value = `${vm.name}-Clone`;
    openModal("modal-clone");
  };

  document.getElementById("btn-fit").onclick = () => {
    const canvas = document.getElementById("vnc-canvas");
    if (canvas) canvas.style.width = "100%";
  };
  document.getElementById("btn-fullscreen").onclick = () => {
    if (!document.fullscreenElement) document.documentElement.requestFullscreen();
    else document.exitFullscreen();
  };

  document.getElementById("btn-check-update").onclick = () => runUpdateCheck(true);
  document.getElementById("btn-about").onclick = () => openAboutModal();
  document.getElementById("btn-modal-recheck-update").onclick = () => runUpdateCheck(true);

  document.getElementById("btn-submit-new-vm").onclick = async () => {
    try {
      const entry = await invoke("create_vm", {
        req: {
          name: document.getElementById("new-vm-name").value.trim(),
          folder: document.getElementById("new-vm-folder").value.trim(),
          os_type: document.getElementById("new-vm-os").value,
          preset: document.getElementById("new-vm-preset").value,
          stealth_level: document.getElementById("new-vm-stealth").value,
          ram_mb: Number(document.getElementById("new-vm-ram").value),
          cores: Number(document.getElementById("new-vm-cores").value),
          disk_gb: Number(document.getElementById("new-vm-disk").value),
          iso_path: document.getElementById("new-vm-iso").value.trim() || null,
          display_backend: document.getElementById("new-vm-display").value,
          create_disk: document.getElementById("new-vm-create-disk").checked,
        },
      });
      closeModal("modal-new-vm");
      await refreshLibrary();
      selectVm(entry.id);
      showToast(`Đã tạo VM '${entry.name}'`);
    } catch (e) {
      showToast(`Lỗi tạo VM: ${e}`);
    }
  };

  document.getElementById("btn-modal-take-snap").onclick = async () => {
    const vm = getSelectedVm();
    if (!vm) return;
    const name = document.getElementById("snap-new-name").value.trim() || "Snapshot";
    const notes = document.getElementById("snap-new-notes").value.trim();
    try {
      await invoke("take_snapshot", { vmId: vm.id, name, notes });
      await renderSnapshotTree(vm.id);
      showToast(`Đã chụp snapshot '${name}'`);
    } catch (e) {
      showToast(`Lỗi chụp snapshot: ${e}`);
    }
  };

  document.querySelectorAll(".settings-tab").forEach((btn) => {
    btn.addEventListener("click", async () => {
      syncSettingsFromDom();
      state.activeSettingsTab = btn.dataset.stab;
      await renderSettingsTab();
    });
  });

  document.getElementById("btn-save-settings").onclick = async () => {
    const vm = getSelectedVm();
    if (!vm || !state.editingVm) return;
    syncSettingsFromDom();
    try {
      await invoke("save_vm_config", { configPath: vm.config_path, vm: state.editingVm });
      closeModal("modal-settings");
      await refreshLibrary();
      showToast("Đã lưu cấu hình vm.toml");
    } catch (e) {
      showToast(`Lỗi lưu cấu hình: ${e}`);
    }
  };

  document.getElementById("btn-submit-clone").onclick = async () => {
    const vm = getSelectedVm();
    if (!vm) return;
    try {
      const cloned = await invoke("clone_vm", {
        req: {
          source_id: vm.id,
          new_name: document.getElementById("clone-new-name").value.trim(),
          full_clone: document.getElementById("clone-type").value === "full",
        },
      });
      closeModal("modal-clone");
      await refreshLibrary();
      selectVm(cloned.id);
      showToast(`Đã clone VM '${cloned.name}'`);
    } catch (e) {
      showToast(`Lỗi clone VM: ${e}`);
    }
  };
}

async function openNetworkEditorModal() {
  openModal("modal-net-editor");
  const body = document.getElementById("net-editor-body");
  try {
    const [netSet, hostIfaces] = await Promise.all([
      invoke("list_virtual_networks"),
      invoke("list_host_interfaces"),
    ]);

    const ifacesLine = hostIfaces.length
      ? hostIfaces.map((i) => `${i.name} (${i.operstate}${i.is_bridge ? ", bridge" : ""})`).join(" | ")
      : "Chưa đọc được /sys/class/net (chỉ khả dụng trên Linux Host)";

    body.innerHTML = `
      <div class="card">
        <h3>Card mạng Host Linux</h3>
        <div class="mono" style="font-size:11.5px;color:var(--text-secondary);">${escapeHtml(ifacesLine)}</div>
      </div>
      <div class="card">
        <h3>Danh sách mạng ảo (networks.toml)</h3>
        ${netSet.networks
          .map(
            (n, idx) => `
          <div class="snap-node">
            <div>
              <div><strong>${escapeHtml(n.name)}</strong> — <span class="badge balanced">${escapeHtml(n.kind)}</span> • Bridge: <span class="mono">${escapeHtml(n.bridge_name)}</span></div>
              <div style="font-size:11px;color:var(--text-secondary);">${escapeHtml(n.description)} • Subnet: <span class="mono">${escapeHtml(n.subnet_cidr || "N/A")}</span></div>
            </div>
            <button class="net-preview-script" data-idx="${idx}">📜 Script Linux</button>
          </div>`
          )
          .join("")}
      </div>
      <div class="card">
        <h3>Thêm / Cập nhật mạng ảo</h3>
        <div class="form-grid">
          <div class="form-field"><label>Tên (vd: vmnet2)</label><input id="net-edit-name" value="vmnet1" /></div>
          <div class="form-field">
            <label>Loại mạng</label>
            <select id="net-edit-kind">
              <option value="host_only">Host-Only</option>
              <option value="nat">NAT</option>
              <option value="bridged">Bridged</option>
              <option value="isolated_lan">Isolated LAN</option>
            </select>
          </div>
          <div class="form-field"><label>Bridge Interface</label><input id="net-edit-bridge" class="mono" value="cawere-ho0" /></div>
          <div class="form-field"><label>Subnet CIDR</label><input id="net-edit-cidr" class="mono" value="192.168.180.1/24" /></div>
          <div class="form-field"><label>Uplink NIC (cho NAT/Bridged)</label><input id="net-edit-uplink" class="mono" placeholder="eth0 / eno1" /></div>
          <div class="form-field"><label>Mô tả</label><input id="net-edit-desc" value="Lab mạng nội bộ" /></div>
        </div>
        <div style="display:flex;gap:8px;margin-top:6px;">
          <button id="btn-save-vnet" class="primary">💾 Lưu mạng ảo</button>
        </div>
      </div>
      <div class="card" id="net-script-card" style="display:none;">
        <h3>Linux Bridge / TAP / nftables Script</h3>
        <textarea id="net-script-up" class="mono" rows="7" readonly></textarea>
        <textarea id="net-script-down" class="mono" rows="4" readonly></textarea>
      </div>
    `;

    body.querySelectorAll(".net-preview-script").forEach((btn) => {
      btn.onclick = async () => {
        const profile = netSet.networks[Number(btn.dataset.idx)];
        const scripts = await invoke("preview_network_scripts", {
          profile,
          tapIfname: "cawere-tap0",
        });
        document.getElementById("net-script-card").style.display = "flex";
        document.getElementById("net-script-up").value = scripts.up_script;
        document.getElementById("net-script-down").value = scripts.down_script;
      };
    });

    document.getElementById("btn-save-vnet").onclick = async () => {
      try {
        await invoke("save_virtual_network", {
          profile: {
            name: document.getElementById("net-edit-name").value.trim(),
            kind: document.getElementById("net-edit-kind").value,
            bridge_name: document.getElementById("net-edit-bridge").value.trim(),
            subnet_cidr: document.getElementById("net-edit-cidr").value.trim() || null,
            dhcp_enabled: true,
            uplink_iface: document.getElementById("net-edit-uplink").value.trim() || null,
            description: document.getElementById("net-edit-desc").value.trim(),
          },
        });
        showToast("Đã lưu cấu hình mạng ảo");
        await openNetworkEditorModal();
      } catch (e) {
        showToast(`Lỗi lưu mạng ảo: ${e}`);
      }
    };
  } catch (e) {
    body.innerHTML = `<p style="color:var(--red)">${escapeHtml(String(e))}</p>`;
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

init();
