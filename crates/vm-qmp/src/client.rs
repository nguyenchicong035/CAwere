use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, oneshot, Mutex};
use tokio::task::JoinHandle;

use crate::error::{QmpError, Result};
use crate::types::{
    BlockDeviceInfo, DumpStatus, QmpEvent, QmpGreeting, QmpJobInfo, QmpStatus, TypedEvent,
};

type PendingMap = Arc<StdMutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;
type DynWriter = Arc<Mutex<Pin<Box<dyn AsyncWrite + Send>>>>;

/// Asynchronous QMP (QEMU Machine Protocol) client over a Unix Domain Socket (or any async stream).
pub struct QmpClient {
    greeting: QmpGreeting,
    writer: DynWriter,
    pending: PendingMap,
    next_id: AtomicU64,
    event_tx: broadcast::Sender<QmpEvent>,
    reader_task: JoinHandle<()>,
}

impl Drop for QmpClient {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl QmpClient {
    /// Connects to a QEMU QMP Unix Domain Socket and completes the `qmp_capabilities` handshake.
    #[cfg(unix)]
    pub async fn connect_unix(socket_path: impl AsRef<Path>) -> Result<Self> {
        let stream = tokio::net::UnixStream::connect(socket_path.as_ref()).await?;
        Self::from_stream(stream).await
    }

    #[cfg(not(unix))]
    pub async fn connect_unix(socket_path: impl AsRef<Path>) -> Result<Self> {
        Err(QmpError::UnsupportedPlatform(format!(
            "Cannot connect to Unix socket '{}' on non-Unix host",
            socket_path.as_ref().display()
        )))
    }

    /// Repeatedly tries to connect to `socket_path` until `timeout` elapses (useful right after spawning QEMU).
    #[cfg(unix)]
    pub async fn connect_unix_with_retry(
        socket_path: impl AsRef<Path>,
        timeout: Duration,
    ) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::net::UnixStream::connect(socket_path.as_ref()).await {
                Ok(stream) => return Self::from_stream(stream).await,
                Err(_err) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                Err(err) => return Err(QmpError::Io(err)),
            }
        }
    }

    #[cfg(not(unix))]
    pub async fn connect_unix_with_retry(
        socket_path: impl AsRef<Path>,
        _timeout: Duration,
    ) -> Result<Self> {
        Self::connect_unix(socket_path).await
    }

    /// Connects to a QEMU QMP TCP socket (e.g. `127.0.0.1:44444`) and completes handshake.
    pub async fn connect_tcp(addr: &str) -> Result<Self> {
        let normalized = addr.trim().strip_prefix("tcp:").unwrap_or(addr).trim();
        let stream = tokio::net::TcpStream::connect(normalized).await?;
        Self::from_stream(stream).await
    }

    /// Repeatedly tries to connect to a QMP TCP address until `timeout` elapses.
    pub async fn connect_tcp_with_retry(addr: &str, timeout: Duration) -> Result<Self> {
        let normalized = addr.trim().strip_prefix("tcp:").unwrap_or(addr).trim();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::net::TcpStream::connect(normalized).await {
                Ok(stream) => return Self::from_stream(stream).await,
                Err(_err) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                Err(err) => return Err(QmpError::Io(err)),
            }
        }
    }

    /// Connects to either a TCP QMP endpoint (`tcp:127.0.0.1:44444`) or a Unix socket path.
    pub async fn connect_endpoint(endpoint: impl AsRef<Path>) -> Result<Self> {
        let raw = endpoint.as_ref().to_string_lossy();
        if is_tcp_qmp_endpoint(&raw) {
            Self::connect_tcp(&raw).await
        } else {
            Self::connect_unix(endpoint).await
        }
    }

    /// Repeatedly tries to connect to either a TCP QMP endpoint or a Unix socket path.
    pub async fn connect_endpoint_with_retry(
        endpoint: impl AsRef<Path>,
        timeout: Duration,
    ) -> Result<Self> {
        let raw = endpoint.as_ref().to_string_lossy();
        if is_tcp_qmp_endpoint(&raw) {
            Self::connect_tcp_with_retry(&raw, timeout).await
        } else {
            Self::connect_unix_with_retry(endpoint, timeout).await
        }
    }

    fn is_tcp_qmp_endpoint(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with("tcp:") || trimmed.parse::<std::net::SocketAddr>().is_ok()
}

/// Creates a `QmpClient` over any `AsyncRead + AsyncWrite` stream and performs QMP handshake.
    pub async fn from_stream<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);

        // Step 1: Read initial QMP banner greeting before entering command mode.
        let mut greeting_line = String::new();
        let n = reader.read_line(&mut greeting_line).await?;
        if n == 0 {
            return Err(QmpError::Disconnected);
        }
        let greeting: QmpGreeting = serde_json::from_str(greeting_line.trim()).map_err(|err| {
            QmpError::InvalidGreeting(format!("{err} (raw: {})", greeting_line.trim()))
        })?;

        let writer: DynWriter = Arc::new(Mutex::new(Box::pin(write_half)));
        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));
        let (event_tx, _) = broadcast::channel(128);

        let reader_pending = Arc::clone(&pending);
        let reader_events = event_tx.clone();
        let reader_task = tokio::spawn(async move {
            read_loop(reader, reader_pending, reader_events).await;
        });

        let client = Self {
            greeting,
            writer,
            pending,
            next_id: AtomicU64::new(1),
            event_tx,
            reader_task,
        };

        // Step 2: Negotiate capabilities to enter QMP command mode.
        client.execute_raw("qmp_capabilities", None).await?;
        Ok(client)
    }

    /// Returns the QEMU version and capabilities banner received at connect time.
    pub fn greeting(&self) -> &QmpGreeting {
        &self.greeting
    }

    /// Subscribes to asynchronous QMP events emitted by the VM.
    pub fn subscribe_events(&self) -> broadcast::Receiver<QmpEvent> {
        self.event_tx.subscribe()
    }

    /// Sends a raw QMP command and awaits the correlated response matching its request `id`.
    pub async fn execute_raw(&self, command: &str, arguments: Option<Value>) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().expect("pending mutex poisoned");
            guard.insert(id, tx);
        }

        let payload = match arguments {
            Some(args) => json!({
                "execute": command,
                "arguments": args,
                "id": id
            }),
            None => json!({
                "execute": command,
                "id": id
            }),
        };

        let mut serialized = serde_json::to_string(&payload)?;
        serialized.push_str("\r\n");

        {
            let mut w = self.writer.lock().await;
            if let Err(err) = w.write_all(serialized.as_bytes()).await {
                let mut guard = self.pending.lock().expect("pending mutex poisoned");
                guard.remove(&id);
                return Err(QmpError::Io(err));
            }
            if let Err(err) = w.flush().await {
                let mut guard = self.pending.lock().expect("pending mutex poisoned");
                guard.remove(&id);
                return Err(QmpError::Io(err));
            }
        }

        match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(QmpError::Disconnected),
            Err(_) => {
                let mut guard = self.pending.lock().expect("pending mutex poisoned");
                guard.remove(&id);
                Err(QmpError::Timeout)
            }
        }
    }

    /// Executes a QMP command and deserializes its `"return"` payload into `T`.
    pub async fn execute_typed<T: DeserializeOwned>(
        &self,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<T> {
        let val = self.execute_raw(command, arguments).await?;
        Ok(serde_json::from_value(val)?)
    }

    // -------------------------------------------------------------------------
    // Power & Lifecycle Controls
    // -------------------------------------------------------------------------

    pub async fn query_status(&self) -> Result<QmpStatus> {
        self.execute_typed("query-status", None).await
    }

    /// Sends an ACPI power button press (`system_powerdown`) for graceful OS shutdown.
    pub async fn system_powerdown(&self) -> Result<()> {
        self.execute_raw("system_powerdown", None).await?;
        Ok(())
    }

    /// Immediately terminates the QEMU process (`quit` — equivalent to VMware Power Off).
    pub async fn quit(&self) -> Result<()> {
        self.execute_raw("quit", None).await?;
        Ok(())
    }

    /// Pauses VM vCPU execution (`stop`).
    pub async fn stop(&self) -> Result<()> {
        self.execute_raw("stop", None).await?;
        Ok(())
    }

    /// Resumes VM vCPU execution (`cont`).
    pub async fn cont(&self) -> Result<()> {
        self.execute_raw("cont", None).await?;
        Ok(())
    }

    /// Performs a hard reset of the virtual machine (`system_reset`).
    pub async fn system_reset(&self) -> Result<()> {
        self.execute_raw("system_reset", None).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Block Devices & Hot-plug ISO / USB / PCI
    // -------------------------------------------------------------------------

    pub async fn query_block(&self) -> Result<Vec<BlockDeviceInfo>> {
        self.execute_typed("query-block", None).await
    }

    /// Discovers QEMU block node names for all writable `qcow2` disks currently attached.
    pub async fn resolve_qcow2_nodes(&self) -> Result<Vec<String>> {
        let blocks = self.query_block().await?;
        let mut nodes = Vec::new();
        for blk in blocks {
            if let Some(inserted) = blk.inserted {
                if inserted.drv == "qcow2" && !inserted.ro {
                    if let Some(node) = inserted.node_name {
                        nodes.push(node);
                    }
                }
            }
        }
        Ok(nodes)
    }

    /// Hot-swaps or mounts an `.iso` file into a CD-ROM drive (default device: `"cdrom0"`).
    pub async fn insert_iso(&self, device: &str, iso_path: impl AsRef<Path>) -> Result<()> {
        self.execute_raw(
            "blockdev-change-medium",
            Some(json!({
                "device": device,
                "filename": iso_path.as_ref().to_string_lossy(),
                "format": "raw",
                "read-only-mode": "read-only"
            })),
        )
        .await?;
        Ok(())
    }

    /// Ejects media from a CD-ROM drive (default device: `"cdrom0"`).
    pub async fn eject_cdrom(&self, device: &str, force: bool) -> Result<()> {
        self.execute_raw(
            "eject",
            Some(json!({
                "device": device,
                "force": force
            })),
        )
        .await?;
        Ok(())
    }

    /// Hot-plugs a QEMU device (`device_add`), e.g. `usb-host` passthrough.
    pub async fn device_add(
        &self,
        driver: &str,
        id: &str,
        properties: Map<String, Value>,
    ) -> Result<()> {
        let mut args = properties;
        args.insert("driver".into(), Value::String(driver.into()));
        args.insert("id".into(), Value::String(id.into()));
        self.execute_raw("device_add", Some(Value::Object(args)))
            .await?;
        Ok(())
    }

    /// Unplugs a hot-plugged QEMU device by `id` (`device_del`).
    pub async fn device_del(&self, id: &str) -> Result<()> {
        self.execute_raw("device_del", Some(json!({ "id": id })))
            .await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Live Snapshots (RAM + Disk via QEMU 6.0+ `snapshot-*` QMP jobs)
    // -------------------------------------------------------------------------

    pub async fn query_jobs(&self) -> Result<Vec<QmpJobInfo>> {
        self.execute_typed("query-jobs", None).await
    }

    /// Saves a live snapshot (RAM + disk state) into qcow2 using `snapshot-save`.
    pub async fn snapshot_save(
        &self,
        job_id: &str,
        tag: &str,
        vmstate_node: &str,
        devices: &[String],
        wait_timeout: Option<Duration>,
    ) -> Result<()> {
        let mut events = self.subscribe_events();
        self.execute_raw(
            "snapshot-save",
            Some(json!({
                "job-id": job_id,
                "tag": tag,
                "vmstate": vmstate_node,
                "devices": devices
            })),
        )
        .await?;

        if let Some(timeout) = wait_timeout {
            self.wait_for_job_completion(&mut events, job_id, timeout).await?;
        }
        Ok(())
    }

    /// Restores a live snapshot (RAM + disk state) using `snapshot-load`.
    pub async fn snapshot_load(
        &self,
        job_id: &str,
        tag: &str,
        vmstate_node: &str,
        devices: &[String],
        wait_timeout: Option<Duration>,
    ) -> Result<()> {
        let mut events = self.subscribe_events();
        self.execute_raw(
            "snapshot-load",
            Some(json!({
                "job-id": job_id,
                "tag": tag,
                "vmstate": vmstate_node,
                "devices": devices
            })),
        )
        .await?;

        if let Some(timeout) = wait_timeout {
            self.wait_for_job_completion(&mut events, job_id, timeout).await?;
        }
        Ok(())
    }

    /// Deletes a snapshot from qcow2 devices using `snapshot-delete`.
    pub async fn snapshot_delete(
        &self,
        job_id: &str,
        tag: &str,
        devices: &[String],
        wait_timeout: Option<Duration>,
    ) -> Result<()> {
        let mut events = self.subscribe_events();
        self.execute_raw(
            "snapshot-delete",
            Some(json!({
                "job-id": job_id,
                "tag": tag,
                "devices": devices
            })),
        )
        .await?;

        if let Some(timeout) = wait_timeout {
            self.wait_for_job_completion(&mut events, job_id, timeout).await?;
        }
        Ok(())
    }

    /// Captures a guest memory core dump (`dump-guest-memory`) for forensics (e.g. Volatility3 / WinDbg).
    pub async fn dump_guest_memory(
        &self,
        output_path: impl AsRef<Path>,
        format: &str,
        paging: bool,
        detach: bool,
    ) -> Result<()> {
        let protocol = format!("file:{}", output_path.as_ref().to_string_lossy());
        self.execute_raw(
            "dump-guest-memory",
            Some(json!({
                "paging": paging,
                "protocol": protocol,
                "detach": detach,
                "format": format
            })),
        )
        .await?;
        Ok(())
    }

    /// Queries the progress of a detached `dump-guest-memory` operation.
    pub async fn query_dump(&self) -> Result<DumpStatus> {
        self.execute_typed("query-dump", None).await
    }

    /// Executes an HMP command via `human-monitor-command` (diagnostic fallback).
    pub async fn human_monitor_command(&self, command_line: &str) -> Result<String> {
        self.execute_typed(
            "human-monitor-command",
            Some(json!({ "command-line": command_line })),
        )
        .await
    }

    async fn wait_for_job_completion(
        &self,
        events: &mut broadcast::Receiver<QmpEvent>,
        job_id: &str,
        timeout: Duration,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(QmpError::Timeout);
            }

            let ev = match tokio::time::timeout(remaining, events.recv()).await {
                Ok(Ok(ev)) => ev,
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) => return Err(QmpError::Disconnected),
                Err(_) => return Err(QmpError::Timeout),
            };

            if let TypedEvent::JobStatusChange { id, status } = ev.classify() {
                if id == job_id && (status == "concluded" || status == "null") {
                    // Check `query-jobs` in case the job concluded with an error before auto-dismissal.
                    if let Ok(jobs) = self.query_jobs().await {
                        if let Some(job) = jobs.into_iter().find(|j| j.id == job_id) {
                            if let Some(err) = job.error {
                                return Err(QmpError::JobFailed {
                                    job_id: job_id.to_string(),
                                    error: err,
                                });
                            }
                        }
                    }
                    return Ok(());
                }
            }
        }
    }
}

async fn read_loop<R>(
    reader: BufReader<R>,
    pending: PendingMap,
    event_tx: broadcast::Sender<QmpEvent>,
) where
    R: AsyncRead + Unpin + Send,
{
    let mut lines = reader.lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        if val.get("event").is_some() {
            if let Ok(ev) = serde_json::from_value::<QmpEvent>(val) {
                let _ = event_tx.send(ev);
            }
            continue;
        }

        if let Some(id) = val.get("id").and_then(Value::as_u64) {
            let tx = {
                let mut guard = pending.lock().expect("pending mutex poisoned");
                guard.remove(&id)
            };
            if let Some(tx) = tx {
                let outcome = if let Some(err_obj) = val.get("error") {
                    let class = err_obj
                        .get("class")
                        .and_then(Value::as_str)
                        .unwrap_or("GenericError")
                        .to_string();
                    let desc = err_obj
                        .get("desc")
                        .and_then(Value::as_str)
                        .unwrap_or("Unknown QMP error")
                        .to_string();
                    Err(QmpError::Remote { class, desc })
                } else {
                    Ok(val
                        .get("return")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(Map::new())))
                };
                let _ = tx.send(outcome);
            }
        }
    }

    // Fail any in-flight callers if the socket closes.
    let drained: Vec<oneshot::Sender<Result<Value>>> = {
        let mut guard = pending.lock().expect("pending mutex poisoned");
        guard.drain().map(|(_, tx)| tx).collect()
    };
    for tx in drained {
        let _ = tx.send(Err(QmpError::Disconnected));
    }
}
