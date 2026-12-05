use std::pin::Pin;
use std::process::Command;

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Returned to the Tauri frontend when opening a VM's embedded console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleBridgeInfo {
    pub ws_url: String,
    pub backend: String,
    pub note: String,
}

/// Owns the background WebSocket-to-VNC relay task for a single running VM.
pub struct ConsoleBridgeHandle {
    pub ws_url: String,
    task: JoinHandle<()>,
}

impl Drop for ConsoleBridgeHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts a local WebSocket (`ws://127.0.0.1:<ephemeral_port>`) relay to QEMU's VNC socket.
pub async fn start_vnc_ws_bridge(vnc_endpoint: String) -> Result<ConsoleBridgeHandle, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Không mở được WebSocket bridge: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Không đọc được port local: {e}"))?
        .port();
    let ws_url = format!("ws://127.0.0.1:{port}");

    let task = tokio::spawn(async move {
        while let Ok((tcp_stream, _)) = listener.accept().await {
            let endpoint = vnc_endpoint.clone();
            tokio::spawn(async move {
                let _ = handle_ws_client(tcp_stream, &endpoint).await;
            });
        }
    });

    Ok(ConsoleBridgeHandle { ws_url, task })
}

/// Spawns `remote-viewer` or `spicy` on Linux when the VM uses SPICE display.
pub fn spawn_native_spice_viewer(endpoint: &str) -> Result<String, String> {
    let uri = if endpoint.starts_with('/') || endpoint.ends_with(".sock") {
        format!("spice+unix://{endpoint}")
    } else if endpoint.starts_with("spice://") {
        endpoint.to_string()
    } else {
        format!("spice://{endpoint}")
    };

    for viewer in ["remote-viewer", "spicy"] {
        if Command::new(viewer).arg(&uri).spawn().is_ok() {
            return Ok(format!("Đã mở {viewer} ({uri})"));
        }
    }

    Err(format!(
        "Không tìm thấy `remote-viewer` hoặc `spicy` trên hệ thống. Cài đặt gói `virt-viewer` trên Linux hoặc chuyển Display sang `VNC` để nhúng trực tiếp trong tab."
    ))
}

async fn handle_ws_client(tcp: TcpStream, endpoint: &str) -> Result<(), String> {
    let ws = accept_async(tcp)
        .await
        .map_err(|e| format!("WebSocket handshake lỗi: {e}"))?;
    let vnc_stream = connect_vnc_target(endpoint).await?;

    let (mut ws_tx, mut ws_rx) = ws.split();
    let (mut vnc_rx, mut vnc_tx) = tokio::io::split(vnc_stream);

    let ws_to_vnc = async move {
        while let Some(msg) = ws_rx.next().await {
            match msg {
                Ok(Message::Binary(data)) => {
                    if vnc_tx.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = vnc_tx.flush().await;
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
    };

    let vnc_to_ws = async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match vnc_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    };

    tokio::select! {
        _ = ws_to_vnc => {}
        _ = vnc_to_ws => {}
    }
    Ok(())
}

async fn connect_vnc_target(endpoint: &str) -> Result<Pin<Box<dyn AsyncStream>>, String> {
    if endpoint.starts_with('/') || endpoint.ends_with(".sock") {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(endpoint)
                .await
                .map_err(|e| format!("Không kết nối được VNC Unix socket '{endpoint}': {e}"))?;
            return Ok(Box::pin(stream));
        }
        #[cfg(not(unix))]
        {
            return Err("VNC Unix socket chỉ hỗ trợ trên Linux/Unix".into());
        }
    }

    let addr = normalize_vnc_tcp_addr(endpoint);
    let stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("Không kết nối được VNC TCP '{addr}': {e}"))?;
    Ok(Box::pin(stream))
}

/// Converts QEMU's `:N` display notation (e.g. `127.0.0.1:1`) to TCP port `5900 + N`.
pub fn normalize_vnc_tcp_addr(endpoint: &str) -> String {
    if let Some((host, disp)) = endpoint.rsplit_once(':') {
        if let Ok(num) = disp.parse::<u16>() {
            let port = if num < 5900 { 5900 + num } else { num };
            let host = if host.is_empty() { "127.0.0.1" } else { host };
            return format!("{host}:{port}");
        }
    }
    endpoint.to_string()
}
