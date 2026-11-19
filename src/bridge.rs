//! The link between tidegate and the tidegate extension in the person's own
//! browser.
//!
//! The browser starts `tidegate` as a native-messaging host when the
//! extension connects, passing the extension's origin; only the tidegate
//! extension's fixed ID is accepted. The host relays commands between the
//! extension (length-prefixed JSON on stdin/stdout) and local tidegate MCP
//! processes, which connect over a named pipe (Windows) or a Unix socket in a
//! private directory, and must present a random token that only this user
//! can read. Nothing listens on a network port.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{mpsc, oneshot, Mutex},
};

/// The extension's ID, fixed by the public key in its manifest.
pub const EXTENSION_ID: &str = "ofkoeeegodlgpdcifjbjjoefcifjndmj";
pub const HOST_NAME: &str = "dev.tidegate.bridge";
const MAX_FRAME: usize = 64 * 1024 * 1024;

/// Where tidegate keeps its own files: the bridge token, site permissions,
/// the action log. Private to this user.
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_STATE_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("tidegate")
}

pub fn ensure_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn token_path() -> PathBuf {
    data_dir().join("bridge.token")
}

#[cfg(windows)]
fn pipe_name() -> String {
    let user: String = std::env::var("USERNAME").unwrap_or_else(|_| "user".into()).chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    format!(r"\\.\pipe\tidegate-bridge-{user}")
}

#[cfg(unix)]
fn socket_path() -> PathBuf {
    data_dir().join("bridge.sock")
}

/// True when this process was started by a browser as a native-messaging
/// host for the tidegate extension.
pub fn launched_as_host(args: &[String]) -> Option<bool> {
    let origin = args.iter().skip(1).find(|a| a.starts_with("chrome-extension://"))?;
    Some(origin.trim_end_matches('/') == format!("chrome-extension://{EXTENSION_ID}"))
}

type Waiters = Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>;

/// Run as the native-messaging host until the browser closes stdin.
pub async fn run_host() -> Result<(), String> {
    ensure_private_dir(&data_dir()).map_err(|e| format!("could not create {}: {e}", data_dir().display()))?;
    let token = uuid::Uuid::new_v4().simple().to_string() + &uuid::Uuid::new_v4().simple().to_string();
    std::fs::write(token_path(), &token).map_err(|e| format!("could not write the bridge token: {e}"))?;

    let (to_ext, mut to_ext_rx) = mpsc::channel::<Value>(64);
    let waiters: Waiters = Arc::new(Mutex::new(HashMap::new()));
    let next = Arc::new(AtomicU64::new(1));

    // Writer: frames to the extension on stdout.
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(msg) = to_ext_rx.recv().await {
            let body = serde_json::to_vec(&msg).unwrap_or_default();
            if out.write_all(&(body.len() as u32).to_ne_bytes()).await.is_err() || out.write_all(&body).await.is_err() {
                break;
            }
            let _ = out.flush().await;
        }
    });

    // Local clients.
    let listener = {
        let (to_ext, waiters, next, token) = (to_ext.clone(), waiters.clone(), next.clone(), token.clone());
        tokio::spawn(async move { serve_clients(to_ext, waiters, next, token).await })
    };

    // Reader: frames from the extension on stdin.
    let mut input = tokio::io::stdin();
    loop {
        let mut len = [0u8; 4];
        if input.read_exact(&mut len).await.is_err() {
            break;
        }
        let n = u32::from_ne_bytes(len) as usize;
        if n > MAX_FRAME {
            break;
        }
        let mut buf = vec![0u8; n];
        if input.read_exact(&mut buf).await.is_err() {
            break;
        }
        let Ok(msg) = serde_json::from_slice::<Value>(&buf) else { continue };
        if let Some(id) = msg.get("id").and_then(Value::as_u64) {
            if let Some(w) = waiters.lock().await.remove(&id) {
                let _ = w.send(msg);
            }
        }
    }
    listener.abort();
    writer.abort();
    let _ = std::fs::remove_file(token_path());
    Ok(())
}

async fn handle_client<S>(stream: S, to_ext: mpsc::Sender<Value>, waiters: Waiters, next: Arc<AtomicU64>, token: String)
where
    S: tokio::io::AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(req) = serde_json::from_str::<Value>(&line) else { break };
        let cid = req.get("id").cloned().unwrap_or(Value::Null);
        if req.get("token").and_then(Value::as_str) != Some(token.as_str()) {
            let _ = w.write_all(format!("{}\n", json!({ "id": cid, "ok": false, "error": "BAD_TOKEN" })).as_bytes()).await;
            break;
        }
        let gid = next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        waiters.lock().await.insert(gid, tx);
        let cmd = json!({ "id": gid, "cmd": req.get("cmd").cloned().unwrap_or(Value::Null), "args": req.get("args").cloned().unwrap_or(json!({})) });
        if to_ext.send(cmd).await.is_err() {
            break;
        }
        let reply = match tokio::time::timeout(Duration::from_secs(180), rx).await {
            Ok(Ok(mut v)) => {
                v["id"] = cid;
                v
            }
            _ => {
                waiters.lock().await.remove(&gid);
                json!({ "id": cid, "ok": false, "error": "the browser did not answer in time" })
            }
        };
        if w.write_all(format!("{reply}\n").as_bytes()).await.is_err() {
            break;
        }
    }
}

#[cfg(windows)]
async fn serve_clients(to_ext: mpsc::Sender<Value>, waiters: Waiters, next: Arc<AtomicU64>, token: String) {
    use tokio::net::windows::named_pipe::ServerOptions;
    let name = pipe_name();
    // first_pipe_instance: fail rather than share a name another process
    // created first. reject_remote_clients is on by default.
    let mut server = match ServerOptions::new().first_pipe_instance(true).create(&name) {
        Ok(s) => s,
        Err(_) => return,
    };
    loop {
        if server.connect().await.is_err() {
            return;
        }
        let connected = server;
        server = match ServerOptions::new().create(&name) {
            Ok(s) => s,
            Err(_) => return,
        };
        tokio::spawn(handle_client(connected, to_ext.clone(), waiters.clone(), next.clone(), token.clone()));
    }
}

#[cfg(unix)]
async fn serve_clients(to_ext: mpsc::Sender<Value>, waiters: Waiters, next: Arc<AtomicU64>, token: String) {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let Ok(listener) = tokio::net::UnixListener::bind(&path) else { return };
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(handle_client(stream, to_ext.clone(), waiters.clone(), next.clone(), token.clone()));
    }
}

/// A connection from an MCP process to the bridge.
pub struct Client {
    id: AtomicU64,
    conn: Mutex<Option<Conn>>,
}

struct Conn {
    reader: tokio::io::Lines<BufReader<tokio::io::ReadHalf<Box<dyn Stream>>>>,
    writer: tokio::io::WriteHalf<Box<dyn Stream>>,
    token: String,
}

trait Stream: tokio::io::AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

impl Default for Client {
    fn default() -> Self {
        Self { id: AtomicU64::new(1), conn: Mutex::new(None) }
    }
}

impl Client {
    async fn connect() -> Result<Conn, String> {
        let token = std::fs::read_to_string(token_path()).map_err(|_| {
            "the tidegate extension is not connected: open your browser with the extension installed (`tidegate extension setup`)".to_string()
        })?;
        #[cfg(windows)]
        let stream: Box<dyn Stream> = {
            use tokio::net::windows::named_pipe::ClientOptions;
            Box::new(ClientOptions::new().open(pipe_name()).map_err(|e| format!("could not reach the browser bridge: {e}"))?)
        };
        #[cfg(unix)]
        let stream: Box<dyn Stream> = Box::new(
            tokio::net::UnixStream::connect(socket_path()).await.map_err(|e| format!("could not reach the browser bridge: {e}"))?,
        );
        let (r, w) = tokio::io::split(stream);
        Ok(Conn { reader: BufReader::new(r).lines(), writer: w, token: token.trim().to_string() })
    }

    /// Send one command to the extension and wait for its answer.
    pub async fn call(&self, cmd: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(Self::connect().await?);
        }
        let id = self.id.fetch_add(1, Ordering::SeqCst);
        let result = {
            let conn = guard.as_mut().expect("connected above");
            let line = json!({ "token": conn.token, "id": id, "cmd": cmd, "args": args });
            match conn.writer.write_all(format!("{line}\n").as_bytes()).await {
                Err(e) => Err(format!("the browser bridge closed: {e}")),
                Ok(()) => match tokio::time::timeout(timeout, conn.reader.next_line()).await {
                    Ok(Ok(Some(l))) => serde_json::from_str::<Value>(&l).map_err(|e| e.to_string()),
                    Ok(_) => Err("the browser bridge closed".into()),
                    Err(_) => Err("the browser did not answer in time".into()),
                },
            }
        };
        match result {
            Ok(v) if v.get("ok").and_then(Value::as_bool) == Some(true) => Ok(v.get("data").cloned().unwrap_or(Value::Null)),
            Ok(v) => Err(v.get("error").and_then(Value::as_str).unwrap_or("the browser refused").to_string()),
            Err(e) => {
                *guard = None;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_tidegate_extension_is_accepted() {
        let ok = vec!["tidegate.exe".into(), format!("chrome-extension://{EXTENSION_ID}/"), "--parent-window=0".into()];
        assert_eq!(launched_as_host(&ok), Some(true));
        let other = vec!["tidegate.exe".into(), "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".into()];
        assert_eq!(launched_as_host(&other), Some(false));
        assert_eq!(launched_as_host(&["tidegate.exe".into(), "mcp".into()]), None);
    }
}
