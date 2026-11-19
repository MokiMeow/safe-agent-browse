//! A local proxy that tidegate's own browser sessions run through, so the
//! network policy covers everything a page does, not only the address bar:
//! a script on a public page cannot reach the router, localhost services or
//! a cloud metadata address. Names are resolved here and every address is
//! checked before connecting, which also defeats DNS rebinding.
//!
//! Listens on 127.0.0.1 only, on a random port, for this process's
//! lifetime. Handles CONNECT (HTTPS, WebSocket over TLS) and plain HTTP
//! requests in absolute form.

use std::net::SocketAddr;

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use crate::guard::{check_ip, Policy};

const MAX_HEAD: usize = 64 * 1024;

static CURRENT: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();

/// The running proxy, if this process started one.
pub fn current() -> Option<SocketAddr> {
    CURRENT.get().copied()
}

/// Start the proxy once for this process and remember it.
pub async fn ensure(policy: Policy) -> Option<SocketAddr> {
    if let Some(a) = current() {
        return Some(a);
    }
    let a = start(policy).await.ok()?;
    Some(*CURRENT.get_or_init(|| a))
}

/// Browser arguments that send all of a browser's traffic through the
/// proxy, including localhost (which Chromium skips by default) and WebRTC.
pub fn browser_args(addr: SocketAddr) -> Vec<String> {
    vec![
        format!("--proxy-server=http://{addr}"),
        "--proxy-bypass-list=<-loopback>".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
    ]
}

/// Start the proxy; returns its address (`127.0.0.1:port`).
pub async fn start(policy: Policy) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            // Only this machine; the bind address already makes that so.
            if !peer.ip().is_loopback() {
                continue;
            }
            tokio::spawn(async move {
                let _ = handle(sock, policy).await;
            });
        }
    });
    Ok(addr)
}

/// Resolve and check: the connection goes only to an address the policy
/// allows. Returns a connected stream or the reason it was refused.
async fn connect_checked(host: &str, port: u16, policy: Policy) -> Result<TcpStream, String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await.map_err(|e| format!("cannot resolve {host}: {e}"))?.collect();
    let mut last = format!("{host} did not resolve");
    for a in addrs {
        if let Err(r) = check_ip(a.ip(), policy) {
            last = r.0;
            continue;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(15), TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "connection timed out".into(),
        }
    }
    Err(last)
}

fn split_host_port(s: &str, default: u16) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':').map(|p| p.parse().ok()).unwrap_or(Some(default))?;
        return Some((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((s.to_string(), default)),
    }
}

async fn refuse(sock: &mut TcpStream, why: &str) -> std::io::Result<()> {
    let body = format!("tidegate refused this connection: {why}\n");
    sock.write_all(format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await
}

async fn handle(sock: TcpStream, policy: Policy) -> std::io::Result<()> {
    let mut reader = BufReader::new(sock);
    // Read the request head.
    let mut head = Vec::new();
    loop {
        let n = reader.read_until(b'\n', &mut head).await?;
        if n == 0 || head.len() > MAX_HEAD {
            return Ok(());
        }
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let first = text.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("HTTP/1.1"));
    let buffered = reader.buffer().to_vec();
    let mut sock = reader.into_inner();

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(target, 443) else { return refuse(&mut sock, "bad CONNECT target").await };
        match connect_checked(&host, port, policy).await {
            Ok(mut up) => {
                sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                if !buffered.is_empty() {
                    up.write_all(&buffered).await?;
                }
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
                Ok(())
            }
            Err(why) => refuse(&mut sock, &why).await,
        }
    } else {
        // Plain HTTP in absolute form: http://host[:port]/path
        let Ok(url) = url::Url::parse(target) else { return refuse(&mut sock, "only absolute http:// requests are proxied").await };
        if url.scheme() != "http" {
            return refuse(&mut sock, "unsupported scheme").await;
        }
        let host = url.host_str().unwrap_or("").to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        match connect_checked(&host, port, policy).await {
            Ok(mut up) => {
                let mut path = url.path().to_string();
                if let Some(q) = url.query() {
                    path.push('?');
                    path.push_str(q);
                }
                // Rewrite the request line to origin form; drop proxy headers.
                let mut out = format!("{method} {path} {version}\r\n");
                for line in text.lines().skip(1) {
                    let l = line.trim_end_matches('\r');
                    if l.is_empty() {
                        break;
                    }
                    let lower = l.to_ascii_lowercase();
                    if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
                        continue;
                    }
                    out.push_str(l);
                    out.push_str("\r\n");
                }
                out.push_str("\r\n");
                up.write_all(out.as_bytes()).await?;
                if !buffered.is_empty() {
                    up.write_all(&buffered).await?;
                }
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
                Ok(())
            }
            Err(why) => refuse(&mut sock, &why).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn send(proxy: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), s.read(&mut buf)).await.unwrap().unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[tokio::test]
    async fn private_and_metadata_targets_are_refused() {
        let proxy = start(Policy::PublicOnly).await.unwrap();
        for t in ["127.0.0.1:22", "169.254.169.254:80", "[::1]:443", "10.0.0.1:443", "localhost:8080"] {
            let r = send(proxy, &format!("CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n\r\n")).await;
            assert!(r.starts_with("HTTP/1.1 403"), "{t}: {r}");
        }
        let r = send(proxy, "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    }

    #[tokio::test]
    async fn allowed_targets_pass_through() {
        // A local server stands in for a public site; AllowPrivate lets it through.
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = upstream.accept().await {
                let mut b = vec![0u8; 1024];
                let n = s.read(&mut b).await.unwrap_or(0);
                let first = String::from_utf8_lossy(&b[..n]).lines().next().unwrap_or("").to_string();
                let body = format!("saw {first}");
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
            }
        });
        let proxy = start(Policy::AllowPrivate).await.unwrap();
        let r = send(proxy, &format!("GET http://{up_addr}/x?y=1 HTTP/1.1\r\nHost: {up_addr}\r\nProxy-Connection: keep-alive\r\n\r\n")).await;
        assert!(r.contains("saw GET /x?y=1 HTTP/1.1"), "{r}");
    }
}
