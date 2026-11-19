//! Direct Sign-In (spec 4.2): authorization code with PKCE, opened in the
//! User's own browser, the redirect caught on a loopback port on this
//! machine. The User signs in and approves on the Company's own page; the
//! agent never types credentials or clicks consent. Codes, verifiers and
//! tokens stay in this code, out of the model.

use std::{sync::Arc, time::Duration};

use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

use super::{
    company::Company,
    http::{Req, Transport},
    jose::{pkce, random_id, sign_assertion},
    session::Client,
};

pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

#[derive(Debug, Clone)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub scope: String,
    pub expires_in: u64,
}

pub struct Pending {
    pub authorize_url: Url,
    listener: TcpListener,
    redirect_uri: String,
    state: String,
    verifier: String,
    issuer: String,
    requested: String,
}

/// Check the redirect: our single-use state, and `iss` equal to the issuer
/// we started with (RFC 9207, stops mix-up). Returns the code.
pub fn check_redirect(query: &str, state: &str, issuer: &str) -> Result<String, String> {
    let params: std::collections::HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
    if params.get("state").map(String::as_str) != Some(state) {
        return Err("the sign-in reply did not match this sign-in (state)".into());
    }
    if params.get("iss").map(String::as_str) != Some(issuer) {
        return Err("the sign-in reply came from another issuer (iss)".into());
    }
    if let Some(e) = params.get("error") {
        return Err(if e == "access_denied" { "the person declined the sign-in".into() } else { format!("sign-in failed: {e}") });
    }
    params.get("code").cloned().ok_or_else(|| "the sign-in reply had no code".into())
}

/// Prepare a sign-in: a loopback listener, state and PKCE. The caller opens
/// `authorize_url` in the person's own browser, then calls `finish`.
pub async fn begin(company: &Company, client: &Client, scopes: &[String]) -> Result<Pending, String> {
    if company.auth_disabled {
        return Err(format!("{} has turned sign-in off", company.name));
    }
    if !company.grant_supported("authorization_code") {
        return Err(format!("{} does not offer Direct Sign-In", company.name));
    }
    let issuer = company.issuer().ok_or("no issuer")?.to_string();
    let authz = company.endpoint("authorization_endpoint").ok_or("no authorization endpoint")?;
    if company.issuer_metadata.as_ref().and_then(|m| m.get("require_pushed_authorization_requests")).and_then(Value::as_bool) == Some(true) {
        return Err(format!("{} requires pushed authorization requests, which tidegate does not do yet", company.name));
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("could not open a local port: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    // With an HTTPS callback page, that page forwards to this port, which
    // it reads from the end of `state`. Otherwise a loopback URI directly.
    let (redirect_uri, state) = match &client.redirect_page {
        Some(page) => (page.clone(), format!("{}.{port}", random_id())),
        None => (format!("http://127.0.0.1:{port}/callback"), random_id()),
    };
    let (verifier, challenge) = pkce();
    let requested = scopes.join(" ");
    let mut u = authz;
    u.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", &requested)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        // Harmless on the same device and required if the link ever travels.
        .append_pair("prompt", "consent");
    Ok(Pending { authorize_url: u, listener, redirect_uri, state, verifier, issuer, requested })
}

/// Wait for the redirect (one request), check it, and exchange the code.
pub async fn finish(p: Pending, company: &Company, client: &Client, t: &Arc<dyn Transport>, wait: Duration) -> Result<Tokens, String> {
    let (mut sock, _) = tokio::time::timeout(wait, p.listener.accept()).await.map_err(|_| "the sign-in was not finished in time".to_string())?.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf)).await.map_err(|_| "the browser did not send the sign-in reply".to_string())?.map_err(|e| e.to_string())?;
    let head = String::from_utf8_lossy(&buf[..n]);
    let target = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
    let query = target.strip_prefix("/callback?").unwrap_or("");
    let result = check_redirect(query, &p.state, &p.issuer);
    let page = match &result {
        Ok(_) => "<!doctype html><title>Signed in</title><p>You can close this tab and go back to your agent.</p>",
        Err(_) => "<!doctype html><title>Sign-in not finished</title><p>The sign-in did not finish. Go back to your agent.</p>",
    };
    let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len()).as_bytes()).await;
    drop(sock);
    let code = result?;
    let tokens = token_request(company, client, t, &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", &p.redirect_uri), ("code_verifier", &p.verifier)]).await?;
    // Check what was granted before going on (spec 4.7).
    if tokens.scope.trim().is_empty() {
        return Err("the sign-in granted no access".into());
    }
    let _ = p.requested;
    Ok(tokens)
}

/// A token endpoint request with a fresh client assertion.
pub async fn token_request(company: &Company, client: &Client, t: &Arc<dyn Transport>, params: &[(&str, &str)]) -> Result<Tokens, String> {
    let token_ep = company.endpoint("token_endpoint").ok_or("no token endpoint")?;
    let issuer = company.issuer().ok_or("no issuer")?;
    let assertion = sign_assertion(&client.root, &client.root_kid, &client.client_id, issuer);
    let mut pairs: Vec<(&str, &str)> = params.to_vec();
    pairs.push(("client_id", &client.client_id));
    pairs.push(("client_assertion_type", ASSERTION_TYPE));
    pairs.push(("client_assertion", &assertion));
    // OAuth endpoints never get the Session header (spec 5.2).
    let r = t.send(Req::post_form(token_ep, &pairs).header("accept", "application/json")).await?;
    let v = r.json().unwrap_or(Value::Null);
    if r.status != 200 {
        return Err(format!("the token endpoint refused: {}", v.get("error").and_then(Value::as_str).unwrap_or("HTTP error")));
    }
    let requested = params.iter().find(|(k, _)| *k == "scope").map(|(_, v)| v.to_string()).unwrap_or_default();
    Ok(Tokens {
        access_token: v.get("access_token").and_then(Value::as_str).ok_or("no access token")?.to_string(),
        refresh_token: v.get("refresh_token").and_then(Value::as_str).map(str::to_string),
        // Absent scope means what was asked (spec 4.7).
        scope: v.get("scope").and_then(Value::as_str).map(str::to_string).unwrap_or(requested),
        expires_in: v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600),
    })
}

pub async fn refresh(company: &Company, client: &Client, t: &Arc<dyn Transport>, refresh_token: &str) -> Result<Tokens, String> {
    token_request(company, client, t, &[("grant_type", "refresh_token"), ("refresh_token", refresh_token)]).await
}

/// Sign out: revoke the refresh token (RFC 7009).
pub async fn revoke(company: &Company, client: &Client, t: &Arc<dyn Transport>, refresh_token: &str) -> Result<(), String> {
    let ep = company.endpoint("revocation_endpoint").ok_or("no revocation endpoint")?;
    let issuer = company.issuer().ok_or("no issuer")?;
    let assertion = sign_assertion(&client.root, &client.root_kid, &client.client_id, issuer);
    let r = t
        .send(Req::post_form(ep, &[("token", refresh_token), ("token_type_hint", "refresh_token"), ("client_id", &client.client_id), ("client_assertion_type", ASSERTION_TYPE), ("client_assertion", &assertion)]))
        .await?;
    if r.status == 200 {
        Ok(())
    } else {
        Err(format!("revocation answered HTTP {}", r.status))
    }
}

/// The page hosted at the client's HTTPS redirect URI. It sends the sign-in
/// result, unchanged, to the tidegate listener on the same computer; the
/// port comes from the end of `state`. It loads nothing else and goes
/// nowhere but 127.0.0.1.
pub const CALLBACK_PAGE: &str = r#"<!doctype html>
<meta charset="utf-8">
<meta name="referrer" content="no-referrer">
<title>Finishing sign-in</title>
<p id="m">Finishing sign-in...</p>
<script>
(function () {
  var q = location.search, s = new URLSearchParams(q).get("state") || "";
  var m = /\.(\d{4,5})$/.exec(s), port = m ? Number(m[1]) : 0;
  if (port < 1024 || port > 65535) {
    document.getElementById("m").textContent = "This page only finishes a sign-in started by tidegate on this computer.";
    return;
  }
  location.replace("http://127.0.0.1:" + port + "/callback" + q);
})();
</script>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_checks() {
        assert_eq!(check_redirect("code=abc&state=s1&iss=https%3A%2F%2Fshop.test", "s1", "https://shop.test").unwrap(), "abc");
        assert!(check_redirect("code=abc&state=s2&iss=https%3A%2F%2Fshop.test", "s1", "https://shop.test").is_err());
        assert!(check_redirect("code=abc&state=s1&iss=https%3A%2F%2Fevil.test", "s1", "https://shop.test").is_err());
        assert!(check_redirect("code=abc&state=s1", "s1", "https://shop.test").is_err());
        assert!(check_redirect("error=access_denied&state=s1&iss=https%3A%2F%2Fshop.test", "s1", "https://shop.test").unwrap_err().contains("declined"));
    }
}
