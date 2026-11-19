//! tidegate's Personal Agent Protocol client against the spec's own
//! in-memory test Company (kit/company/validate/test/fake-company.ts), run
//! by Node as a local HTTP server. Runs only when TIDEGATE_PAP_ORACLE points
//! at the server script, since it needs Node 22.18+ and the spec repo.

use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::Value;
use tidegate::pap::{
    company::Company,
    conversation,
    http::{Req, Resp, SendFuture, Transport},
    join::{code_from_html, join, BoxFut, JoinBrowser},
    jose::EcKey,
    session::{Client, PapError, Session},
    signin, ClientRecord,
};
use url::Url;

/// Sends https://shop.test/... to the local oracle, naming the real URL.
struct Oracle {
    port: u16,
    http: reqwest::Client,
    seen: Arc<Mutex<Vec<(String, bool)>>>,
}

impl Transport for Oracle {
    fn send(&self, req: Req) -> SendFuture {
        let http = self.http.clone();
        let local = format!("http://127.0.0.1:{}{}", self.port, req.url.path());
        let seen = self.seen.clone();
        Box::pin(async move {
            seen.lock().unwrap().push((req.url.to_string(), req.headers.iter().any(|(k, _)| k == "poppy-session")));
            let mut b = http.request(reqwest::Method::from_bytes(req.method.as_bytes()).unwrap(), &local).header("x-oracle-url", req.url.as_str());
            if let Some(q) = req.url.query() {
                b = http.request(reqwest::Method::from_bytes(req.method.as_bytes()).unwrap(), format!("{local}?{q}")).header("x-oracle-url", req.url.as_str());
            }
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            if let Some(body) = req.body {
                b = b.body(body);
            }
            let r = b.send().await.map_err(|e| e.to_string())?;
            let status = r.status().as_u16();
            let headers = r.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
            let body = r.bytes().await.map_err(|e| e.to_string())?.to_vec();
            Ok(Resp { status, headers, body })
        })
    }
}

/// tidegate's "own browser" for the join test: GETs the page and submits
/// the form with the join cookie, over the same oracle.
struct OracleBrowser {
    t: Arc<dyn Transport>,
    cookie: Mutex<String>,
    code: Mutex<String>,
    endpoint: Mutex<Option<Url>>,
}

impl JoinBrowser for OracleBrowser {
    fn load_code<'a>(&'a self, url: &'a Url) -> BoxFut<'a, String> {
        Box::pin(async move {
            let r = self.t.send(Req::get(url.clone())).await?;
            let cookie = r.headers.iter().filter(|(k, _)| k == "set-cookie").filter_map(|(_, v)| v.split(';').next()).collect::<Vec<_>>().join("; ");
            *self.cookie.lock().unwrap() = cookie;
            *self.endpoint.lock().unwrap() = Some(url.clone());
            let code = code_from_html(&r.text()).ok_or("no code on the page")?;
            *self.code.lock().unwrap() = code.clone();
            Ok(code)
        })
    }
    fn submit<'a>(&'a self) -> BoxFut<'a, String> {
        Box::pin(async move {
            let url = self.endpoint.lock().unwrap().clone().unwrap();
            let code = self.code.lock().unwrap().clone();
            let cookie = self.cookie.lock().unwrap().clone();
            let r = self.t.send(Req::post_form(url, &[("code", &code)]).header("cookie", &cookie)).await?;
            if r.status != 303 {
                return Err(format!("join form answered {}", r.status));
            }
            Ok(r.header("location").unwrap_or("").to_string())
        })
    }
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn record(root: &EcKey, client_id: &str) -> ClientRecord {
    ClientRecord {
        client_id: client_id.into(),
        client_name: "tidegate test".into(),
        jwks_uri: "https://agent.test/jwks.json".into(),
        root_key: root.secret_b64(),
        root_kid: root.thumbprint(),
        redirect_page: None,
        companies: Default::default(),
    }
}

#[tokio::test]
async fn client_against_spec_test_company() {
    let Ok(script) = std::env::var("TIDEGATE_PAP_ORACLE") else {
        eprintln!("skipped: set TIDEGATE_PAP_ORACLE to the oracle server.ts");
        return;
    };
    // The agent's public documents, as `tidegate pap init` makes them.
    let root = EcKey::generate();
    let rec = record(&root, "https://agent.test/agent.json");
    let (agent, jwks) = tidegate::pap::documents(&rec).unwrap();
    let dir = std::env::temp_dir().join(format!("tg-pap-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("agent.json"), agent.to_string()).unwrap();
    std::fs::write(dir.join("jwks.json"), jwks.to_string()).unwrap();

    let mut child = Command::new("node").arg(&script).arg(&dir).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("node");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let _server = Server(child);
    let port: u16 = line.trim().parse().expect("port");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let t: Arc<dyn Transport> = Arc::new(Oracle { port, http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap(), seen: seen.clone() });
    let client = Client { client_id: rec.client_id.clone(), root: EcKey::from_secret_b64(&rec.root_key).unwrap(), root_kid: rec.root_kid.clone(), redirect_page: None };

    // Discovery and the Company identifier (spec 3, 3.2).
    let company = Company::discover(&*t, "shop.test").await.expect("discover");
    assert_eq!(company.name, "Shop");
    assert_eq!(company.identifier, "https://shop.test");
    assert_eq!(company.version, "1.0");
    assert!(company.conversation.is_some() && company.browser_session.is_some());

    let mut s = Session::new(company.clone(), &client, "u_test1", vec![]);

    // Not a destination: never sent (spec 5.2).
    for u in ["https://shop.test/oauth/token", "https://shop.test/other", "https://evil.test/poppy/conversations"] {
        let r = s.send(&t, &client, Req::get(Url::parse(u).unwrap()), None).await;
        assert!(matches!(r, Err(PapError::NotDestination(_))), "{u}");
    }

    // Tasks: excluded tasks and the feedback endpoint.
    let tasks = conversation::tasks(&mut s, &t, &client).await.unwrap().expect("tasks");
    assert_eq!(tasks["excluded_tasks"][0]["task"], "Send a wire transfer");
    let fb = Url::parse(tasks["feedback"]["endpoint"].as_str().unwrap()).unwrap();
    assert!(s.company.is_destination(&fb));

    // A conversation round trip (spec 8).
    let conv = conversation::start(&mut s, &t, &client, "Where is my order?", false, None).await.expect("start");
    let r = conversation::read(&mut s, &t, &client, &conv, None, 2, 3, None).await.expect("read");
    assert_eq!(r.messages.len(), 1);
    assert_eq!(r.messages[0]["text"], "Thanks. This is a test Company.");
    assert!(!r.working && !r.closed && r.handoff == "none" && r.responder == "agent");
    conversation::send(&mut s, &t, &client, &conv, "And the second one?", true, None).await.expect("send");
    let r2 = conversation::read(&mut s, &t, &client, &conv, r.cursor.clone(), 2, 3, None).await.expect("read 2");
    assert!(r2.messages.is_empty(), "the test Company replies only to the first message; the cursor must not repeat it");
    conversation::action(&mut s, &t, &client, &conv, "handoff", None).await.expect("handoff");
    let r3 = conversation::read(&mut s, &t, &client, &conv, r2.cursor.clone(), 0, 1, None).await.unwrap();
    assert_eq!(r3.handoff, "pending");
    conversation::action(&mut s, &t, &client, &conv, "close", None).await.expect("close");
    let r4 = conversation::read(&mut s, &t, &client, &conv, r3.cursor.clone(), 0, 1, None).await.unwrap();
    assert!(r4.closed);
    let closed = conversation::send(&mut s, &t, &client, &conv, "hello?", false, None).await;
    assert!(closed.unwrap_err().to_string().contains("closed"));

    // Feedback (spec 9.3): 202, nothing back.
    assert!(conversation::feedback(&mut s, &t, &client, &fb, "Change a delivery address", "No interface offers it.").await.unwrap().is_none());

    // Browser join (spec 6), signed out.
    let browser = OracleBrowser { t: t.clone(), cookie: Mutex::new(String::new()), code: Mutex::new(String::new()), endpoint: Mutex::new(None) };
    let landed = join(&mut s, &t, &client, &browser, None).await.expect("join");
    assert_eq!(landed, "https://shop.test/");

    // Client assertion accepted: a made-up refresh token gets invalid_grant,
    // not invalid_client (spec 4.1).
    let e = signin::refresh(&company, &client, &t, "not-a-token").await.unwrap_err();
    assert!(e.contains("invalid_grant"), "{e}");
    // The wrong key is refused.
    let other = Client { client_id: rec.client_id.clone(), root: EcKey::generate(), root_kid: rec.root_kid.clone(), redirect_page: None };
    let e = signin::refresh(&company, &other, &t, "x").await.unwrap_err();
    assert!(e.contains("invalid_client"), "{e}");

    // A Session from another client_id is refused as invalid_session.
    let stranger = Client { client_id: "https://stranger.test/agent.json".into(), root: EcKey::from_secret_b64(&rec.root_key).unwrap(), root_kid: rec.root_kid.clone(), redirect_page: None };
    let mut s2 = Session::new(company.clone(), &stranger, "u_test2", vec![]);
    let e = conversation::start(&mut s2, &t, &stranger, "hi", false, None).await.unwrap_err();
    assert!(matches!(e, PapError::InvalidSession(_)), "{e}");

    // The Session header only ever went to destinations.
    for (url, had_session) in seen.lock().unwrap().iter() {
        let u = Url::parse(url).unwrap();
        if *had_session {
            assert!(company.is_destination(&u) || u.as_str() == fb.as_str(), "Session header sent to {url}");
        }
        if u.path().starts_with("/oauth/") || u.path().starts_with("/.well-known/") {
            assert!(!had_session, "Session header sent to {url}");
        }
    }
    eprintln!("ORACLE requests: {}", seen.lock().unwrap().len());
    let _ = std::fs::remove_dir_all(dir);
    let _: Value = Value::Null;
    tokio::time::sleep(Duration::from_millis(10)).await;
}
