use std::{process::ExitCode, sync::Arc, time::Duration};

use clap::{Parser, Subcommand};
use serde_json::json;

use tidegate::{
    engines::Engines,
    guard::Policy,
    mcp::{self, Config, Server},
    router::{Mode, ReadRequest, Router},
};

#[derive(Parser)]
#[command(name = "tidegate", version, about = "A local connection that gives AI agents safe access to the web.")]
struct Cli {
    /// Let pages that come back blocked climb to a stealth browser. Use only
    /// on sites you are allowed to read.
    #[arg(long, global = true, env = "TIDEGATE_STEALTH")]
    stealth: bool,
    /// Allow localhost and private-network targets. Off by default, because
    /// a page can try to steer an agent there.
    #[arg(long, global = true, env = "TIDEGATE_ALLOW_PRIVATE")]
    allow_private: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the MCP server over stdio for an AI agent.
    Mcp,
    /// Read one page with the ladder and print the result.
    Read {
        url: String,
        /// auto, fetch or browser.
        #[arg(long, default_value = "auto")]
        mode: String,
        /// Keep navigation, headers and footers.
        #[arg(long)]
        full_page: bool,
        /// Print the JSON result instead of the markdown.
        #[arg(long)]
        json: bool,
    },
    /// Put tidegate in place: copy it to its own folder, connect your browser,
    /// and register it with the AI agents on this machine (shown first).
    Install {
        /// Make the agent changes without asking.
        #[arg(long)]
        yes: bool,
        /// Your browser for the extension bridge: brave, edge, chrome,
        /// chromium, or none.
        #[arg(long, default_value = "brave")]
        browser: String,
        /// Do not register with AI agents.
        #[arg(long)]
        no_agents: bool,
    },
    /// Show what tidegate found on this machine and what is missing.
    Doctor,
    /// Check that the action log has not been edited: `tidegate log verify`.
    Log {
        action: String,
    },
    /// The agent's own email identities: list, new, inbox <id>, add-imap,
    /// remove <id>, info.
    Identity {
        action: String,
        id: Option<String>,
        /// For new: a note on what the identity is for.
        #[arg(long)]
        label: Option<String>,
        /// For inbox: show codes and links instead of hiding them.
        #[arg(long)]
        show: bool,
        /// For add-imap: the mailbox address.
        #[arg(long)]
        email: Option<String>,
        /// For add-imap: the IMAP server, e.g. imap.gmail.com.
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 993)]
        port: u16,
        /// For add-imap: the sign-in name if it is not the address.
        #[arg(long)]
        username: Option<String>,
        /// For add-imap: read the password from stdin instead of asking.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Personal Agent Protocol: `pap init --client-id URL`, `pap docs`,
    /// `pap info <site>`, `pap ask <site> <text>`.
    Pap {
        action: String,
        /// For info and ask: the company's site.
        site: Option<String>,
        /// For ask: the message.
        text: Option<String>,
        /// For init: the HTTPS URL where agent.json will be hosted.
        #[arg(long)]
        client_id: Option<String>,
        /// For init: the name companies show when you sign in.
        #[arg(long, default_value = "tidegate agent")]
        name: String,
        /// For init and docs: where to write agent.json and jwks.json.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Web Bot Auth request signing: `botauth init [--agent-url URL]`,
    /// `botauth directory`, `botauth test`. Signing is used only with
    /// TIDEGATE_BOT_AUTH=1.
    Botauth {
        action: String,
        /// The HTTPS origin that will host the key directory.
        #[arg(long)]
        agent_url: Option<String>,
        /// For directory: where to write the file.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Connect tidegate to your own browser through its extension.
    Extension {
        /// setup, status or remove.
        action: String,
        /// brave, edge, chrome or chromium.
        #[arg(long, default_value = "brave")]
        browser: String,
    },
}

fn runtime() -> Option<tokio::runtime::Runtime> {
    match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => Some(rt),
        Err(e) => {
            eprintln!("could not start the runtime: {e}");
            None
        }
    }
}

fn main() -> ExitCode {
    // Started by a browser as the extension's native-messaging host.
    let args: Vec<String> = std::env::args().collect();
    match tidegate::bridge::launched_as_host(&args) {
        Some(true) => {
            let Some(rt) = runtime() else { return ExitCode::FAILURE };
            return match rt.block_on(tidegate::bridge::run_host()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        // Another extension asked for tidegate's host: refuse.
        Some(false) => return ExitCode::FAILURE,
        None => {}
    }
    // Started by agent-browser to hand over one granted login.
    if args.get(1).map(String::as_str) == Some("ab-plugin") {
        return ExitCode::from(tidegate::identity::plugin::run_stdio() as u8);
    }
    let cli = Cli::parse();
    tie_children_to_this_process();
    let Some(rt) = runtime() else { return ExitCode::FAILURE };
    rt.block_on(run(cli))
}

async fn run(cli: Cli) -> ExitCode {
    let policy = if cli.allow_private { Policy::AllowPrivate } else { Policy::PublicOnly };
    let engines = Engines::detect();
    match cli.command {
        Command::Mcp => {
            let server = match Server::new(Config { policy, stealth_allowed: cli.stealth }, engines) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            match mcp::run(server).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Read { url, mode, full_page, json } => {
            let router = match Router::new(policy, engines) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let mode = match mode.as_str() {
                "fetch" => Mode::Fetch,
                "browser" => Mode::Browser,
                _ => Mode::Auto,
            };
            let req = ReadRequest { url, mode, main_only: !full_page, stealth_allowed: cli.stealth, timeout: Duration::from_secs(30) };
            let r = router.read(&req).await;
            if json {
                let mut v = serde_json::to_value(&r).unwrap_or_default();
                v["markdown"] = json!(r.markdown);
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else {
                eprintln!("status: {:?} ({}) via {}", r.status, r.reason, r.route.as_deref().unwrap_or("-"));
                for a in &r.attempts {
                    eprintln!("  {} -> {:?}: {} ({} ms)", a.route, a.status, a.reason, a.ms);
                }
                if let Some(p) = &r.protocol {
                    eprintln!("  {} publishes poppy.json {} (apis: {})", p.organization, p.version, p.apis.join("; "));
                }
                println!("{}", r.markdown);
            }
            if r.status == tidegate::outcome::Status::Ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Command::Install { yes, browser, no_agents } => install_cmd(yes, &browser, no_agents),
        Command::Botauth { action, agent_url, out } => botauth_cmd(&action, agent_url, out).await,
        Command::Pap { action, site, text, client_id, name, out } => pap_cmd(policy, &action, site, text, client_id, &name, out).await,
        Command::Doctor => {
            let line = |name: &str, found: &Option<std::path::PathBuf>, need: &str| match found {
                Some(p) => println!("  ok       {name}: {}", p.display()),
                None => println!("  missing  {name}: {need}"),
            };
            println!("tidegate {}", env!("CARGO_PKG_VERSION"));
            line("browser", &engines.browser, "install Microsoft Edge, Chrome, Brave or Chromium, or set TIDEGATE_BROWSER");
            line("firecrawl-local", &engines.firecrawl, "the browser rung of web_read; set TIDEGATE_FIRECRAWL to its path");
            line("agent-browser", &engines.agent_browser, "browser sessions; `npm i -g agent-browser` or set TIDEGATE_AGENT_BROWSER");
            println!("  policy   {}", if cli.allow_private { "private targets allowed" } else { "public internet only" });
            println!("  stealth  {}", if cli.stealth { "on" } else { "off" });
            let ext = tidegate::bridge::Client::default().call("ping", json!({}), Duration::from_secs(3)).await;
            match ext {
                Ok(v) => println!("  ok       your browser: extension {} connected", v.get("version").and_then(|x| x.as_str()).unwrap_or("?")),
                Err(_) => println!("  missing  your browser: run `tidegate extension setup --browser brave`"),
            }
            match tidegate::identity::vault::Vault::open_existing() {
                Ok(Some(v)) => println!("  ok       identities: {} (vault key {})", v.data.identities.len(), tidegate::identity::vault::key_protection()),
                Ok(None) => println!("  -        identities: none yet (`tidegate identity new`)"),
                Err(e) => println!("  problem  identities: {e}"),
            }
            ExitCode::SUCCESS
        }
        Command::Log { action } => {
            let path = tidegate::bridge::data_dir().join("actions.log");
            if action != "verify" {
                println!("{}", path.display());
                return ExitCode::SUCCESS;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            match tidegate::policy::verify_log(&text) {
                Ok(n) => {
                    println!("ok: {n} entries, chain intact ({})", path.display());
                    ExitCode::SUCCESS
                }
                Err(line) => {
                    println!("BROKEN at line {line}: the log was edited or truncated ({})", path.display());
                    ExitCode::from(3)
                }
            }
        }
        Command::Identity { action, id, label, show, email, host, port, username, password_stdin } => identity_cmd(&action, id, label, show, email, host, port, username, password_stdin).await,
        Command::Extension { action, browser } => {
            let Some(b) = tidegate::setup::Browser::parse(&browser) else {
                eprintln!("--browser must be brave, edge, chrome or chromium");
                return ExitCode::FAILURE;
            };
            match action.as_str() {
                "setup" => match tidegate::setup::install(b) {
                    Ok(lines) => {
                        for l in lines {
                            println!("{l}");
                        }
                        // A running extension keeps its old code until reloaded.
                        // An unpacked copy reloads itself on request; anything
                        // else is left for the person to reload.
                        let client = tidegate::bridge::Client::default();
                        if client.call("ping", json!({}), Duration::from_secs(3)).await.is_ok() {
                            match client.call("reload", json!({}), Duration::from_secs(5)).await {
                                Ok(_) => {
                                    let mut back = false;
                                    for _ in 0..20 {
                                        tokio::time::sleep(Duration::from_millis(750)).await;
                                        if client.call("ping", json!({}), Duration::from_secs(2)).await.is_ok() {
                                            back = true;
                                            break;
                                        }
                                    }
                                    if back {
                                        println!("The extension reloaded itself with the new files.");
                                    } else {
                                        println!("The extension was asked to reload but has not reconnected yet; check the extensions page.");
                                    }
                                }
                                Err(_) => println!("The extension is running: press its reload button on the extensions page to use the new files."),
                            }
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::FAILURE
                    }
                },
                "remove" => {
                    let _ = tidegate::setup::uninstall(b);
                    println!("Registration removed. Remove the extension itself from your browser's extensions page.");
                    ExitCode::SUCCESS
                }
                _ => match tidegate::bridge::Client::default().call("ping", json!({}), Duration::from_secs(3)).await {
                    Ok(v) => {
                        println!("connected: tidegate extension {}", v.get("version").and_then(|x| x.as_str()).unwrap_or("?"));
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        println!("not connected: {e}");
                        ExitCode::from(2)
                    }
                },
            }
        }
    }
}

async fn pap_cmd(policy: Policy, action: &str, site: Option<String>, text: Option<String>, client_id: Option<String>, name: &str, out: Option<std::path::PathBuf>) -> ExitCode {
    use tidegate::pap::{self, company::Company, conversation, http::Guarded, session::Session};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::FAILURE
    };
    let write_docs = |rec: &pap::ClientRecord, out: Option<std::path::PathBuf>| -> Result<std::path::PathBuf, String> {
        let dir = out.unwrap_or_else(|| tidegate::bridge::data_dir().join("pap-public"));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let (agent, jwks) = pap::documents(rec)?;
        std::fs::write(dir.join("agent.json"), serde_json::to_string_pretty(&agent).unwrap_or_default()).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("jwks.json"), serde_json::to_string_pretty(&jwks).unwrap_or_default()).map_err(|e| e.to_string())?;
        if rec.redirect_page.is_some() {
            std::fs::write(dir.join("callback.html"), pap::signin::CALLBACK_PAGE).map_err(|e| e.to_string())?;
        }
        Ok(dir)
    };
    match action {
        "init" => {
            let Some(cid) = client_id else { return fail("usage: tidegate pap init --client-id https://your-domain/tidegate/agent.json [--name \"My agent\"] [--out DIR]".into()) };
            if let Ok((_, old)) = pap::load() {
                eprintln!("note: replacing the client {} (its sign-ins are dropped)", old.client_id);
            }
            let rec = match pap::init(&cid, name) {
                Ok(r) => r,
                Err(e) => return fail(e),
            };
            match write_docs(&rec, out) {
                Ok(dir) => {
                    println!("Client made. The signing key stays in the vault.");
                    println!("Host these two public files over HTTPS, exactly at these URLs, with no redirect:");
                    println!("  {}  <-  {}", rec.client_id, dir.join("agent.json").display());
                    println!("  {}  <-  {}", rec.jwks_uri, dir.join("jwks.json").display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "docs" => match pap::load() {
            Ok((_, rec)) => match write_docs(&rec, out) {
                Ok(dir) => {
                    println!("{}", dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            },
            Err(e) => fail(e),
        },
        "info" | "ask" => {
            let Some(site) = site else { return fail(format!("usage: tidegate pap {action} <site>")) };
            let t = match Guarded::transport(policy) {
                Ok(t) => t,
                Err(e) => return fail(e),
            };
            let company = match Company::discover(&*t, &site).await {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            if action == "info" {
                println!("{} ({}) speaks protocol {}", company.name, company.domain, company.version);
                println!("  identifier:   {}", company.identifier);
                println!("  conversation: {}", company.conversation.as_ref().map(|u| u.as_str()).unwrap_or("none"));
                println!("  browser join: {}", company.browser_session.as_ref().map(|u| u.as_str()).unwrap_or("none"));
                println!("  direct sign-in: {}", company.grant_supported("authorization_code"));
                println!("  extensions:   {}", company.extension_names().join(", "));
                return ExitCode::SUCCESS;
            }
            let Some(text) = text else { return fail("usage: tidegate pap ask <site> \"message\"".into()) };
            let (client, _) = match pap::load() {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let uid = match pap::user_id(&company.identifier) {
                Ok(u) => u,
                Err(e) => return fail(e),
            };
            let mut s = Session::new(company, &client, &uid, vec![]);
            let conv = match conversation::start(&mut s, &t, &client, &text, true, None).await {
                Ok(c) => c,
                Err(e) => return fail(e.to_string()),
            };
            match conversation::read(&mut s, &t, &client, &conv, None, 20, 4, None).await {
                Ok(r) => {
                    for m in &r.messages {
                        println!("{}", m.get("text").and_then(|x| x.as_str()).unwrap_or(""));
                    }
                    if !r.needs_sign_in.is_empty() {
                        println!("(the company asks you to sign in for: {})", r.needs_sign_in.join(" "));
                    }
                    let _ = conversation::action(&mut s, &t, &client, &conv, "close", None).await;
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e.to_string()),
            }
        }
        _ => fail("pap actions: init, docs, info, ask".into()),
    }
}

async fn botauth_cmd(action: &str, agent_url: Option<String>, out: Option<std::path::PathBuf>) -> ExitCode {
    use tidegate::{botauth, identity::vault::Vault};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::FAILURE
    };
    match action {
        "init" => {
            if let Some(a) = &agent_url {
                match url::Url::parse(a) {
                    Ok(u) if u.scheme() == "https" && u.path() == "/" && u.query().is_none() => {}
                    _ => return fail("--agent-url must be an https:// origin, like https://bots.example.com".into()),
                }
            }
            let mut v = match Vault::open() {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            let rec = botauth::Signer::generate_record(agent_url.map(|a| a.trim_end_matches('/').to_string()));
            v.data.botauth = Some(rec.clone());
            if let Err(e) = v.save() {
                return fail(e);
            }
            let s = botauth::Signer::from_record(&rec).expect("fresh key");
            println!("Signing key made (kept in the vault). keyid {}", s.keyid());
            println!("Run `tidegate botauth directory` and host the file at <agent-url>/.well-known/http-message-signatures-directory,");
            println!("then turn signing on with TIDEGATE_BOT_AUTH=1.");
            ExitCode::SUCCESS
        }
        "directory" => {
            let Some(rec) = Vault::open_existing().ok().flatten().and_then(|v| v.data.botauth) else { return fail("no key yet: tidegate botauth init".into()) };
            let s = botauth::Signer::from_record(&rec).expect("stored key");
            let dir = out.unwrap_or_else(|| tidegate::bridge::data_dir().join("botauth-public"));
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join("http-message-signatures-directory");
            match std::fs::write(&path, serde_json::to_string_pretty(&s.directory()).unwrap_or_default()) {
                Ok(()) => {
                    println!("{}", path.display());
                    println!("Serve it with Content-Type: application/http-message-signatures-directory+json");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e.to_string()),
            }
        }
        "test" => {
            // The signer against Cloudflare's public research verifier, using
            // the RFC 9421 test key it knows. Nothing about the person is sent.
            let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build().expect("client");
            let target = url::Url::parse("https://http-message-signatures-example.research.cloudflare.com/").expect("url");
            let s = botauth::rfc9421_test_signer(Some("https://http-message-signatures-example.research.cloudflare.com".into()));
            let check = |headers: Vec<(String, String)>| {
                let http = http.clone();
                let target = target.clone();
                async move {
                    let mut r = http.get(target);
                    for (k, v) in headers {
                        r = r.header(k, v);
                    }
                    let body = r.send().await.ok()?.text().await.ok()?;
                    Some(body.contains("class=\"success\""))
                }
            };
            let good = check(s.headers(&target)).await;
            let mut bad = s.headers(&target);
            if let Some(h) = bad.iter_mut().find(|(k, _)| k == "signature") {
                h.1 = h.1.replacen('A', "B", 1).replacen('a', "b", 1);
            }
            let tampered = check(bad).await;
            println!("valid signature accepted:   {}", good.map(|b| b.to_string()).unwrap_or_else(|| "no answer".into()));
            println!("tampered signature refused: {}", tampered.map(|b| (!b).to_string()).unwrap_or_else(|| "no answer".into()));
            if good == Some(true) && tampered == Some(false) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => fail("botauth actions: init, directory, test".into()),
    }
}

fn install_cmd(yes: bool, browser: &str, no_agents: bool) -> ExitCode {
    use tidegate::install;
    let exe = match install::install_binary() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    println!("tidegate {} installed at {}", env!("CARGO_PKG_VERSION"), exe.display());
    if browser != "none" {
        match tidegate::setup::Browser::parse(browser) {
            Some(b) => match tidegate::setup::install(b) {
                Ok(lines) => lines.iter().for_each(|l| println!("{l}")),
                Err(e) => eprintln!("browser bridge not set up: {e}"),
            },
            None => eprintln!("--browser must be brave, edge, chrome, chromium or none"),
        }
    }
    if no_agents {
        return ExitCode::SUCCESS;
    }
    let plan = install::plan_agents(&exe);
    if plan.is_empty() {
        println!("\nNo AI agents found (Claude Code, Codex, Cursor, Gemini CLI). Add an MCP server that runs: \"{}\" mcp", exe.display());
        return ExitCode::SUCCESS;
    }
    println!("\nAI agents:");
    for c in &plan {
        println!("  {:12} {}", c.agent, c.describe);
    }
    let todo: Vec<_> = plan.iter().filter(|c| c.needed()).collect();
    if todo.is_empty() {
        return ExitCode::SUCCESS;
    }
    if !yes {
        print!("Make these changes? [y/N] ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("No agent changes made.");
            return ExitCode::SUCCESS;
        }
    }
    let mut ok = true;
    for c in todo {
        match install::apply(c) {
            Ok(()) => println!("  done     {}", c.agent),
            Err(e) => {
                ok = false;
                println!("  failed   {}: {e}", c.agent);
            }
        }
    }
    if ok {
        println!("Restart your agents to pick up tidegate.");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[allow(clippy::too_many_arguments)]
async fn identity_cmd(action: &str, id: Option<String>, label: Option<String>, show: bool, email: Option<String>, host: Option<String>, port: u16, username: Option<String>, password_stdin: bool) -> ExitCode {
    use tidegate::identity::{self, mail, otp, vault};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::FAILURE
    };
    match action {
        "list" => {
            let v = match vault::Vault::open_existing() {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            let Some(v) = v else {
                println!("no identities yet (tidegate identity new)");
                return ExitCode::SUCCESS;
            };
            for i in &v.data.identities {
                let logins: Vec<&String> = i.logins.keys().collect();
                println!("{:8} {:10} {:40} {}  logins: {:?}", i.id, i.mailbox.kind(), i.email, i.label, logins);
            }
            ExitCode::SUCCESS
        }
        "new" => match identity::new_throwaway(label.as_deref().unwrap_or("")).await {
            Ok(i) => {
                println!("{}  {}", i.id, i.email);
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "inbox" => {
            let Some(id) = id else { return fail("usage: tidegate identity inbox <id> [--show]".into()) };
            let ident = match vault::Vault::open_existing() {
                Ok(Some(v)) => match v.get(&id) {
                    Some(i) => i.clone(),
                    None => return fail(format!("no identity {id}")),
                },
                Ok(None) => return fail("no identities yet".into()),
                Err(e) => return fail(e),
            };
            match mail::recent(&ident.mailbox, &ident.email, 10).await {
                Ok(mails) => {
                    println!("{} ({} messages)", ident.email, mails.len());
                    for m in mails {
                        let subject = if show { m.subject.clone() } else { otp::mask_subject(&m.subject) };
                        println!("\n[{}] {}  from {}  ({})", m.id, subject, m.from, mail::age_label(m.received));
                        let body = if show { m.text.clone() } else { otp::mask(&m.subject, &m.text) };
                        println!("{}", body.chars().take(600).collect::<String>());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "add-imap" => {
            let (Some(email), Some(host)) = (email, host) else {
                return fail("usage: tidegate identity add-imap --email agent@gmail.com --host imap.gmail.com [--port 993] [--username name] [--label note]\nThe password (for Gmail: an app password) is asked for and never echoed.".into());
            };
            let entered = if password_stdin {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).map(|_| line.trim_end_matches(['\r', '\n']).to_string())
            } else {
                rpassword::prompt_password("Mailbox password (app password for Gmail): ")
            };
            let password = match entered {
                Ok(p) if !p.is_empty() => p,
                _ => return fail("no password given".into()),
            };
            let mailbox = vault::Mailbox::Imap { host: host.clone(), port, username: username.unwrap_or_else(|| email.clone()), password };
            println!("checking the mailbox...");
            if let Err(e) = mail::recent(&mailbox, &email, 1).await {
                return fail(format!("could not read the mailbox, nothing saved: {e}"));
            }
            let mut v = match vault::Vault::open() {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            let new_id = v.new_id();
            v.data.identities.push(vault::Identity {
                id: new_id.clone(),
                label: label.unwrap_or_else(|| "agent mailbox".into()),
                email: email.clone(),
                created: vault::now(),
                mailbox,
                logins: Default::default(),
                totp: Default::default(),
                used: Vec::new(),
            });
            match v.save() {
                Ok(()) => {
                    println!("saved {new_id}  {email}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "remove" => {
            let Some(id) = id else { return fail("usage: tidegate identity remove <id>".into()) };
            let mut v = match vault::Vault::open_existing() {
                Ok(Some(v)) => v,
                Ok(None) => return fail("no identities yet".into()),
                Err(e) => return fail(e),
            };
            let Some(pos) = v.data.identities.iter().position(|i| i.id == id) else { return fail(format!("no identity {id}")) };
            let ident = v.data.identities.remove(pos);
            if let Err(e) = mail::delete_throwaway(&ident.mailbox, &ident.email).await {
                eprintln!("note: {e} (removed from the vault anyway)");
            }
            match v.save() {
                Ok(()) => {
                    println!("removed {id} ({}) and its {} saved logins", ident.email, ident.logins.len());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => {
            println!("vault: {}", vault::vault_path().display());
            println!("key:   {}", vault::key_protection());
            ExitCode::SUCCESS
        }
    }
}

/// On Windows, put this process in a job object that kills its children
/// (browser engines) when it ends for any reason, so nothing is left running.
fn tie_children_to_this_process() {
    #[cfg(windows)]
    win_job::assign();
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    type Handle = *mut c_void;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimit {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_ops: u64,
        write_ops: u64,
        other_ops: u64,
        read_bytes: u64,
        write_bytes: u64,
        other_bytes: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimit {
        basic: BasicLimit,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *mut c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
    }

    pub fn assign() {
        // SAFETY: Win32 calls with a correctly sized, zeroed struct. The job
        // handle is kept open on purpose: the system closes it when this
        // process exits, and that is what ends the children.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() {
                return;
            }
            let mut info = ExtendedLimit::default();
            info.basic.limit_flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            let ok = SetInformationJobObject(job, 9, &mut info as *mut _ as *mut c_void, std::mem::size_of::<ExtendedLimit>() as u32);
            if ok == 0 || AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                CloseHandle(job);
            }
        }
    }
}
