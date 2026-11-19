# tidegate

A free, local connection that gives any AI agent safe access to the web. One binary, one MCP
server: the agent asks for a page or a browser action, and tidegate takes the safest route that
works, checks the result in code, and keeps secrets away from the model.

Status: early. Phases 1 to 5 of the plan below are in place and tested on Windows.

## What it does

- **Reads pages by the safest route that works.** It reports the routes a company offers agents
  on purpose (`/.well-known/poppy.json`, the Personal Agent Protocol), then tries a plain fetch,
  then a real browser, then, if you allow it, a stealth browser. Every result says what happened.
- **Says what happened, in code.** Each result has a status (`ok`, `challenged`, `blocked`,
  `not_found`, `empty`, `http_error`, `failed`, `refused`), the route that worked, every attempt,
  and what could unlock a page that failed.
- **Drives a browser when reading is not enough.** Sessions stay open between calls; the agent
  acts on elements by ref (`@e1`) and gets the new page back after each action.
- **Keeps the agent off your network.** Private addresses, localhost and cloud metadata services
  are refused, before DNS and after it, on redirects, and when a page navigates itself there.
- **Uses your own browser, with your say.** A small extension lets the agent work in a `tidegate`
  tab group in your browser, with your logins. You approve each new site, and every action that
  buys, sends, deletes or signs in; password and payment fields are hidden from the agent.
- **Gives the agent its own email identity.** Throwaway inboxes for sign-ups and sites you would
  rather not trust with your details, or a mailbox you set up for it (Gmail app password, any
  IMAP). Passwords it makes, one-time codes, authenticator codes and verification links are
  typed or opened by code; the model never sees them.
- **Treats page text as data.** Hidden text (the usual carrier of prompt injection) is removed
  before the model sees a page, and page text arrives between markers the page cannot forge.

## Install

From a checkout, one command builds tidegate, puts it in its own folder, connects your browser
and registers it with the AI agents it finds (Claude Code, Codex, Cursor, Gemini CLI). Every
agent change is listed first and backed up; nothing needs administrator rights.

```sh
powershell -ExecutionPolicy Bypass -File scripts\install.ps1   # Windows
sh scripts/install.sh                                          # macOS, Linux
```

Or, with a built binary: `tidegate install` (add `--yes` to skip the question, `--browser none`
to skip the browser bridge).

## Use it

```sh
tidegate doctor                      # what it found on this machine
tidegate read https://example.com    # one page, printed as markdown
tidegate mcp                         # the MCP server for an AI agent
```

Add it to an agent as a stdio MCP server running `tidegate mcp`. Flags: `--stealth` lets blocked
pages climb to a stealth browser (only for sites you may read); `--allow-private` allows
localhost and private-network targets.

## Identities

```sh
tidegate identity new --label "shop tests"   # a throwaway inbox
tidegate identity add-imap --email agent@gmail.com --host imap.gmail.com   # asks for the app password
tidegate identity list
tidegate identity inbox agent1                # codes and link tokens hidden; --show to see them
tidegate identity remove agent1               # deletes the inbox and its saved logins
```

How secrets are kept from the model:

- The vault (`vault.bin`) is XChaCha20-Poly1305 encrypted. Its key is sealed with Windows DPAPI
  (this user, this machine); on Linux it goes to the desktop keyring through `secret-tool` when
  present, otherwise a 0600 key file; on macOS a 0600 key file for now.
- A saved login belongs to the site it was made on (its registrable domain) and is refused
  anywhere else.
- Secrets are typed through agent-browser over stdin, never on a command line. Signing in uses
  tidegate as an agent-browser credential plugin with a one-use grant that lasts 60 seconds.
- Codes and verification links are found by scored rules (not by the model), used once, and
  hidden from inbox listings, message text and later page URLs.
- Honest limits: any program running as you can ask Windows to open the vault key, so this keeps
  secrets out of the model's context and away from pages, not away from other software on your
  account. Many sites refuse throwaway domains; use an IMAP mailbox for those.

## Personal Agent Protocol

When a company publishes `/.well-known/poppy.json`, the `company` tool talks to its own agent as
your agent, the route the company built for agents. It needs a client identity once:

```sh
tidegate pap init --client-id https://your-domain/tidegate/agent.json --name "My agent"
```

Host the two files it writes (`agent.json`, `jwks.json`, public keys only) at exactly those URLs over
HTTPS. The signing key stays in the vault. Sign-in happens in your own browser on the company's
own page; the agent never sees codes or tokens. `tidegate pap info <site>` works without setup.
The client is tested against the protocol's own reference test company (`tests/pap_oracle.rs`).

## Engines

tidegate drives programs you install separately, and works with whichever are present:

| Engine | Used for | Licence |
| --- | --- | --- |
| A Chromium-family browser (Edge, Chrome, Brave, Chromium) | everything that needs a browser | vendor's |
| [agent-browser](https://github.com/vercel-labs/agent-browser) | browser sessions | Apache-2.0 |
| Firecrawl Local | the browser and stealth rungs of `web_read` | AGPL-3.0, run as a separate program |

## Plan

1. Core: ladder, checked results, MCP server, network guard. (done)
2. Memory: one shared browser, idle shutdown, lighter pages, faster first rung. (done)
3. Your own browser through an extension (native messaging, no open port), with per-site
   permissions, masked password and payment fields, and ask-first for risky actions. (done)
4. Identity: an encrypted vault keyed by the OS; throwaway and agent inboxes; one-time codes,
   logins and authenticator codes filled without the model seeing them. (done)
5. Personal Agent Protocol client: sessions, conversations, Direct Sign-In, browser join. (done;
   live use needs a hosted client_id, see below)
6. Stealth for anonymous browsing: automation-signal fixes and a browser-like TLS fetch.
7. One-command setup for Claude Code, Codex, Cursor and Gemini CLI on Windows, macOS and Linux.

## License

Apache-2.0.
