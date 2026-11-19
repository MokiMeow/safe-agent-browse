# tidegate

A free, local connection that gives any AI agent safe access to the web. One binary, one MCP
server: the agent asks for a page or a browser action, and tidegate takes the safest route that
works, checks the result in code, and keeps secrets away from the model.

Status: early. Phase 1 of the plan below is in place.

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
- **Treats page text as data.** Hidden text (the usual carrier of prompt injection) is removed
  before the model sees a page, and page text arrives between markers the page cannot forge.

## Use it

```sh
tidegate doctor                      # what it found on this machine
tidegate read https://example.com    # one page, printed as markdown
tidegate mcp                         # the MCP server for an AI agent
```

Add it to an agent as a stdio MCP server running `tidegate mcp`. Flags: `--stealth` lets blocked
pages climb to a stealth browser (only for sites you may read); `--allow-private` allows
localhost and private-network targets.

## Engines

tidegate drives programs you install separately, and works with whichever are present:

| Engine | Used for | Licence |
| --- | --- | --- |
| A Chromium-family browser (Edge, Chrome, Brave, Chromium) | everything that needs a browser | vendor's |
| [agent-browser](https://github.com/vercel-labs/agent-browser) | browser sessions | Apache-2.0 |
| Firecrawl Local | the browser and stealth rungs of `web_read` | AGPL-3.0, run as a separate program |

## Plan

1. Core: ladder, checked results, MCP server, network guard. (done)
2. Memory: one shared browser, idle shutdown, lighter pages, faster first rung.
3. Your own browser through an extension (native messaging, no open port), with per-site
   permissions, masked password and payment fields, and ask-first for risky actions.
4. Identity: an encrypted vault keyed by the OS keychain; throwaway and agent inboxes; one-time
   codes filled without the model seeing them.
5. Personal Agent Protocol client: sessions, browser join, sign-in, hand-off to the person.
6. Stealth for anonymous browsing: automation-signal fixes and a browser-like TLS fetch.
7. One-command setup for Claude Code, Codex, Cursor and Gemini CLI on Windows, macOS and Linux.

## License

Apache-2.0.
