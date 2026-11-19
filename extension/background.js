// tidegate extension: lets the local tidegate program drive tabs in this
// browser for your AI agent. It talks only to tidegate over native messaging
// (no network port), acts only in its own "tidegate" tab group, and never
// reads or fills password and payment fields. Which sites it may use, and
// which actions need your approval, is decided by tidegate, not by the page
// or the agent.

const HOST = "dev.tidegate.bridge";
const GROUP_TITLE = "tidegate";
let port = null;
let groupId = null;
const pendingApprovals = new Map();

function connect() {
  if (port) return;
  try {
    port = chrome.runtime.connectNative(HOST);
  } catch (e) {
    port = null;
    return;
  }
  port.onMessage.addListener(onCommand);
  port.onDisconnect.addListener(() => {
    port = null;
    setTimeout(connect, 5000);
  });
}

chrome.runtime.onStartup.addListener(connect);
chrome.runtime.onInstalled.addListener(connect);
connect();

function reply(id, ok, payload) {
  if (!port) return;
  port.postMessage(ok ? { id, ok: true, data: payload } : { id, ok: false, error: String(payload) });
}

async function agentTabs() {
  const s = await chrome.storage.session.get("tabs");
  return new Set(s.tabs || []);
}

async function remember(tabId, add) {
  const tabs = await agentTabs();
  if (add) tabs.add(tabId);
  else tabs.delete(tabId);
  await chrome.storage.session.set({ tabs: [...tabs] });
}

async function requireAgentTab(tabId) {
  const tabs = await agentTabs();
  if (!tabs.has(tabId)) throw new Error("NOT_AGENT_TAB: tidegate only uses tabs it opened");
  try {
    return await chrome.tabs.get(tabId);
  } catch (e) {
    await remember(tabId, false);
    throw new Error("TAB_CLOSED: the tab was closed");
  }
}

function waitForLoad(tabId, timeoutMs) {
  return new Promise((resolve) => {
    const done = () => {
      chrome.tabs.onUpdated.removeListener(listener);
      clearTimeout(timer);
      setTimeout(resolve, 700);
    };
    const listener = (id, info) => {
      if (id === tabId && info.status === "complete") done();
    };
    const timer = setTimeout(done, timeoutMs);
    chrome.tabs.onUpdated.addListener(listener);
    chrome.tabs.get(tabId).then((t) => {
      if (t.status === "complete") done();
    }).catch(done);
  });
}

async function putInGroup(tabId) {
  try {
    if (groupId !== null) {
      await chrome.tabGroups.get(groupId);
      await chrome.tabs.group({ tabIds: [tabId], groupId });
      return;
    }
  } catch (e) {
    groupId = null;
  }
  groupId = await chrome.tabs.group({ tabIds: [tabId] });
  await chrome.tabGroups.update(groupId, { title: GROUP_TITLE, color: "cyan", collapsed: false });
}

async function run(tabId, func, args) {
  const [res] = await chrome.scripting.executeScript({ target: { tabId }, func, args, world: "ISOLATED" });
  return res ? res.result : null;
}

async function onCommand(msg) {
  const { id, cmd, args = {} } = msg || {};
  try {
    switch (cmd) {
      case "ping":
        return reply(id, true, { version: chrome.runtime.getManifest().version });
      case "open": {
        const tab = await chrome.tabs.create({ url: args.url, active: false });
        await remember(tab.id, true);
        await putInGroup(tab.id);
        await waitForLoad(tab.id, 25000);
        const page = await run(tab.id, pageSnapshot, [args.maxChars || 20000]);
        return reply(id, true, { tabId: tab.id, ...page });
      }
      case "goto": {
        await requireAgentTab(args.tabId);
        await chrome.tabs.update(args.tabId, { url: args.url });
        await waitForLoad(args.tabId, 25000);
        return reply(id, true, await run(args.tabId, pageSnapshot, [args.maxChars || 20000]));
      }
      case "snapshot": {
        await requireAgentTab(args.tabId);
        return reply(id, true, await run(args.tabId, pageSnapshot, [args.maxChars || 20000]));
      }
      case "act": {
        await requireAgentTab(args.tabId);
        const before = (await chrome.tabs.get(args.tabId)).url;
        const res = await run(args.tabId, pageAct, [args.ref, args.action, args.value ?? null, !!args.submit]);
        if (res && res.error) return reply(id, false, res.error);
        await new Promise((r) => setTimeout(r, 400));
        const after = await chrome.tabs.get(args.tabId);
        if (after.status === "loading" || after.url !== before) await waitForLoad(args.tabId, 25000);
        return reply(id, true, await run(args.tabId, pageSnapshot, [args.maxChars || 20000]));
      }
      case "close": {
        await requireAgentTab(args.tabId);
        await chrome.tabs.remove(args.tabId);
        await remember(args.tabId, false);
        return reply(id, true, { closed: true });
      }
      case "approve":
        return reply(id, true, await askUser(args));
      case "reload": {
        // Pick up new files after `tidegate extension setup`. Only an
        // unpacked ("Load unpacked") copy reloads from disk; a copy loaded
        // from the command line can end up disabled, so it is left alone.
        const self = await chrome.management.getSelf();
        if (self.installType !== "development") return reply(id, false, "NOT_UNPACKED: reload it from the extensions page");
        reply(id, true, { reloading: true });
        setTimeout(() => chrome.runtime.reload(), 300);
        return;
      }
      default:
        return reply(id, false, `UNKNOWN_COMMAND: ${cmd}`);
    }
  } catch (e) {
    return reply(id, false, e && e.message ? e.message : String(e));
  }
}

// Ask the person, in a small window of this extension's own page. The
// wording comes from tidegate; the page being acted on cannot change it.
async function askUser(req) {
  const key = crypto.randomUUID();
  const url = chrome.runtime.getURL("approve.html") + "#" + encodeURIComponent(JSON.stringify({ key, ...req }));
  const win = await chrome.windows.create({ url, type: "popup", width: 460, height: 360, focused: true });
  return await new Promise((resolve) => {
    const timer = setTimeout(() => finish("deny", "no answer in 2 minutes"), 120000);
    function finish(decision, note) {
      clearTimeout(timer);
      pendingApprovals.delete(key);
      chrome.windows.remove(win.id).catch(() => {});
      resolve({ decision, note: note || "" });
    }
    pendingApprovals.set(key, finish);
    chrome.windows.onRemoved.addListener(function closed(wid) {
      if (wid === win.id) {
        chrome.windows.onRemoved.removeListener(closed);
        if (pendingApprovals.has(key)) finish("deny", "the approval window was closed");
      }
    });
  });
}

chrome.runtime.onMessage.addListener((m, sender) => {
  // Only this extension's own approval page may answer.
  if (!sender.url || !sender.url.startsWith(chrome.runtime.getURL("approve.html"))) return;
  const finish = pendingApprovals.get(m.key);
  if (finish && ["once", "always", "deny"].includes(m.decision)) finish(m.decision);
});

// ---------------------------------------------------------------------------
// Page functions. They run in the page's isolated world, take only their
// arguments, and return plain data.

function pageSnapshot(maxChars) {
  const SENSITIVE_AUTOCOMPLETE = /(cc-|current-password|new-password|one-time-code)/i;
  const SENSITIVE_NAME = /(passw|card|cvv|cvc|iban|otp|\bpin\b|ssn|security.?code)/i;
  const RISKY = /\b(buy|pay|purchase|place order|checkout|check out|order now|send|delete|remove|transfer|confirm|subscribe|unsubscribe|book now|sign out|log ?out|withdraw|donate)\b/i;
  const INTERACTIVE = "a[href],button,input,select,textarea,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[role=radio],[role=switch],[role=option],[role=combobox],[role=textbox],[contenteditable=''],[contenteditable=true]";
  for (const el of document.querySelectorAll("[data-tg-ref]")) el.removeAttribute("data-tg-ref");

  const visible = (el) => {
    if (el.checkVisibility) return el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
    const s = getComputedStyle(el);
    return s.display !== "none" && s.visibility !== "hidden" && s.opacity !== "0";
  };
  // The accessible name, as a screen reader would read it: aria-label, then
  // aria-labelledby, then the field's <label>, then its own text.
  const nameOf = (el) => {
    const labelled = (el.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean)
      .map((i) => document.getElementById(i)).filter(Boolean).map((n) => n.innerText).join(" ");
    const label = el.labels && el.labels.length ? [...el.labels].map((l) => l.innerText).join(" ") : "";
    const own = el.matches("input,textarea,select") ? "" : el.innerText;
    const t = (el.getAttribute("aria-label") || labelled || label || own || el.getAttribute("placeholder") || el.getAttribute("title") || el.getAttribute("alt") || el.name || "").replace(/\s+/g, " ").trim();
    return t.slice(0, 100);
  };
  const roleOf = (el) => {
    const r = el.getAttribute("role");
    if (r) return r;
    const t = el.localName;
    if (t === "a") return "link";
    if (t === "input") {
      const ty = (el.type || "text").toLowerCase();
      return { checkbox: "checkbox", radio: "radio", submit: "button", button: "button", search: "searchbox", email: "textbox", password: "password" }[ty] || "textbox";
    }
    if (t === "select") return "combobox";
    if (t === "textarea") return "textbox";
    return t;
  };
  const isSensitive = (el) => {
    if (!(el.matches && el.matches("input,textarea"))) return false;
    if ((el.type || "").toLowerCase() === "password") return true;
    if (SENSITIVE_AUTOCOMPLETE.test(el.getAttribute("autocomplete") || "")) return true;
    return SENSITIVE_NAME.test((el.name || "") + " " + (el.id || ""));
  };

  const lines = [];
  const refs = {};
  let n = 0;
  let size = 0;
  const push = (line) => {
    if (size > maxChars) return;
    lines.push(line);
    size += line.length + 1;
  };
  const walk = (node, depth) => {
    if (size > maxChars || depth > 60) return;
    if (node.nodeType === Node.TEXT_NODE) {
      const t = node.nodeValue.replace(/\s+/g, " ").trim();
      if (t.length > 1) push(t);
      return;
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    const el = node;
    const tag = el.localName;
    if (["script", "style", "noscript", "template", "svg", "canvas", "iframe", "head"].includes(tag)) return;
    if (!visible(el)) return;
    if (el.matches(INTERACTIVE)) {
      n += 1;
      const ref = "e" + n;
      el.setAttribute("data-tg-ref", ref);
      const role = roleOf(el);
      const sensitive = isSensitive(el);
      const name = nameOf(el);
      const form = el.form || el.closest("form");
      const formSensitive = !!(form && [...form.querySelectorAll("input")].some(isSensitive));
      const risky = (["button", "link", "menuitem"].includes(role) && RISKY.test(name)) || (role === "button" && formSensitive);
      refs[ref] = { role, name, sensitive, risky };
      let line = `- ${role} "${sensitive ? "[masked]" : name.replace(/"/g, "'")}" [ref=${ref}]`;
      if (sensitive) line += " (sensitive: the agent cannot read or type here)";
      else if (["textbox", "searchbox", "combobox"].includes(role) && el.value) line += ` value="${String(el.value).slice(0, 80)}"`;
      if (risky) line += " (needs your approval)";
      push(line);
      if (tag === "a" || tag === "button" || role === "button") return;
    } else if (/^h[1-6]$/.test(tag)) {
      push("#".repeat(Number(tag[1])) + " " + el.innerText.replace(/\s+/g, " ").trim().slice(0, 200));
      return;
    }
    for (const c of el.childNodes) walk(c, depth + 1);
  };
  walk(document.body || document.documentElement, 0);
  return { url: location.href, title: document.title, text: lines.join("\n"), refs, truncated: size > maxChars };
}

function pageAct(ref, action, value, submit) {
  const el = document.querySelector(`[data-tg-ref="${CSS.escape(ref)}"]`);
  if (!el) return { error: "STALE_REF: no element " + ref + "; take a new snapshot" };
  const sensitive = el.matches("input,textarea") && (
    (el.type || "").toLowerCase() === "password" ||
    /(cc-|current-password|new-password|one-time-code)/i.test(el.getAttribute("autocomplete") || "") ||
    /(passw|card|cvv|cvc|iban|otp|\bpin\b|ssn|security.?code)/i.test((el.name || "") + " " + (el.id || "")));
  if (sensitive && ["fill", "type"].includes(action)) {
    return { error: "SENSITIVE_FIELD: the agent may not type into password, payment or one-time-code fields" };
  }
  el.scrollIntoView({ block: "center", inline: "center" });
  const setValue = (v) => {
    const proto = el.localName === "textarea" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value");
    if (el.isContentEditable) el.textContent = v;
    else if (setter && setter.set) setter.set.call(el, v);
    else el.value = v;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const pressEnter = () => {
    for (const type of ["keydown", "keypress", "keyup"]) {
      el.dispatchEvent(new KeyboardEvent(type, { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true }));
    }
    const form = el.form || el.closest("form");
    if (form) {
      if (form.requestSubmit) form.requestSubmit();
      else form.submit();
    }
  };
  switch (action) {
    case "click":
      el.focus();
      el.click();
      break;
    case "fill":
      el.focus();
      setValue(String(value ?? ""));
      if (submit) pressEnter();
      break;
    case "type":
      el.focus();
      setValue((el.value || "") + String(value ?? ""));
      if (submit) pressEnter();
      break;
    case "press":
      el.focus();
      if (String(value).toLowerCase() === "enter") pressEnter();
      else for (const type of ["keydown", "keyup"]) el.dispatchEvent(new KeyboardEvent(type, { key: String(value), bubbles: true }));
      break;
    case "select": {
      const opt = [...(el.options || [])].find((o) => o.value === value || o.text.trim() === value);
      if (!opt) return { error: "NO_SUCH_OPTION: " + value };
      el.value = opt.value;
      el.dispatchEvent(new Event("change", { bubbles: true }));
      break;
    }
    case "check":
    case "uncheck":
      if (el.checked !== (action === "check")) el.click();
      break;
    case "hover":
      el.dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
      break;
    case "scroll":
      window.scrollBy(0, (value === "up" ? -1 : 1) * window.innerHeight * 0.8);
      break;
    default:
      return { error: "UNKNOWN_ACTION: " + action };
  }
  return { ok: true };
}
