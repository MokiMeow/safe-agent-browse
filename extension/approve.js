// Shows one request from tidegate and sends the person's answer back to the
// extension's background script. Text is set with textContent, never as HTML.
let req = {};
try {
  req = JSON.parse(decodeURIComponent(location.hash.slice(1)));
} catch (e) {
  req = {};
}
const kind = req.kind === "action" ? "action" : "site";
document.getElementById("site").textContent = req.host || "(unknown site)";
document.getElementById("heading").textContent =
  kind === "action" ? "Your AI agent wants to do something that may matter" : "Your AI agent wants to use a site in your browser";
document.getElementById("what").textContent = req.description || "";
if (kind === "action") {
  // An action that can buy, send or delete is approved one at a time.
  document.getElementById("always").hidden = true;
}
const send = (decision) => chrome.runtime.sendMessage({ key: req.key, decision });
document.getElementById("once").addEventListener("click", () => send("once"));
document.getElementById("always").addEventListener("click", () => send("always"));
document.getElementById("deny").addEventListener("click", () => send("deny"));
document.getElementById("deny").focus();
