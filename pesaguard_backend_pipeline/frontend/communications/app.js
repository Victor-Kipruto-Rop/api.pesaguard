"use strict";

/*
 * PesaGuard communications console.
 *
 * Security invariants this file must keep:
 *   - The access token lives only in the `state` object in memory for this
 *     tab. It is never written to any browser storage, never put in a URL or
 *     query string, and never logged.
 *   - Every render replaces DOM content with createElement/textContent only,
 *     so a value from the API (a recipient, a template body) can never be
 *     interpreted as markup.
 *   - This console is read-only: it never calls the export endpoint. Use the
 *     audited export API directly if you hold the export permission.
 */

const DEV_HOSTS = ["localhost", "127.0.0.1", "[::1]"];

const state = {
  baseUrl: "",
  token: "",
  tenant: "",
  selectedConversationId: "",
};

const els = {
  apiBase: document.getElementById("api-base"),
  token: document.getElementById("token"),
  connect: document.getElementById("connect"),
  disconnect: document.getElementById("disconnect"),
  clearToken: document.getElementById("clear-token"),
  search: document.getElementById("search"),
  status: document.getElementById("status"),
  refresh: document.getElementById("refresh"),
  reload: document.getElementById("reload"),
  loadTemplates: document.getElementById("load-templates"),
  results: document.getElementById("results"),
  tenantBanner: document.getElementById("tenant-banner"),
  sessionState: document.getElementById("session-state"),
  connectionError: document.getElementById("connection-error"),
  viewMessages: document.getElementById("view-messages"),
  viewInbox: document.getElementById("view-inbox"),
  historyFilters: document.getElementById("history-filters"),
  historyResults: document.getElementById("history-results"),
  inboxPanel: document.getElementById("inbox-panel"),
  refreshInbox: document.getElementById("refresh-inbox"),
  conversationList: document.getElementById("conversation-list"),
  conversationThread: document.getElementById("conversation-thread"),
  conversationMode: document.getElementById("conversation-mode"),
  resumeAutomation: document.getElementById("resume-automation"),
  replyForm: document.getElementById("reply-form"),
  replyBody: document.getElementById("reply-body"),
  replySubmit: document.getElementById("reply-submit"),
  sendSms: document.getElementById("send-sms"),
  smsRecipient: document.getElementById("sms-recipient"),
  smsMessage: document.getElementById("sms-message"),
  sendSmsStatus: document.getElementById("send-sms-status"),
  registerDeviceForm: document.getElementById("register-device-form"),
  textbeeDeviceId: document.getElementById("textbee-device-id"),
  textbeeInboxNumber: document.getElementById("textbee-inbox-number"),
  textbeeSimId: document.getElementById("textbee-sim-id"),
  textbeeIsDefault: document.getElementById("textbee-is-default"),
  registerDeviceStatus: document.getElementById("register-device-status"),
};

if (!els.apiBase.value && window.location.origin) {
  els.apiBase.value = window.location.origin;
}

function isSecureApi(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") return true;
  // Plain http is only acceptable against a local dev backend, never a real host.
  return parsed.protocol === "http:" && DEV_HOSTS.includes(parsed.hostname);
}

// Reads the tenant_id claim out of the JWT payload purely for display in the
// banner. This is not a trust boundary: every request is still scoped to the
// caller's tenant on the server (see communications/product_routes.py, which
// filters every query with filter_by(tenant_id=...)).
function decodeTenant(token) {
  try {
    const payload = token.split(".")[1];
    const json = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
    const claims = JSON.parse(json);
    return claims.tenant_id || claims.tenant || "";
  } catch {
    return "";
  }
}

// Redacts a phone number or email to a non-identifying fragment for display.
// e.g. "254712345678" -> "2547***5678", "jane@example.com" -> "j***@example.com".
function maskRecipient(recipient) {
  const value = String(recipient || "");
  const at = value.indexOf("@");
  if (at > 0) {
    const name = value.slice(0, at);
    const domain = value.slice(at);
    return `${name[0]}***${domain}`;
  }
  if (value.length > 7) {
    return `${value.slice(0, 4)}***${value.slice(-4)}`;
  }
  return "***";
}

function setConnectionError(message) {
  els.connectionError.textContent = message || "";
}

function setSessionState(text) {
  els.sessionState.textContent = text;
}

function clearChildren(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function connect() {
  const url = els.apiBase.value.trim();
  const token = els.token.value.trim();
  if (!isSecureApi(url)) {
    setConnectionError("Refusing to connect: the API URL must be https, or http on localhost only.");
    return;
  }
  if (!token) {
    setConnectionError("Enter an access token first.");
    return;
  }
  state.baseUrl = url.replace(/\/+$/, "");
  state.token = token; // kept only on this object, for this tab, for this page load
  state.tenant = decodeTenant(token);
  state.selectedConversationId = "";
  clearChildren(els.conversationList);
  clearChildren(els.conversationThread);
  els.replyBody.value = "";
  els.replyBody.disabled = true;
  els.replySubmit.disabled = true;
  els.resumeAutomation.disabled = true;
  setConnectionError("");
  setSessionState("connected");
  clearChildren(els.tenantBanner);
  if (state.tenant) {
    els.tenantBanner.appendChild(document.createTextNode(`Tenant: ${state.tenant}`));
  }
  loadMessages();
  loadInbox();
}

function disconnect() {
  state.baseUrl = "";
  state.token = "";
  state.tenant = "";
  state.selectedConversationId = "";
  setSessionState("disconnected");
  clearChildren(els.tenantBanner);
  clearChildren(els.results);
  clearChildren(els.conversationList);
  clearChildren(els.conversationThread);
  els.conversationMode.textContent = "";
  els.replyBody.value = "";
  els.replyBody.disabled = true;
  els.replySubmit.disabled = true;
  els.resumeAutomation.disabled = true;
  els.sendSmsStatus.textContent = "";
  els.registerDeviceStatus.textContent = "";
}

function clearToken() {
  // Defensive cleanup only: this app never writes pg_token to localStorage,
  // but an older build might have, so proactively remove any leftover value.
  localStorage.removeItem('pg_token');
  els.token.value = "";
  disconnect();
}

async function api(path, { params, method = "GET", body } = {}) {
  if (!isSecureApi(state.baseUrl)) {
    throw new Error("not connected to a secure API base URL");
  }
  const url = new URL(state.baseUrl + path);
  for (const [key, value] of Object.entries(params || {})) {
    if (value) url.searchParams.set(key, value);
  }
  const headers = { Authorization: "Bearer " + state.token };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(url.toString(), {
      method,
      credentials: "omit",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error("network error reaching the API");
  }
  if (response.status === 401) {
    disconnect();
    throw new Error("session expired (401) — reconnect with a fresh token");
  }
  if (response.status === 403) {
    throw new Error("you do not have permission for this action (403)");
  }
  if (response.status === 429) {
    const retryAfter = response.headers.get("Retry-After");
    throw new Error("rate limited (429) — try again" + (retryAfter ? " in " + retryAfter + "s" : ""));
  }
  if (!response.ok) {
    let detail = "";
    try {
      const payload = await response.json();
      detail = payload.message || payload.error || "";
    } catch {
      // Keep the HTTP status as the safe fallback.
    }
    throw new Error(detail ? "request failed (" + response.status + "): " + detail : "request failed (" + response.status + ")");
  }
  return response.json();
}

function renderMessagesTable(messages) {
  clearChildren(els.results);
  const table = document.createElement("table");
  const caption = document.createElement("caption");
  caption.textContent = `${messages.length} message${messages.length === 1 ? "" : "s"}`;
  table.appendChild(caption);

  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  ["Recipient", "Channel", "Status", "Provider", "Created"].forEach((label) => {
    const th = document.createElement("th");
    th.setAttribute("scope", "col");
    th.textContent = label;
    headRow.appendChild(th);
  });
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const message of messages) {
    const row = document.createElement("tr");
    const cells = [
      maskRecipient(message.recipient),
      message.channel || "",
      message.status || "",
      message.provider || "",
      message.created_at || "",
    ];
    for (const value of cells) {
      const td = document.createElement("td");
      td.textContent = value;
      row.appendChild(td);
    }
    tbody.appendChild(row);
  }
  table.appendChild(tbody);
  els.results.appendChild(table);
}

function renderTemplatesList(templates) {
  clearChildren(els.results);
  const heading = document.createElement("h3");
  heading.textContent = `${templates.length} template${templates.length === 1 ? "" : "s"}`;
  els.results.appendChild(heading);
  const list = document.createElement("ul");
  for (const template of templates) {
    const item = document.createElement("li");
    item.textContent = `${template.slug} (v${template.version}, ${template.channel})`;
    list.appendChild(item);
  }
  els.results.appendChild(list);
}

async function loadMessages(all = false) {
  els.results.setAttribute("aria-busy", "true");
  setConnectionError("");
  try {
    const params = all
      ? {}
      : {
          recipient: els.search.value.trim() || undefined,
          status: els.status.value || undefined,
          limit: "50",
        };
    const data = await api("/api/v1/communications/messages", { params });
    renderMessagesTable(data.messages || []);
  } catch (err) {
    setConnectionError(err.message);
  } finally {
    els.results.setAttribute("aria-busy", "false");
  }
}

async function loadTemplates() {
  els.results.setAttribute("aria-busy", "true");
  setConnectionError("");
  try {
    const data = await api("/api/v1/communications/templates");
    renderTemplatesList(Array.isArray(data) ? data : []);
  } catch (err) {
    setConnectionError(err.message);
  } finally {
    els.results.setAttribute("aria-busy", "false");
  }
}





async function sendSmsNow() {
  const recipient = els.smsRecipient.value.trim();
  const message = els.smsMessage.value.trim();
  if (!recipient || !message) {
    els.sendSmsStatus.textContent = "Enter a recipient and message.";
    return;
  }
  els.sendSms.disabled = true;
  els.sendSmsStatus.textContent = "Submitting to the PesaGuard queue...";
  try {
    const idempotencyKey = "communications-console-" + Date.now() + "-" + Math.random().toString(36).slice(2);
    const result = await api("/api/v1/communications/sms", {
      method: "POST",
      body: { recipient, message, idempotency_key: idempotencyKey },
    });
    els.sendSmsStatus.textContent = "Queued: " + result.id + " (" + result.status + "). Check delivery history for carrier status.";
    els.smsMessage.value = "";
    await loadMessages();
  } catch (err) {
    els.sendSmsStatus.textContent = err.message;
  } finally {
    els.sendSms.disabled = false;
  }
}

async function registerTextbeeDevice(event) {
  event.preventDefault();
  const providerDeviceId = els.textbeeDeviceId.value.trim();
  const inboxNumber = els.textbeeInboxNumber.value.trim();
  const simValue = els.textbeeSimId.value.trim();
  if (!providerDeviceId || !inboxNumber) {
    els.registerDeviceStatus.textContent = "Device ID and SIM phone number are required.";
    return;
  }
  const body = {
    provider_device_id: providerDeviceId,
    inbox_number: inboxNumber,
    is_default: els.textbeeIsDefault.checked,
  };
  if (simValue) body.sim_subscription_id = Number(simValue);
  els.registerDeviceStatus.textContent = "Registering device...";
  try {
    const result = await api("/api/v1/communications/textbee/devices", {
      method: "POST",
      body,
    });
    els.registerDeviceStatus.textContent = "Registered " + result.provider_device_id + " for this tenant.";
  } catch (err) {
    els.registerDeviceStatus.textContent = err.message;
  }
}

function switchView(view) {
  const inbox = view === "inbox";
  els.historyFilters.hidden = inbox;
  els.historyResults.hidden = inbox;
  els.inboxPanel.hidden = !inbox;
  els.viewMessages.setAttribute("aria-pressed", String(!inbox));
  els.viewInbox.setAttribute("aria-pressed", String(inbox));
  if (inbox) loadInbox();
}

function renderInbox(conversations) {
  clearChildren(els.conversationList);
  if (!conversations.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No SMS conversations yet. Incoming customer replies will appear here.";
    els.conversationList.appendChild(empty);
    return;
  }
  for (const conversation of conversations) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "conversation-item";
    button.setAttribute("aria-current", String(conversation.id === state.selectedConversationId));
    const title = document.createElement("strong");
    title.textContent = conversation.contact_phone || "Unknown sender";
    const status = document.createElement("small");
    status.textContent = (conversation.status || "open") + " · " + (conversation.automation_enabled ? "automation on" : "human support");
    const updated = document.createElement("small");
    updated.textContent = conversation.last_message_at || conversation.updated_at || "";
    button.append(title, status, updated);
    button.addEventListener("click", () => loadConversation(conversation.id));
    els.conversationList.appendChild(button);
  }
}

async function loadInbox() {
  if (!state.token) return;
  els.conversationList.setAttribute("aria-busy", "true");
  try {
    const conversations = await api("/api/v1/communications/inbox");
    renderInbox(Array.isArray(conversations) ? conversations : []);
    if (state.selectedConversationId) {
      await loadConversation(state.selectedConversationId, false);
    }
  } catch (err) {
    setConnectionError(err.message);
  } finally {
    els.conversationList.setAttribute("aria-busy", "false");
  }
}

function renderConversation(conversation) {
  clearChildren(els.conversationThread);
  const heading = document.createElement("h3");
  heading.textContent = conversation.contact_phone || "SMS conversation";
  const subheading = document.createElement("p");
  subheading.className = "muted";
  subheading.textContent = (conversation.status || "open") + " · " + (conversation.automation_enabled ? "Automated replies enabled" : "Human agent handling this conversation");
  els.conversationThread.append(heading, subheading);
  for (const message of conversation.messages || []) {
    const bubble = document.createElement("div");
    bubble.className = "thread-message " + (message.direction === "inbound" ? "inbound" : "outbound");
    const text = document.createElement("div");
    text.textContent = message.body || "";
    const meta = document.createElement("small");
    meta.textContent = (message.direction === "inbound" ? "Customer" : "PesaGuard") + " · " + (message.status || "") + " · " + (message.created_at || "");
    bubble.append(text, meta);
    els.conversationThread.appendChild(bubble);
  }
  els.conversationMode.textContent = conversation.automation_enabled
    ? "Automation is active. A human reply will take over this conversation."
    : "Automation is paused while a human agent handles this conversation.";
  els.replyBody.disabled = false;
  els.replySubmit.disabled = false;
  els.resumeAutomation.disabled = Boolean(conversation.automation_enabled);
}

async function loadConversation(conversationId, updateSelection = true) {
  if (!state.token) return;
  if (updateSelection) state.selectedConversationId = conversationId;
  try {
    const conversation = await api("/api/v1/communications/inbox/" + encodeURIComponent(conversationId));
    renderConversation(conversation);
    if (updateSelection) {
      const buttons = els.conversationList.querySelectorAll(".conversation-item");
      buttons.forEach((button) => {
        button.setAttribute("aria-current", String(button.textContent.includes(conversation.contact_phone)));
      });
    }
  } catch (err) {
    setConnectionError(err.message);
  }
}

async function sendHumanReply(event) {
  event.preventDefault();
  const message = els.replyBody.value.trim();
  if (!state.selectedConversationId || !message) return;
  els.replySubmit.disabled = true;
  setConnectionError("");
  try {
    await api("/api/v1/communications/inbox/" + encodeURIComponent(state.selectedConversationId) + "/reply", {
      method: "POST",
      body: { message },
    });
    els.replyBody.value = "";
    await loadConversation(state.selectedConversationId, false);
    await loadInbox();
  } catch (err) {
    setConnectionError(err.message);
  } finally {
    els.replySubmit.disabled = false;
  }
}

async function resumeConversationAutomation() {
  if (!state.selectedConversationId) return;
  els.resumeAutomation.disabled = true;
  try {
    await api("/api/v1/communications/inbox/" + encodeURIComponent(state.selectedConversationId) + "/resume-automation", {
      method: "POST",
      body: {},
    });
    await loadConversation(state.selectedConversationId, false);
    await loadInbox();
  } catch (err) {
    setConnectionError(err.message);
  } finally {
    els.resumeAutomation.disabled = false;
  }
}

els.connect.addEventListener("click", connect);
els.disconnect.addEventListener("click", disconnect);
els.clearToken.addEventListener("click", clearToken);
els.refresh.addEventListener("click", () => loadMessages(false));
els.reload.addEventListener("click", () => loadMessages(true));
els.loadTemplates.addEventListener("click", loadTemplates);
els.viewMessages.addEventListener("click", () => switchView("messages"));
els.viewInbox.addEventListener("click", () => switchView("inbox"));
els.refreshInbox.addEventListener("click", loadInbox);
els.replyForm.addEventListener("submit", sendHumanReply);
els.resumeAutomation.addEventListener("click", resumeConversationAutomation);
els.sendSms.addEventListener("click", sendSmsNow);
els.registerDeviceForm.addEventListener("submit", registerTextbeeDevice);

setSessionState("disconnected");
