"use strict";

// Wayfinder local UI. Every value from the server is inserted with
// textContent, never as HTML.

const state = {
  clients: [],
  accounts: [],        // [{client, account}]
  resources: [],       // [{client, account, res}]
  favorites: new Set(),
  account: "",         // "" = all accounts
  view: "favorites",
  search: "",
  health: {},          // "account/resource" -> pass|warn|fail
};

const TYPE_LABEL = { ec2: "EC2 instances", rds: "RDS databases", eks: "EKS clusters" };
const VIEW_TITLE = { favorites: "Favorites", ec2: "EC2 instances", rds: "RDS databases", eks: "EKS clusters", all: "All resources" };
const CONNECT_LABEL = { ec2: "Connect", rds: "Open tunnel", eks: "Connect" };

const $ = (id) => document.getElementById(id);

function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children) {
    if (c === null || c === undefined) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const r = await fetch(path, init);
  const data = await r.json().catch(() => ({ error: r.statusText }));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

const key = (r) => r.account + "/" + r.res.name;
const isProd = (a) => a.env === "prod" || a.env === "production";

function describe(res) {
  switch (res.type) {
    case "ec2": return res.instance_id;
    case "rds": return `${res.endpoint}:${res.port}` + (res.mode === "ssm-forward" ? ` via ${res.via}` : "");
    case "eks": return `cluster ${res.cluster}` + (res.mode === "ssm-forward" ? ` via ${res.via}` : "");
  }
  return "";
}

function visible() {
  const q = state.search.trim().toLowerCase();
  return state.resources.filter((r) => {
    if (state.account && r.account !== state.account) return false;
    if (state.view === "favorites" && !state.favorites.has(key(r))) return false;
    if (["ec2", "rds", "eks"].includes(state.view) && r.res.type !== state.view) return false;
    if (q) {
      const hay = [r.res.name, r.account, r.client, r.res.group, describe(r.res)].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function accountOf(r) {
  return state.accounts.find((a) => a.account.name === r.account).account;
}

function render() {
  $("view-title").textContent = VIEW_TITLE[state.view];
  for (const b of document.querySelectorAll(".nav")) b.classList.toggle("active", b.dataset.view === state.view);

  const inAccount = state.resources.filter((r) => !state.account || r.account === state.account);
  const counts = { favorites: inAccount.filter((r) => state.favorites.has(key(r))).length, all: inAccount.length };
  for (const t of ["ec2", "rds", "eks"]) counts[t] = inAccount.filter((r) => r.res.type === t).length;
  for (const c of document.querySelectorAll("[data-count]")) c.textContent = counts[c.dataset.count] || "";

  const acct = state.accounts.find((a) => a.account.name === state.account);
  $("prod-banner").hidden = !(acct && isProd(acct.account));
  $("doctor-account").disabled = !state.account;
  $("doctor-account").title = state.account ? "" : "Pick an account first";

  const rows = visible();
  const groups = $("groups");
  groups.replaceChildren();
  const empty = $("empty");
  empty.hidden = rows.length > 0;
  if (!rows.length) {
    empty.textContent = state.view === "favorites"
      ? "No favorites yet. Open a resource list and click the star next to the ones you use often."
      : "No resources match.";
    return;
  }

  // Group by type, then by the resource's group label.
  const order = ["ec2", "rds", "eks"];
  for (const t of order) {
    const ofType = rows.filter((r) => r.res.type === t);
    if (!ofType.length) continue;
    groups.append(el("h3", null, TYPE_LABEL[t]));
    const list = el("div", { class: "list" });
    for (const r of ofType) list.append(renderRow(r));
    groups.append(list);
  }
}

function renderRow(r) {
  const k = key(r);
  const acct = accountOf(r);
  const fav = state.favorites.has(k);
  const health = state.health[k] || "";
  return el("div", { class: "row" },
    el("span", { class: "dot " + health, title: health ? "Last doctor result: " + health : "Not checked yet" }),
    el("div", { class: "name" }, r.res.name,
      el("small", null, [r.account, r.res.group].filter(Boolean).join(" · "))),
    el("span", { class: "badge" + (isProd(acct) ? " prod" : "") }, acct.env || "—"),
    el("span", { class: "detail", title: describe(r.res) }, describe(r.res)),
    el("div", { class: "actions" },
      el("button", { class: "star" + (fav ? " on" : ""), title: fav ? "Remove from favorites" : "Add to favorites",
        "aria-pressed": fav ? "true" : "false", onclick: () => toggleFavorite(k) }, fav ? "★" : "☆"),
      el("button", { class: "btn", onclick: () => runDoctor(r.account, r.res.name) }, "Diagnose"),
      el("button", { class: "btn primary", disabled: true, title: "Coming in the next release" }, CONNECT_LABEL[r.res.type])));
}

async function toggleFavorite(k) {
  const next = new Set(state.favorites);
  if (next.has(k)) next.delete(k); else next.add(k);
  try {
    const saved = await api("/api/favorites", { method: "PUT", body: [...next] });
    state.favorites = new Set(saved);
    render();
  } catch (e) {
    showError("Could not save favorites: " + e.message);
  }
}

async function runDoctor(account, resource) {
  const panel = $("panel");
  panel.hidden = false;
  $("panel-title").textContent = "Doctor: " + (resource ? `${account} / ${resource}` : account);
  $("panel-summary").textContent = "";
  $("panel-body").replaceChildren(el("p", { class: "spinner" }, "Checking the connection path…"));
  try {
    const report = await api("/api/doctor", { method: "POST", body: resource ? { account, resource } : { account } });
    renderReport(report, account, resource);
  } catch (e) {
    $("panel-body").replaceChildren(el("div", { class: "error" }, e.message));
  }
}

function renderReport(report, account, resource) {
  const results = report.results || [];
  const n = (s) => results.filter((r) => r.status === s).length;
  $("panel-summary").textContent = `${n("pass")} passed, ${n("warn")} warnings, ${n("fail")} failed, ${n("skip")} skipped`;

  const body = $("panel-body");
  body.replaceChildren();
  let section = null, box = null;
  for (const r of results) {
    if (r.section !== section) {
      section = r.section;
      box = el("div", { class: "section" }, el("h4", null, section));
      body.append(box);
    }
    box.append(el("div", { class: "check" },
      el("span", { class: "tag " + r.status }, r.status.toUpperCase()),
      el("div", null,
        el("div", { class: "what" }, r.name),
        r.detail ? el("div", { class: "why" }, r.detail) : null,
        r.hint && r.status !== "pass" ? el("div", { class: "hint" }, r.hint) : null)));
  }

  // Update health dots. Shared checks (tools, network, sign-in) count for
  // every resource in the account; resource sections only for that resource.
  const shared = results.filter((r) => !/^(EC2|RDS|EKS) /.test(r.section));
  const worst = (list) => list.some((r) => r.status === "fail") ? "fail" : list.some((r) => r.status === "warn") ? "warn" : "pass";
  const targets = state.resources.filter((r) => r.account === account && (!resource || r.res.name === resource));
  for (const t of targets) {
    const own = results.filter((r) => r.section === `${t.res.type.toUpperCase()} ${t.res.name}`);
    state.health[key(t)] = worst(shared.concat(own));
  }
  render();
}

function showError(msg) {
  const e = $("error");
  e.textContent = msg;
  e.hidden = !msg;
}

async function load() {
  try {
    const [data, favs] = await Promise.all([api("/api/clients"), api("/api/favorites")]);
    $("version").textContent = data.version || "";
    if (data.error) showError(data.error);
    state.clients = data.clients;
    state.accounts = [];
    state.resources = [];
    for (const c of data.clients) {
      for (const a of c.accounts) state.accounts.push({ client: c.client, account: a });
      for (const r of c.resources) state.resources.push({ client: c.client, account: r.account, res: r });
    }
    state.favorites = new Set(favs);
    if (!state.favorites.size) state.view = "all";

    const sel = $("account");
    sel.replaceChildren(el("option", { value: "" }, "All accounts"));
    for (const { client, account } of state.accounts) {
      sel.append(el("option", { value: account.name },
        `${client} · ${account.name} (${account.env || "no env"}, ${account.region})`));
    }
    if (!state.accounts.length && !data.error) {
      showError("No client files found. Put your client's file in the Wayfinder clients folder and reload.");
    }
    render();
  } catch (e) {
    showError("Could not load: " + e.message);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  for (const b of document.querySelectorAll(".nav")) {
    b.addEventListener("click", () => { state.view = b.dataset.view; render(); });
  }
  $("account").addEventListener("change", (e) => { state.account = e.target.value; render(); });
  $("search").addEventListener("input", (e) => { state.search = e.target.value; render(); });
  $("doctor-account").addEventListener("click", () => state.account && runDoctor(state.account));
  $("panel-close").addEventListener("click", () => { $("panel").hidden = true; });
  load();
});
