#!/usr/bin/env node
/*
 * Wayfinder: private, keyless access to client cloud resources.
 *
 * One file, no npm packages, no build step. Needs Node.js 18 or later.
 *
 *   node wayfinder.cjs list [account]
 *   node wayfinder.cjs doctor [--json] <account> [resource]
 *   node wayfinder.cjs validate <file>...
 *   node wayfinder.cjs ui [--port 9000] [--no-browser] [--new-session]
 *
 * Wayfinder wraps the cloud's own tools (AWS CLI, Session Manager plugin,
 * kubectl). It never stores long-lived keys, never opens inbound ports, and
 * never reads or changes your own ~/.aws/config or ~/.aws/credentials.
 *
 * Sections in this file:
 *   1. YAML reader (the subset client files use)
 *   2. Client file schema and validation
 *   3. Per-client AWS CLI config and environment
 *   4. Running native tools, network checks
 *   5. Doctor (AWS provider)
 *   6. Local web UI server
 *   7. Local web UI page (HTML, CSS, browser script)
 *   8. Command line
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const http = require("node:http");
const net = require("node:net");
const dns = require("node:dns");
const crypto = require("node:crypto");
const childProcess = require("node:child_process");

const VERSION = "0.41.0";
const DEFAULT_PORT = 9000;
const IS_WINDOWS = process.platform === "win32";

// ---------------------------------------------------------------------------
// 1. YAML reader
//
// Client files use plain block YAML: nested maps, lists, and scalars, with
// comments. That subset is read here so Wayfinder needs no npm packages.
// Anything outside it (anchors, flow maps, multi-line strings, tabs) is a
// clear error with a line number. JSON files are also accepted.
// ---------------------------------------------------------------------------

class YamlError extends Error {}

function stripComment(text) {
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === "\\" && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (c === "#" && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i);
    }
  }
  return text;
}

function parseScalar(raw, lineNo) {
  const s = raw.trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s.startsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      throw new YamlError(`line ${lineNo}: bad double-quoted string`);
    }
  }
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) throw new YamlError(`line ${lineNo}: bad single-quoted string`);
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s === "[]") return [];
  if (s === "{}") return {};
  if (/^[[{&*!|>%@`]/.test(s)) {
    throw new YamlError(`line ${lineNo}: this YAML feature is not supported in client files; use plain values`);
  }
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  return s;
}

function parseYaml(text) {
  const lines = [];
  text.replace(/^\uFEFF/, "").split(/\r?\n/).forEach((line, idx) => {
    const lineNo = idx + 1;
    if (/^\s*\t/.test(line)) throw new YamlError(`line ${lineNo}: use spaces, not tabs, for indentation`);
    const body = stripComment(line).replace(/\s+$/, "");
    if (body.trim() === "" || body.trim() === "---") return;
    const indent = body.length - body.trimStart().length;
    lines.push({ indent, text: body.trim(), lineNo });
  });
  if (!lines.length) return null;

  const isItem = (l) => l.text === "-" || l.text.startsWith("- ");

  function parseBlock(i, indent) {
    return isItem(lines[i]) ? parseList(i, indent) : parseMap(i, indent);
  }

  function parseMap(i, indent) {
    const obj = {};
    while (i < lines.length && lines[i].indent === indent && !isItem(lines[i])) {
      const { text, lineNo } = lines[i];
      const m = /^([A-Za-z0-9_.-]+|"[^"]*"|'[^']*'):(?:\s+(.*))?$/.exec(text);
      if (!m) throw new YamlError(`line ${lineNo}: expected "key: value"`);
      const k = m[1].replace(/^["']|["']$/g, "");
      if (Object.prototype.hasOwnProperty.call(obj, k)) throw new YamlError(`line ${lineNo}: duplicate key "${k}"`);
      const rest = m[2] === undefined ? "" : m[2];
      i++;
      if (rest !== "") {
        obj[k] = parseScalar(rest, lineNo);
      } else if (i < lines.length && lines[i].indent > indent) {
        [obj[k], i] = parseBlock(i, lines[i].indent);
      } else if (i < lines.length && lines[i].indent === indent && isItem(lines[i])) {
        [obj[k], i] = parseList(i, indent);
      } else {
        obj[k] = null;
      }
    }
    if (i < lines.length && lines[i].indent > indent) {
      throw new YamlError(`line ${lines[i].lineNo}: unexpected indentation`);
    }
    return [obj, i];
  }

  function parseList(i, indent) {
    const arr = [];
    while (i < lines.length && lines[i].indent === indent && isItem(lines[i])) {
      const { text, lineNo } = lines[i];
      const content = text === "-" ? "" : text.slice(2);
      const offset = text.length - content.trimStart().length;
      if (content.trim() === "") {
        i++;
        if (i < lines.length && lines[i].indent > indent) {
          let v;
          [v, i] = parseBlock(i, lines[i].indent);
          arr.push(v);
        } else {
          arr.push(null);
        }
      } else if (/^([A-Za-z0-9_.-]+|"[^"]*"|'[^']*'):(\s|$)/.test(content.trimStart())) {
        // "- key: value" starts a map whose keys line up with "key".
        const itemIndent = indent + offset;
        lines[i] = { indent: itemIndent, text: content.trimStart(), lineNo };
        let v;
        [v, i] = parseMap(i, itemIndent);
        arr.push(v);
      } else {
        arr.push(parseScalar(content, lineNo));
        i++;
      }
    }
    return [arr, i];
  }

  const [value, next] = parseBlock(0, lines[0].indent);
  if (next < lines.length) throw new YamlError(`line ${lines[next].lineNo}: unexpected indentation`);
  return value;
}

// ---------------------------------------------------------------------------
// 2. Client file schema and validation
// ---------------------------------------------------------------------------

const SCHEMA_VERSION = 1;
const AUTH_SSO = "sso"; // org SSO through AWS IAM Identity Center
const AUTH_STS = "sts"; // temporary STS credentials pasted by the engineer
const MODE_DIRECT = "direct"; // laptop routes to the VPC over the private network
const MODE_SSM_FORWARD = "ssm-forward"; // tunnel through an SSM-managed instance
const MODE_BASTION_FORWARD = "bastion-forward"; // Azure: tunnel through Azure Bastion and a jump VM

// Clouds and the resource types each one offers. An account is AWS unless
// it says cloud: azure, gcp or oci (Oracle Cloud; sign-in only so far).
const CLOUDS = ["aws", "azure", "gcp", "oci"];
const cloudOf = (account) => account.cloud || "aws";
// How an AWS account signs in: its own signin key, else the client's
// auth.method. A client has at most one org SSO (auth.sso); every account
// that signs in with SSO uses it, so one SSO sign-in covers them all.
const signinOf = (client, account) => cloudOf(account) !== "aws" ? "" : account.signin || (client.auth ? client.auth.method : "");
const ssoAccounts = (client) => client.accounts.filter((a) => signinOf(client, a) === AUTH_SSO);
// The first Azure account of each Entra tenant: a client's Azure accounts
// share one az config folder, so one sign-in per tenant covers them all.
const tenantKey = (a) => String(a.tenant || "").toLowerCase();
const azureTenantAccounts = (client) => client.accounts.filter((a, i, all) => cloudOf(a) === "azure" && all.findIndex((b) => cloudOf(b) === "azure" && tenantKey(b) === tenantKey(a)) === i);
// Oracle Cloud accounts have sign-in and doctor; their resources come later.
const ociTenancyKey = (a) => String(a.tenancy || "").toLowerCase();
const ociTenancyAccounts = (client) => client.accounts.filter((a, i, all) => cloudOf(a) === "oci" && all.findIndex((b) => cloudOf(b) === "oci" && ociTenancyKey(b) === ociTenancyKey(a)) === i);
const TYPES_BY_CLOUD = {
  aws: ["ec2", "rds", "eks"],
  azure: ["azure-vm", "azure-db", "aks"],
  gcp: ["gcp-vm", "gcp-db", "gke"],
  oci: [],
};
// What Connect does for each resource type.
const ACTION_BY_TYPE = { ec2: "ssh", "azure-vm": "ssh", "gcp-vm": "ssh", rds: "db", "azure-db": "db", "gcp-db": "db", eks: "kube", aks: "kube", gke: "kube" };

const KEYS = {
  client: ["version", "client", "auth", "accounts", "resources"],
  auth: ["method", "sso"],
  sso: ["start_url", "region"],
  account: ["name", "cloud", "id", "region", "role", "signin", "subscription", "tenant", "project", "tenancy", "compartment", "env", "bastion", "bastion_name", "bastion_group", "jump_vm"],
  resource: ["name", "type", "account", "group", "instance_id", "instance_name", "resource_id", "instance", "zone", "os", "endpoint", "port", "engine", "db_user",
    "db_auth", "secret_id", "cluster", "resource_group", "location", "mode", "via", "via_name", "local_port"],
};
// Keys each cloud's accounts may use, and keys each non-AWS resource type
// may use (AWS types keep their own checks below).
const ACCOUNT_KEYS = {
  aws: ["name", "cloud", "id", "region", "role", "signin", "env", "bastion", "bastion_name"],
  azure: ["name", "cloud", "subscription", "tenant", "env", "bastion", "bastion_group", "jump_vm"],
  gcp: ["name", "cloud", "project", "env"],
  oci: ["name", "cloud", "tenancy", "region", "compartment", "env"],
};
const COMMON_RESOURCE_KEYS = ["name", "type", "account", "group"];
const TYPE_KEYS = {
  "azure-vm": ["resource_id", "os"],
  "gcp-vm": ["instance", "zone", "os"],
  "azure-db": ["endpoint", "port", "engine", "db_user", "db_auth", "mode", "via", "local_port"],
  "gcp-db": ["endpoint", "port", "engine", "db_user", "db_auth"],
  aks: ["cluster", "resource_group", "mode", "via", "local_port"],
  gke: ["cluster", "location"],
};
const AWS_ONLY_RESOURCE_KEYS = ["resource_id", "instance", "zone", "os", "resource_group", "location"];

const RE = {
  name: /^[a-z0-9][a-z0-9-]{0,62}$/,
  accountId: /^[0-9]{12}$/,
  region: /^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]$/,
  instance: /^(i|mi)-[0-9a-f]{8,17}$/,
  // An EC2 Name tag value, matched exactly. Commas, quotes, backslashes and
  // the * ? wildcards are left out so the value passes safely to the AWS
  // CLI's filter; no leading or trailing space.
  nameTag: /^(?! )[^,"'*?\\\x00-\x1f]{1,256}(?<! )$/,
  role: /^[A-Za-z0-9+=,.@_-]{1,64}$/,
  host: /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/,
  guid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  tenant: /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)$/i,
  azureName: /^[A-Za-z0-9][A-Za-z0-9._()-]{0,89}$/,
  azureVmId: /^\/subscriptions\/([0-9a-f-]{36})\/resourceGroups\/[A-Za-z0-9._()-]{1,90}\/providers\/Microsoft\.Compute\/virtualMachines\/[A-Za-z0-9._-]{1,64}$/i,
  gcpProject: /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/,
  ociTenancy: /^[a-z][a-z0-9-]{0,98}$/i,
  ociRegion: /^[a-z]{2}(-[a-z]+)+-[0-9]$/,
  ociCompartment: /^ocid1\.(compartment|tenancy)\.[a-z0-9]+\.[a-z0-9-]*\.[a-z0-9]+$/,
  gcpName: /^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/,
  gcpZone: /^[a-z]+-[a-z]+[0-9]+-[a-z]$/,
  gcpLocation: /^[a-z]+-[a-z]+[0-9]+(-[a-z])?$/,
};

class ValidationError extends Error {
  constructor(problems) {
    super("invalid client file:\n  - " + problems.join("\n  - "));
    this.problems = problems;
  }
}

// An account is production when its environment is "prod" or "production"
// (always), or is marked production in the environments list in Settings.
const isProd = (account, envs) => account.env === "prod" || account.env === "production" ||
  (Array.isArray(envs) && envs.some((e) => e.prod && e.name === account.env));
const prodEnvs = (home) => loadSettings(home).environments;
const modeOf = (res) => res.mode || MODE_DIRECT;

function isObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function validateClient(c) {
  const errs = [];
  const add = (m) => errs.push(m);
  const unknown = (obj, allowed, where) => {
    for (const k of Object.keys(obj)) if (!allowed.includes(k)) add(`${where}: unknown key "${k}"`);
  };
  const str = (v) => (typeof v === "string" ? v : v === undefined || v === null ? "" : String(v));

  if (!isObj(c)) throw new ValidationError(["the file must be a map of keys (version, client, auth, ...)"]);
  unknown(c, KEYS.client, "top level");
  if (c.version !== SCHEMA_VERSION) add(`version must be ${SCHEMA_VERSION}, got ${JSON.stringify(c.version)}`);
  if (!RE.name.test(str(c.client))) add(`client "${str(c.client)}" must be lowercase letters, digits and dashes`);

  const accountList = Array.isArray(c.accounts) ? c.accounts : [];
  const hasAws = accountList.some((a) => isObj(a) && (a.cloud === undefined || a.cloud === "aws"));
  const auth = isObj(c.auth) ? c.auth : {};
  if (!isObj(c.auth)) {
    if (c.auth !== undefined || hasAws) add("auth is required (it says how you sign in to AWS)");
  } else unknown(auth, KEYS.auth, "auth");
  const anySso = accountList.some((a) => isObj(a) && (a.cloud === undefined || a.cloud === "aws") && (a.signin || auth.method) === AUTH_SSO);
  if (isObj(c.auth) && auth.method !== AUTH_SSO && auth.method !== AUTH_STS) add(`auth.method must be "sso" or "sts", got "${str(auth.method)}"`);
  if (anySso) {
    if (!isObj(auth.sso)) {
      add("auth.sso (the client's one org SSO: start_url and region) is required when any AWS account signs in with sso");
    } else {
      unknown(auth.sso, KEYS.sso, "auth.sso");
      let ok = false;
      try {
        const u = new URL(str(auth.sso.start_url));
        ok = u.protocol === "https:" && !!u.hostname;
      } catch { /* not a URL */ }
      if (!ok) add("auth.sso.start_url must be an https URL");
      if (!RE.region.test(str(auth.sso.region))) add(`auth.sso.region "${str(auth.sso.region)}" is not an AWS region`);
    }
  } else if (auth.sso !== undefined && (auth.method === AUTH_STS || !hasAws)) {
    add("auth.sso must be empty when no AWS account signs in with sso");
  }

  const accounts = Array.isArray(c.accounts) ? c.accounts : [];
  if (!accounts.length) add("at least one account is required");
  const accountNames = new Set();
  const bastions = new Map();
  const bastionNames = new Map(); // AWS: the bastion host's Name tag
  const jumpVms = new Map(); // Azure: the account's default jump VM (a resource name)
  const cloudOfAccount = new Map();
  accounts.forEach((a, i) => {
    if (!isObj(a)) return add(`accounts[${i}]: must be a map`);
    const where = `accounts[${i}] (${str(a.name)})`;
    if (!RE.name.test(str(a.name))) add(`${where}: name must be lowercase letters, digits and dashes`);
    if (accountNames.has(a.name)) add(`${where}: duplicate account name`);
    accountNames.add(a.name);
    const cloud = a.cloud === undefined ? "aws" : a.cloud;
    if (!CLOUDS.includes(cloud)) {
      add(`${where}: cloud must be aws, azure, gcp or oci, got "${str(a.cloud)}"`);
      return;
    }
    cloudOfAccount.set(a.name, cloud);
    for (const k of Object.keys(a)) {
      if (!ACCOUNT_KEYS[cloud].includes(k)) add(`${where}: ${KEYS.account.includes(k) ? `${k} does not apply to ${cloud} accounts` : `unknown key "${k}"`}`);
    }
    if (a.env !== undefined && typeof a.env !== "string") add(`${where}: env must be text such as dev or prod`);
    if (cloud === "azure") {
      if (!RE.guid.test(str(a.subscription))) add(`${where}: subscription must be an Azure subscription ID (a GUID)`);
      if (!RE.tenant.test(str(a.tenant))) add(`${where}: tenant must be the client's Entra tenant ID or domain, like contoso.onmicrosoft.com`);
      if (a.bastion !== undefined && !RE.azureName.test(str(a.bastion))) add(`${where}: bastion "${str(a.bastion)}" is not an Azure Bastion name`);
      if (a.bastion !== undefined && !RE.azureName.test(str(a.bastion_group))) add(`${where}: bastion_group (the Bastion's resource group) is required with bastion`);
      if (a.bastion === undefined && a.bastion_group !== undefined) add(`${where}: bastion_group needs bastion`);
      if (a.jump_vm !== undefined) {
        if (!RE.name.test(str(a.jump_vm))) add(`${where}: jump_vm must be the name of one of this account's azure-vm resources`);
        else jumpVms.set(a.name, a.jump_vm);
      }
      return;
    }
    if (cloud === "gcp") {
      if (!RE.gcpProject.test(str(a.project))) add(`${where}: project must be a Google Cloud project ID, like acme-prod-123`);
      return;
    }
    if (cloud === "oci") {
      if (!RE.ociTenancy.test(str(a.tenancy))) add(`${where}: tenancy must be the client's Oracle Cloud tenancy name (what you type on the OCI sign-in page), like acmecorp`);
      if (!RE.ociRegion.test(str(a.region))) add(`${where}: region "${str(a.region)}" is not an Oracle Cloud region, like us-ashburn-1`);
      if (a.compartment !== undefined && !RE.ociCompartment.test(str(a.compartment))) add(`${where}: compartment must be a compartment OCID, like ocid1.compartment.oc1..aaaa...`);
      return;
    }
    if (typeof a.id !== "string" || !RE.accountId.test(a.id)) add(`${where}: id must be a 12-digit AWS account ID in quotes, like "123456789012"`);
    if (!RE.region.test(str(a.region))) add(`${where}: region "${str(a.region)}" is not an AWS region`);
    if (a.signin !== undefined && a.signin !== AUTH_SSO && a.signin !== AUTH_STS) add(`${where}: signin must be "sso" or "sts", got "${str(a.signin)}"`);
    if ((a.signin || auth.method) === AUTH_SSO && !a.role) add(`${where}: role (the SSO permission set) is required with sso sign-in`);
    if (a.role && !RE.role.test(str(a.role))) add(`${where}: role "${str(a.role)}" has characters AWS does not allow`);
    if (a.bastion !== undefined && a.bastion_name !== undefined) add(`${where}: set bastion (an instance ID) or bastion_name (its Name tag), not both`);
    else if (a.bastion !== undefined) {
      if (!RE.instance.test(str(a.bastion))) add(`${where}: bastion "${str(a.bastion)}" is not an EC2 or managed instance ID (to use the instance's Name tag, set bastion_name instead)`);
      else bastions.set(a.name, a.bastion);
    } else if (a.bastion_name !== undefined) {
      if (!RE.nameTag.test(str(a.bastion_name))) add(`${where}: bastion_name "${str(a.bastion_name)}" is not a usable Name tag (no commas, quotes, backslashes, * or ?, and no leading or trailing spaces)`);
      else bastionNames.set(a.name, a.bastion_name);
    }
  });

  const resources = c.resources === undefined || c.resources === null ? [] : c.resources;
  if (!Array.isArray(resources)) add("resources must be a list");
  const seen = new Set();
  const forwards = [];
  (Array.isArray(resources) ? resources : []).forEach((r, i) => {
    if (!isObj(r)) return add(`resources[${i}]: must be a map`);
    const where = `resources[${i}] (${str(r.name)})`;
    unknown(r, KEYS.resource, where);
    const cloud = cloudOfAccount.get(r.account);
    if (cloud === "oci") return add(`${where}: Oracle Cloud accounts support sign-in and doctor only for now; resources in ${r.account} come in a later version`);
    if (cloud && TYPES_BY_CLOUD[cloud].includes(r.type) === false && Object.values(TYPES_BY_CLOUD).some((t) => t.includes(r.type))) {
      add(`${where}: type ${r.type} does not belong in ${cloud} account ${r.account}; use ${TYPES_BY_CLOUD[cloud].join(", ")}`);
    }
    if (TYPE_KEYS[r.type]) {
      for (const k of Object.keys(r)) {
        if (KEYS.resource.includes(k) && !COMMON_RESOURCE_KEYS.includes(k) && !TYPE_KEYS[r.type].includes(k)) add(`${where}: ${k} does not apply to ${r.type}`);
      }
    } else {
      for (const k of AWS_ONLY_RESOURCE_KEYS) if (r[k] !== undefined && TYPES_BY_CLOUD.aws.includes(r.type)) add(`${where}: ${k} does not apply to ${r.type}`);
    }
    if (!RE.name.test(str(r.name))) add(`${where}: name must be lowercase letters, digits and dashes`);
    if (!accountNames.has(r.account)) add(`${where}: account "${str(r.account)}" is not listed under accounts`);
    const k = `${r.account}/${r.name}`;
    if (seen.has(k)) add(`${where}: duplicate resource name in account ${str(r.account)}`);
    seen.add(k);
    for (const p of ["port", "local_port"]) {
      if (r[p] !== undefined && !(Number.isInteger(r[p]) && r[p] >= 1 && r[p] <= 65535)) add(`${where}: ${p} must be between 1 and 65535`);
    }
    const azureForwardable = r.type === "azure-db" || r.type === "aks";
    if (r.via !== undefined && !azureForwardable && !RE.instance.test(str(r.via))) add(`${where}: via "${str(r.via)}" is not an EC2 or managed instance ID (to use the instance's Name tag, set via_name instead)`);
    if (r.via_name !== undefined && !RE.nameTag.test(str(r.via_name))) add(`${where}: via_name "${str(r.via_name)}" is not a usable Name tag (no commas, quotes, backslashes, * or ?, and no leading or trailing spaces)`);
    if (r.via !== undefined && r.via_name !== undefined) add(`${where}: set via (an instance ID) or via_name (its Name tag), not both`);
    if (r.endpoint !== undefined && !RE.host.test(str(r.endpoint))) add(`${where}: endpoint must be a hostname without scheme or port`);

    const checkMode = () => {
      const mode = modeOf(r);
      if (mode === MODE_DIRECT) {
        if (r.via !== undefined || r.via_name !== undefined) add(`${where}: ${r.via !== undefined ? "via" : "via_name"} is only used with mode ssm-forward`);
      } else if (mode === MODE_SSM_FORWARD) {
        // The account's bastion host (by ID or Name tag) is the default
        // tunnel instance.
        if (r.via === undefined && r.via_name === undefined) {
          if (bastions.has(r.account)) r.via = bastions.get(r.account);
          else if (bastionNames.has(r.account)) r.via_name = bastionNames.get(r.account);
        }
        if (r.via === undefined && r.via_name === undefined) add(`${where}: via (an SSM-managed instance in the VPC, by ID) or via_name (by Name tag) is required for mode ssm-forward, or set a bastion on the account`);
      } else {
        add(`${where}: mode must be "direct" or "ssm-forward"`);
      }
    };
    // Azure databases and clusters: direct over the private network, or
    // bastion-forward through Azure Bastion to a jump VM (an azure-vm
    // resource in the same account; the account's jump_vm by default).
    const checkAzureMode = () => {
      const mode = modeOf(r);
      if (mode === MODE_DIRECT) {
        if (r.via !== undefined) add(`${where}: via is only used with mode bastion-forward`);
        if (r.local_port !== undefined) add(`${where}: local_port is only used with mode bastion-forward`);
      } else if (mode === MODE_BASTION_FORWARD) {
        if (r.via === undefined && jumpVms.has(r.account)) r.via = jumpVms.get(r.account);
        if (r.via === undefined) add(`${where}: via (the jump VM: an azure-vm resource in account ${str(r.account)}) is required for mode bastion-forward, or set jump_vm on the account`);
        else if (!RE.name.test(str(r.via))) add(`${where}: via must be the name of an azure-vm resource in account ${str(r.account)}`);
        else forwards.push({ r, where });
      } else {
        add(`${where}: mode must be "direct" or "bastion-forward"`);
      }
    };
    switch (r.type) {
      case "ec2":
        if (r.instance_id !== undefined && r.instance_name !== undefined) add(`${where}: set instance_id or instance_name (the Name tag), not both`);
        else if (r.instance_name !== undefined) {
          if (!RE.nameTag.test(str(r.instance_name))) add(`${where}: instance_name "${str(r.instance_name)}" is not a usable Name tag (no commas, quotes, backslashes, * or ?, and no leading or trailing spaces)`);
        } else if (!RE.instance.test(str(r.instance_id))) add(`${where}: instance_id "${str(r.instance_id)}" is not an EC2 or managed instance ID (or set instance_name to find it by its Name tag)`);
        if (r.mode !== undefined || r.via !== undefined || r.via_name !== undefined) add(`${where}: mode and via do not apply to ec2`);
        break;
      case "rds":
        if (r.instance_name !== undefined) add(`${where}: instance_name does not apply to rds`);
        if (r.endpoint === undefined) add(`${where}: endpoint is required for rds`);
        if (r.port === undefined) add(`${where}: port is required for rds`);
        if (r.db_auth !== undefined && r.db_auth !== "iam" && r.db_auth !== "secret") add(`${where}: db_auth must be "iam" or "secret"`);
        if (r.db_auth === "secret" && !r.secret_id) add(`${where}: secret_id is required when db_auth is secret`);
        checkMode();
        break;
      case "eks":
        if (r.instance_name !== undefined) add(`${where}: instance_name does not apply to eks`);
        if (!r.cluster) add(`${where}: cluster is required for eks`);
        checkMode();
        break;
      case "azure-vm": {
        const m = RE.azureVmId.exec(str(r.resource_id));
        if (!m) add(`${where}: resource_id must be the VM's full Azure resource ID (/subscriptions/.../virtualMachines/<name>)`);
        const acct = accounts.find((a) => isObj(a) && a.name === r.account);
        if (m && acct && acct.subscription && m[1].toLowerCase() !== String(acct.subscription).toLowerCase()) add(`${where}: resource_id is in subscription ${m[1]}, not the account's ${acct.subscription}`);
        if (acct && acct.bastion === undefined) add(`${where}: account ${r.account} needs bastion and bastion_group (the Azure Bastion used to reach VMs)`);
        if (r.os !== undefined && r.os !== "linux" && r.os !== "windows") add(`${where}: os must be linux or windows`);
        break;
      }
      case "gcp-vm":
        if (!RE.gcpName.test(str(r.instance))) add(`${where}: instance must be the VM's name, like web-01`);
        if (!RE.gcpZone.test(str(r.zone))) add(`${where}: zone must be a Google Cloud zone, like europe-west2-a`);
        if (r.os !== undefined && r.os !== "linux" && r.os !== "windows") add(`${where}: os must be linux or windows`);
        break;
      case "azure-db":
      case "gcp-db":
        if (r.endpoint === undefined) add(`${where}: endpoint (the private host name or IP) is required`);
        if (r.port === undefined) add(`${where}: port is required`);
        if (r.db_auth !== undefined && r.db_auth !== "token" && r.db_auth !== "password") add(`${where}: db_auth must be "token" (sign in with your ${r.type === "azure-db" ? "Entra ID" : "Google"} identity) or "password"`);
        if (r.type === "azure-db") checkAzureMode();
        break;
      case "aks":
        if (!RE.azureName.test(str(r.cluster))) add(`${where}: cluster is required for aks`);
        if (!RE.azureName.test(str(r.resource_group))) add(`${where}: resource_group is required for aks`);
        checkAzureMode();
        break;
      case "gke":
        if (!RE.gcpName.test(str(r.cluster))) add(`${where}: cluster is required for gke`);
        if (!RE.gcpLocation.test(str(r.location))) add(`${where}: location (the cluster's region or zone) is required for gke`);
        break;
      default:
        add(`${where}: type must be ${Object.values(TYPES_BY_CLOUD).flat().join(", ")}; got "${str(r.type)}"`);
    }
  });

  // A jump VM must be a Linux azure-vm in the same account.
  for (const { r, where } of forwards) {
    const vm = resources.find((x) => isObj(x) && x.account === r.account && x.name === r.via);
    if (!vm) add(`${where}: via "${r.via}" is not a resource in account ${r.account}; add the jump VM as an azure-vm resource`);
    else if (vm.type !== "azure-vm") add(`${where}: via "${r.via}" is ${vm.type}; the jump VM must be an azure-vm`);
    else if (vm.os === "windows") add(`${where}: via "${r.via}" is a Windows VM; the jump VM must run Linux (the tunnel uses SSH)`);
    const acct = accounts.find((a) => isObj(a) && a.name === r.account);
    if (acct && acct.bastion === undefined) add(`${where}: account ${r.account} needs bastion and bastion_group for mode bastion-forward`);
  }

  if (errs.length) throw new ValidationError(errs);
  c.resources = Array.isArray(resources) ? resources : [];
  return c;
}

function parseClient(text, file = "") {
  const data = file.toLowerCase().endsWith(".json") ? JSON.parse(text) : parseYaml(text);
  if (data === null) throw new ValidationError(["file is empty"]);
  return validateClient(data);
}

function loadClientFile(file) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (e) {
    throw new Error(`${file}: ${e.code === "ENOENT" ? "file not found" : e.message}`);
  }
  try {
    const c = parseClient(text, file);
    Object.defineProperty(c, "path", { value: file, enumerable: false });
    return c;
  } catch (e) {
    throw new Error(`${file}: ${e.message}`);
  }
}

const CLIENT_FILE = /\.(ya?ml|json)$/i;

// Loads every client file in dir. Account names must be unique across all
// clients, because commands address an account by name.
function loadClientDir(dir) {
  let names;
  try {
    names = fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile() && CLIENT_FILE.test(e.name)).map((e) => e.name).sort();
  } catch (e) {
    if (e.code === "ENOENT") return [];
    throw e;
  }
  const clients = [];
  const owner = new Map();
  const clientOwner = new Map();
  for (const n of names) {
    const c = loadClientFile(path.join(dir, n));
    if (clientOwner.has(c.client)) throw new Error(`client "${c.client}" is defined in both ${clientOwner.get(c.client)} and ${n}`);
    clientOwner.set(c.client, n);
    for (const a of c.accounts) {
      if (owner.has(a.name)) throw new Error(`account "${a.name}" is defined in both ${owner.get(a.name)} and ${n}`);
      owner.set(a.name, n);
    }
    clients.push(c);
  }
  return clients;
}

function findAccount(clients, name) {
  for (const c of clients) {
    const a = c.accounts.find((x) => x.name === name);
    if (a) return { client: c, account: a };
  }
  throw new Error(`no account named "${name}" in any client file`);
}

const resourcesIn = (client, account) => client.resources.filter((r) => r.account === account);
const findResource = (client, account, name) => client.resources.find((r) => r.account === account && r.name === name);

// Writes a client as YAML in the subset parseYaml reads. Every text value is
// double-quoted, so nothing in it can change the file's structure.
function clientToYaml(c) {
  const q = (v) => (typeof v === "number" || typeof v === "boolean" ? String(v) : JSON.stringify(String(v)));
  const lines = ["# Wayfinder client profile. Edit it in the Wayfinder UI (Clients), or by hand.", `version: ${SCHEMA_VERSION}`, `client: ${q(c.client)}`];
  if (c.auth) lines.push("auth:", `  method: ${q(c.auth.method)}`);
  if (c.auth && c.auth.sso && ssoAccounts(c).length) lines.push("  sso:", `    start_url: ${q(c.auth.sso.start_url)}`, `    region: ${q(c.auth.sso.region)}`);
  const list = (name, items, keys) => {
    lines.push(`${name}:`);
    if (!items.length) {
      lines[lines.length - 1] += " []";
      return;
    }
    for (const it of items) {
      let first = true;
      for (const k of keys) {
        if (it[k] === undefined || it[k] === null || it[k] === "") continue;
        lines.push(`${first ? "  - " : "    "}${k}: ${q(it[k])}`);
        first = false;
      }
    }
  };
  list("accounts", c.accounts, KEYS.account);
  // An SSM forward via that is just the account's bastion host is left out,
  // so the resource keeps following the bastion when it changes.
  const bastion = new Map(c.accounts.filter((a) => a.bastion).map((a) => [a.name, a.bastion]));
  const bastionName = new Map(c.accounts.filter((a) => a.bastion_name).map((a) => [a.name, a.bastion_name]));
  list("resources", (c.resources || []).map((r) => (r.mode !== MODE_SSM_FORWARD ? r
    : r.via && r.via === bastion.get(r.account) ? { ...r, via: undefined }
    : r.via_name && r.via_name === bastionName.get(r.account) ? { ...r, via_name: undefined } : r)), KEYS.resource);
  return lines.join("\n") + "\n";
}

// Tidies a client sent by the UI: drops empty values and turns port fields
// into numbers. Validation happens afterwards.
function cleanClientInput(v, keyName) {
  if (Array.isArray(v)) return v.map((x) => cleanClientInput(x));
  if (isObj(v)) {
    const out = {};
    for (const [k, x] of Object.entries(v)) {
      const c = cleanClientInput(x, k);
      if (c !== undefined && !(isObj(c) && !Object.keys(c).length)) out[k] = c;
    }
    return out;
  }
  if (v === null || v === undefined) return undefined;
  if (typeof v === "string") {
    const t = v.trim();
    if (t === "") return undefined;
    if ((keyName === "port" || keyName === "local_port" || keyName === "version") && /^\d+$/.test(t)) return Number(t);
    return t;
  }
  return v;
}

// Loads every client file, keeping going past broken ones so the UI can
// show and fix them.
function loadClientDirLenient(dir) {
  const clients = [];
  const problems = [];
  let names = [];
  try {
    names = fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile() && CLIENT_FILE.test(e.name)).map((e) => e.name).sort();
  } catch (e) {
    if (e.code !== "ENOENT") problems.push({ file: dir, error: e.message });
  }
  for (const n of names) {
    try {
      clients.push(loadClientFile(path.join(dir, n)));
    } catch (e) {
      problems.push({ file: n, error: e.message });
    }
  }
  return { clients, problems };
}

/**
 * Saves a client profile into dir as <client>.yaml. original is the name of
 * the client being edited (if any); its old file is removed when the name
 * changes. Throws ValidationError or Error with a message for the user.
 */
function saveClientProfile(dir, input, original) {
  const data = cleanClientInput(input);
  if (isObj(data)) {
    data.version = SCHEMA_VERSION;
    if (data.resources === undefined) data.resources = [];
    // A client has one org SSO; drop it when no AWS account uses it.
    if (isObj(data.auth) && Array.isArray(data.accounts) && !data.accounts.some((a) => isObj(a) && (a.cloud === undefined || a.cloud === "aws") && (a.signin || data.auth.method) === AUTH_SSO)) delete data.auth.sso;
    if (Array.isArray(data.accounts) && isObj(data.auth)) for (const a of data.accounts) if (isObj(a) && a.signin === data.auth.method) delete a.signin;
  }
  const c = validateClient(data);
  const { clients } = loadClientDirLenient(dir);
  const others = clients.filter((x) => x.client !== (original || c.client));
  if (original !== c.client && clients.some((x) => x.client === c.client)) throw new Error(`a client named "${c.client}" already exists`);
  for (const o of others) {
    for (const a of c.accounts) {
      if (o.accounts.some((x) => x.name === a.name)) throw new Error(`account name "${a.name}" is already used by client ${o.client}; account names must be unique`);
    }
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, `${c.client}.yaml`);
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, clientToYaml(c), { mode: 0o600 });
  fs.renameSync(tmp, file);
  const old = clients.find((x) => x.client === (original || c.client));
  if (old && old.path && path.resolve(old.path) !== path.resolve(file)) fs.unlinkSync(old.path);
  return loadClientFile(file);
}

function deleteClientProfile(dir, name) {
  const { clients } = loadClientDirLenient(dir);
  const c = clients.find((x) => x.client === name);
  if (!c) throw new Error(`no client named "${name}"`);
  fs.unlinkSync(c.path);
}

// Reads a pasted or uploaded client file: JSON if it starts with "{",
// otherwise YAML.
function parseClientText(text) {
  const t = String(text || "").trim();
  if (!t) throw new Error("the file is empty");
  return t.startsWith("{") ? JSON.parse(t) : parseYaml(t);
}

// ---------------------------------------------------------------------------
// 2b. Starter configuration export and import
//
// A lead exports a set of client profiles (sign-in, accounts and resources)
// and optionally the environment list into one file. Engineers import it
// once; the profiles become their own files in <home>/clients/, to change as
// they like. Nothing stays linked to the file. Client profiles hold no
// secrets (pasted STS keys and sign-in tokens live under <home>/state/), so
// none are exported.
// ---------------------------------------------------------------------------

const STARTER_KIND = "wayfinder-starter";
const MAX_IMPORT_BYTES = 2 * 1024 * 1024;

// A client as its file would hold it: the same keys clientToYaml writes.
const plainClient = (c) => parseYaml(clientToYaml(c));

/**
 * Builds the starter file for the named clients (all when names is empty).
 * Throws when a named client does not exist.
 */
function exportStarter(home, names = [], { environments = true } = {}) {
  const { clients } = loadClientDirLenient(path.join(home, "clients"));
  const want = names.filter(Boolean);
  for (const n of want) if (!clients.some((c) => c.client === n)) throw new Error(`no client named "${n}"`);
  const picked = want.length ? clients.filter((c) => want.includes(c.client)) : clients;
  if (!picked.length) throw new Error("there are no client profiles to export");
  const out = { kind: STARTER_KIND, version: 1, exported: new Date().toISOString(), wayfinder: VERSION, clients: picked.map(plainClient) };
  if (environments) out.environments = loadSettings(home).environments;
  return out;
}

const starterFileName = (date = new Date()) => `wayfinder-starter-${date.toISOString().slice(0, 10)}.json`;

/**
 * Reads an import: a starter file, or a single client profile (YAML or
 * JSON) as before. Resolves to { clients: [raw], environments? }.
 */
function parseStarter(text) {
  const t = String(text || "").trim();
  if (!t) throw new Error("the file is empty");
  if (Buffer.byteLength(t) > MAX_IMPORT_BYTES) throw new Error("the file is too large (over 2 MB)");
  let data;
  try { data = t.startsWith("{") ? JSON.parse(t) : parseYaml(t); } catch (e) { throw new Error(`could not read the file: ${e.message}`); }
  if (isObj(data) && data.kind === STARTER_KIND) {
    if (data.version !== 1) throw new Error(`this starter file is version ${JSON.stringify(data.version)}; this Wayfinder reads version 1. Update Wayfinder.`);
    if (!Array.isArray(data.clients) || !data.clients.length) throw new Error("the starter file has no clients");
    const out = { clients: data.clients };
    if (data.environments !== undefined) out.environments = checkEnvironments(data.environments);
    return out;
  }
  if (isObj(data) && (data.client !== undefined || data.accounts !== undefined)) return { clients: [data] };
  throw new Error("this is not a Wayfinder starter file or client profile");
}

/**
 * Says what importing would do, client by client: new, exists (would
 * replace yours) or an error that stops that client. Also lists the
 * environments the file would add.
 */
function previewStarter(home, parsed) {
  const { clients: mine } = loadClientDirLenient(path.join(home, "clients"));
  const seen = new Map();
  const items = parsed.clients.map((raw, i) => {
    let c;
    try {
      const data = cleanClientInput(raw);
      if (isObj(data) && data.resources === undefined) data.resources = [];
      c = validateClient(data);
    } catch (e) {
      const name = isObj(raw) && typeof raw.client === "string" ? raw.client : `client ${i + 1}`;
      return { client: name, status: "invalid", error: (e.problems ? e.problems.join("; ") : e.message) };
    }
    const base = { client: c.client, accounts: c.accounts.length, resources: c.resources.length, clouds: [...new Set(c.accounts.map(cloudOf))] };
    if (seen.has(c.client)) return { ...base, status: "invalid", error: "this client is in the file twice" };
    for (const a of c.accounts) {
      const other = mine.find((o) => o.client !== c.client && o.accounts.some((x) => x.name === a.name));
      if (other) return { ...base, status: "clash", error: `account "${a.name}" is already used by your client ${other.client}` };
      const twin = [...seen.entries()].find(([, accts]) => accts.includes(a.name));
      if (twin) return { ...base, status: "invalid", error: `account "${a.name}" is also in client ${twin[0]} in this file` };
    }
    seen.set(c.client, c.accounts.map((a) => a.name));
    return { ...base, status: mine.some((o) => o.client === c.client) ? "exists" : "new" };
  });
  const have = new Set(loadSettings(home).environments.map((e) => e.name));
  const environments = (parsed.environments || []).filter((e) => !have.has(e.name));
  return { clients: items, environments };
}

/**
 * Imports the chosen clients. only: client names to import (default: every
 * new one, and existing ones when replace is true). replace: overwrite
 * your own profile of the same name. environments: add the file's
 * environments you don't have yet. Each client succeeds or fails alone.
 */
function importStarter(home, parsed, { only, replace = false, environments = true } = {}) {
  const dir = path.join(home, "clients");
  const preview = previewStarter(home, parsed);
  const results = [];
  parsed.clients.forEach((raw, i) => {
    const p = preview.clients[i];
    if (only && !only.includes(p.client)) return results.push({ client: p.client, action: "skipped" });
    if (p.status === "invalid" || p.status === "clash") return results.push({ client: p.client, action: "failed", error: p.error });
    if (p.status === "exists" && !replace) return results.push({ client: p.client, action: "skipped", error: "you already have this client" });
    try {
      saveClientProfile(dir, raw, p.status === "exists" ? p.client : undefined);
      results.push({ client: p.client, action: p.status === "exists" ? "replaced" : "added" });
    } catch (e) {
      results.push({ client: p.client, action: "failed", error: e.message });
    }
  });
  const added = parsed.clients.filter((raw, i) => results[i] && ["added", "replaced"].includes(results[i].action));
  try { rememberGroups(home, groupsInUse(added)); } catch { /* the list is a convenience */ }
  let envsAdded = [];
  if (environments && preview.environments.length) {
    saveSettings(home, { environments: [...loadSettings(home).environments, ...preview.environments] });
    envsAdded = preview.environments.map((e) => e.name);
  }
  return { results, environments: envsAdded };
}

// ---------------------------------------------------------------------------
// 3. Per-client AWS CLI config and environment
//
// Each client gets its own AWS CLI config under <home>/state/<client>/aws/,
// so one client's profiles and credentials are never used for another, and
// the engineer's own ~/.aws files are never read or changed. (The AWS CLI
// still caches SSO tokens in ~/.aws/sso/cache; each client's SSO session is
// named wayfinder-<client> so those entries stay separate.)
// ---------------------------------------------------------------------------

function awsPaths(home, client) {
  const dir = path.join(home, "state", client.client, "aws");
  return { dir, config: path.join(dir, "config"), credentials: path.join(dir, "credentials") };
}

const ssoSessionName = (client) => `wayfinder-${client.client}`;

function renderAwsConfig(client) {
  const out = [`# Generated by Wayfinder from ${client.path ? path.basename(client.path) : "the client file"}. Do not edit; changes are overwritten.`];
  for (const a of client.accounts.filter((x) => cloudOf(x) === "aws")) {
    out.push("", `[profile ${a.name}]`, `region = ${a.region}`);
    if (signinOf(client, a) === AUTH_SSO) out.push(`sso_session = ${ssoSessionName(client)}`, `sso_account_id = ${a.id}`, `sso_role_name = ${a.role}`);
  }
  if (ssoAccounts(client).length) {
    out.push("", `[sso-session ${ssoSessionName(client)}]`, `sso_start_url = ${client.auth.sso.start_url}`,
      `sso_region = ${client.auth.sso.region}`, "sso_registration_scopes = sso:account:access");
  }
  return out.join("\n") + "\n";
}

function writeAwsConfig(home, client) {
  const p = awsPaths(home, client);
  fs.mkdirSync(p.dir, { recursive: true, mode: 0o700 });
  const tmp = p.config + ".tmp";
  fs.writeFileSync(tmp, renderAwsConfig(client), { mode: 0o600 });
  fs.renameSync(tmp, p.config);
  return p;
}

// Variables to set (string) or remove (null) for an account. Credential
// variables from the engineer's shell are removed so they can never leak
// into a client account.
function awsEnv(paths, account) {
  return {
    AWS_CONFIG_FILE: paths.config,
    AWS_SHARED_CREDENTIALS_FILE: paths.credentials,
    AWS_PROFILE: account.name,
    AWS_REGION: account.region,
    AWS_DEFAULT_REGION: account.region,
    AWS_PAGER: "",
    AWS_ACCESS_KEY_ID: null,
    AWS_SECRET_ACCESS_KEY: null,
    AWS_SESSION_TOKEN: null,
    AWS_SECURITY_TOKEN: null,
    AWS_DEFAULT_PROFILE: null,
  };
}

// Applies overrides to a copy of base. Names match case-insensitively on
// Windows, where environment names are not case-sensitive.
function mergeEnv(base, overrides) {
  const out = { ...base };
  for (const [k, v] of Object.entries(overrides || {})) {
    for (const existing of Object.keys(out)) {
      if (existing === k || (IS_WINDOWS && existing.toUpperCase() === k.toUpperCase())) delete out[existing];
    }
    if (v !== null && v !== undefined) out[k] = v;
  }
  return out;
}

// ---------------------------------------------------------------------------
// 4. Running native tools, network checks
//
// Tools are started directly (never through cmd.exe or a shell), so no
// argument is ever interpreted as a command.
// ---------------------------------------------------------------------------

function knownLocations(name, env = process.env, home = os.homedir()) {
  if (!IS_WINDOWS) return [];
  const pf = env.ProgramFiles || "C:\\Program Files";
  const pf86 = env["ProgramFiles(x86)"] || "C:\\Program Files (x86)";
  if (name === "aws") return [path.join(pf, "Amazon", "AWSCLIV2", "aws.exe")];
  if (name === "session-manager-plugin") return [path.join(pf, "Amazon", "SessionManagerPlugin", "bin", "session-manager-plugin.exe")];
  // The Azure CLI's MSI (64-bit, then 32-bit) puts az.cmd in CLI2\wbin.
  if (name === "az") return [pf, pf86].map((d) => path.join(d, "Microsoft SDKs", "Azure", "CLI2", "wbin", "az.cmd"));
  // az aks install-cli puts these in the engineer's home.
  if (name === "kubelogin") return [path.join(home, ".azure-kubelogin", "kubelogin.exe")];
  if (name === "kubectl") return [path.join(home, ".azure-kubectl", "kubectl.exe")];
  return [];
}

// How to start a tool: { file, pre, env }, or null when it is not found.
// On Windows the Azure CLI is az.cmd, a batch file, and Node refuses to
// start batch files without a shell (which would parse the arguments). The
// batch file only runs the Python beside it with -IBm azure.cli, so run
// that Python directly: arguments then reach az untouched.
function resolveCommand(name, { win = IS_WINDOWS, find = lookPath, exists = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } } } = {}) {
  const file = find(name);
  if (!file) return null;
  if (win && /\.(cmd|bat)$/i.test(file)) {
    if (name === "az") {
      const py = path.join(path.dirname(file), "..", "python.exe");
      if (exists(py)) return { file: path.normalize(py), pre: ["-IBm", "azure.cli"], env: { AZ_INSTALLER: "MSI" } };
    }
    return { file, batch: true, pre: [], env: {} };
  }
  return { file, pre: [], env: {} };
}

// Starting a batch file needs cmd.exe, which would read & | < > ^ % " and
// ! in arguments as commands. Wayfinder's own arguments never hold those,
// so refuse any that do rather than try to quote them.
function batchArgs(file, args) {
  for (const a of args) if (/[&|<>^%"!\r\n]/.test(a)) throw new Error(`cannot pass ${JSON.stringify(a)} to ${path.basename(file)}`);
  return { file: process.env.ComSpec || "cmd.exe", args: ["/d", "/s", "/c", `"${[file, ...args].map((a) => /[\s()]/.test(a) ? `"${a}"` : a).join(" ")}"`], verbatim: true };
}

// The program and arguments to spawn for a tool, or throws "<name> not found".
function commandFor(name, args) {
  const c = resolveCommand(name);
  if (!c) throw new Error(`${name} not found`);
  if (c.batch) return { ...batchArgs(c.file, args), env: c.env };
  return { file: c.file, args: [...c.pre, ...args], env: c.env, verbatim: false };
}

const BATCH_TOOLS = new Set(["az", "gcloud"]);
function lookPath(name) {
  // The Azure and Google Cloud CLIs are batch files on Windows (az.cmd,
  // gcloud.cmd); resolveCommand knows how to start them. Other tools must
  // be programs, since callers spawn them directly.
  const exts = IS_WINDOWS ? [".exe", ".com", ...(BATCH_TOOLS.has(name) ? [".cmd"] : [])] : [""];
  const dirs = (process.env.PATH || process.env.Path || "").split(path.delimiter).filter(Boolean);
  for (const d of dirs) {
    for (const ext of exts) {
      const p = path.join(d, name + ext);
      try {
        const st = fs.statSync(p);
        if (st.isFile() && (IS_WINDOWS || (st.mode & 0o111))) return p;
      } catch { /* keep looking */ }
    }
  }
  for (const p of knownLocations(name)) {
    try {
      if (fs.statSync(p).isFile()) return p;
    } catch { /* not installed there */ }
  }
  return null;
}

// lookPath also finds the AWS CLI and the Session Manager plugin in their
// install folders when PATH lacks them (a terminal opened before the
// install keeps the old PATH). The AWS CLI itself finds the plugin only on
// PATH, so add those folders to the PATH the tools get, after the
// engineer's own entries.
function withKnownToolDirs(env, exists = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } }) {
  if (!IS_WINDOWS) return env;
  const key = Object.keys(env).find((k) => k.toUpperCase() === "PATH") || "PATH";
  const dirs = String(env[key] || "").split(path.delimiter).filter(Boolean);
  const add = [];
  for (const name of ["aws", "session-manager-plugin", "kubelogin", "kubectl"]) {
    for (const p of knownLocations(name)) {
      const d = path.dirname(p);
      const known = (x) => x.replace(/[\\/]+$/, "").toLowerCase() === d.toLowerCase();
      if (exists(p) && !dirs.some(known) && !add.some(known)) add.push(d);
    }
  }
  return add.length ? { ...env, [key]: dirs.concat(add).join(path.delimiter) } : env;
}
const toolEnv = (overrides) => withKnownToolDirs(mergeEnv(process.env, overrides));

// The real runner. run() resolves with { stdout, stderr, code } and rejects
// only when the tool cannot be started.
const systemRunner = {
  lookPath,
  run(envOverrides, name, args, { timeoutMs = 60000 } = {}) {
    let c;
    try { c = commandFor(name, args); } catch (e) { return Promise.reject(e); }
    return new Promise((resolve, reject) => {
      childProcess.execFile(c.file, c.args, {
        env: toolEnv({ ...c.env, ...envOverrides }),
        timeout: timeoutMs,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true,
        windowsVerbatimArguments: c.verbatim,
      }, (err, stdout, stderr) => {
        if (err && typeof err.code !== "number") {
          if (err.killed) return resolve({ stdout, stderr: `timed out after ${timeoutMs / 1000}s`, code: -1 });
          return reject(err);
        }
        resolve({ stdout: String(stdout), stderr: String(stderr), code: err ? err.code : 0 });
      });
    });
  },
};

// The title of a connection's window or tab: what it is connected to, so
// several open windows can be told apart.
// Short: the resource's name first (tabs cut long titles), then the
// environment; production says PROD. Clusters need no kind word.
function windowTitle(action, res, account, prod) {
  const what = { kube: "", ssh: res.os === "windows" ? "RDP " : "SSH ", db: "DB " }[action] ?? "";
  const env = prod ? "PROD" : (account.env || account.name);
  return cleanTitle(`${what}${res.name} (${env})`);
}

// The short name a Kubernetes shell's prompt shows: the resource name.
const promptLabel = (res) => String(res.name).replace(/[^A-Za-z0-9._-]/g, "");

// Inside WSL there is usually no Linux browser, so the sign-ins of the AWS
// CLI, az and gcloud (which honour BROWSER) could not open one. This script
// opens the URL in the Windows default browser. The URL goes through an
// environment variable, so & and # in it are never parsed by a shell.
const WSL_BROWSER_SH = `#!/bin/sh
# Written by Wayfinder: opens a URL in the Windows default browser from WSL.
cd /mnt/c 2>/dev/null
WF_URL="$1" WSLENV="WF_URL:$WSLENV" exec powershell.exe -NoProfile -NonInteractive -Command 'Start-Process $env:WF_URL'
`;

// The BROWSER value for tools run inside WSL: the engineer's own BROWSER,
// else wslview (from wslu), else Wayfinder's script. null outside WSL.
function wslBrowser(env = process.env, find = lookPath, write = writeWslBrowserScript) {
  if (!inWsl() || env.BROWSER) return null;
  return find("wslview") || write();
}

function writeWslBrowserScript() {
  const dir = path.join(os.tmpdir(), `wayfinder-${typeof process.getuid === "function" ? process.getuid() : "u"}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, "open-in-windows-browser.sh");
  fs.writeFileSync(file, WSL_BROWSER_SH, { mode: 0o700 });
  fs.chmodSync(file, 0o700);
  return file;
}

// Tools this process started, so ending a session (SIGTERM from the UI's
// End button) can end them too.
const LIVE_CHILDREN = new Set();
function track(child) {
  LIVE_CHILDREN.add(child);
  child.on("exit", () => LIVE_CHILDREN.delete(child));
  child.on("error", () => LIVE_CHILDREN.delete(child));
  return child;
}

// Runs a tool attached to this terminal (shells, tunnels, SSO sign-in).
// Ctrl+C goes to the tool; Wayfinder waits for it to finish.
systemRunner.interactive = function interactive(envOverrides, name, args) {
  let c;
  try { c = commandFor(name, args); } catch (e) { return Promise.reject(e); }
  let browser = null;
  try { browser = wslBrowser(); } catch { /* sign-in prints the URL anyway */ }
  return new Promise((resolve, reject) => {
    const ignore = () => {};
    process.on("SIGINT", ignore);
    const child = track(childProcess.spawn(c.file, c.args, { env: toolEnv({ ...c.env, ...(browser ? { BROWSER: browser } : {}), ...envOverrides }), stdio: "inherit", windowsVerbatimArguments: c.verbatim }));
    child.on("error", (e) => { process.removeListener("SIGINT", ignore); reject(e); });
    child.on("close", (code) => { process.removeListener("SIGINT", ignore); resolve(code === null ? 1 : code); });
  });
};

// Starts a tool in the background (the kube tunnel). stop() ends it.
systemRunner.background = function background(envOverrides, name, args) {
  const c = commandFor(name, args);
  const child = track(childProcess.spawn(c.file, c.args, { env: toolEnv({ ...c.env, ...envOverrides }), stdio: ["ignore", "pipe", "pipe"], windowsHide: true, windowsVerbatimArguments: c.verbatim }));
  child.on("error", () => {});
  // Keep the end of what the tool prints, to explain a tunnel that fails.
  let tail = "";
  const keep = (b) => { tail = (tail + String(b)).slice(-4000); };
  child.stdout.on("data", keep);
  child.stderr.on("data", keep);
  return {
    output() { return tail; },
    stop() {
      if (child.exitCode !== null) return;
      if (IS_WINDOWS) {
        // End the whole tree: the AWS CLI starts session-manager-plugin.
        // Wait for taskkill: Wayfinder exits right after leaving the kube
        // shell, and a taskkill still running then left the tunnel open.
        childProcess.spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
      } else {
        child.kill();
      }
    },
  };
};

// Opens the chosen shell (see planShell) attached to this terminal, with
// extra environment. label is a context name shown in the prompt.
systemRunner.shell = function shell(envOverrides, label, choice = "auto", wslDistro = "") {
  const plan = planShell(process.platform, choice, label, findProgram, undefined,
    { wslDistro, prod: (envOverrides || {}).WAYFINDER_PROD === "1", title: (envOverrides || {}).WAYFINDER_TITLE,
      label: (envOverrides || {}).WAYFINDER_LABEL, prompt: (envOverrides || {}).WAYFINDER_PROMPT });
  for (const d of plan.dirs || []) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  for (const [f, text] of Object.entries(plan.files || {})) fs.writeFileSync(f, text, { mode: 0o600 });
  const extra = { ...plan.env, ...envOverrides };
  // WSL only receives the variables WSLENV names.
  if (plan.wsl) extra.WSLENV = wslenvFor(Object.keys(extra).filter((k) => extra[k] !== null && extra[k] !== undefined), process.env.WSLENV);
  const env = toolEnv(extra);
  const file = plan.file;
  const args = plan.args;
  return new Promise((resolve, reject) => {
    const ignore = () => {};
    process.on("SIGINT", ignore);
    const child = track(childProcess.spawn(file, args, { env, stdio: "inherit" }));
    child.on("error", (e) => { process.removeListener("SIGINT", ignore); reject(e); });
    child.on("close", (code) => { process.removeListener("SIGINT", ignore); resolve(code === null ? 1 : code); });
  });
};

// The real network. Uses the operating system's resolver, so results match
// what the AWS CLI and kubectl will see.
const systemNet = {
  async lookup(host) {
    const addrs = await dns.promises.lookup(host, { all: true });
    return addrs.map((a) => a.address);
  },
  dial(host, port, timeoutMs = 4000) {
    return new Promise((resolve, reject) => {
      const sock = net.connect({ host, port });
      const done = (err) => {
        sock.destroy();
        if (err) reject(err);
        else resolve();
      };
      sock.setTimeout(timeoutMs, () => done(new Error("timed out")));
      sock.once("connect", () => done());
      sock.once("error", done);
    });
  },
};

function isPrivateIP(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  return /^f[cd]/i.test(ip);
}

// ---------------------------------------------------------------------------
// 5. Doctor (AWS provider)
//
// Checks follow the connection path in order, so the first failure is
// usually the one to fix: local tools, the private path to the AWS APIs,
// sign-in, then each resource.
// ---------------------------------------------------------------------------

const PASS = "pass";
const WARN = "warn";
const FAIL = "fail";
const SKIP = "skip";

const SEC_TOOLS = "Local tools";
const SEC_NETWORK = "Private network path to AWS APIs";
const SEC_SIGNIN = "Sign-in";

const containsAny = (s, ...subs) => subs.some((x) => s.includes(x));
const firstLine = (s) => {
  const l = String(s).trim().split(/\r?\n/)[0];
  return l.length > 200 ? l.slice(0, 200) + "..." : l;
};

function redactProxy(v) {
  try {
    const u = new URL(v);
    return `${u.protocol}//${u.host}`;
  } catch {
    return "the configured proxy";
  }
}

// Returns checkHost(section, host, port, opts), which resolves a host and
// opens a TCP connection. soft: failures are warnings (a proxy will carry
// the traffic). wantPrivate: a public IP is a warning, because client
// networks allow no internet traffic.
function hostChecker(deps, add) {
  return async function checkHost(section, host, port, { soft = false, wantPrivate = false, hint = "" } = {}) {
    const failStatus = soft ? WARN : FAIL;
    let ips;
    try { ips = await deps.net.lookup(host); } catch { ips = []; }
    if (!ips.length) return add({ section, name: host, status: failStatus, detail: "DNS lookup failed", hint });
    const kind = ips.every(isPrivateIP) ? "private IP" : "public IP";
    try {
      await deps.net.dial(host, port);
    } catch {
      return add({ section, name: host, status: failStatus,
        detail: `resolves to ${kind} ${ips[0]}, but port ${port} is not reachable`,
        hint: "Check the route from your network and the security group or firewall on the endpoint" });
    }
    if (wantPrivate && kind === "public IP") {
      return add({ section, name: host, status: WARN, detail: `reachable, but resolves to public IP ${ips[0]}`,
        hint: "Traffic would leave the private network. " + hint });
    }
    add({ section, name: host, status: PASS, detail: `${kind} ${ips[0]}, port ${port} reachable` });
  };
}

// ---------------------------------------------------------------------------
// AWS instances by Name tag
//
// An EC2 instance, a bastion host or a via instance can be named by its ID
// (instance_id, bastion, via) or by its Name tag (instance_name,
// bastion_name, via_name). A Name tag is looked up when it is used, with a
// read-only ec2 describe-instances call. Tags are not unique, so a lookup
// can find no instance, one, or several:
//  - none: an error that names the tag and the account's region;
//  - one: that instance;
//  - several, one of them running: the running one, with a note;
//  - several running: an error listing them, since Wayfinder cannot tell
//    which one is meant.
// Terminated instances are never matched.
// ---------------------------------------------------------------------------

const instanceRef = (id, name) => (id ? { id: String(id) } : name ? { name: String(name) } : null);
const ec2Ref = (r) => instanceRef(r.instance_id, r.instance_name);
const viaRef = (r) => instanceRef(r.via, r.via_name);
const refLabel = (ref) => (!ref ? "" : ref.id ? ref.id : `Name tag "${ref.name}"`);
// The instance a resource's SSM session goes to: the EC2 instance itself,
// or the via instance of an SSM forward database or cluster.
const ssmRefOf = (r) => (r.type === "ec2" ? ec2Ref(r) : (r.type === "rds" || r.type === "eks") && modeOf(r) === MODE_SSM_FORWARD ? viaRef(r) : null);

// Finds the live instances carrying each Name tag. Returns a Map from tag
// value to [{ id, state, ip }]. Throws when the call fails.
async function findByNameTags(deps, env, names) {
  const found = new Map(names.map((n) => [n, []]));
  for (let i = 0; i < names.length; i += 100) {
    const part = names.slice(i, i + 100);
    let r;
    try {
      r = await deps.runner.run(env, "aws", ["ec2", "describe-instances", "--filters", `Name=tag:Name,Values=${part.join(",")}`,
        "Name=instance-state-name,Values=pending,running,stopping,stopped", "--output", "json"], { timeoutMs: 60000 });
    } catch (e) {
      throw new Error(e.message);
    }
    if (r.code !== 0) throw new Error(firstLine(r.stderr) || "ec2 describe-instances failed");
    let data;
    try { data = JSON.parse(r.stdout || "{}"); } catch { throw new Error("could not read the EC2 response"); }
    for (const rsv of data.Reservations || []) {
      for (const inst of rsv.Instances || []) {
        const tag = (inst.Tags || []).find((t) => t.Key === "Name");
        if (tag && found.has(tag.Value)) found.get(tag.Value).push({ id: inst.InstanceId, state: (inst.State && inst.State.Name) || "", ip: inst.PrivateIpAddress || "" });
      }
    }
  }
  return found;
}

// Picks the instance a Name tag means, from findByNameTags' matches.
// Returns { id, note? } or { error, hint }.
function pickByNameTag(name, matches, account) {
  const where = `${account.name} (${account.region})`;
  const list = (ms) => ms.map((m) => `${m.id} (${[m.state, m.ip].filter(Boolean).join(", ")})`).join(", ");
  if (!matches || !matches.length) {
    return { error: `no EC2 instance in ${where} has the Name tag "${name}"`,
      hint: "Check the tag's spelling and case, and the account's region, or identify the instance by its ID" };
  }
  if (matches.length === 1) return { id: matches[0].id };
  const running = matches.filter((m) => m.state === "running");
  if (running.length === 1) {
    return { id: running[0].id, note: `${matches.length} instances in ${where} have the Name tag "${name}"; using ${running[0].id}, the only one running` };
  }
  return { error: `${matches.length} instances in ${where} have the Name tag "${name}": ${list(matches)}`,
    hint: `Wayfinder cannot tell which one you mean. Identify it by instance ID instead, or ask the client to give each instance a unique Name tag` };
}

// Resolves an instance reference to an instance ID. An ID is returned as it
// is; a Name tag is looked up. Returns { id, note? } or { error, hint }.
async function resolveInstance(deps, env, account, ref) {
  if (!ref) return { error: "no instance is set" };
  if (ref.id) return { id: ref.id };
  let found;
  try {
    found = await findByNameTags(deps, env, [ref.name]);
  } catch (e) {
    return { error: `could not look up the Name tag "${ref.name}": ${e.message}`,
      hint: containsAny(e.message, "AccessDenied", "UnauthorizedOperation", "not authorized") ? "Your role needs ec2:DescribeInstances to find instances by Name tag, or identify the instance by its ID" : undefined };
  }
  return pickByNameTag(ref.name, found.get(ref.name), account);
}

// For commands: resolves the reference and prints what was found, or the
// error. Returns the instance ID, or "" when there is none to use.
async function instanceIdFor(deps, io, env, account, ref) {
  const got = await resolveInstance(deps, env, account, ref);
  if (got.error) {
    io.err(`Could not find the instance: ${got.error}.\n${got.hint ? got.hint + ".\n" : ""}`);
    return "";
  }
  if (ref.name) io.out(got.note ? `Note: ${got.note}.\n` : `Name tag "${ref.name}" is ${got.id}.\n`);
  return got.id;
}

/**
 * Runs every check for an account, or for one resource in it.
 * deps: { home, runner, net, getenv }
 */
async function doctor(deps, client, account, resource) {
  if (cloudOf(account) !== "aws") return doctorCloud(deps, client, account, resource);
  const report = { client: client.client, account: account.name, results: [] };
  const add = (r) => report.results.push(r);
  const resources = resource ? [resource] : resourcesIn(client, account.name);
  const getenv = deps.getenv || ((k) => process.env[k]);
  const proxy = getenv("HTTPS_PROXY") || getenv("https_proxy") || "";

  // Local tools.
  if (!deps.runner.lookPath("aws")) {
    add({ section: SEC_TOOLS, name: "AWS CLI", status: FAIL, detail: "not found",
      hint: "Install AWS CLI v2 (the MSI installer on Windows) and open a new terminal" });
  } else {
    let out;
    try { out = await deps.runner.run({}, "aws", ["--version"]); } catch { out = { code: 1, stdout: "", stderr: "" }; }
    const m = /aws-cli\/(\d+)\.(\d+)\.(\d+)/.exec(out.stdout + out.stderr);
    if (out.code !== 0) add({ section: SEC_TOOLS, name: "AWS CLI", status: FAIL, detail: "found, but `aws --version` failed" });
    else if (!m) add({ section: SEC_TOOLS, name: "AWS CLI", status: WARN, detail: "could not read the version" });
    else if (m[1] !== "2") add({ section: SEC_TOOLS, name: "AWS CLI", status: FAIL, detail: `version ${m[0].slice(8)}`, hint: "Wayfinder needs AWS CLI v2 for SSO sign-in" });
    else add({ section: SEC_TOOLS, name: "AWS CLI", status: PASS, detail: `version ${m[0].slice(8)}` });
  }
  if (!deps.runner.lookPath("session-manager-plugin")) {
    add({ section: SEC_TOOLS, name: "Session Manager plugin", status: FAIL, detail: "not found",
      hint: "Install the AWS Session Manager plugin; it is needed for shells and tunnels" });
  } else {
    add({ section: SEC_TOOLS, name: "Session Manager plugin", status: PASS, detail: "installed" });
  }
  const hasEks = resources.some((r) => r.type === "eks");
  if (hasEks) {
    if (!deps.runner.lookPath("kubectl")) {
      add({ section: SEC_TOOLS, name: "kubectl", status: FAIL, detail: "not found", hint: "Install kubectl within one minor version of your clusters" });
    } else {
      add({ section: SEC_TOOLS, name: "kubectl", status: PASS, detail: "installed" });
    }
  }

  let paths;
  try {
    paths = writeAwsConfig(deps.home, client);
  } catch (e) {
    add({ section: SEC_TOOLS, name: "Wayfinder AWS config", status: FAIL, detail: e.message, hint: `Check that you can write to ${deps.home}` });
    return report;
  }
  const env = awsEnv(paths, account);

  const checkHost = hostChecker(deps, add);

  // Private network path to the AWS APIs.
  if (proxy) add({ section: SEC_NETWORK, name: "HTTPS proxy", status: PASS, detail: `set; the AWS CLI sends API calls through ${redactProxy(proxy)}` });
  const services = ["sts", "ssm", "ssmmessages", "ec2messages"].concat(hasEks ? ["eks"] : []);
  for (const svc of services) {
    await checkHost(SEC_NETWORK, `${svc}.${account.region}.amazonaws.com`, 443, {
      soft: !!proxy, wantPrivate: !proxy,
      hint: `Ask the client's network team for a VPC interface endpoint for ${svc} and DNS forwarding to it (Route 53 Resolver inbound endpoint), or a proxy that allows it`,
    });
  }

  // Sign-in.
  if (signinOf(client, account) === AUTH_SSO) {
    const sso = client.auth.sso;
    const hosts = [new URL(sso.start_url).hostname, `oidc.${sso.region}.amazonaws.com`, `portal.sso.${sso.region}.amazonaws.com`];
    for (const h of hosts) {
      // SSO sign-in is browser-based and usually goes through a proxy, so
      // problems here are warnings.
      await checkHost(SEC_SIGNIN, h, 443, { soft: true,
        hint: "SSO sign-in needs this host. If your browser reaches it through a proxy, set HTTPS_PROXY for the AWS CLI too" });
    }
  }
  const login = `Sign in with: node wayfinder.cjs login ${account.name}`;
  let signedIn = false;
  let out = null;
  try { out = await deps.runner.run(env, "aws", ["sts", "get-caller-identity", "--output", "json"]); } catch { out = null; }
  if (!out) {
    add({ section: SEC_SIGNIN, name: "Credentials", status: SKIP, detail: "AWS CLI not available" });
  } else if (out.code !== 0) {
    const msg = out.stderr.trim();
    const r = { section: SEC_SIGNIN, name: "Credentials", status: FAIL, detail: firstLine(msg), hint: login };
    if (containsAny(msg, "expired", "ExpiredToken")) r.detail = "your session has expired";
    else if (containsAny(msg, "Unable to locate credentials", "Error loading SSO Token", "not found or is invalid")) r.detail = "not signed in";
    else if (containsAny(msg, "Could not connect to the endpoint URL", "Connect timeout", "Max retries exceeded")) r.hint = "STS is not reachable; see the network checks above";
    add(r);
  } else {
    let id = null;
    try { id = JSON.parse(out.stdout); } catch { /* handled below */ }
    if (!id) {
      add({ section: SEC_SIGNIN, name: "Credentials", status: WARN, detail: "could not read the STS response" });
      signedIn = true;
    } else if (id.Account !== account.id) {
      add({ section: SEC_SIGNIN, name: "Credentials", status: FAIL,
        detail: `signed in to account ${id.Account}, but ${account.name} is ${account.id}`,
        hint: "The credentials belong to a different account. " + login });
    } else {
      add({ section: SEC_SIGNIN, name: "Credentials", status: PASS, detail: `signed in as ${id.Arn}` });
      signedIn = true;
    }
  }

  // Resources.
  async function checkManaged(section, name, instanceId) {
    let o;
    try {
      o = await deps.runner.run(env, "aws", ["ssm", "describe-instance-information", "--filters", `Key=InstanceIds,Values=${instanceId}`, "--output", "json"]);
    } catch {
      return add({ section, name, status: FAIL, detail: "could not query SSM" });
    }
    if (o.code !== 0) {
      const detail = firstLine(o.stderr);
      return add({ section, name, status: FAIL, detail,
        hint: containsAny(detail, "AccessDenied", "not authorized") ? "Your role needs ssm:DescribeInstanceInformation" : undefined });
    }
    let list;
    try { list = JSON.parse(o.stdout).InstanceInformationList || []; } catch { return add({ section, name, status: WARN, detail: "could not read the SSM response" }); }
    if (!list.length) {
      return add({ section, name, status: FAIL, detail: "not registered with Systems Manager",
        hint: "Check the instance is running, has the SSM agent, an instance profile with AmazonSSMManagedInstanceCore, and can reach the ssm, ssmmessages and ec2messages endpoints from its subnet" });
    }
    const ii = list[0];
    if (ii.PingStatus !== "Online") {
      return add({ section, name, status: FAIL, detail: `SSM agent status is ${ii.PingStatus}`,
        hint: "The agent has lost contact. Check the instance is running and its route to the SSM endpoints" });
    }
    add({ section, name, status: PASS, detail: `online, agent ${ii.AgentVersion}` });
  }

  // An instance named by its Name tag is looked up first; the lookup is a
  // check of its own, so a tag that matches no instance, or several, shows.
  async function checkInstance(section, label, ref) {
    if (ref.id) return checkManaged(section, `${label} ${ref.id}`, ref.id);
    const got = await resolveInstance(deps, env, account, ref);
    if (got.error) return add({ section, name: `Name tag "${ref.name}"`, status: FAIL, detail: got.error, hint: got.hint });
    add({ section, name: `Name tag "${ref.name}"`, status: got.note ? WARN : PASS, detail: got.note || `"${ref.name}" is ${got.id}`,
      hint: got.note ? "Identify the instance by its ID, or give each instance a unique Name tag, so a stopped twin is never picked" : undefined });
    await checkManaged(section, `${label} ${got.id}`, got.id);
  }

  for (const res of resources) {
    const section = `${res.type.toUpperCase()} ${res.name}`;
    const needsSignIn = (name) => {
      if (!signedIn) add({ section, name, status: SKIP, detail: "needs a working sign-in" });
      return signedIn;
    };
    if (res.type === "ec2") {
      if (needsSignIn("SSM agent")) await checkInstance(section, "SSM agent on", ec2Ref(res));
    } else if (res.type === "rds") {
      if (modeOf(res) === MODE_SSM_FORWARD) {
        if (needsSignIn("Tunnel instance")) await checkInstance(section, "Tunnel instance", viaRef(res));
        add({ section, name: "Database port", status: SKIP, detail: "reached through the tunnel instance; checked when the tunnel opens" });
      } else {
        await checkHost(section, res.endpoint, res.port, { wantPrivate: true,
          hint: "Ask the client's network team for DNS forwarding to the VPC and a route from your network, or use mode ssm-forward" });
      }
    } else if (res.type === "eks") {
      let endpoint = res.endpoint || "";
      let priv = true;
      let pub = false;
      if (needsSignIn("Cluster lookup")) {
        let o;
        try { o = await deps.runner.run(env, "aws", ["eks", "describe-cluster", "--name", res.cluster, "--output", "json"]); } catch { o = null; }
        if (!o || o.code !== 0) {
          add({ section, name: "Cluster lookup", status: FAIL, detail: o ? firstLine(o.stderr) : "could not describe the cluster",
            hint: "Check the cluster name and region, and that your role has eks:DescribeCluster" });
        } else {
          let c = null;
          try { c = JSON.parse(o.stdout).cluster; } catch { /* handled below */ }
          if (!c) {
            add({ section, name: "Cluster lookup", status: WARN, detail: "could not read the EKS response" });
          } else {
            add({ section, name: "Cluster lookup", status: c.status === "ACTIVE" ? PASS : WARN, detail: `${c.status}, Kubernetes ${c.version}` });
            if (!endpoint) endpoint = String(c.endpoint || "").replace(/^https:\/\//, "");
            const vpc = c.resourcesVpcConfig || {};
            priv = !!vpc.endpointPrivateAccess;
            pub = !!vpc.endpointPublicAccess;
          }
        }
      }
      if (!priv) {
        add({ section, name: "Private endpoint", status: FAIL, detail: "private endpoint access is turned off for this cluster",
          hint: "Ask the cluster owner to enable endpointPrivateAccess" });
      } else if (pub) {
        add({ section, name: "Public endpoint", status: WARN, detail: "the cluster also has a public endpoint; Wayfinder still uses the private one" });
      }
      if (modeOf(res) === MODE_SSM_FORWARD) {
        if (needsSignIn("Tunnel instance")) await checkInstance(section, "Tunnel instance", viaRef(res));
      } else if (!endpoint) {
        add({ section, name: "API server", status: SKIP, detail: "endpoint unknown until sign-in works (or set endpoint in the client file)" });
      } else {
        await checkHost(section, endpoint, 443, { wantPrivate: true,
          hint: "Ask for DNS forwarding to the VPC, a route from your network, and port 443 from your range in the cluster security group, or use mode ssm-forward" });
      }
    }
  }
  return report;
}

const countStatus = (report, s) => report.results.filter((r) => r.status === s).length;

// Plain ASCII, so it reads correctly in every Windows console.
function formatReport(report) {
  const lines = [`Wayfinder doctor: client ${report.client}, account ${report.account}`];
  let section = null;
  for (const r of report.results) {
    if (r.section !== section) {
      section = r.section;
      lines.push("", section);
    }
    lines.push(`  [${r.status.toUpperCase()}] ${r.name}${r.detail ? ": " + r.detail : ""}`);
    if (r.hint && r.status !== PASS) lines.push(`         -> ${r.hint}`);
  }
  lines.push("", `${countStatus(report, PASS)} passed, ${countStatus(report, WARN)} warnings, ${countStatus(report, FAIL)} failed, ${countStatus(report, SKIP)} skipped`);
  return lines.join("\n") + "\n";
}

// ---------------------------------------------------------------------------
// 5b. Connect: sign-in, shell and database access
//
// login  signs in to a client: org SSO through `aws sso login`, or
//        temporary STS credentials pasted from the client's SSO portal.
//        Pasted credentials go only into the client's isolated credentials
//        file. Long-lived access keys (AKIA...) are refused.
// ssh    opens an SSM Session Manager shell. No SSH keys, no inbound ports.
// db     opens an SSM port-forward to a database (ssm-forward mode), or
//        prints how to reach it directly (direct mode), and fetches an IAM
//        auth token or the Secrets Manager password.
// Production accounts need a reason, and every connection is written to
// <home>/audit.log.
// ---------------------------------------------------------------------------

const STS_KEYS = {
  AWS_ACCESS_KEY_ID: "aws_access_key_id",
  AWS_SECRET_ACCESS_KEY: "aws_secret_access_key",
  AWS_SESSION_TOKEN: "aws_session_token",
};

// Reads credentials in any of the formats the AWS SSO portal offers:
// PowerShell ($Env:AWS_ACCESS_KEY_ID="..."), Command Prompt (SET ...=...),
// macOS/Linux (export ...=...) or the credentials-file block
// (aws_access_key_id = ...).
function parseStsCredentials(text) {
  const found = {};
  for (const line of String(text).split(/\r?\n/)) {
    const m = /^\s*(?:\$env:|export\s+|set\s+)?([A-Za-z_]+)\s*[=:]\s*["']?([^"'\s;]+)["']?\s*;?\s*$/i.exec(line);
    if (!m) continue;
    const name = m[1].toUpperCase();
    if (STS_KEYS[name]) found[name] = m[2];
  }
  const missing = Object.keys(STS_KEYS).filter((k) => !found[k]);
  if (missing.length) throw new Error(`missing ${missing.join(", ")}. Paste all three lines from the SSO portal.`);
  if (/^AKIA/.test(found.AWS_ACCESS_KEY_ID)) {
    throw new Error("this is a long-lived access key (AKIA...). Wayfinder only accepts temporary STS credentials (ASIA...).");
  }
  if (!/^ASIA[A-Z0-9]{12,}$/.test(found.AWS_ACCESS_KEY_ID)) throw new Error("AWS_ACCESS_KEY_ID does not look like a temporary access key (ASIA...)");
  if (!/^[A-Za-z0-9/+=]{30,}$/.test(found.AWS_SECRET_ACCESS_KEY)) throw new Error("AWS_SECRET_ACCESS_KEY does not look right");
  if (!/^[A-Za-z0-9/+=]{50,}$/.test(found.AWS_SESSION_TOKEN)) throw new Error("AWS_SESSION_TOKEN does not look right");
  return found;
}

// Replaces (or with values null, removes) one profile's section in an INI
// credentials file, keeping the rest.
function upsertIniSection(text, section, values) {
  const out = [];
  let skipping = false;
  for (const line of String(text || "").split(/\r?\n/)) {
    const m = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (m) skipping = m[1].trim() === section;
    if (!skipping) out.push(line);
  }
  while (out.length && out[out.length - 1].trim() === "") out.pop();
  if (!values) return out.length ? out.join("\n") + "\n" : "";
  if (out.length) out.push("");
  out.push(`[${section}]`);
  for (const [k, v] of Object.entries(values)) out.push(`${k} = ${v}`);
  return out.join("\n") + "\n";
}

function writeStsCredentials(home, client, account, creds) {
  const p = writeAwsConfig(home, client);
  let existing = "";
  try { existing = fs.readFileSync(p.credentials, "utf8"); } catch { /* first time */ }
  const values = {};
  for (const [envName, iniName] of Object.entries(STS_KEYS)) values[iniName] = creds[envName];
  const tmp = p.credentials + ".tmp";
  fs.writeFileSync(tmp, upsertIniSection(existing, account.name, values), { mode: 0o600 });
  fs.renameSync(tmp, p.credentials);
  return p;
}

function removeStsCredentials(home, client, account) {
  const p = awsPaths(home, client);
  let existing;
  try { existing = fs.readFileSync(p.credentials, "utf8"); } catch { return; }
  fs.writeFileSync(p.credentials, upsertIniSection(existing, account.name, null), { mode: 0o600 });
}

// Checks who the account's profile is signed in as.
// Resolves { ok, arn, reason }.
async function whoAmI(deps, client, account) {
  if (cloudOf(account) !== "aws") return whoAmICloud(deps, client, account);
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  let out;
  try {
    out = await deps.runner.run(env, "aws", ["sts", "get-caller-identity", "--output", "json"]);
  } catch (e) {
    return { ok: false, reason: /aws not found/.test(e.message) ? "AWS CLI not found" : e.message };
  }
  if (out.code !== 0) {
    const msg = out.stderr.trim();
    if (containsAny(msg, "expired", "ExpiredToken")) return { ok: false, reason: "session expired" };
    if (containsAny(msg, "Unable to locate credentials", "Error loading SSO Token", "not found or is invalid")) return { ok: false, reason: "not signed in" };
    return { ok: false, reason: firstLine(msg) };
  }
  let id = {};
  try { id = JSON.parse(out.stdout); } catch { /* treated as unknown */ }
  if (id.Account && id.Account !== account.id) return { ok: false, reason: `signed in to account ${id.Account}, not ${account.id}` };
  return { ok: true, arn: id.Arn || "unknown identity" };
}

function auditLog(home, entry) {
  let user = "unknown";
  try { user = os.userInfo().username; } catch { /* keep unknown */ }
  const line = JSON.stringify({ time: new Date().toISOString(), user, ...entry }) + "\n";
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.appendFileSync(path.join(home, "audit.log"), line, { mode: 0o600 });
}

// ---------------------------------------------------------------------------
// Active sessions
//
// Each ssh, db and kube command writes <home>/state/sessions/<id>.json while
// it runs (its own process id, what it connects to, when it started) and
// removes it when it ends. The UI lists the files whose process is still
// alive and can end one: taskkill on Windows, SIGTERM elsewhere, which the
// command passes on to the tools it started. Works the same in a console
// window, a Windows Terminal tab or WSL, since the file is written by the
// command itself.
// ---------------------------------------------------------------------------

const sessionsDir = (home) => path.join(home, "state", "sessions");
const SESSION_KIND = { ssh: "Shell", rdp: "Desktop", db: "Tunnel", kube: "Kubernetes" };

function sessionDetail(res) {
  if (res.type === "ec2") return "SSM shell" + (res.os === "windows" ? " (Remote Desktop)" : "");
  if (res.type === "azure-vm") return "Azure Bastion" + (res.os === "windows" ? " (Remote Desktop)" : "");
  if (res.type === "gcp-vm") return "IAP tunnel" + (res.os === "windows" ? " (Remote Desktop)" : "");
  if (res.type === "rds") return modeOf(res) === MODE_SSM_FORWARD ? `SSM forward to ${res.endpoint}:${res.port}` : `${res.endpoint}:${res.port} (direct)`;
  if (res.type === "azure-db" || res.type === "gcp-db") return `${res.endpoint}:${res.port}`;
  if (res.type === "eks") return `cluster ${res.cluster}` + (modeOf(res) === MODE_SSM_FORWARD ? " via SSM" : "");
  return `cluster ${res.cluster}`;
}

// Records this process as an active session. end() removes the record.
function startSession(home, action, client, account, res, pid = process.pid) {
  const id = `${Date.now().toString(36)}-${pid}`;
  const dir = sessionsDir(home);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, `${id}.json`);
  const kind = action === "ssh" && res.os === "windows" ? "rdp" : action;
  fs.writeFileSync(file, JSON.stringify({ id, pid, platform: process.platform, wsl: inWsl(), action, kind: SESSION_KIND[kind],
    client: client.client, account: account.name, env: account.env || "", resource: res.name, type: res.type, detail: sessionDetail(res),
    started: new Date().toISOString() }) + "\n", { mode: 0o600 });
  let ended = false;
  const end = () => { if (!ended) { ended = true; try { fs.unlinkSync(file); } catch { /* already gone */ } } };
  return { id, file, end };
}

// Ends this command and the tools it started when the UI asks it to.
function endOnSignal(session) {
  const stop = () => {
    for (const c of LIVE_CHILDREN) { try { c.kill("SIGTERM"); } catch { /* gone */ } }
    session.end();
    process.exit(143);
  };
  for (const sig of ["SIGTERM", "SIGHUP"]) { try { process.on(sig, stop); } catch { /* not on this platform */ } }
  process.on("exit", session.end);
}

function pidAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; }
}

// Active sessions, newest first. Records whose process has gone are removed.
// Records written on another system (Windows vs WSL) can't be checked and
// are left alone.
function listSessions(home, alive = pidAlive) {
  let names = [];
  try { names = fs.readdirSync(sessionsDir(home)).filter((n) => n.endsWith(".json")); } catch { return []; }
  const out = [];
  for (const n of names) {
    const file = path.join(sessionsDir(home), n);
    let s;
    try { s = JSON.parse(fs.readFileSync(file, "utf8")); } catch { continue; }
    if (!isObj(s) || !Number.isInteger(s.pid)) continue;
    const here = s.platform === process.platform && !!s.wsl === inWsl();
    if (here && !alive(s.pid)) { try { fs.unlinkSync(file); } catch { /* gone */ } continue; }
    out.push({ ...s, endable: here });
  }
  return out.sort((a, b) => String(b.started).localeCompare(String(a.started)));
}

function endSession(home, id, kill = killTree) {
  const s = listSessions(home).find((x) => x.id === id);
  if (!s) throw new Error("that session has already ended");
  if (!s.endable) throw new Error("that session runs on the other side (Windows or WSL); close its window there");
  kill(s.pid);
  try { fs.unlinkSync(path.join(sessionsDir(home), `${s.id}.json`)); } catch { /* gone */ }
  return s;
}

// ---------------------------------------------------------------------------
// Tabs of the "wayfinder" Windows Terminal window
//
// Every command a Connect or Sign in tab runs gets `--tab <id>` and keeps
// <home>/state/tabs/<id>.json while it runs (pid, key, order). A second
// Connect to the same resource finds that file and switches to the tab
// (`wt -w wayfinder focus-tab -t <index>`) instead of opening another one.
// Windows Terminal can only focus a tab by its position, so this is best
// effort: it assumes the window holds the tabs Wayfinder opened, in the order
// it opened them. Tabs you move, or open yourself in that window, can make
// the switch land on a neighbour; "Open another tab" in Settings turns it off.
// ---------------------------------------------------------------------------

const tabsDir = (home) => path.join(home, "state", "tabs");
const TAB_ID = /^t\d{10,}-[a-z0-9]{4}$/;
const TAB_STARTING_MS = 20000;
const pendingTabs = new Map(); // home -> [{ id, key, at }] launched, not yet running

const newTabId = () => `t${Date.now()}-${crypto.randomBytes(2).toString("hex")}`;
const tabSeq = (id) => Number(String(id).slice(1).split("-")[0]);
// What a tab is showing: the command and its names (not its flags).
const tabKey = (args) => args.filter((a) => !a.startsWith("--")).join("/");

// This command's tab record. update({failed: true}) keeps its place in the
// window's order but stops it from being switched to; end() removes it.
function startTab(home, id, key, pid = process.pid) {
  if (!TAB_ID.test(String(id))) return null;
  const file = path.join(tabsDir(home), `${id}.json`);
  const write = (extra) => {
    try {
      fs.mkdirSync(tabsDir(home), { recursive: true, mode: 0o700 });
      fs.writeFileSync(file, JSON.stringify({ id, key, pid, platform: process.platform, wsl: inWsl(), ...extra }) + "\n", { mode: 0o600 });
    } catch { /* no state folder: the tab just cannot be switched to */ }
  };
  write({});
  let ended = false;
  const end = () => { if (!ended) { ended = true; try { fs.unlinkSync(file); } catch { /* gone */ } } };
  process.on("exit", end);
  return { id, update: write, end };
}

// The window's tabs in the order they were opened: running ones plus ones
// launched in the last few seconds that have not written their record yet.
function listTabs(home, alive = pidAlive, now = Date.now()) {
  const out = new Map();
  let names = [];
  try { names = fs.readdirSync(tabsDir(home)).filter((n) => n.endsWith(".json")); } catch { /* none yet */ }
  for (const n of names) {
    const file = path.join(tabsDir(home), n);
    let t;
    try { t = JSON.parse(fs.readFileSync(file, "utf8")); } catch { continue; }
    if (!isObj(t) || !TAB_ID.test(String(t.id)) || !Number.isInteger(t.pid)) continue;
    const here = t.platform === process.platform && !!t.wsl === inWsl();
    if (here && !alive(t.pid)) { try { fs.unlinkSync(file); } catch { /* gone */ } continue; }
    out.set(t.id, { id: t.id, key: String(t.key || ""), failed: !!t.failed });
  }
  const pend = (pendingTabs.get(home) || []).filter((p) => now - p.at < TAB_STARTING_MS);
  pendingTabs.set(home, pend);
  for (const p of pend) if (!out.has(p.id)) out.set(p.id, { id: p.id, key: p.key, failed: false });
  return [...out.values()].sort((a, b) => tabSeq(a.id) - tabSeq(b.id));
}

// The position of the open tab showing key, or -1.
function findTab(tabs, key) {
  return tabs.findIndex((t) => t.key === key && !t.failed);
}

// Switches the Wayfinder window to the tab at index.
function focusTab(choice, index) {
  const wt = findProgram("wt");
  if (!wt) throw new Error("Windows Terminal (wt.exe) was not found");
  const child = childProcess.spawn(wt, ["-w", "wayfinder", "focus-tab", "-t", String(index)], { detached: true, stdio: "ignore", windowsHide: true });
  child.on("error", () => {});
  child.unref();
}

function killTree(pid) {
  if (IS_WINDOWS) {
    childProcess.spawnSync("taskkill", ["/pid", String(pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
  } else {
    process.kill(pid, "SIGTERM");
  }
}

// The last entries of the audit log, newest first.
function readAudit(home, limit = 20) {
  let text = "";
  try {
    const file = path.join(home, "audit.log");
    const size = fs.statSync(file).size;
    const fd = fs.openSync(file, "r");
    const len = Math.min(size, 64 * 1024);
    const buf = Buffer.alloc(len);
    fs.readSync(fd, buf, 0, len, size - len);
    fs.closeSync(fd);
    text = buf.toString("utf8");
  } catch { return []; }
  const out = [];
  for (const line of text.split("\n").reverse()) {
    if (out.length >= limit) break;
    try { const e = JSON.parse(line); if (isObj(e)) out.push(e); } catch { /* partial or bad line */ }
  }
  return out;
}

const REASON_MAX = 200;
function cleanReason(r) {
  return String(r || "").replace(/[\r\n\t]+/g, " ").trim().slice(0, REASON_MAX);
}

// Copies text to the clipboard without showing it on screen. Resolves true
// when a clipboard tool was found.
function copyToClipboard(text) {
  let cmd;
  let args = [];
  if (IS_WINDOWS) cmd = "clip";
  else if (process.platform === "darwin") cmd = "pbcopy";
  else if (lookPath("xclip")) [cmd, args] = ["xclip", ["-selection", "clipboard"]];
  else if (lookPath("wl-copy")) cmd = "wl-copy";
  const file = cmd && lookPath(cmd);
  if (!file) return Promise.resolve(false);
  return new Promise((resolve) => {
    const child = childProcess.spawn(file, args, { stdio: ["pipe", "ignore", "ignore"], windowsHide: true });
    child.on("error", () => resolve(false));
    child.on("close", (code) => resolve(code === 0));
    child.stdin.end(text);
  });
}

function portFree(port) {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once("error", () => resolve(false));
    s.listen(port, "127.0.0.1", () => s.close(() => resolve(true)));
  });
}

async function pickLocalPort(res) {
  const wanted = res.local_port || (res.port + 10000 <= 65535 ? res.port + 10000 : 0);
  if (wanted && await portFree(wanted)) return wanted;
  if (res.local_port) throw new Error(`local port ${res.local_port} is in use; close what uses it or change local_port`);
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function connectionHints(res, host, port, user) {
  const u = user || "<user>";
  const engine = String(res.engine || "").toLowerCase();
  if (engine.startsWith("postgres") || engine === "aurora-postgresql") {
    return [`psql "host=${host} port=${port} user=${u} dbname=postgres sslmode=require"`];
  }
  if (engine.startsWith("mysql") || engine.startsWith("mariadb") || engine === "aurora-mysql") {
    return [`mysql -h ${host} -P ${port} -u ${u} -p --ssl-mode=REQUIRED`];
  }
  return [`Connect your database client to ${host}:${port} as ${u}`];
}

// Fetches database credentials. Resolves { user, password, kind }.
async function dbCredentials(deps, env, account, res) {
  if (res.db_auth === "secret") {
    const out = await deps.runner.run(env, "aws", ["secretsmanager", "get-secret-value", "--secret-id", res.secret_id,
      "--query", "SecretString", "--output", "text"]);
    if (out.code !== 0) throw new Error(`could not read secret ${res.secret_id}: ${firstLine(out.stderr)}`);
    const raw = out.stdout.trim();
    let user = res.db_user;
    let password = raw;
    try {
      const s = JSON.parse(raw);
      user = s.username || user;
      password = s.password || "";
    } catch { /* plain-text secret */ }
    return { user, password, kind: "Secrets Manager password" };
  }
  if (!res.db_user) throw new Error(`add db_user to ${res.name} in the client file to use IAM database authentication`);
  const out = await deps.runner.run(env, "aws", ["rds", "generate-db-auth-token", "--hostname", res.endpoint,
    "--port", String(res.port), "--username", res.db_user, "--region", account.region]);
  if (out.code !== 0) throw new Error(`could not create an IAM auth token: ${firstLine(out.stderr)}`);
  return { user: res.db_user, password: out.stdout.trim(), kind: "IAM auth token (valid for 15 minutes)" };
}

// Asks for a reason on production accounts and writes the audit log.
// Resolves false when the user gives no reason.
async function confirmAndAudit(deps, io, opts, client, account, res, action) {
  if (opts.audited) return true; // the UI already asked and logged
  let reason = "";
  if (isProd(account, prodEnvs(deps.home))) {
    io.out(`\n${account.name} is a PRODUCTION account.\n`);
    reason = cleanReason(opts.reason || await io.prompt("Reason or ticket for this connection: "));
    if (!reason) {
      io.err("A reason is required for production. Nothing was opened.\n");
      return false;
    }
  }
  auditLog(deps.home, { client: client.client, account: account.name, resource: res ? res.name : undefined, action, reason: reason || undefined });
  return true;
}

async function ensureSignedIn(deps, io, client, account) {
  const who = await whoAmI(deps, client, account);
  if (who.ok) return true;
  // Pasted credentials need someone at the keyboard: a terminal window, such
  // as the one the UI's Connect button opens, asks for them right there.
  if (cloudOf(account) !== "aws" || signinOf(client, account) === AUTH_SSO || io.interactive) {
    io.out(`Not signed in to ${account.name} (${who.reason}). Starting sign-in...\n`);
    return (await login(deps, io, client, account)) === 0;
  }
  io.err(`Not signed in to ${account.name} (${who.reason}). Run: node wayfinder.cjs login ${account.name}\n`);
  return false;
}

async function login(deps, io, client, account, opts = {}) {
  if (cloudOf(account) !== "aws") return loginCloud(deps, io, client, account, opts);
  if (signinOf(client, account) === AUTH_SSO) {
    const env = awsEnv(writeAwsConfig(deps.home, client), account);
    const names = ssoAccounts(client).map((a) => a.name);
    io.out(`Signing in to ${client.client}'s org SSO (${client.auth.sso.start_url}). One sign-in covers all its SSO accounts: ${names.join(", ")}.\n` +
      "A browser window will open; approve the request there.\n");
    const code = await deps.runner.interactive(env, "aws", ["sso", "login", "--sso-session", ssoSessionName(client)]);
    if (code !== 0) {
      io.err("SSO sign-in did not finish. Run doctor to check the sign-in hosts.\n");
      return 1;
    }
  } else {
    io.out("Paste the temporary credentials for this account from the client's SSO portal\n" +
      "(any format: PowerShell, Command Prompt, macOS/Linux or credentials file), then press Enter on an empty line:\n");
    let creds;
    try {
      creds = parseStsCredentials(await io.readBlock());
    } catch (e) {
      io.err(`Could not read the credentials: ${e.message}\n`);
      return 1;
    }
    writeStsCredentials(deps.home, client, account, creds);
  }
  const who = await whoAmI(deps, client, account);
  if (!who.ok) {
    if (signinOf(client, account) === AUTH_STS) removeStsCredentials(deps.home, client, account);
    io.err(`Sign-in check failed: ${who.reason}\n`);
    return 1;
  }
  io.out(`Signed in to ${account.name} as ${who.arn}\n`);
  if (signinOf(client, account) === AUTH_SSO && ssoAccounts(client).length > 1) io.out(`The same SSO sign-in works for ${ssoAccounts(client).filter((a) => a !== account).map((a) => a.name).join(", ")}.\n`);
  return 0;
}

async function sshCommand(deps, io, opts, client, account, res) {
  if (ACTION_BY_TYPE[res.type] !== "ssh") {
    io.err(`${res.name} is ${res.type.toUpperCase()}; ssh works with virtual machines (EC2, Azure and GCP VMs). Use ${ACTION_BY_TYPE[res.type]} instead.\n`);
    return 2;
  }
  if (res.type !== "ec2") return sshCloud(deps, io, opts, client, account, res);
  if (!await confirmAndAudit(deps, io, opts, client, account, res, "ssh")) return 1;
  if (!await ensureSignedIn(deps, io, client, account)) return 1;
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  const target = await instanceIdFor(deps, io, env, account, ec2Ref(res));
  if (!target) return 1;
  io.out(`Opening a shell on ${res.name} (${target}) in ${account.name}. Type exit to close it.\n`);
  const code = await deps.runner.interactive(env, "aws", ["ssm", "start-session", "--target", target]);
  if (code !== 0) io.err(`The session ended with an error. Run: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
  return code === 0 ? 0 : 1;
}

async function dbCommand(deps, io, opts, client, account, res) {
  if (ACTION_BY_TYPE[res.type] !== "db") {
    io.err(`${res.name} is ${res.type.toUpperCase()}; db works with databases (RDS, Azure and GCP). Use ${ACTION_BY_TYPE[res.type]} instead.\n`);
    return 2;
  }
  if (res.type !== "rds") return dbCloud(deps, io, opts, client, account, res);
  if (!await confirmAndAudit(deps, io, opts, client, account, res, "db")) return 1;
  if (!await ensureSignedIn(deps, io, client, account)) return 1;
  const env = awsEnv(writeAwsConfig(deps.home, client), account);

  const tunnel = modeOf(res) === MODE_SSM_FORWARD;
  const host = tunnel ? "localhost" : res.endpoint;
  const port = tunnel ? await pickLocalPort(res) : res.port;

  let creds = null;
  try {
    creds = await dbCredentials(deps, env, account, res);
  } catch (e) {
    io.err(`Note: ${e.message}\n`);
  }

  io.out(`\nDatabase ${res.name} (${res.engine || "rds"})\n  Host: ${host}\n  Port: ${port}\n  User: ${(creds && creds.user) || res.db_user || "<your database user>"}\n`);
  if (creds && creds.password) {
    if (opts.showPassword) {
      io.out(`  Password: ${creds.password}\n`);
    } else if (await (deps.copyToClipboard || copyToClipboard)(creds.password)) {
      io.out(`  Password: copied to your clipboard (${creds.kind})\n`);
    } else {
      io.out(`  Password: run again with --show-password to print it (${creds.kind})\n`);
    }
  }
  for (const h of connectionHints(res, host, port, creds && creds.user)) io.out(`  Example: ${h}\n`);

  if (!tunnel) {
    io.out("\nThis database is reached directly over the private network; no tunnel is needed.\n");
    return 0;
  }
  const via = await instanceIdFor(deps, io, env, account, viaRef(res));
  if (!via) return 1;
  io.out(`\nOpening a tunnel through ${via}. Keep this window open while you work; press Ctrl+C to close the tunnel.\n\n`);
  const code = await deps.runner.interactive(env, "aws", ["ssm", "start-session", "--target", via,
    "--document-name", "AWS-StartPortForwardingSessionToRemoteHost",
    "--parameters", `host=${res.endpoint},portNumber=${res.port},localPortNumber=${port}`]);
  if (code !== 0) io.err(`The tunnel closed with an error. Run: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
  return code === 0 ? 0 : 1;
}

// kube: gives kubectl access to an EKS cluster.
//  - Writes a separate kubeconfig per cluster under <home>/state/<client>/kube/,
//    never touching ~/.kube/config. It signs in with `aws eks get-token`
//    using the client's isolated AWS profile, so no token is stored.
//  - direct: the kubeconfig points at the cluster's private endpoint.
//  - ssm-forward: starts an SSM port-forward to the API server in the
//    background, points the kubeconfig at https://localhost:<port> and sets
//    tls-server-name so the certificate still checks out.
//  - Then opens a shell with KUBECONFIG set. Leaving the shell closes the
//    tunnel. With --print it only writes the kubeconfig and prints its path.

function kubeconfigFor(home, client, account, res, cluster, server) {
  const p = awsPaths(home, client);
  const name = `${account.name}-${res.name}`;
  const clusterEntry = { server, "certificate-authority-data": cluster.ca };
  if (cluster.tlsServerName) clusterEntry["tls-server-name"] = cluster.tlsServerName;
  return {
    apiVersion: "v1",
    kind: "Config",
    "current-context": name,
    clusters: [{ name, cluster: clusterEntry }],
    contexts: [{ name, context: { cluster: name, user: name } }],
    users: [{
      name,
      user: {
        exec: {
          apiVersion: "client.authentication.k8s.io/v1beta1",
          command: lookPath("aws") || "aws",
          args: ["eks", "get-token", "--cluster-name", res.cluster, "--region", account.region, "--output", "json"],
          env: [
            { name: "AWS_CONFIG_FILE", value: p.config },
            { name: "AWS_SHARED_CREDENTIALS_FILE", value: p.credentials },
            { name: "AWS_PROFILE", value: account.name },
          ],
          interactiveMode: "Never",
        },
      },
    }],
  };
}

function writeKubeconfig(home, client, account, res, config) {
  const dir = path.join(home, "state", client.client, "kube");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, `${account.name}-${res.name}.json`);
  const tmp = file + ".tmp";
  // kubectl reads JSON kubeconfig files as well as YAML.
  fs.writeFileSync(tmp, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  fs.renameSync(tmp, file);
  return file;
}

async function describeCluster(deps, env, res) {
  const out = await deps.runner.run(env, "aws", ["eks", "describe-cluster", "--name", res.cluster, "--output", "json"]);
  if (out.code !== 0) throw new Error(`could not describe cluster ${res.cluster}: ${firstLine(out.stderr)}`);
  let c;
  try { c = JSON.parse(out.stdout).cluster; } catch { throw new Error("could not read the EKS response"); }
  const endpoint = String(c.endpoint || "").replace(/^https:\/\//, "");
  if (!endpoint || !c.certificateAuthority || !c.certificateAuthority.data) throw new Error(`cluster ${res.cluster} has no endpoint or certificate yet (status ${c.status})`);
  if (c.resourcesVpcConfig && c.resourcesVpcConfig.endpointPrivateAccess === false) {
    throw new Error(`private endpoint access is off for ${res.cluster}; ask the cluster owner to enable it`);
  }
  return { endpoint: res.endpoint || endpoint, ca: c.certificateAuthority.data, version: c.version };
}

// Says why a background tunnel did not open: the last lines the tunnel
// tool printed (such as Azure Bastion still being set up), then doctor.
function tunnelFailed(io, tunnel, account, res) {
  const said = typeof tunnel.output === "function" ? String(tunnel.output() || "").trim().split(/\r?\n/).filter(Boolean).slice(-6) : [];
  io.err(`The tunnel did not open.${said.length ? " The tunnel tool said:\n  " + said.join("\n  ") : ""}\nRun: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
}

function waitForPort(port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve) => {
    const attempt = () => {
      const sock = net.connect({ host: "127.0.0.1", port });
      sock.once("connect", () => { sock.destroy(); resolve(true); });
      sock.once("error", () => {
        sock.destroy();
        if (Date.now() > deadline) resolve(false);
        else setTimeout(attempt, 400);
      });
    };
    attempt();
  });
}

async function kubeCommand(deps, io, opts, client, account, res) {
  if (ACTION_BY_TYPE[res.type] !== "kube") {
    io.err(`${res.name} is ${res.type.toUpperCase()}; kube works with Kubernetes clusters (EKS, AKS, GKE). Use ${ACTION_BY_TYPE[res.type]} instead.\n`);
    return 2;
  }
  if (res.type !== "eks") return kubeCloud(deps, io, opts, client, account, res);
  if (!await confirmAndAudit(deps, io, opts, client, account, res, "kube")) return 1;
  if (!await ensureSignedIn(deps, io, client, account)) return 1;
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  const cluster = await describeCluster(deps, env, res);

  const forward = modeOf(res) === MODE_SSM_FORWARD;
  let server = `https://${cluster.endpoint}`;
  let tunnel = null;
  if (forward) {
    const port = await pickLocalPort({ local_port: res.local_port, port: 6443 });
    cluster.tlsServerName = cluster.endpoint;
    server = `https://localhost:${port}`;
    if (!opts.print) {
      const via = await instanceIdFor(deps, io, env, account, viaRef(res));
      if (!via) return 1;
      io.out(`Opening a tunnel to the ${res.cluster} API through ${via} on localhost:${port}...\n`);
      tunnel = deps.runner.background(env, "aws", ["ssm", "start-session", "--target", via,
        "--document-name", "AWS-StartPortForwardingSessionToRemoteHost",
        "--parameters", `host=${cluster.endpoint},portNumber=443,localPortNumber=${port}`]);
      if (!await (deps.waitForPort || waitForPort)(port, 30000)) {
        tunnel.stop();
        tunnelFailed(io, tunnel, account, res);
        return 1;
      }
    }
  }
  const file = writeKubeconfig(deps.home, client, account, res, kubeconfigFor(deps.home, client, account, res, cluster, server));

  if (opts.print) {
    io.out(`Kubeconfig for ${res.cluster} (Kubernetes ${cluster.version}) written to:\n  ${file}\n\n`);
    io.out(IS_WINDOWS ? `PowerShell:  $env:KUBECONFIG = "${file}"\n` : `Shell:  export KUBECONFIG="${file}"\n`);
    if (forward) io.out(`This cluster needs a tunnel; run without --print to open it.\n`);
    return 0;
  }

  const context = `${account.name}-${res.name}`;
  io.out(`\nConnected to ${res.cluster} (Kubernetes ${cluster.version}) in ${account.name}${isProd(account, prodEnvs(deps.home)) ? " [PRODUCTION]" : ""}.\n` +
    `A new shell is starting with KUBECONFIG set to the context ${context}. Try: kubectl get nodes\n` +
    `Type exit to leave${forward ? " and close the tunnel" : ""}.\n\n`);
  let code;
  try {
    const settings = loadSettings(deps.home);
    const prod = isProd(account, prodEnvs(deps.home));
    code = await deps.runner.shell({ KUBECONFIG: file, WAYFINDER_CONTEXT: context, WAYFINDER_PROD: prod ? "1" : "", WAYFINDER_TITLE: windowTitle("kube", res, account, prod),
      WAYFINDER_LABEL: promptLabel(res), WAYFINDER_PROMPT: settings.kube_prompt },
      context, opts.shell || settings.shell, settings.wsl_distro);
  } finally {
    if (tunnel) tunnel.stop();
  }
  io.out(`Left ${context}${forward ? "; the tunnel is closed" : ""}.\n`);
  return code === 0 ? 0 : 1;
}

// ---------------------------------------------------------------------------
// 5c. Azure and Google Cloud
//
// Same ideas as AWS, with each cloud's own native tools:
//  - Sign-in: `az login --tenant <tenant>` and `gcloud auth login`, in a
//    config folder per client (AZURE_CONFIG_DIR, CLOUDSDK_CONFIG), so one
//    client's sign-in is never used for another and the engineer's own
//    az and gcloud settings are not touched.
//  - VMs: Azure Bastion native client (`az network bastion ssh` or `rdp`)
//    and Google IAP TCP forwarding (`gcloud compute ssh --tunnel-through-iap`,
//    or `start-iap-tunnel` for RDP). VMs need no public IP and no open port.
//  - Kubernetes: `az aks get-credentials` (with kubelogin for Entra ID
//    clusters) and `gcloud container clusters get-credentials --internal-ip`,
//    written to a separate kubeconfig per cluster.
//  - Databases: reached directly on their private endpoint, with an Entra
//    ID or Google sign-in token as the password when db_auth is token.
// ---------------------------------------------------------------------------

const CLOUD_TOOL = { azure: "az", gcp: "gcloud", oci: "oci" };
const CLOUD_NAME = { aws: "AWS", azure: "Azure", gcp: "Google Cloud", oci: "Oracle Cloud" };
const CLI_NAME = { azure: "Azure CLI", gcp: "Google Cloud CLI", oci: "OCI CLI" };

function cloudStateDir(home, client, cloud) {
  const dir = path.join(home, "state", client.client, { azure: "azure", gcp: "gcloud", oci: "oci" }[cloud]);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

// Environment for az or gcloud for one account. Credentials from the
// engineer's shell are removed so they never reach a client's cloud.
function cloudEnv(deps, client, account) {
  const cloud = cloudOf(account);
  if (cloud === "aws") return awsEnv(writeAwsConfig(deps.home, client), account);
  const getenv = deps.getenv || ((k) => process.env[k]);
  const dir = cloudStateDir(deps.home, client, cloud);
  if (cloud === "azure") {
    return {
      AZURE_CONFIG_DIR: dir,
      // Keep using the az extensions (bastion, ssh) the engineer installed.
      AZURE_EXTENSION_DIR: getenv("AZURE_EXTENSION_DIR") || path.join(os.homedir(), ".azure", "cliextensions"),
      AZURE_CORE_OUTPUT: "json",
      AZURE_CLIENT_ID: null, AZURE_CLIENT_SECRET: null, AZURE_TENANT_ID: null, AZURE_USERNAME: null, AZURE_PASSWORD: null,
    };
  }
  if (cloud === "oci") {
    // One session profile per tenancy, in the client's own OCI config file.
    // OCI_CLI_AUTH=security_token makes every oci command use that session.
    return {
      OCI_CLI_CONFIG_FILE: path.join(dir, "config"),
      OCI_CLI_PROFILE: ociProfile(account),
      OCI_CLI_AUTH: "security_token",
      OCI_CLI_REGION: account.region,
      OCI_CLI_RC_FILE: path.join(dir, "oci_cli_rc"),
      OCI_CLI_KEY_FILE: null, OCI_CLI_USER: null, OCI_CLI_FINGERPRINT: null, OCI_CLI_TENANCY: null,
      OCI_CLI_SECURITY_TOKEN_FILE: null, OCI_CLI_DELEGATION_TOKEN_FILE: null,
    };
  }
  return {
    CLOUDSDK_CONFIG: dir,
    CLOUDSDK_CORE_PROJECT: account.project,
    CLOUDSDK_CORE_DISABLE_USAGE_REPORTING: "true",
    GOOGLE_APPLICATION_CREDENTIALS: null,
    CLOUDSDK_AUTH_ACCESS_TOKEN_FILE: null,
    CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE: null,
    CLOUDSDK_CORE_ACCOUNT: null,
  };
}

const parseJSON = (s, fallback = null) => { try { return JSON.parse(s); } catch { return fallback; } };

// ---- Oracle Cloud sign-in ----
// `oci session authenticate` signs in through the browser and writes a
// session token that lasts 1 hour; OCI lets it be refreshed for up to 24
// hours. Wayfinder refreshes it while it is under OCI_MAX_SESSION_MS old
// (12 hours, the team's rule), then asks for a new sign-in.
const OCI_MAX_SESSION_MS = 12 * 3600 * 1000;
const OCI_REFRESH_BEFORE_MS = 20 * 60 * 1000;
const ociProfile = (account) => "wf-" + ociTenancyKey(account).replace(/[^a-z0-9-]/g, "-");
const ociStampFile = (home, client, account) => path.join(cloudStateDir(home, client, "oci"), ociProfile(account) + ".signed-in");
function ociSignedInAt(home, client, account) {
  try { return Number(fs.readFileSync(ociStampFile(home, client, account), "utf8").trim()) || 0; } catch { return 0; }
}
// "Session is valid until 2026-12-09 01:10:00" -> ms, or 0.
function ociValidUntil(text) {
  const m = /valid until\s+(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})/i.exec(text || "");
  if (!m) return 0;
  const t = Date.parse(m[1] + "T" + m[2]);
  return Number.isFinite(t) ? t : 0;
}

async function whoAmIOci(deps, client, account, env) {
  const now = (deps.now || Date.now)();
  const signedAt = ociSignedInAt(deps.home, client, account);
  if (signedAt && now - signedAt >= OCI_MAX_SESSION_MS) return { ok: false, reason: "session is over 12 hours old; sign in again" };
  let out;
  try {
    out = await deps.runner.run(env, "oci", ["session", "validate", "--local"]);
  } catch (e) {
    return { ok: false, reason: e.message === "oci not found" ? "OCI CLI not found" : e.message };
  }
  const text = (out.stdout || "") + (out.stderr || "");
  if (out.code !== 0) {
    if (containsAny(text, "could not find config file", "not found", "No such file")) return { ok: false, reason: "not signed in" };
    if (containsAny(text, "expired")) return { ok: false, reason: "session expired" };
    return { ok: false, reason: firstLine(out.stderr || out.stdout) || "not signed in" };
  }
  // Refresh a session that is about to end, while it is under 12 hours old.
  // When the end time cannot be read, refresh at most every 40 minutes.
  const until = ociValidUntil(text);
  const refreshedFile = ociStampFile(deps.home, client, account).replace(/\.signed-in$/, ".refreshed");
  let refreshedAt = signedAt;
  try { refreshedAt = Math.max(signedAt, Number(fs.readFileSync(refreshedFile, "utf8").trim()) || 0); } catch { /* none yet */ }
  const due = until ? until - now < OCI_REFRESH_BEFORE_MS : now - refreshedAt > 40 * 60 * 1000;
  if (signedAt && due && now - signedAt < OCI_MAX_SESSION_MS) {
    try {
      const o = await deps.runner.run(env, "oci", ["session", "refresh"]);
      if (o.code === 0) fs.writeFileSync(refreshedFile, String(now), { mode: 0o600 });
    } catch { /* validate again next time */ }
  }
  return { ok: true, arn: `tenancy ${account.tenancy} (${account.region})` };
}
const azSub = (account) => ["--subscription", account.subscription];

async function whoAmICloud(deps, client, account) {
  const cloud = cloudOf(account);
  const env = cloudEnv(deps, client, account);
  if (cloud === "oci") return whoAmIOci(deps, client, account, env);
  const tool = CLOUD_TOOL[cloud];
  let out;
  try {
    out = cloud === "azure"
      ? await deps.runner.run(env, "az", ["account", "show", ...azSub(account), "--output", "json"])
      : await deps.runner.run(env, "gcloud", ["auth", "print-access-token", "--quiet"]);
  } catch (e) {
    return { ok: false, reason: e.message === `${tool} not found` ? `${cloud === "azure" ? "Azure CLI" : "Google Cloud CLI"} not found` : e.message };
  }
  if (out.code !== 0) {
    const msg = out.stderr.trim();
    if (containsAny(msg, "az login", "You do not currently have an active account", "gcloud auth login", "credentialed accounts")) return { ok: false, reason: "not signed in" };
    if (containsAny(msg, "expired", "AADSTS700082", "AADSTS50173", "Reauthentication", "invalid_grant")) return { ok: false, reason: "session expired" };
    if (/subscription/i.test(msg) && containsAny(msg, "not found", "doesn't exist", "does not exist")) {
      return { ok: false, reason: `subscription ${account.subscription} is not available to your account` };
    }
    return { ok: false, reason: firstLine(msg) };
  }
  if (cloud === "azure") {
    const a = parseJSON(out.stdout, {}) || {};
    if (RE.guid.test(account.tenant) && a.tenantId && a.tenantId.toLowerCase() !== account.tenant.toLowerCase()) {
      return { ok: false, reason: `signed in to tenant ${a.tenantId}, not ${account.tenant}` };
    }
    return { ok: true, arn: (a.user && a.user.name) || "unknown identity" };
  }
  let who = "unknown identity";
  try {
    const o = await deps.runner.run(env, "gcloud", ["config", "get-value", "account", "--quiet"]);
    if (o.code === 0 && o.stdout.trim()) who = o.stdout.trim();
  } catch { /* keep unknown */ }
  return { ok: true, arn: who };
}

async function loginCloud(deps, io, client, account, opts = {}) {
  const cloud = cloudOf(account);
  const env = cloudEnv(deps, client, account);
  let code;
  if (cloud === "oci") {
    if (opts.deviceCode) {
      io.err("Oracle Cloud has no device code sign-in. Sign in on a laptop with a browser: node wayfinder.cjs login " + account.name + "\n");
      return 1;
    }
    io.out(`Signing in to Oracle Cloud for ${client.client} (tenancy ${account.tenancy}, ${account.region}). A browser window will open; sign in there, then come back here.\n` +
      "Wayfinder keeps the session refreshed for up to 12 hours.\n");
    const dir = cloudStateDir(deps.home, client, "oci");
    // authenticate creates the profile, so it must not be told to use it yet.
    code = await deps.runner.interactive({ ...env, OCI_CLI_PROFILE: null, OCI_CLI_AUTH: null, OCI_CLI_CONFIG_FILE: null }, "oci", ["session", "authenticate", "--region", account.region, "--tenancy-name", account.tenancy,
      "--profile-name", ociProfile(account), "--config-location", env.OCI_CLI_CONFIG_FILE, "--token-location", path.join(dir, "sessions")]);
    if (code === 0) fs.writeFileSync(ociStampFile(deps.home, client, account), String((deps.now || Date.now)()), { mode: 0o600 });
  } else if (cloud === "azure") {
    io.out(`Signing in to ${client.client} (Entra tenant ${account.tenant}). ${opts.deviceCode ? "Follow the device code steps below." : "A browser window or the Windows sign-in prompt will open."}\n`);
    code = await deps.runner.interactive(env, "az", ["login", "--tenant", account.tenant, ...(opts.deviceCode ? ["--use-device-code"] : []), "--output", "none"]);
  } else {
    io.out(`Signing in to Google Cloud for ${client.client}. ${opts.deviceCode ? "Open the link below in any browser and paste the code back here." : "A browser window will open."}\n`);
    code = await deps.runner.interactive(env, "gcloud", ["auth", "login", ...(opts.deviceCode ? ["--no-launch-browser"] : []), "--brief"]);
  }
  if (code !== 0) {
    io.err(opts.deviceCode
      ? `Sign-in did not finish: the code expired (about 15 minutes) or was not approved. Run it again: node wayfinder.cjs login ${account.name} --device-code\n`
      : `Sign-in did not finish. If a browser cannot open on this laptop, run: node wayfinder.cjs login ${account.name} --device-code\n`);
    return 1;
  }
  const who = await whoAmICloud(deps, client, account);
  if (!who.ok) {
    io.err(`Sign-in check failed: ${who.reason}\n`);
    return 1;
  }
  io.out(`Signed in to ${account.name} as ${who.arn}\n`);
  return 0;
}

async function sshCloud(deps, io, opts, client, account, res) {
  if (!await confirmAndAudit(deps, io, opts, client, account, res, "ssh")) return 1;
  if (!await ensureSignedIn(deps, io, client, account)) return 1;
  const env = cloudEnv(deps, client, account);
  const windows = res.os === "windows";
  let code;
  if (res.type === "azure-vm") {
    const base = ["--name", account.bastion, "--resource-group", account.bastion_group, "--target-resource-id", res.resource_id, ...azSub(account)];
    if (windows) {
      if (!IS_WINDOWS) {
        io.err("Remote Desktop through Azure Bastion's native client needs a Windows laptop.\n");
        return 1;
      }
      io.out(`Opening Remote Desktop to ${res.name} through Azure Bastion ${account.bastion}. Close the Remote Desktop window to end the session.\n`);
      code = await deps.runner.interactive(env, "az", ["network", "bastion", "rdp", ...base]);
    } else {
      io.out(`Opening a shell on ${res.name} through Azure Bastion ${account.bastion}, signed in with your Entra ID account. Type exit to close it.\n`);
      code = await deps.runner.interactive(env, "az", ["network", "bastion", "ssh", ...base, "--auth-type", "AAD"]);
    }
  } else if (windows) {
    const port = await pickLocalPort({ port: 3389 });
    io.out(`Opening an IAP tunnel to ${res.instance} port 3389 on localhost:${port}.\n` +
      `Connect Remote Desktop to localhost:${port}. Keep this window open; press Ctrl+C to close the tunnel.\n\n`);
    code = await deps.runner.interactive(env, "gcloud", ["compute", "start-iap-tunnel", res.instance, "3389",
      `--local-host-port=localhost:${port}`, "--zone", res.zone, "--project", account.project]);
  } else {
    io.out(`Opening a shell on ${res.name} through Identity-Aware Proxy. Type exit to close it.\n`);
    code = await deps.runner.interactive(env, "gcloud", ["compute", "ssh", res.instance, "--zone", res.zone, "--project", account.project, "--tunnel-through-iap"]);
  }
  if (code !== 0) io.err(`The session ended with an error. Run: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
  return code === 0 ? 0 : 1;
}

// Azure bastion-forward: the jump VM a database or cluster is reached
// through, and the az command that forwards a local port through Azure
// Bastion and that VM to host:port. It signs in to the VM with Entra ID
// (az ssh), so no SSH key or password is needed; -N runs no shell.
function jumpVmOf(client, account, res) {
  if (modeOf(res) !== MODE_BASTION_FORWARD) return null;
  return client.resources.find((r) => r.account === account.name && r.name === res.via && r.type === "azure-vm") || null;
}
function bastionForwardArgs(account, vm, localPort, host, port) {
  return ["network", "bastion", "ssh", "--name", account.bastion, "--resource-group", account.bastion_group,
    "--target-resource-id", vm.resource_id, ...azSub(account), "--auth-type", "AAD",
    "--", "-N", "-o", "ExitOnForwardFailure=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=30",
    "-L", `127.0.0.1:${localPort}:${host}:${port}`];
}

// A short-lived sign-in token to use as the database password.
async function cloudDbToken(deps, env, account, res) {
  let out;
  if (res.type === "azure-db") {
    const target = String(res.engine || "").toLowerCase() === "sqlserver"
      ? ["--resource", "https://database.windows.net/"] : ["--resource-type", "oss-rdbms"];
    out = await deps.runner.run(env, "az", ["account", "get-access-token", ...target, ...azSub(account), "--query", "accessToken", "--output", "tsv"]);
  } else {
    out = await deps.runner.run(env, "gcloud", ["sql", "generate-login-token"]);
  }
  if (out.code !== 0) throw new Error(`could not get a sign-in token: ${firstLine(out.stderr)}`);
  return out.stdout.trim();
}

async function dbCloud(deps, io, opts, client, account, res) {
  if (!await confirmAndAudit(deps, io, opts, client, account, res, "db")) return 1;
  const token = res.db_auth === "token";
  const vm = jumpVmOf(client, account, res);
  const host = vm ? "localhost" : res.endpoint;
  const port = vm ? await pickLocalPort(res) : res.port;
  let password = "";
  if (vm && !token && !await ensureSignedIn(deps, io, client, account)) return 1;
  if (token) {
    if (!await ensureSignedIn(deps, io, client, account)) return 1;
    try {
      password = await cloudDbToken(deps, cloudEnv(deps, client, account), account, res);
    } catch (e) {
      io.err(`Note: ${e.message}\n`);
    }
  }
  const user = res.db_user || "<your database user>";
  io.out(`\nDatabase ${res.name} (${res.engine || res.type})\n  Host: ${host}\n  Port: ${port}\n  User: ${user}\n`);
  if (password) {
    const kind = res.type === "azure-db" ? "Entra ID token, valid for about an hour" : "Google sign-in token, valid for about an hour";
    if (opts.showPassword) io.out(`  Password: ${password}\n`);
    else if (await (deps.copyToClipboard || copyToClipboard)(password)) io.out(`  Password: copied to your clipboard (${kind})\n`);
    else io.out(`  Password: run again with --show-password to print it (${kind})\n`);
  } else if (!token) {
    io.out("  Password: your database password (Wayfinder does not store it)\n");
  }
  for (const h of connectionHints(res, host, port, res.db_user)) io.out(`  Example: ${h}\n`);
  if (!vm) {
    io.out("\nThis database is reached directly on its private endpoint; no tunnel is needed.\n");
    return 0;
  }
  if (res.type === "azure-db" && String(res.engine || "").toLowerCase() === "sqlserver") io.out("  Note: through the tunnel the server name is localhost, so turn on Trust server certificate in your client.\n");
  io.out(`\nOpening a tunnel through Azure Bastion ${account.bastion} and jump VM ${vm.name}. Keep this window open while you work; press Ctrl+C to close the tunnel.\n\n`);
  const code = await deps.runner.interactive(cloudEnv(deps, client, account), "az", bastionForwardArgs(account, vm, port, res.endpoint, res.port));
  if (code !== 0) io.err(`The tunnel closed with an error. Run: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
  return code === 0 ? 0 : 1;
}

// Points an az-written kubeconfig at a local tunnel: the server becomes
// https://127.0.0.1:<port> and tls-server-name keeps the certificate check
// against the cluster's own name. Returns the original API host.
function tunnelKubeconfig(text, port) {
  const clean = text.replace(/^[ \t]*tls-server-name:.*(\r?\n|$)/gm, "");
  const m = /^([ \t]*)server:[ \t]*["']?https:\/\/([^:"'\s/]+)(?::(\d+))?\/?["']?[ \t]*$/m.exec(clean);
  if (!m) throw new Error("the kubeconfig has no server address");
  const [line, indent, host] = m;
  return { text: clean.replace(line, `${indent}server: https://127.0.0.1:${port}\n${indent}tls-server-name: ${host}`), host, port: Number(m[3] || 443) };
}

function kubeFile(home, client, account, res) {
  const dir = path.join(home, "state", client.client, "kube");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return path.join(dir, `${account.name}-${res.name}.yaml`);
}

async function kubeCloud(deps, io, opts, client, account, res) {
  if (!await confirmAndAudit(deps, io, opts, client, account, res, "kube")) return 1;
  if (!await ensureSignedIn(deps, io, client, account)) return 1;
  const env = cloudEnv(deps, client, account);
  const file = kubeFile(deps.home, client, account, res);
  let out;
  const vm = res.type === "aks" ? jumpVmOf(client, account, res) : null;
  if (res.type === "aks") {
    out = await deps.runner.run(env, "az", ["aks", "get-credentials", "--resource-group", res.resource_group, "--name", res.cluster,
      ...azSub(account), "--file", file, "--overwrite-existing", "--output", "none"], { timeoutMs: 120000 });
    if (out.code === 0 && deps.runner.lookPath("kubelogin")) {
      // Entra ID clusters: sign in to the API with the same az session.
      const conv = await deps.runner.run(env, "kubelogin", ["convert-kubeconfig", "-l", "azurecli", "--kubeconfig", file]);
      if (conv.code !== 0) io.err(`Note: kubelogin could not convert the kubeconfig: ${firstLine(conv.stderr)}\n`);
    }
  } else {
    out = await deps.runner.run({ ...env, KUBECONFIG: file, USE_GKE_GCLOUD_AUTH_PLUGIN: "True" }, "gcloud", ["container", "clusters", "get-credentials", res.cluster,
      "--location", res.location, "--project", account.project, "--internal-ip"], { timeoutMs: 120000 });
  }
  if (out.code !== 0) {
    io.err(`Could not get credentials for ${res.cluster}: ${firstLine(out.stderr)}\nRun: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
    return 1;
  }
  try { fs.chmodSync(file, 0o600); } catch { /* best effort */ }
  let tunnel = null;
  if (vm) {
    let t;
    const port = await pickLocalPort({ local_port: res.local_port, port: 6443 });
    try {
      t = tunnelKubeconfig(fs.readFileSync(file, "utf8"), port);
    } catch (e) {
      io.err(`Could not set up the tunnel for ${res.cluster}: ${e.message}\n`);
      return 1;
    }
    fs.writeFileSync(file, t.text, { mode: 0o600 });
    if (!opts.print) {
      io.out(`Opening a tunnel to the ${res.cluster} API through Azure Bastion ${account.bastion} and jump VM ${vm.name} on localhost:${port}...\n`);
      tunnel = deps.runner.background(env, "az", bastionForwardArgs(account, vm, port, t.host, t.port));
      if (!await (deps.waitForPort || waitForPort)(port, 60000)) {
        tunnel.stop();
        tunnelFailed(io, tunnel, account, res);
        return 1;
      }
    }
  }
  const keep = res.type === "aks" ? ["AZURE_CONFIG_DIR", env.AZURE_CONFIG_DIR] : ["CLOUDSDK_CONFIG", env.CLOUDSDK_CONFIG];
  if (opts.print) {
    io.out(`Kubeconfig for ${res.cluster} written to:\n  ${file}\n\n`);
    const ext = res.type === "aks" && env.AZURE_EXTENSION_DIR ? env.AZURE_EXTENSION_DIR : "";
    io.out(IS_WINDOWS ? `PowerShell:  $env:KUBECONFIG = "${file}"\n             $env:${keep[0]} = "${keep[1]}"\n${ext ? `             $env:AZURE_EXTENSION_DIR = "${ext}"\n` : ""}`
      : `Shell:  export KUBECONFIG="${file}" ${keep[0]}="${keep[1]}"${ext ? ` AZURE_EXTENSION_DIR="${ext}"` : ""}\n`);
    io.out(`(${keep[0]} makes kubectl sign in with this client's session.)\n`);
    if (vm) io.out("This cluster needs a tunnel; run without --print to open it.\n");
    return 0;
  }
  const context = `${account.name}-${res.name}`;
  io.out(`\nConnected to ${res.cluster} in ${account.name}${isProd(account, prodEnvs(deps.home)) ? " [PRODUCTION]" : ""}.\n` +
    `A new shell is starting with KUBECONFIG set for this cluster. Try: kubectl get nodes\nType exit to leave${tunnel ? " and close the tunnel" : ""}.\n\n`);
  const prod = isProd(account, prodEnvs(deps.home));
  const shellEnv = { KUBECONFIG: file, WAYFINDER_CONTEXT: context, WAYFINDER_PROD: prod ? "1" : "", WAYFINDER_TITLE: windowTitle("kube", res, account, prod),
    WAYFINDER_LABEL: promptLabel(res), WAYFINDER_PROMPT: loadSettings(deps.home).kube_prompt };
  for (const k of ["AZURE_CONFIG_DIR", "AZURE_EXTENSION_DIR", "CLOUDSDK_CONFIG", "CLOUDSDK_CORE_PROJECT"]) if (env[k]) shellEnv[k] = env[k];
  if (res.type === "gke") shellEnv.USE_GKE_GCLOUD_AUTH_PLUGIN = "True";
  const settings = loadSettings(deps.home);
  let code;
  try {
    code = await deps.runner.shell(shellEnv, context, opts.shell || settings.shell, settings.wsl_distro);
  } finally {
    if (tunnel) tunnel.stop();
  }
  io.out(`Left ${context}${tunnel ? "; the tunnel is closed" : ""}.\n`);
  return code === 0 ? 0 : 1;
}

// Doctor for Azure and Google Cloud accounts: tools, the sign-in and
// management hosts, sign-in, then each resource.
async function doctorCloud(deps, client, account, resource) {
  const cloud = cloudOf(account);
  const report = { client: client.client, account: account.name, results: [] };
  const add = (r) => report.results.push(r);
  const checkHost = hostChecker(deps, add);
  const resources = resource ? [resource] : resourcesIn(client, account.name);
  // A database or cluster reached through a jump VM: check the VM too.
  for (const r of resources.slice()) {
    const vm = cloud === "azure" ? jumpVmOf(client, account, r) : null;
    if (vm && !resources.includes(vm)) resources.push(vm);
  }
  const getenv = deps.getenv || ((k) => process.env[k]);
  const proxy = getenv("HTTPS_PROXY") || getenv("https_proxy") || "";
  const has = (t) => resources.some((r) => r.type === t);
  const tool = CLOUD_TOOL[cloud];
  const toolName = CLI_NAME[cloud];
  let env;
  try {
    env = cloudEnv(deps, client, account);
  } catch (e) {
    add({ section: SEC_TOOLS, name: "Wayfinder state folder", status: FAIL, detail: e.message, hint: `Check that you can write to ${deps.home}` });
    return report;
  }

  // Local tools.
  let toolOk = false;
  if (!deps.runner.lookPath(tool)) {
    add({ section: SEC_TOOLS, name: toolName, status: FAIL, detail: "not found",
      hint: cloud === "azure" ? "Install the Azure CLI (MSI installer on Windows) and open a new terminal"
        : cloud === "oci" ? "Install the OCI CLI (Oracle's Windows installer script or pip install oci-cli) and open a new terminal" : "Install the Google Cloud CLI and open a new terminal" });
  } else if (cloud === "oci") {
    let o;
    try { o = await deps.runner.run(env, "oci", ["--version"]); } catch { o = { code: 1, stdout: "", stderr: "" }; }
    add({ section: SEC_TOOLS, name: toolName, status: o.code === 0 ? PASS : WARN, detail: o.code === 0 ? `version ${firstLine(o.stdout) || "unknown"}` : "found, but `oci --version` failed" });
    toolOk = o.code === 0;
  } else {
    let o;
    try { o = await deps.runner.run(env, tool, cloud === "azure" ? ["version", "--output", "json"] : ["version", "--format", "json"]); } catch { o = { code: 1, stdout: "", stderr: "" }; }
    const v = parseJSON(o.stdout, {}) || {};
    const ver = cloud === "azure" ? v["azure-cli"] : v["Google Cloud SDK"];
    add({ section: SEC_TOOLS, name: toolName, status: o.code === 0 ? PASS : WARN, detail: o.code === 0 ? `version ${ver || "unknown"}` : `found, but \`${tool} version\` failed` });
    toolOk = o.code === 0;
  }
  if (cloud === "azure" && has("azure-vm") && toolOk) {
    let o;
    try { o = await deps.runner.run(env, "az", ["extension", "list", "--output", "json"]); } catch { o = { code: 1, stdout: "" }; }
    const names = (parseJSON(o.stdout, []) || []).map((e) => e.name);
    const needed = resources.some((r) => r.type === "azure-vm" && r.os !== "windows") ? ["bastion", "ssh"] : ["bastion"];
    for (const ext of needed) {
      add(names.includes(ext)
        ? { section: SEC_TOOLS, name: `az extension ${ext}`, status: PASS, detail: "installed" }
        : { section: SEC_TOOLS, name: `az extension ${ext}`, status: FAIL, detail: "not installed",
          hint: `Run: az extension add --name ${ext}  (offline: see docs/INSTALL-OFFLINE.md)` });
    }
  }
  if (has("aks") || has("gke")) {
    add(deps.runner.lookPath("kubectl")
      ? { section: SEC_TOOLS, name: "kubectl", status: PASS, detail: "installed" }
      : { section: SEC_TOOLS, name: "kubectl", status: FAIL, detail: "not found", hint: "Install kubectl within one minor version of your clusters" });
  }
  if (has("aks")) {
    add(deps.runner.lookPath("kubelogin")
      ? { section: SEC_TOOLS, name: "kubelogin", status: PASS, detail: "installed" }
      : { section: SEC_TOOLS, name: "kubelogin", status: WARN, detail: "not found", hint: "Clusters that use Entra ID sign-in need kubelogin (az aks install-cli installs it)" });
  }
  if (has("gke")) {
    add(deps.runner.lookPath("gke-gcloud-auth-plugin")
      ? { section: SEC_TOOLS, name: "gke-gcloud-auth-plugin", status: PASS, detail: "installed" }
      : { section: SEC_TOOLS, name: "gke-gcloud-auth-plugin", status: FAIL, detail: "not found", hint: "Run: gcloud components install gke-gcloud-auth-plugin" });
  }

  // Sign-in and management hosts. These are the cloud's own service
  // endpoints (sign-in, management API, IAP), which are public by design,
  // so only reachability is checked.
  const section = `Path to ${CLOUD_NAME[cloud]} sign-in and management`;
  if (proxy) add({ section, name: "HTTPS proxy", status: PASS, detail: `set; ${tool} sends requests through ${redactProxy(proxy)}` });
  const hosts = cloud === "oci"
    ? [`login.${account.region}.oraclecloud.com`, `auth.${account.region}.oraclecloud.com`, `identity.${account.region}.oci.oraclecloud.com`]
    : cloud === "azure"
    ? ["login.microsoftonline.com", "management.azure.com"]
    : ["oauth2.googleapis.com", "compute.googleapis.com"].concat(has("gcp-vm") ? ["tunnel.cloudproxy.app"] : [], has("gke") ? ["container.googleapis.com"] : [],
      resources.some((r) => r.type === "gcp-db" && r.db_auth === "token") ? ["sqladmin.googleapis.com"] : []);
  for (const h of hosts) {
    await checkHost(section, h, 443, { soft: !!proxy, hint: `${tool} needs this host. Ask the network team to allow it, or set HTTPS_PROXY` });
  }

  // Sign-in.
  const who = toolOk ? await whoAmICloud(deps, client, account) : null;
  if (!who) add({ section: SEC_SIGNIN, name: "Credentials", status: SKIP, detail: `${toolName} not available` });
  else if (who.ok) add({ section: SEC_SIGNIN, name: "Credentials", status: PASS, detail: `signed in as ${who.arn}` });
  else add({ section: SEC_SIGNIN, name: "Credentials", status: FAIL, detail: who.reason, hint: `Sign in with: node wayfinder.cjs login ${account.name}` });
  const signedIn = !!(who && who.ok);

  const query = async (sec, name, args, hint) => {
    let o;
    try { o = await deps.runner.run(env, tool, args, { timeoutMs: 120000 }); } catch (e) { o = { code: 1, stderr: e.message }; }
    if (o.code !== 0) { add({ section: sec, name, status: FAIL, detail: firstLine(o.stderr), hint }); return null; }
    const v = parseJSON(o.stdout, null);
    if (!v) add({ section: sec, name, status: WARN, detail: "could not read the response" });
    return v;
  };

  // Azure Bastion: must allow native client connections.
  if (cloud === "azure" && account.bastion && has("azure-vm")) {
    const sec = `Azure Bastion ${account.bastion}`;
    if (!signedIn) {
      add({ section: sec, name: "Bastion", status: SKIP, detail: "needs a working sign-in" });
    } else {
      const b = await query(sec, "Bastion", ["network", "bastion", "show", "--name", account.bastion, "--resource-group", account.bastion_group, ...azSub(account), "--output", "json"],
        "Check bastion and bastion_group, and that your account can read the Bastion (Reader role)");
      if (b) {
        const sku = (b.sku && b.sku.name) || "unknown";
        const tunneling = b.enableTunneling === true || (b.properties && b.properties.enableTunneling === true);
        add({ section: sec, name: "Native client support", status: tunneling ? PASS : FAIL, detail: `SKU ${sku}, native client ${tunneling ? "on" : "off"}`,
          hint: tunneling ? undefined : "Ask the client to use the Standard or Premium SKU and turn on Native Client Support" });
        if (b.dnsName) await checkHost(sec, b.dnsName, 443, { soft: !!proxy, hint: "Your laptop must reach the Bastion host on port 443" });
      }
    }
  }

  for (const res of resources) {
    const sec = `${res.type.toUpperCase()} ${res.name}`;
    const needsSignIn = (name) => {
      if (!signedIn) add({ section: sec, name, status: SKIP, detail: "needs a working sign-in" });
      return signedIn;
    };
    if (res.type === "azure-vm") {
      if (!needsSignIn("VM")) continue;
      const v = await query(sec, "VM", ["vm", "get-instance-view", "--ids", res.resource_id, "--output", "json"], "Check resource_id and that your account can read the VM");
      if (!v) continue;
      const iv = v.instanceView || {};
      const st = (iv.statuses || []).find((x) => String(x.code).startsWith("PowerState/"));
      const running = !!st && st.code === "PowerState/running";
      add({ section: sec, name: "Power state", status: running ? PASS : FAIL, detail: st ? st.displayStatus : "unknown", hint: running ? undefined : "Start the VM, or ask its owner to" });
      if (res.os !== "windows") {
        const exts = (v.resources || []).concat(iv.extensions || []);
        const ext = exts.some((e) => /AADSSHLoginForLinux/i.test(`${e.name || ""} ${e.type || ""} ${e.typePropertiesType || ""}`));
        add({ section: sec, name: "Entra ID SSH sign-in", status: ext ? PASS : WARN, detail: ext ? "AADSSHLoginForLinux extension present" : "AADSSHLoginForLinux extension not found",
          hint: "Ask the VM owner to install the AADSSHLoginForLinux extension and give you the Virtual Machine User Login role" });
      }
    } else if (res.type === "gcp-vm") {
      if (!needsSignIn("VM")) continue;
      const v = await query(sec, "VM", ["compute", "instances", "describe", res.instance, "--zone", res.zone, "--project", account.project, "--format", "json"],
        "Check instance and zone, and that your account can view the VM");
      if (!v) continue;
      add({ section: sec, name: "Status", status: v.status === "RUNNING" ? PASS : FAIL, detail: v.status || "unknown", hint: v.status === "RUNNING" ? undefined : "Start the VM, or ask its owner to" });
      add({ section: sec, name: "IAP access", status: SKIP, detail: "checked when you connect",
        hint: "Needs the IAP-secured Tunnel User role, and a firewall rule allowing 35.235.240.0/20 to port 22 (or 3389)" });
    } else if (res.type === "aks") {
      if (!needsSignIn("Cluster lookup")) continue;
      const c = await query(sec, "Cluster lookup", ["aks", "show", "--resource-group", res.resource_group, "--name", res.cluster, ...azSub(account), "--output", "json"],
        "Check cluster and resource_group, and that your account can read the cluster");
      if (!c) continue;
      const power = (c.powerState && c.powerState.code) || "unknown";
      add({ section: sec, name: "Cluster lookup", status: power === "Running" ? PASS : WARN, detail: `${power}, Kubernetes ${c.kubernetesVersion || "?"}` });
      const priv = !!(c.apiServerAccessProfile && c.apiServerAccessProfile.enablePrivateCluster);
      if (!priv) add({ section: sec, name: "Private cluster", status: WARN, detail: "the API server is public; Wayfinder connects to it as configured" });
      const host = priv ? (c.privateFqdn || "") : (c.fqdn || "");
      if (modeOf(res) === MODE_BASTION_FORWARD) add({ section: sec, name: "Path to the API", status: SKIP, detail: `reached through Azure Bastion and jump VM ${res.via}; see the AZURE-VM ${res.via} checks`,
        hint: "The jump VM must resolve and reach the private endpoint (private DNS zone linked to its VNet)" });
      else if (host) await checkHost(sec, host, 443, { wantPrivate: priv, hint: "Ask for DNS forwarding to the cluster's private DNS zone and a route to its VNet, or use mode bastion-forward" });
    } else if (res.type === "gke") {
      if (!needsSignIn("Cluster lookup")) continue;
      const c = await query(sec, "Cluster lookup", ["container", "clusters", "describe", res.cluster, "--location", res.location, "--project", account.project, "--format", "json"],
        "Check cluster and location, and that your account can view the cluster");
      if (!c) continue;
      add({ section: sec, name: "Cluster lookup", status: c.status === "RUNNING" ? PASS : WARN, detail: `${c.status || "unknown"}, Kubernetes ${c.currentMasterVersion || "?"}` });
      const ep = gkePrivateEndpoint(c);
      if (!ep) {
        add({ section: sec, name: "Private endpoint", status: FAIL, detail: "the cluster has no private endpoint", hint: "Ask the cluster owner for a private endpoint" });
      } else {
        await checkHost(sec, ep, 443, { wantPrivate: true, hint: "Ask for a route to the cluster's VPC and an authorized network entry for your range" });
      }
    } else if (res.type === "azure-db" && modeOf(res) === MODE_BASTION_FORWARD) {
      add({ section: sec, name: "Path to the database", status: SKIP, detail: `reached through Azure Bastion and jump VM ${res.via}; see the AZURE-VM ${res.via} checks`,
        hint: "The jump VM must resolve and reach the private endpoint (private DNS zone linked to its VNet)" });
    } else if (res.type === "azure-db" || res.type === "gcp-db") {
      await checkHost(sec, res.endpoint, res.port, { wantPrivate: true,
        hint: res.type === "azure-db" ? "Ask for DNS forwarding to the private DNS zone and a route to the private endpoint, or use mode bastion-forward" : "Ask for a route to the Cloud SQL private IP" });
    }
  }
  return report;
}

function gkePrivateEndpoint(c) {
  return (c.privateClusterConfig && c.privateClusterConfig.privateEndpoint)
    || (c.controlPlaneEndpointsConfig && c.controlPlaneEndpointsConfig.ipEndpointsConfig && c.controlPlaneEndpointsConfig.ipEndpointsConfig.privateEndpoint) || "";
}

// Lists an Azure subscription's or GCP project's VMs, databases and
// clusters. Read-only list calls only.
async function discoverCloud(deps, client, account) {
  const cloud = cloudOf(account);
  if (cloud === "oci") throw new Error("discovery for Oracle Cloud comes in a later version; this version signs in and runs doctor only");
  const who = await whoAmICloud(deps, client, account);
  if (!who.ok) throw new Error(`sign in to ${account.name} first (${who.reason})`);
  const env = cloudEnv(deps, client, account);
  const tool = CLOUD_TOOL[cloud];
  const out = { account: account.name, cloud, servers: [], databases: [], clusters: [], problems: [] };
  const call = async (label, args) => {
    let r;
    try { r = await deps.runner.run(env, tool, args, { timeoutMs: 120000 }); } catch (e) { out.problems.push(`${label}: ${e.message}`); return null; }
    if (r.code !== 0) { out.problems.push(`${label}: ${firstLine(r.stderr)}`); return null; }
    const v = parseJSON(r.stdout || "[]", null);
    if (!v) out.problems.push(`${label}: could not read the response`);
    return v;
  };
  const existing = resourcesIn(client, account.name);
  const taken = new Set(existing.map((r) => r.name));
  const push = (list, resource, detail, note) => {
    for (const k of Object.keys(resource)) if (resource[k] === undefined) delete resource[k];
    // Azure resource IDs and host names ignore case (Azure may return the
    // resource group in capitals), so compare them case-insensitively.
    const same = (k, a, b) => k === "instance" || k === "cluster" ? a === b : String(a).toLowerCase() === String(b).toLowerCase();
    const match = existing.find((r) => r.type === resource.type && ["resource_id", "instance", "endpoint", "cluster"].some((k) => resource[k] && r[k] && same(k, r[k], resource[k])));
    const added = !!match;
    resource.name = match ? match.name : toResourceName(resource.name, taken);
    list.push({ type: resource.type, name: resource.name, detail, note: note || "", added, resource: { ...resource, account: account.name } });
  };
  const last = (u) => String(u || "").split("/").pop();
  if (cloud === "azure") {
    const sub = azSub(account);
    const [vms, aks, pg, my, sql] = await Promise.all([
      call("VMs", ["vm", "list", ...sub, "--output", "json"]),
      call("AKS", ["aks", "list", ...sub, "--output", "json"]),
      call("PostgreSQL", ["postgres", "flexible-server", "list", ...sub, "--output", "json"]),
      call("MySQL", ["mysql", "flexible-server", "list", ...sub, "--output", "json"]),
      call("SQL", ["sql", "server", "list", ...sub, "--output", "json"]),
    ]);
    for (const v of vms || []) {
      const osType = String((v.storageProfile && v.storageProfile.osDisk && v.storageProfile.osDisk.osType) || "").toLowerCase();
      push(out.servers, { type: "azure-vm", name: v.name, resource_id: v.id, os: osType === "windows" ? "windows" : undefined },
        [v.resourceGroup, osType].filter(Boolean).join("  "), account.bastion ? "" : "set a Bastion on the account to connect");
    }
    const db = (list, engine, port) => {
      for (const d of list || []) {
        if (!d.fullyQualifiedDomainName) continue;
        push(out.databases, { type: "azure-db", name: d.name, endpoint: d.fullyQualifiedDomainName, port, engine }, `${d.fullyQualifiedDomainName}:${port}  ${engine}`);
      }
    };
    db(pg, "postgres", 5432);
    db(my, "mysql", 3306);
    db(sql, "sqlserver", 1433);
    for (const c of aks || []) {
      const priv = !!(c.apiServerAccessProfile && c.apiServerAccessProfile.enablePrivateCluster);
      push(out.clusters, { type: "aks", name: c.name, cluster: c.name, resource_group: c.resourceGroup }, `${c.resourceGroup}`, priv ? "" : "public API server");
    }
  } else {
    const p = ["--project", account.project, "--format", "json"];
    const [vms, sqls, gke] = await Promise.all([
      call("VMs", ["compute", "instances", "list", ...p]),
      call("Cloud SQL", ["sql", "instances", "list", ...p]),
      call("GKE", ["container", "clusters", "list", ...p]),
    ]);
    for (const v of vms || []) {
      const win = (v.disks || []).some((d) => (d.licenses || []).some((l) => /windows/i.test(l)));
      push(out.servers, { type: "gcp-vm", name: v.name, instance: v.name, zone: last(v.zone), os: win ? "windows" : undefined },
        last(v.zone), v.status === "RUNNING" ? "" : `status ${v.status}`);
    }
    for (const d of sqls || []) {
      const ip = (d.ipAddresses || []).find((a) => a.type === "PRIVATE");
      const ver = String(d.databaseVersion || "");
      const engine = /^POSTGRES/.test(ver) ? "postgres" : /^MYSQL/.test(ver) ? "mysql" : /^SQLSERVER/.test(ver) ? "sqlserver" : undefined;
      if (!ip) { out.problems.push(`Cloud SQL ${d.name}: no private IP, skipped`); continue; }
      const port = { postgres: 5432, mysql: 3306, sqlserver: 1433 }[engine] || 5432;
      push(out.databases, { type: "gcp-db", name: d.name, endpoint: ip.ipAddress, port, engine }, `${ip.ipAddress}:${port}  ${ver}`);
    }
    for (const c of gke || []) {
      push(out.clusters, { type: "gke", name: c.name, cluster: c.name, location: c.location }, c.location, gkePrivateEndpoint(c) ? "" : "no private endpoint");
    }
  }
  return out;
}

// discover: lists what an account has, so profiles need no hand-typed IDs.
// Read-only calls only: ec2 describe-instances, ssm
// describe-instance-information, rds describe-db-instances and
// describe-db-clusters, eks list-clusters. A service the role cannot read
// is reported and skipped.

function toResourceName(raw, taken) {
  let base = String(raw || "").toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 55) || "resource";
  if (!/^[a-z0-9]/.test(base)) base = "r-" + base;
  let name = base;
  for (let i = 2; taken.has(name); i++) name = `${base}-${i}`;
  taken.add(name);
  return name;
}

// SSM reachability for the UI's status flags, read-only. For an AWS account
// it checks the instances its resources connect through (EC2 instances, and
// the via/bastion instance of SSM forward databases and clusters): the EC2
// state and the SSM agent's ping status. Nothing else is called.
// Instances named by Name tag are looked up first; their results are keyed
// "name:<tag>" (with the instance ID found, or why none was picked).
const ssmKey = (ref) => (!ref ? "" : ref.id ? ref.id : "name:" + ref.name);
function ssmTargets(client, account) {
  const keys = new Set();
  for (const r of resourcesIn(client, account.name)) {
    const k = ssmKey(ssmRefOf(r));
    if (k) keys.add(k);
  }
  return [...keys];
}

async function reachability(deps, client, account) {
  const out = { account: account.name, signedIn: false, reason: "", instances: {}, problems: [], checked: new Date().toISOString() };
  if (cloudOf(account) !== "aws") { out.reason = "only AWS SSM is checked"; return out; }
  const ids = ssmTargets(client, account);
  const who = await whoAmI(deps, client, account);
  if (!who.ok) { out.reason = who.reason; return out; }
  out.signedIn = true;
  if (!ids.length) return out;
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  // Name tags first: each one becomes an instance ID, or an error.
  const named = ids.filter((k) => k.startsWith("name:"));
  const byName = {};
  if (named.length) {
    let found = null;
    try { found = await findByNameTags(deps, env, named.map((k) => k.slice(5))); } catch (e) { out.problems.push(`EC2 Name tags: ${e.message}`); }
    for (const k of named) {
      const got = found ? pickByNameTag(k.slice(5), found.get(k.slice(5)), account) : { error: "could not look up the Name tag" };
      byName[k] = got;
    }
  }
  const realIds = [...new Set(ids.filter((k) => !k.startsWith("name:")).concat(Object.values(byName).filter((g) => g.id).map((g) => g.id)))];
  const finish = () => {
    for (const [k, got] of Object.entries(byName)) {
      out.instances[k] = got.id ? { ...(out.instances[got.id] || { state: "", ping: "", lastPing: "" }), id: got.id, note: got.note || "" }
        : { state: "", ping: "", lastPing: "", error: got.error };
    }
    return out;
  };
  if (!realIds.length) return finish();
  const call = async (label, args) => {
    let r;
    try { r = await deps.runner.run(env, "aws", [...args, "--output", "json"], { timeoutMs: 60000 }); } catch (e) { out.problems.push(`${label}: ${e.message}`); return null; }
    if (r.code !== 0) { out.problems.push(`${label}: ${firstLine(r.stderr)}`); return null; }
    try { return JSON.parse(r.stdout || "{}"); } catch { out.problems.push(`${label}: could not read the response`); return null; }
  };
  for (const id of realIds) out.instances[id] = { state: "", ping: "", lastPing: "" };
  const chunks = [];
  for (let i = 0; i < realIds.length; i += 40) chunks.push(realIds.slice(i, i + 40));
  await Promise.all(chunks.map(async (part) => {
    const [ssm, ec2] = await Promise.all([
      call("SSM", ["ssm", "describe-instance-information", "--filters", `Key=InstanceIds,Values=${part.join(",")}`]),
      // A filter, not --instance-ids, so one unknown ID does not fail the rest.
      call("EC2", ["ec2", "describe-instances", "--filters", `Name=instance-id,Values=${part.join(",")}`]),
    ]);
    for (const i of (ssm && ssm.InstanceInformationList) || []) {
      if (out.instances[i.InstanceId]) Object.assign(out.instances[i.InstanceId], { ping: i.PingStatus || "", lastPing: i.LastPingDateTime ? String(i.LastPingDateTime) : "" });
    }
    for (const rsv of (ec2 && ec2.Reservations) || []) {
      for (const i of rsv.Instances || []) if (out.instances[i.InstanceId]) out.instances[i.InstanceId].state = (i.State && i.State.Name) || "";
    }
    if (ssm) for (const id of part) if (!out.instances[id].ping) out.instances[id].ping = "NotRegistered";
  }));
  return finish();
}

// Instance search for the editor's Discover button next to an instance
// field (bastion host, EC2 instance, via instance): live EC2 instances whose
// Name tag or ID contains the search text, ignoring case, with state,
// private IP and SSM ping. Read-only.
async function searchInstances(deps, client, account, q) {
  if (cloudOf(account) !== "aws") throw new Error("instance search is for AWS accounts");
  const who = await whoAmI(deps, client, account);
  if (!who.ok) throw new Error(`sign in to ${account.name} first (${who.reason})`);
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  const out = { account: account.name, q: String(q || "").trim(), instances: [], total: 0, problems: [] };
  const call = async (label, args) => {
    let r;
    try { r = await deps.runner.run(env, "aws", [...args, "--output", "json"], { timeoutMs: 120000 }); } catch (e) { out.problems.push(`${label}: ${e.message}`); return null; }
    if (r.code !== 0) { out.problems.push(`${label}: ${firstLine(r.stderr)}`); return null; }
    try { return JSON.parse(r.stdout || "{}"); } catch { out.problems.push(`${label}: could not read the response`); return null; }
  };
  const [ec2, ssm] = await Promise.all([
    call("EC2", ["ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=pending,running,stopping,stopped"]),
    call("SSM", ["ssm", "describe-instance-information"]),
  ]);
  if (!ec2) throw new Error(out.problems.join("; ") || "could not list EC2 instances");
  const ping = new Map(((ssm && ssm.InstanceInformationList) || []).map((i) => [i.InstanceId, i.PingStatus]));
  const needle = out.q.toLowerCase();
  const all = [];
  for (const rsv of ec2.Reservations || []) {
    for (const i of rsv.Instances || []) {
      const tag = (i.Tags || []).find((t) => t.Key === "Name");
      all.push({ id: i.InstanceId, name: tag ? tag.Value : "", state: (i.State && i.State.Name) || "", ip: i.PrivateIpAddress || "",
        ssm: ssm ? ping.get(i.InstanceId) || "not managed" : "" });
    }
  }
  // How many live instances carry each Name tag, so the UI can warn that a
  // tag is shared before it is picked.
  const count = new Map();
  for (const i of all) if (i.name) count.set(i.name, (count.get(i.name) || 0) + 1);
  const hits = all.filter((i) => !needle || i.name.toLowerCase().includes(needle) || i.id.toLowerCase().includes(needle))
    .map((i) => ({ ...i, sameName: i.name ? count.get(i.name) : 0 }));
  hits.sort((a, b) => (a.state === "running" ? 0 : 1) - (b.state === "running" ? 0 : 1) || a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  out.total = hits.length;
  out.instances = hits.slice(0, 200);
  return out;
}

// The instances the editor's bastion and via dropdowns offer: running EC2
// instances that SSM reports Online, sorted by Name tag. Read-only.
async function listSsmInstances(deps, client, account) {
  const found = await searchInstances(deps, client, account, "");
  const items = found.instances.filter((i) => i.state === "running" && i.ssm === "Online")
    .sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  return { account: account.name, instances: items, problems: found.problems };
}

// Cluster search for the editor's Discover button next to a cluster name
// field (EKS, AKS, GKE): the account's clusters whose name contains the
// search text, ignoring case, with what helps pick one (status, version,
// whether the API server is private; resource group or location to fill
// in). Read-only: eks list-clusters + describe-cluster, az aks list,
// gcloud container clusters list.
async function searchClusters(deps, client, account, q) {
  const cloud = cloudOf(account);
  if (cloud === "oci") throw new Error("cluster search is for AWS, Azure and Google Cloud accounts");
  const who = cloud === "aws" ? await whoAmI(deps, client, account) : await whoAmICloud(deps, client, account);
  if (!who.ok) throw new Error(`sign in to ${account.name} first (${who.reason})`);
  const env = cloudEnv(deps, client, account);
  const tool = cloud === "aws" ? "aws" : CLOUD_TOOL[cloud];
  const out = { account: account.name, cloud, q: String(q || "").trim(), clusters: [], total: 0, problems: [] };
  const call = async (label, args) => {
    let r;
    try { r = await deps.runner.run(env, tool, args, { timeoutMs: 120000 }); } catch (e) { out.problems.push(`${label}: ${e.message}`); return null; }
    if (r.code !== 0) { out.problems.push(`${label}: ${firstLine(r.stderr)}`); return null; }
    const v = parseJSON(r.stdout || "null", null);
    if (!v) out.problems.push(`${label}: could not read the response`);
    return v;
  };
  const needle = out.q.toLowerCase();
  const hit = (name) => !needle || String(name || "").toLowerCase().includes(needle);
  let all = [];
  if (cloud === "aws") {
    const list = await call("EKS", ["eks", "list-clusters", "--output", "json"]);
    if (!list) throw new Error(out.problems.join("; ") || "could not list EKS clusters");
    const names = (list.clusters || []).filter(hit).sort();
    out.total = names.length;
    // Describe only the first few matches: one call each.
    const shown = names.slice(0, 25);
    all = await Promise.all(shown.map(async (name) => {
      const d = await call(name, ["eks", "describe-cluster", "--name", name, "--output", "json"]);
      const c = (d && d.cluster) || {};
      const v = c.resourcesVpcConfig || {};
      return { name, status: c.status || "", version: c.version || "",
        private: d ? !!v.endpointPrivateAccess : null, public: d ? !!v.endpointPublicAccess : null };
    }));
    out.clusters = all;
    return out;
  }
  if (cloud === "azure") {
    const list = await call("AKS", ["aks", "list", ...azSub(account), "--output", "json"]);
    if (!list) throw new Error(out.problems.join("; ") || "could not list AKS clusters");
    all = list.filter((c) => hit(c.name)).map((c) => ({ name: c.name, resource_group: c.resourceGroup || "",
      status: (c.powerState && c.powerState.code) || c.provisioningState || "", version: c.kubernetesVersion || "",
      private: !!(c.apiServerAccessProfile && c.apiServerAccessProfile.enablePrivateCluster), location: c.location || "" }));
  } else {
    const list = await call("GKE", ["container", "clusters", "list", "--project", account.project, "--format", "json"]);
    if (!list) throw new Error(out.problems.join("; ") || "could not list GKE clusters");
    all = list.filter((c) => hit(c.name)).map((c) => ({ name: c.name, location: c.location || "", status: c.status || "",
      version: c.currentMasterVersion || "", private: !!gkePrivateEndpoint(c) }));
  }
  all.sort((a, b) => a.name.localeCompare(b.name) || String(a.resource_group || a.location).localeCompare(String(b.resource_group || b.location)));
  out.total = all.length;
  out.clusters = all.slice(0, 200);
  return out;
}

async function discover(deps, client, account) {
  if (cloudOf(account) !== "aws") return discoverCloud(deps, client, account);
  const who = await whoAmI(deps, client, account);
  if (!who.ok) throw new Error(`sign in to ${account.name} first (${who.reason})`);
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  const out = { account: account.name, cloud: "aws", servers: [], databases: [], clusters: [], problems: [] };
  const call = async (label, args) => {
    let r;
    try { r = await deps.runner.run(env, "aws", [...args, "--output", "json"], { timeoutMs: 120000 }); } catch (e) { out.problems.push(`${label}: ${e.message}`); return null; }
    if (r.code !== 0) { out.problems.push(`${label}: ${firstLine(r.stderr)}`); return null; }
    try { return JSON.parse(r.stdout || "{}"); } catch { out.problems.push(`${label}: could not read the response`); return null; }
  };
  const existing = resourcesIn(client, account.name);
  const taken = new Set(existing.map((r) => r.name));
  const push = (list, resource, detail, note, added) => {
    resource.name = toResourceName(resource.name, taken);
    list.push({ type: resource.type, name: resource.name, detail, note: note || "", added, resource: { ...resource, account: account.name } });
  };

  const [ec2, ssm, dbs, dbClusters, eks] = await Promise.all([
    call("EC2", ["ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=running"]),
    call("SSM", ["ssm", "describe-instance-information"]),
    call("RDS", ["rds", "describe-db-instances"]),
    call("Aurora", ["rds", "describe-db-clusters"]),
    call("EKS", ["eks", "list-clusters"]),
  ]);

  const managed = new Map();
  for (const i of (ssm && ssm.InstanceInformationList) || []) managed.set(i.InstanceId, i.PingStatus);
  for (const resv of (ec2 && ec2.Reservations) || []) {
    for (const i of resv.Instances || []) {
      const tag = (i.Tags || []).find((t) => t.Key === "Name");
      const status = managed.get(i.InstanceId) || "not managed";
      push(out.servers, { type: "ec2", name: tag ? tag.Value : i.InstanceId, instance_id: i.InstanceId },
        [i.InstanceId, tag ? tag.Value : "", i.PrivateIpAddress || ""].filter(Boolean).join("  "),
        status === "Online" ? "" : `SSM: ${status}`, existing.some((r) => r.type === "ec2" && (r.instance_id === i.InstanceId || (tag && r.instance_name === tag.Value))));
    }
  }
  // Without IAM auth the password comes from Secrets Manager: the
  // RDS-managed master secret when there is one, else the user fills it in.
  const rds = (id, endpoint, port, engine, iam, secret) => {
    const r = { type: "rds", name: id, endpoint, port, engine };
    if (!iam) Object.assign(r, { db_auth: "secret", secret_id: secret || "" });
    push(out.databases, r, `${endpoint}:${port}  ${engine}${iam ? "  IAM auth" : ""}`, iam || secret ? "" : "fill in secret_id",
      existing.some((x) => x.endpoint === endpoint));
  };
  for (const c of (dbClusters && dbClusters.DBClusters) || []) {
    if (!c.Endpoint) continue;
    rds(c.DBClusterIdentifier, c.Endpoint, c.Port, c.Engine, !!c.IAMDatabaseAuthenticationEnabled, c.MasterUserSecret && c.MasterUserSecret.SecretArn);
  }
  for (const d of (dbs && dbs.DBInstances) || []) {
    if (d.DBClusterIdentifier || !d.Endpoint) continue; // Aurora members are reached through their cluster
    rds(d.DBInstanceIdentifier, d.Endpoint.Address, d.Endpoint.Port, d.Engine, !!d.IAMDatabaseAuthenticationEnabled, d.MasterUserSecret && d.MasterUserSecret.SecretArn);
  }
  for (const name of (eks && eks.clusters) || []) {
    push(out.clusters, { type: "eks", name, cluster: name }, name, "", existing.some((r) => r.type === "eks" && r.cluster === name));
  }
  return out;
}

// ---------------------------------------------------------------------------
// 5d. Terminal and shell choice
//
// Two settings, saved in <home>/settings.json (and shown in the UI under
// Settings, Terminal):
//  - terminal: the window the UI's Connect and Sign in buttons open.
//  - shell:    the shell `kube` opens with KUBECONFIG set.
// "auto" keeps the built-in behaviour. Planning is kept separate from
// starting processes so every platform's choices can be tested anywhere.
// ---------------------------------------------------------------------------

const TERMINAL_CHOICES = {
  win32: [["auto", "Windows Terminal if installed, else the default console window"], ["windows-terminal", "Windows Terminal"],
    ["console", "Default console window (a new window each time)"]],
  darwin: [["auto", "Terminal"], ["iterm", "iTerm2"]],
  linux: [["auto", "System default (Windows Terminal when running in WSL)"], ["windows-terminal", "Windows Terminal (when running in WSL)"],
    ["gnome-terminal", "GNOME Terminal"], ["konsole", "Konsole"], ["xterm", "xterm"]],
};
const SHELL_CHOICES = {
  win32: [["auto", "PowerShell 7 if installed, else Windows PowerShell"], ["pwsh", "PowerShell 7"], ["powershell", "Windows PowerShell 5.1"],
    ["cmd", "Command Prompt"], ["git-bash", "Git Bash"], ["wsl", "WSL (bash in a Linux distribution)"]],
  darwin: [["auto", "Your login shell"], ["zsh", "zsh"], ["bash", "bash"]],
  linux: [["auto", "Your login shell"], ["bash", "bash"], ["zsh", "zsh"]],
};
const platformKey = (p) => (p === "win32" || p === "darwin" ? p : "linux");
// The environments offered for accounts, in order. prod: connections ask
// for a reason and are marked production.
const DEFAULT_ENVIRONMENTS = [{ name: "dev" }, { name: "test" }, { name: "uat" }, { name: "staging" }, { name: "prod", prod: true }];
// kube_prompt: short = [cluster] folder$ ; full = [cluster] then your own
// prompt; off = your own prompt unchanged (the window title still says it).
const KUBE_PROMPTS = ["short", "full", "off"];
// wt_window: tabs = every Connect is a tab in one Windows Terminal window;
// new = a new Windows Terminal window each time.
const WT_WINDOWS = ["tabs", "new"];
// wt_reuse: switch = Connect to something already open in a tab of the
// Wayfinder window switches to that tab; new-tab = always a new tab.
const WT_REUSE = ["switch", "new-tab"];
const DEFAULT_SETTINGS = { terminal: "auto", shell: "auto", wsl_distro: "", kube_prompt: "short", wt_window: "tabs", wt_reuse: "switch", environments: DEFAULT_ENVIRONMENTS, groups: null, doctor_on_start: true };
// A WSL distribution name as `wsl.exe -l` shows it; "" is the default one.
const WSL_DISTRO = /^$|^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function checkEnvironments(list) {
  if (!Array.isArray(list) || !list.length) throw new Error("environments must be a list with at least one entry");
  if (list.length > 30) throw new Error("at most 30 environments");
  const seen = new Set();
  return list.map((e, i) => {
    const name = isObj(e) && typeof e.name === "string" ? e.name.trim().toLowerCase() : "";
    if (!/^[a-z0-9][a-z0-9_-]{0,23}$/.test(name)) throw new Error(`environment ${i + 1}: use 1-24 lowercase letters, digits, dashes or underscores`);
    if (seen.has(name)) throw new Error(`environment "${name}" is listed twice`);
    seen.add(name);
    // prod and production are always production.
    return name === "prod" || name === "production" || e.prod === true ? { name, prod: true } : { name };
  });
}

// The resource groups offered in the resource editor. null until the list
// is first saved: the UI then starts from the groups resources already use.
// Names keep their case ("Web tier") but must differ in more than case.
function checkGroups(list) {
  if (!Array.isArray(list)) throw new Error("groups must be a list of names");
  if (list.length > 200) throw new Error("at most 200 groups");
  const seen = new Set();
  return list.map((g, i) => {
    const name = typeof g === "string" ? g.trim().replace(/\s+/g, " ") : "";
    if (!name || name.length > 40 || /[\u0000-\u001f\u007f]/.test(name)) throw new Error(`group ${i + 1}: use 1-40 characters`);
    if (seen.has(name.toLowerCase())) throw new Error(`group "${name}" is listed twice`);
    seen.add(name.toLowerCase());
    return name;
  });
}

// Groups the resources of these clients use, A-Z.
function groupsInUse(clients) {
  const out = new Map();
  for (const c of clients) for (const r of c.resources || []) {
    const g = typeof r.group === "string" ? r.group.trim().replace(/\s+/g, " ") : "";
    if (g && g.length <= 40 && !out.has(g.toLowerCase())) out.set(g.toLowerCase(), g);
  }
  return [...out.values()].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
}

// Add groups that a saved or imported client brings to the list, so the
// editor offers them next time. If the list was never saved, it starts as
// every group in use. Groups someone removed from the list are not put back
// unless a client newly uses them.
function rememberGroups(home, names) {
  const s = loadSettings(home);
  let list = s.groups;
  if (list === null) list = groupsInUse(loadClientDirLenient(path.join(home, "clients")).clients);
  const have = new Set(list.map((g) => g.toLowerCase()));
  const add = groupsInUse([{ resources: names.map((group) => ({ group })) }]).filter((g) => !have.has(g.toLowerCase()));
  if (s.groups !== null && !add.length) return s.groups;
  return saveSettings(home, { groups: [...list, ...add].slice(0, 200) }).groups;
}

function loadSettings(home) {
  let v = {};
  try { v = JSON.parse(fs.readFileSync(path.join(home, "settings.json"), "utf8")); } catch { v = {}; }
  const out = { ...DEFAULT_SETTINGS, ...(isObj(v) ? v : {}) };
  try { out.environments = checkEnvironments(out.environments); } catch { out.environments = DEFAULT_ENVIRONMENTS; }
  if (out.groups !== null) { try { out.groups = checkGroups(out.groups); } catch { out.groups = null; } }
  if (typeof out.wsl_distro !== "string" || !WSL_DISTRO.test(out.wsl_distro)) out.wsl_distro = "";
  if (!KUBE_PROMPTS.includes(out.kube_prompt)) out.kube_prompt = "short";
  if (!WT_WINDOWS.includes(out.wt_window)) out.wt_window = "tabs";
  if (!WT_REUSE.includes(out.wt_reuse)) out.wt_reuse = "switch";
  return out;
}

function saveSettings(home, input, platform = process.platform) {
  if (!isObj(input)) throw new Error("settings must be an object");
  const next = { ...loadSettings(home) };
  for (const [k, list] of [["terminal", TERMINAL_CHOICES], ["shell", SHELL_CHOICES]]) {
    if (input[k] === undefined) continue;
    const allowed = list[platformKey(platform)].map((c) => c[0]);
    if (!allowed.includes(input[k])) throw new Error(`${k} must be one of: ${allowed.join(", ")}`);
    next[k] = input[k];
  }
  if (input.wsl_distro !== undefined) {
    const d = input.wsl_distro === "default" ? "" : String(input.wsl_distro).trim();
    if (!WSL_DISTRO.test(d)) throw new Error("wsl_distro must be a WSL distribution name (letters, digits, dot, dash, underscore) or empty for the default");
    next.wsl_distro = d;
  }
  if (input.doctor_on_start !== undefined) {
    if (typeof input.doctor_on_start !== "boolean") throw new Error("doctor_on_start must be true or false");
    next.doctor_on_start = input.doctor_on_start;
  }
  if (input.wt_window !== undefined) {
    if (!WT_WINDOWS.includes(input.wt_window)) throw new Error(`wt_window must be one of: ${WT_WINDOWS.join(", ")}`);
    next.wt_window = input.wt_window;
  }
  if (input.wt_reuse !== undefined) {
    if (!WT_REUSE.includes(input.wt_reuse)) throw new Error(`wt_reuse must be one of: ${WT_REUSE.join(", ")}`);
    next.wt_reuse = input.wt_reuse;
  }
  if (input.kube_prompt !== undefined) {
    if (!KUBE_PROMPTS.includes(input.kube_prompt)) throw new Error(`kube_prompt must be one of: ${KUBE_PROMPTS.join(", ")}`);
    next.kube_prompt = input.kube_prompt;
  }
  if (input.environments !== undefined) next.environments = checkEnvironments(input.environments);
  if (input.groups !== undefined) next.groups = checkGroups(input.groups);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(home, "settings.json"), JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  return next;
}

// Git Bash's bash.exe. Not plain `bash`: on Windows that is often WSL's.
function findGitBash(find, getenv = (k) => process.env[k]) {
  const roots = [getenv("ProgramFiles") || "C:\\Program Files", getenv("ProgramFiles(x86)"), getenv("LOCALAPPDATA") && path.win32.join(getenv("LOCALAPPDATA"), "Programs")].filter(Boolean);
  const candidates = roots.map((r) => path.win32.join(r, "Git", "bin", "bash.exe"));
  const git = find("git");
  if (git) candidates.unshift(path.win32.join(path.win32.dirname(path.win32.dirname(git)), "bin", "bash.exe"));
  return candidates.find((c) => find.exists(c)) || null;
}

// The WSL shell. Its startup file reads the engineer's own ~/.bashrc, then
// makes kubectl, helm, k9s, kubelogin and aws run the Windows programs
// (through WSL interop) and az and gcloud run through cmd.exe. Those are
// the tools Wayfinder signed in, and on Windows they reach Wayfinder's
// tunnels on 127.0.0.1, which Linux tools in WSL 2 usually cannot.
// `command kubectl` still runs a Linux kubectl if one is installed.
// Bash prompt for a Wayfinder Kubernetes shell (WSL, Linux, macOS bash):
// keeps the engineer's own prompt and puts the cluster in front of it,
// white on red for production, cyan otherwise, and sets the window title
// on every prompt (after the engineer's own title, so it stays).
const BASH_PROMPT = String.raw`wf_ctx="${"$"}{WAYFINDER_LABEL:-$WAYFINDER_CONTEXT}"
wf_ctx="${"$"}{wf_ctx//[^A-Za-z0-9._-]/}"
wf_title="${"$"}{WAYFINDER_TITLE//[^A-Za-z0-9 ._():-]/}"
[ -n "$wf_title" ] || wf_title="$wf_ctx"
if [ "$WAYFINDER_PROD" = 1 ]; then wf_c='\[\e[1;37;41m\]'; else wf_c='\[\e[1;36m\]'; fi
wf_tag="$wf_c[$wf_ctx${"$"}{WAYFINDER_PROD:+ PROD}]\[\e[0m\]"
case "$WAYFINDER_PROMPT" in
  off) PS1="${"$"}{PS1:-\\w\\$ }\[\e]0;$wf_title\a\]" ;;
  full) PS1="$wf_tag ${"$"}{PS1:-\\w\\$ }\[\e]0;$wf_title\a\]" ;;
  *) PS1="$wf_tag \W\$ \[\e]0;$wf_title\a\]" ;;
esac
printf '\033]0;%s\007' "$wf_title"
unset wf_ctx wf_title wf_c wf_tag`;

// The Linux/macOS bash startup file: the engineer's ~/.bashrc, then the prompt.
const KUBE_BASHRC = `# Written by Wayfinder for its Kubernetes shell. Rewritten on every use.
[ -f ~/.bashrc ] && . ~/.bashrc
${BASH_PROMPT}
`;

const WSL_BASHRC = String.raw`# Written by Wayfinder for its WSL shell. Rewritten on every use.
[ -f ~/.bashrc ] && . ~/.bashrc
wf_has() { command -v "$1" >/dev/null 2>&1; }
wf_has kubectl.exe && kubectl() { kubectl.exe "$@"; }
wf_has helm.exe && helm() { helm.exe "$@"; }
wf_has k9s.exe && k9s() { k9s.exe "$@"; }
wf_has kubelogin.exe && kubelogin() { kubelogin.exe "$@"; }
wf_has aws.exe && aws() { aws.exe "$@"; }
if wf_has cmd.exe; then
  az() { ( cd "$WAYFINDER_WINDIR" 2>/dev/null; cmd.exe /d /c az "$@" ); }
  gcloud() { ( cd "$WAYFINDER_WINDIR" 2>/dev/null; cmd.exe /d /c gcloud "$@" ); }
fi
unset -f wf_has
${BASH_PROMPT}
echo "Wayfinder: kubectl, helm, k9s, kubelogin, aws, az and gcloud here run the Windows tools, so kubectl uses this connection's sign-in and tunnel."
`;

// Variables a Wayfinder shell gets that hold Windows paths. In WSL they are
// passed with /p, so WSL sees /mnt/c/... and Windows tools started from WSL
// get the Windows path back.
const WSL_PATH_VARS = new Set(["KUBECONFIG", "AZURE_CONFIG_DIR", "AZURE_EXTENSION_DIR", "CLOUDSDK_CONFIG", "WAYFINDER_RCFILE", "WAYFINDER_WINDIR"]);

// The WSLENV value that shares names with WSL (and back with Windows tools
// started from it), added to any WSLENV already set.
function wslenvFor(names, existing = "") {
  const have = new Set(String(existing || "").split(":").filter(Boolean).map((e) => e.split("/")[0]));
  const add = [...names].filter((n) => !have.has(n)).map((n) => (WSL_PATH_VARS.has(n) ? `${n}/p` : n));
  return [...String(existing || "").split(":").filter(Boolean), ...add].join(":");
}

// Works out how to start the chosen shell. find(name) returns a program's
// path or null; find.exists(path) says whether a file exists. options.wslDistro
// picks the WSL distribution ("" for the default one).
function planShell(platform, choice, label, find, getenv = (k) => process.env[k], options = {}) {
  const safe = String(options.label || label).replace(/[^A-Za-z0-9._-]/g, "");
  const title = cleanTitle(options.title) || `wayfinder: ${safe}`;
  const style = KUBE_PROMPTS.includes(options.prompt) ? options.prompt : "short";
  const prod = !!options.prod;
  const tag = `[${safe}${prod ? " PROD" : ""}]`;
  // PowerShell: the cluster in front of the prompt, white on red for
  // production; the title is set again on every prompt so tools cannot
  // leave their own.
  const where = style === "full" ? "(Get-Location)" : "(Split-Path -Leaf (Get-Location))";
  const ps = (file) => ({ file, args: ["-NoLogo", "-NoExit", "-Command", style === "off" ? `$host.UI.RawUI.WindowTitle = '${title}'` :
    `$host.UI.RawUI.WindowTitle = '${title}'; function global:prompt { $host.UI.RawUI.WindowTitle = '${title}'; ` +
    `Write-Host '${tag}' -NoNewline -ForegroundColor ${prod ? "White -BackgroundColor DarkRed" : "Cyan"}; ' ' + ${where} + '> ' }`], env: {} });
  if (platformKey(platform) === "win32") {
    const cmd = () => ({ file: getenv("ComSpec") || "cmd.exe", args: ["/k", style === "off" ? `title ${title}` : `title ${title}& prompt $E[${prod ? "1;37;41" : "1;36"}m${tag}$E[0m $P$G`], env: {} });
    switch (choice) {
      case "pwsh": { const f = find("pwsh"); if (!f) throw new Error("PowerShell 7 (pwsh) is not installed"); return ps(f); }
      case "powershell": { const f = find("powershell"); if (!f) throw new Error("Windows PowerShell was not found"); return ps(f); }
      case "cmd": return cmd();
      case "git-bash": {
        const f = findGitBash(find, getenv);
        if (!f) throw new Error("Git Bash was not found (install Git for Windows)");
        // CHERE_INVOKING keeps Git Bash in the current folder.
        return { file: f, args: ["--login", "-i"], env: { CHERE_INVOKING: "1", MSYS2_PATH_TYPE: "inherit" } };
      }
      case "wsl": {
        const f = find("wsl");
        if (!f) throw new Error("WSL was not found (install it with: wsl --install)");
        const distro = options.wslDistro || "";
        if (!WSL_DISTRO.test(distro)) throw new Error(`not a WSL distribution name: ${distro}`);
        const tmp = getenv("TEMP") || getenv("TMP") || path.win32.join(getenv("LOCALAPPDATA") || "C:\\Windows", "Temp");
        const rcfile = path.win32.join(tmp, "wayfinder-wsl.bashrc");
        // The startup file's path arrives in WSL through WSLENV (see
        // wslenvFor), already translated to WSL's own form.
        return { file: f, args: [...(distro ? ["--distribution", distro] : []), "--cd", "~", "--exec", "bash", "-c", 'exec bash --rcfile "$WAYFINDER_RCFILE" -i'],
          env: { WAYFINDER_RCFILE: rcfile, WAYFINDER_WINDIR: tmp }, files: { [rcfile]: WSL_BASHRC }, wsl: true };
      }
      default: { const f = find("pwsh") || find("powershell"); return f ? ps(f) : cmd(); }
    }
  }
  // bash gets Wayfinder's startup file (see KUBE_BASHRC); other shells only
  // get the window title.
  const rcDir = path.posix.join(getenv("TMPDIR") || "/tmp", `wayfinder-${typeof process.getuid === "function" ? process.getuid() : "u"}`);
  const bash = (file) => {
    const rc = path.posix.join(rcDir, "kube.bashrc");
    return { file, args: ["--rcfile", rc, "-i"], env: {}, files: { [rc]: KUBE_BASHRC }, dirs: [rcDir] };
  };
  if (choice === "bash" || choice === "zsh") {
    const f = find(choice);
    if (!f) throw new Error(`${choice} is not installed`);
    return choice === "bash" ? bash(f) : { file: f, args: ["-i"], env: {} };
  }
  const sh = getenv("SHELL") || "/bin/sh";
  return /(^|\/)bash$/.test(sh) ? bash(sh) : { file: sh, args: [], env: {} };
}

// Window titles: letters, digits, spaces and . _ - ( ) [ ] : only, so they
// are safe on every command line that carries them.
function cleanTitle(t) {
  return String(t || "").replace(/[^A-Za-z0-9 ._()[\]:-]/g, "").replace(/\s+/g, " ").trim().slice(0, 80);
}

// Which Windows Terminal window gets the tab: one named "wayfinder" window
// that collects every connection as a tab (made the first time), or a new
// window each time.
const wtWindow = (options) => (options.tabs ? "wayfinder" : "new");

// Windows Terminal tab look: a fixed title (programs in the tab cannot
// change it) and a red tab for production.
function wtLook(options) {
  const title = cleanTitle(options.title) || "Wayfinder";
  return ["--title", title, "--suppressApplicationTitle", ...(options.prod ? ["--tabColor", "#C42B1C"] : [])];
}

// Works out how to open a new terminal window running Wayfinder with args.
// Returns { file, args, verbatim } for child_process.spawn.
// options.profile (Windows Terminal only) opens the tab with that profile,
// so it gets the profile's font and colours.
function planTerminal(platform, choice, node, script, args, home, find, options = {}) {
  const key = platformKey(platform);
  if (key === "win32") {
    if (choice === "windows-terminal") {
      const wt = find("wt");
      if (!wt) throw new Error("Windows Terminal (wt.exe) was not found; pick another terminal in Settings");
      // Windows Terminal may reuse a running instance that does not see this
      // process's environment, so the Wayfinder folder goes on the command line.
      if (/[;"]/.test(home)) throw new Error("the Wayfinder folder path has characters Windows Terminal cannot pass on");
      const profile = options.profile && !/[;"]/.test(options.profile) ? ["--profile", options.profile] : [];
      // The tab starts in the folder Wayfinder was started from, not the
      // profile's starting folder (often the home folder).
      const dir = options.cwd && !/[;"]/.test(options.cwd) ? ["--startingDirectory", options.cwd] : [];
      return { file: wt, args: ["-w", wtWindow(options), "new-tab", ...profile, ...dir, ...wtLook(options), node, script, "--home", home, ...args], verbatim: false };
    }
    const q = (s) => `"${s}"`;
    return { file: "cmd.exe", args: ["/d", "/s", "/c", `"start "${cleanTitle(options.title) || "Wayfinder"}" ${q(node)} ${q(script)} ${args.map(q).join(" ")}"`], verbatim: true, comspec: true };
  }
  const sh = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  if (choice === "wsl-wt") {
    // Windows Terminal starts the tab with wsl.exe, which does not carry
    // this process's environment, so a one-use script (it deletes itself)
    // sets PATH and the Wayfinder folder and runs the command.
    const launcher = options.launcher;
    if (!launcher || /[\s;"']/.test(launcher)) throw new Error("the Wayfinder folder path has characters Windows Terminal cannot pass on");
    if (!WSL_DISTRO.test(options.distro || "")) throw new Error("unknown WSL distribution");
    const keep = Object.entries(options.keepEnv || {}).filter(([k, v]) => /^[A-Z_][A-Z0-9_]*$/.test(k) && typeof v === "string").map(([k, v]) => ` ${k}=${sh(v)}`).join("");
    const body = ["#!/bin/sh", 'rm -f "$0"', `export PATH=${sh(options.path || "/usr/local/bin:/usr/bin:/bin")} WAYFINDER_HOME=${sh(home)}${keep}`,
      `cd ${sh(options.cwd || home)} 2>/dev/null`, `exec ${sh(node)} ${sh(script)} --home ${sh(home)} ${args.map(sh).join(" ")}`, ""].join("\n");
    const profile = options.profile && !/[;"]/.test(options.profile) ? ["--profile", options.profile] : [];
    return { file: options.wt, args: ["-w", wtWindow(options), "new-tab", ...profile, ...wtLook(options), "wsl.exe", "--distribution", options.distro, "--exec", "/bin/sh", launcher],
      verbatim: false, files: { [launcher]: body } };
  }
  const line = `WAYFINDER_HOME=${sh(home)} ${sh(node)} ${sh(script)} ${args.join(" ")}`;
  if (key === "darwin") {
    if (choice === "iterm") {
      return { file: "osascript", args: ["-e", 'tell application "iTerm" to create window with default profile',
        "-e", `tell application "iTerm" to tell current session of current window to write text ${JSON.stringify(line)}`,
        "-e", 'tell application "iTerm" to activate'], verbatim: false };
    }
    return { file: "osascript", args: ["-e", `tell application "Terminal" to do script ${JSON.stringify(line)}`, "-e", 'tell application "Terminal" to activate'], verbatim: false };
  }
  if (choice === "windows-terminal") choice = "auto"; // outside WSL: no Windows Terminal
  const t = cleanTitle(options.title) || "Wayfinder";
  const named = { "gnome-terminal": ["--title", t, "--", node, script, ...args], konsole: ["-p", `tabtitle=${t}`, "-e", node, script, ...args], xterm: ["-T", t, "-e", node, script, ...args] };
  if (named[choice]) {
    const f = find(choice);
    if (!f) throw new Error(`${choice} is not installed; pick another terminal in Settings`);
    return { file: f, args: named[choice], verbatim: false };
  }
  const gt = find("gnome-terminal");
  const term = find("x-terminal-emulator") || gt || find("konsole") || find("xterm");
  if (!term) throw new Error("no terminal program found; run the command yourself: node wayfinder.cjs " + args.join(" "));
  return { file: term, args: term === gt ? ["--", node, script, ...args] : ["-e", node, script, ...args], verbatim: false };
}

// lookPath, plus Windows Terminal's app alias, which stat() cannot read.
function findProgram(name) {
  const p = lookPath(name);
  if (p) return p;
  if (IS_WINDOWS && name === "wt" && process.env.LOCALAPPDATA) {
    // Store installs only leave app execution aliases, which stat() cannot
    // read; look for the alias itself (lstat, or the folder listing).
    const apps = path.join(process.env.LOCALAPPDATA, "Microsoft", "WindowsApps");
    for (const alias of [path.join(apps, "wt.exe"), path.join(apps, "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "wt.exe"),
      path.join(apps, "Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe", "wt.exe")]) {
      try { fs.lstatSync(alias); return alias; } catch { /* keep looking */ }
    }
    try { if (fs.readdirSync(apps).some((n) => n.toLowerCase() === "wt.exe")) return path.join(apps, "wt.exe"); } catch { /* no folder */ }
  }
  // Wayfinder running inside WSL: Windows Terminal through WSL interop. The
  // Windows folders are on PATH; the Store alias is a reparse point that
  // stat() cannot follow, so lstat() it.
  if (!IS_WINDOWS && name === "wt" && inWsl()) {
    for (const d of (process.env.PATH || "").split(":").filter((x) => x.startsWith("/mnt/"))) {
      const f = path.join(d, "wt.exe");
      try { fs.lstatSync(f); return f; } catch { /* keep looking */ }
    }
  }
  if (IS_WINDOWS && name === "pwsh") {
    const p7 = path.join(process.env.ProgramFiles || "C:\\Program Files", "PowerShell", "7", "pwsh.exe");
    if (fs.existsSync(p7)) return p7;
  }
  return null;
}
// True when this Linux is WSL (Wayfinder run with node inside WSL).
let wslCache;
function inWsl() {
  if (wslCache === undefined) {
    let v = "";
    try { v = fs.readFileSync("/proc/version", "utf8"); } catch { /* not Linux */ }
    wslCache = process.platform === "linux" && (!!process.env.WSL_DISTRO_NAME || /microsoft/i.test(v));
  }
  return wslCache;
}

findProgram.exists = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } };

// Opens a new terminal window running a Wayfinder command, for the UI's
// Connect and Sign in buttons. Arguments are restricted to names and flags,
// so nothing in them can be interpreted by the shell that starts the window.
const SAFE_ARG = /^[A-Za-z0-9][A-Za-z0-9._-]*$|^--[a-z-]+$/;
// Current settings and the choices on this platform, marking programs that
// are not installed.
function settingsView(home, platform = process.platform, find = findProgram, distros = listWslDistros) {
  const key = platformKey(platform);
  const wslDistros = key === "win32" && find("wsl") ? distros(find("wsl")) : [];
  const have = (kind, v) => {
    if (v === "wsl") return wslDistros.length > 0;
    if (v === "auto" || v === "cmd" || v === "console") return true;
    if (v === "git-bash") return !!findGitBash(find);
    if (v === "windows-terminal") return !!find("wt");
    if (v === "iterm") return true;
    return !!find(v);
  };
  const list = (kind, choices) => choices[key].map(([value, label]) => ({ value, label, found: have(kind, value) }));
  const settings = loadSettings(home);
  // Which window a WSL Kubernetes connection opens, so it can be checked.
  let wslWindow = "";
  if ((key === "win32" && settings.shell === "wsl") || (key === "linux" && inWsl())) {
    try { wslWindow = windowFor(settings, "kube", platform, find).note; } catch (e) { wslWindow = e.message; }
  }
  return { platform: key, settings, terminal: list("terminal", TERMINAL_CHOICES), shell: list("shell", SHELL_CHOICES), wslDistros, wslWindow };
}

// Installed WSL distributions, by name. Docker Desktop's internal ones
// cannot host a shell, so they are left out.
function parseWslList(buf) {
  // wsl.exe writes UTF-16 unless WSL_UTF8=1 is set.
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf));
  const text = b.length > 1 && b.indexOf(0) !== -1 ? b.toString("utf16le") : b.toString("utf8");
  return text.replace(/^\uFEFF/, "").split(/\r?\n/).map((l) => l.replace(/\0/g, "").trim())
    .filter((n) => n && WSL_DISTRO.test(n) && !/^docker-desktop/i.test(n));
}

// The window the UI opens for a connection. A Kubernetes connection with
// the WSL shell opens in Windows Terminal with the distribution's own
// profile when Windows Terminal is installed, so it looks like the
// engineer's usual WSL terminal (font, colours). The default console
// window (conhost) would use the small legacy console font instead.
// note says in words which window it is, for the Connect message and
// `settings`, so a wrong-looking window can be explained.
function windowFor(settings, action, platform = process.platform, find = findProgram, wt = realWt) {
  const plain = (note) => ({ choice: settings.terminal, options: {}, note });
  // Wayfinder itself running inside WSL: every window (Connect, Sign in)
  // opens as a Windows Terminal tab running wsl.exe in this distribution,
  // with its profile, instead of an X terminal through WSLg (bitmap font).
  if (platformKey(platform) === "linux" && wt.inWsl() && (settings.terminal === "auto" || settings.terminal === "windows-terminal")) {
    const wtPath = find("wt");
    const distro = wt.wslDistro();
    if (!wtPath || !distro) {
      if (settings.terminal === "windows-terminal") throw new Error("Windows Terminal (wt.exe) was not found from WSL; check that Windows interop and appendWindowsPath are on, or pick another terminal in Settings");
      return { choice: "auto", options: {}, note: "Windows Terminal (wt.exe) was not found from WSL, so a Linux terminal window opened through WSLg" };
    }
    const profile = wslProfileName(distro, wt.profiles());
    return { choice: "wsl-wt", options: { wt: wtPath, distro, profile }, wt: wtPath, distro, profile,
      note: profile ? `Windows Terminal, profile "${profile}"` : `Windows Terminal, default profile (no profile found for WSL distribution ${distro})` };
  }
  if (platformKey(platform) !== "win32" || settings.terminal === "console") return plain("");
  const wtPath = find("wt");
  if (action !== "kube" || settings.shell !== "wsl") {
    // "auto" on Windows: Windows Terminal when installed, so Connect opens
    // tabs in one window (wt_window) instead of a new console window each
    // time; else the default console window.
    // The tab opens with the Windows Terminal profile of the chosen shell
    // (PowerShell, Command Prompt, ...), so its icon, name and colours match
    // it rather than Windows Terminal's default profile.
    if (wtPath && (settings.terminal === "auto" || settings.terminal === "windows-terminal")) {
      const profile = shellProfileName(settings.shell, wt.profiles(), find);
      return { choice: "windows-terminal", options: { profile }, note: "" };
    }
    return plain("");
  }
  if (!wtPath) {
    return plain("Windows Terminal (wt.exe) was not found, so WSL opened in the plain console window, which uses the small console font. " +
      "Install Windows Terminal (Microsoft Store or winget install Microsoft.WindowsTerminal) to get your WSL profile's font.");
  }
  const distro = settings.wsl_distro || wt.defaultDistro() || "";
  const profiles = wt.profiles();
  const profile = wslProfileName(distro, profiles);
  return { choice: "windows-terminal", options: { profile }, wt: wtPath, distro, profile,
    note: profile ? `Windows Terminal, profile "${profile}"` :
      `Windows Terminal, default profile (no Windows Terminal profile found for ${distro ? "WSL distribution " + distro : "your default WSL distribution"})` };
}

// The Windows Terminal profile for a distribution: the one Windows Terminal
// made for it (named after it), else a profile whose name or command line
// mentions it.
function wslProfileName(distro, profiles) {
  if (!distro) return "";
  const shown = (profiles || []).filter((p) => isObj(p) && typeof p.name === "string" && !p.hidden);
  const lc = distro.toLowerCase();
  const exact = shown.find((p) => p.name.toLowerCase() === lc);
  if (exact) return exact.name;
  const wsl = shown.find((p) => typeof p.commandline === "string" && new RegExp(`wsl(\\.exe)?\\s.*(-d|--distribution)\\s+"?${lc.replace(/[.]/g, "\\.")}"?(\\s|$)`, "i").test(p.commandline));
  if (wsl) return wsl.name;
  const norm = (x) => x.toLowerCase().replace(/[^a-z0-9]/g, "");
  const named = shown.find((p) => typeof p.source === "string" && /wsl|canonical/i.test(p.source) && norm(p.name).startsWith(norm(distro)));
  if (named) return named.name;
  // Settings not readable: Windows Terminal names WSL profiles after the
  // distribution. Readable but no match: use Windows Terminal's default.
  return shown.length ? "" : distro;
}

// The Windows Terminal profile for a Windows shell choice: found in its
// settings by the built-in profile's id, source or name. Settings not
// readable: the built-in id or name, which Windows Terminal accepts too.
// Readable but no match: "" (Windows Terminal's default profile).
const WT_BUILTIN = {
  powershell: { guid: "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}", name: "Windows PowerShell" },
  cmd: { guid: "{0caa0dad-35be-5f56-a8ff-afceeeaa6101}", name: "Command Prompt" },
  pwsh: { source: "Windows.Terminal.PowershellCore", name: "PowerShell" },
  "git-bash": { source: "Git", name: "Git Bash" },
};
function shellProfileName(shell, profiles, find = findProgram) {
  let kind = shell;
  if (!WT_BUILTIN[kind]) kind = find("pwsh") ? "pwsh" : "powershell"; // auto, or wsl for non-kube windows
  const want = WT_BUILTIN[kind];
  const shown = (profiles || []).filter((p) => isObj(p) && typeof p.name === "string" && p.name && !p.hidden && !/[;"]/.test(p.name));
  if (!shown.length) return want.guid || want.name;
  const lc = (x) => String(x || "").toLowerCase();
  const hit = (want.guid && shown.find((p) => lc(p.guid) === want.guid)) ||
    (want.source && shown.find((p) => lc(p.source) === lc(want.source))) ||
    shown.find((p) => lc(p.name) === lc(want.name)) ||
    (kind === "pwsh" && shown.find((p) => /(^|[\\/\s"])pwsh(\.exe)?("|\s|$)/i.test(p.commandline || ""))) ||
    (kind === "powershell" && shown.find((p) => /(^|[\\/\s"])powershell(\.exe)?("|\s|$)/i.test(p.commandline || ""))) ||
    (kind === "cmd" && shown.find((p) => /(^|[\\/\s"])cmd(\.exe)?("|\s|$)/i.test(p.commandline || "")));
  return hit ? hit.name : "";
}

// Windows Terminal's profiles, from its settings file (Store, preview or
// unpackaged install). Comments in that file are allowed, so they are
// removed before parsing.
function wtProfiles(getenv = (k) => process.env[k]) {
  const local = getenv("LOCALAPPDATA") || (inWsl() ? wslWindowsLocalAppData() : "");
  if (!local) return [];
  const files = [
    path.join(local, "Packages", "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "LocalState", "settings.json"),
    path.join(local, "Packages", "Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe", "LocalState", "settings.json"),
    path.join(local, "Microsoft", "Windows Terminal", "settings.json"),
  ];
  for (const f of files) {
    let text;
    try { text = fs.readFileSync(f, "utf8"); } catch { continue; }
    try {
      const json = JSON.parse(stripJsonComments(text));
      const list = Array.isArray(json.profiles) ? json.profiles : (isObj(json.profiles) && Array.isArray(json.profiles.list) ? json.profiles.list : []);
      return list;
    } catch { return []; }
  }
  return [];
}

// Removes // and /* */ comments and trailing commas outside strings.
function stripJsonComments(text) {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      i = text.indexOf("*/", i + 2);
      if (i === -1) break;
      i++;
    } else {
      out += c;
    }
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

// Inside WSL: Windows' %LOCALAPPDATA% as a /mnt/... path, or "".
let localAppDataCache;
function wslWindowsLocalAppData() {
  if (localAppDataCache !== undefined) return localAppDataCache;
  localAppDataCache = "";
  try {
    const win = childProcess.execFileSync("cmd.exe", ["/d", "/c", "echo %LOCALAPPDATA%"], { cwd: "/mnt/c", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    if (/^[A-Za-z]:\\/.test(win)) localAppDataCache = childProcess.execFileSync("wslpath", ["-u", win], { timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  } catch { /* interop off */ }
  return localAppDataCache;
}

const realWt = { defaultDistro: () => defaultWslDistro(), profiles: () => wtProfiles(), inWsl: () => inWsl(), wslDistro: () => process.env.WSL_DISTRO_NAME || "" };

// The default WSL distribution's name, from the registry.
function defaultWslDistro() {
  const key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss";
  try {
    const q = (k, v) => childProcess.execFileSync("reg", ["query", k, "/v", v], { timeout: 5000, windowsHide: true, stdio: ["ignore", "pipe", "ignore"] }).toString();
    const guid = (q(key, "DefaultDistribution").match(/\{[0-9a-fA-F-]+\}/) || [])[0];
    if (!guid) return "";
    const name = (q(`${key}\\${guid}`, "DistributionName").match(/DistributionName\s+REG_SZ\s+(.+)/) || [])[1];
    return name && WSL_DISTRO.test(name.trim()) ? name.trim() : "";
  } catch {
    return "";
  }
}

// Cached for a minute: the UI asks for settings on every page load.
let wslListCache = { at: 0, list: [] };
function listWslDistros(wsl) {
  if (Date.now() - wslListCache.at < 60000) return wslListCache.list;
  let list = [];
  try {
    list = parseWslList(childProcess.execFileSync(wsl, ["--list", "--quiet"], { timeout: 8000, windowsHide: true, stdio: ["ignore", "pipe", "ignore"] }));
  } catch { /* WSL not set up */ }
  wslListCache = { at: Date.now(), list };
  return list;
}

function launchTerminal(args, env, choice = "auto", options = {}) {
  for (const a of args) if (!SAFE_ARG.test(a)) throw new Error(`refusing to launch with argument ${JSON.stringify(a)}`);
  const keepEnv = {};
  for (const k of ["BROWSER", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "LANG", "AWS_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"]) {
    if (typeof (env[k] ?? process.env[k]) === "string") keepEnv[k] = env[k] ?? process.env[k];
  }
  const opts = choice === "wsl-wt" ? { ...options, keepEnv, path: env.PATH || process.env.PATH, cwd: process.cwd(),
    launcher: path.join(env.WAYFINDER_HOME, "state", `launch-${crypto.randomBytes(6).toString("hex")}.sh`) } : { ...options, cwd: process.cwd() };
  const plan = planTerminal(process.platform, choice, process.execPath, __filename, args, env.WAYFINDER_HOME, findProgram, opts);
  for (const [f, text] of Object.entries(plan.files || {})) {
    fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
    fs.writeFileSync(f, text, { mode: 0o700 });
  }
  const file = plan.comspec ? (process.env.ComSpec || "cmd.exe") : plan.file;
  const child = childProcess.spawn(file, plan.args, { windowsVerbatimArguments: !!plan.verbatim, detached: true, stdio: "ignore", env });
  child.on("error", () => {});
  child.unref();
}

// ---------------------------------------------------------------------------
// 6. Local web UI server
//
// Listens on 127.0.0.1 only and is locked to the browser that opened it:
//  - Each launch makes a random token. Opening /?token=<token> swaps it for
//    an HttpOnly, SameSite=Strict cookie; every request needs that cookie.
//  - The Host header must be 127.0.0.1:<port> or localhost:<port> (blocks
//    DNS rebinding).
//  - Requests that change anything need a matching Origin header (blocks
//    requests from other tabs).
//  - A strict Content Security Policy allows only the UI's own script.
// The UI never sees credentials; it calls the same code as the CLI.
// ---------------------------------------------------------------------------

const COOKIE = "wayfinder_session";
const FAVORITE_KEY = /^[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}$/;

function loadFavorites(file) {
  try {
    const v = JSON.parse(fs.readFileSync(file, "utf8"));
    return Array.isArray(v) ? v.filter((k) => typeof k === "string") : [];
  } catch (e) {
    if (e.code === "ENOENT") return [];
    throw new Error(`${file}: ${e.message}`);
  }
}

function saveFavorites(file, favs) {
  if (!Array.isArray(favs)) throw new Error("favorites must be a list");
  if (favs.length > 500) throw new Error("too many favorites");
  const clean = [];
  for (const k of favs) {
    if (typeof k !== "string" || !FAVORITE_KEY.test(k)) throw new Error(`invalid favorite ${JSON.stringify(k)}`);
    if (!clean.includes(k)) clean.push(k);
  }
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(clean, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
  return clean;
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

/**
 * Builds the request handler.
 * opts: { port, token, home, deps, version }
 */
function createUIHandler(opts) {
  const allowedHosts = new Set([`127.0.0.1:${opts.port}`, `localhost:${opts.port}`]);
  const clientsDir = path.join(opts.home, "clients");
  const favFile = path.join(opts.home, "favorites.json");
  const tokenOK = (v) => !!opts.token && safeEqual(v || "", opts.token);
  // The cookie holds the browser-session key, which stays the same across
  // restarts (see loadUiSessionKey) so an open tab keeps working. Without
  // one (tests), the cookie is the launch token itself.
  const cookieValue = opts.session || opts.token;
  const health = makeHealthRunner(opts);
  if (opts.doctorOnStart) setTimeout(() => { health.run().catch(() => {}); }, opts.doctorDelayMs === undefined ? 1500 : opts.doctorDelayMs);
  const cookieOK = (v) => !!cookieValue && safeEqual(v || "", cookieValue);

  function send(res, code, body, type) {
    res.writeHead(code, { ...SECURITY_HEADERS, "Content-Type": type });
    res.end(body);
  }
  const json = (res, code, v) => send(res, code, JSON.stringify(v), "application/json; charset=utf-8");
  const text = (res, code, msg) => send(res, code, msg + "\n", "text/plain; charset=utf-8");

  function readJSON(req, limit = 64 * 1024) {
    return new Promise((resolve, reject) => {
      if (!String(req.headers["content-type"] || "").startsWith("application/json")) {
        return reject(new Error("Content-Type must be application/json"));
      }
      let size = 0;
      const chunks = [];
      req.on("data", (c) => {
        size += c.length;
        if (size > limit) {
          reject(new Error("request too large"));
          req.destroy();
        } else {
          chunks.push(c);
        }
      });
      req.on("end", () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); } catch { reject(new Error("invalid JSON")); }
      });
      req.on("error", reject);
    });
  }

  return async function handle(req, res) {
    try {
      if (!allowedHosts.has(req.headers.host)) return text(res, 403, "forbidden host");
      const url = new URL(req.url, `http://${req.headers.host}`);

      // Lets a second launch prove this is Wayfinder before replacing it. It
      // needs no sign-in (the new launch has no cookie) and reveals nothing
      // but the process id; the launcher still checks it against the lock
      // file in the same Wayfinder folder before it stops anything.
      if (req.method === "GET" && url.pathname === "/api/identity") {
        return json(res, 200, { app: "wayfinder", pid: process.pid, instance: opts.instance || "", version: opts.version || "" });
      }
      // Swap the launch token for a cookie, then drop it from the URL.
      const tok = url.searchParams.get("token");
      if (tok && url.pathname === "/") {
        if (!tokenOK(tok)) return text(res, 401, "This link is invalid or from an earlier run. Use the link printed by `node wayfinder.cjs ui`.");
        res.writeHead(303, { ...SECURITY_HEADERS, Location: "/",
          "Set-Cookie": `${COOKIE}=${cookieValue}; Path=/; HttpOnly; SameSite=Strict` });
        return res.end();
      }
      if (!cookieOK(parseCookies(req.headers.cookie)[COOKIE])) {
        return text(res, 401, "Not signed in to this Wayfinder UI. Open the link printed by `node wayfinder.cjs ui`.");
      }
      if (req.method !== "GET" && req.method !== "HEAD") {
        const origin = String(req.headers.origin || "");
        if (!origin.startsWith("http://") || !allowedHosts.has(origin.slice(7))) return text(res, 403, "forbidden origin");
      }

      const route = `${req.method} ${url.pathname}`;
      // Open tabs ask this every few seconds. A new instance id tells a tab
      // the server restarted, so it reloads; a tab asking soon after start
      // means no new browser tab is needed.
      if (route === "GET /api/ping") {
        if (req.headers["x-wayfinder-tab"] && opts.onTab) opts.onTab();
        return json(res, 200, { instance: opts.instance || "", version: opts.version || "" });
      }
      switch (route) {
        case "GET /":
        case "GET /index.html":
          return send(res, 200, UI_HTML, "text/html; charset=utf-8");
        case "GET /app.css":
          return send(res, 200, UI_CSS, "text/css; charset=utf-8");
        case "GET /favicon.svg":
        case "GET /favicon.ico":
          return send(res, 200, BRAND_ICON_SVG, "image/svg+xml");
        case "GET /app.js":
          return send(res, 200, UI_SCRIPT, "text/javascript; charset=utf-8");
        case "GET /api/clients": {
          const { clients, problems } = loadClientDirLenient(clientsDir);
          return json(res, 200, {
            version: opts.version, folder: clientsDir, problems,
            clients: clients.map((c) => ({ client: c.client, auth: c.auth ? c.auth.method : "", sso: c.auth ? c.auth.sso : undefined, file: path.basename(c.path),
              accounts: c.accounts, resources: c.resources })),
          });
        }
        case "GET /api/settings":
          return json(res, 200, settingsView(opts.home));
        case "PUT /api/settings": {
          let body;
          try { body = await readJSON(req); } catch (e) { return json(res, 400, { error: e.message }); }
          try { saveSettings(opts.home, body); } catch (e) { return json(res, 400, { error: e.message }); }
          return json(res, 200, settingsView(opts.home));
        }
        case "GET /api/sessions":
          return json(res, 200, { sessions: listSessions(opts.home), activity: readAudit(opts.home, 20) });
        case "POST /api/sessions/end": {
          let body;
          try { body = await readJSON(req); } catch (e) { return json(res, 400, { error: e.message }); }
          if (!isObj(body) || typeof body.id !== "string") return json(res, 400, { error: "id is required" });
          try {
            const s = endSession(opts.home, body.id, (opts.deps && opts.deps.killTree) || killTree);
            return json(res, 200, { ok: true, message: `Ended ${s.kind.toLowerCase()} to ${s.resource}.` });
          } catch (e) { return json(res, 400, { error: e.message }); }
        }
        case "GET /api/favorites":
          return json(res, 200, loadFavorites(favFile));
        case "PUT /api/favorites": {
          let body;
          try { body = await readJSON(req); } catch (e) { return json(res, 400, { error: e.message }); }
          try { return json(res, 200, saveFavorites(favFile, body)); } catch (e) { return json(res, 400, { error: e.message }); }
        }
        case "POST /api/doctor": {
          let body;
          try { body = await readJSON(req); } catch (e) { return json(res, 400, { error: e.message }); }
          if (!isObj(body) || typeof body.account !== "string") return json(res, 400, { error: "account is required" });
          let found;
          try {
            found = findAccount(loadClientDir(clientsDir), body.account);
          } catch (e) {
            return json(res, 404, { error: e.message });
          }
          let resource;
          if (body.resource) {
            resource = findResource(found.client, found.account.name, body.resource);
            if (!resource) return json(res, 404, { error: `no resource named "${body.resource}" in account ${found.account.name}` });
          }
          const report = await doctor(opts.deps, found.client, found.account, resource);
          // Keep the background status in step with a doctor run by hand.
          if (!resource) health.record(found.client, found.account, report);
          else {
            const one = summarizeDoctor(report, { ...found.client, resources: [resource] }, found.account)[resource.name];
            if (one) health.state.results[`${found.account.name}/${resource.name}`] = { ...one, checked: new Date().toISOString() };
          }
          return json(res, 200, report);
        }
        case "GET /api/health":
          return json(res, 200, health.state);
        case "POST /api/health/run": {
          let body;
          try { body = await readJSON(req); } catch (e) { return json(res, 400, { error: e.message }); }
          if (!isObj(body)) return json(res, 400, { error: "invalid request" });
          const want = typeof body.client === "string" && body.client ? body.client : "";
          if (health.state.running) return json(res, 200, { started: false, message: "Doctor is already running" });
          health.run(want ? (c) => c.client === want : null).catch(() => {});
          return json(res, 200, { started: true, message: "Running doctor for " + (want || "all clients") + " in the background" });
        }
        case "GET /api/export": {
          const names = (url.searchParams.get("clients") || "").split(",").map((x) => x.trim()).filter(Boolean);
          let out;
          try { out = exportStarter(opts.home, names, { environments: url.searchParams.get("environments") !== "0" }); } catch (e) { return json(res, 400, { error: e.message }); }
          res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8",
            "Content-Disposition": `attachment; filename="${starterFileName()}"` });
          return res.end(JSON.stringify(out, null, 2) + "\n");
        }
        case "POST /api/import/preview":
        case "POST /api/import": {
          let body;
          try { body = await readJSON(req, MAX_IMPORT_BYTES + 64 * 1024); } catch (e) { return json(res, 400, { error: e.message }); }
          if (!isObj(body)) return json(res, 400, { error: "invalid request" });
          let parsed;
          try { parsed = parseStarter(body.text); } catch (e) { return json(res, 400, { error: e.message }); }
          if (route === "POST /api/import/preview") return json(res, 200, previewStarter(opts.home, parsed));
          const only = Array.isArray(body.only) ? body.only.map(String) : undefined;
          return json(res, 200, importStarter(opts.home, parsed, { only, replace: body.replace === true, environments: body.environments !== false }));
        }
        case "PUT /api/client":
        case "POST /api/client/import":
        case "DELETE /api/client": {
          let body;
          try { body = await readJSON(req); } catch (e) { return json(res, 400, { error: e.message }); }
          if (!isObj(body)) return json(res, 400, { error: "invalid request" });
          try {
            if (route === "DELETE /api/client") {
              deleteClientProfile(clientsDir, String(body.client || ""));
              return json(res, 200, { ok: true });
            }
            let data = body.client;
            let original = typeof body.original === "string" ? body.original : undefined;
            if (route === "POST /api/client/import") {
              data = parseClientText(body.text);
              const name = isObj(data) ? data.client : undefined;
              const exists = loadClientDirLenient(clientsDir).clients.some((c) => c.client === name);
              if (exists && !body.replace) return json(res, 409, { error: `a client named "${name}" already exists`, exists: true });
              original = exists ? name : undefined;
            }
            const before = original ? loadClientDirLenient(clientsDir).clients.find((c) => c.client === original) : undefined;
            const saved = saveClientProfile(clientsDir, data, original);
            const had = new Set(groupsInUse(before ? [before] : []).map((g) => g.toLowerCase()));
            try { rememberGroups(opts.home, groupsInUse([saved]).filter((g) => !had.has(g.toLowerCase()))); } catch { /* the list is a convenience */ }
            return json(res, 200, { ok: true, client: saved.client });
          } catch (e) {
            return json(res, 400, { error: e.message, problems: e.problems });
          }
        }
        case "POST /api/whoami":
        case "POST /api/reachability":
        case "POST /api/discover":
        case "POST /api/instances":
        case "POST /api/ssm-instances":
        case "POST /api/clusters":
        case "POST /api/login":
        case "POST /api/credentials":
        case "POST /api/connect": {
          let body;
          try { body = await readJSON(req); } catch (e) { return json(res, 400, { error: e.message }); }
          if (!isObj(body) || typeof body.account !== "string") return json(res, 400, { error: "account is required" });
          let found;
          try { found = findAccount(loadClientDir(clientsDir), body.account); } catch (e) { return json(res, 404, { error: e.message }); }
          const { client, account } = found;
          const deps = opts.deps;
          const launchFn = deps.launchTerminal || launchTerminal;
          let windowNote = "";
          let switched = false;
          const launch = (args, env, look = {}) => {
            const settings = loadSettings(opts.home);
            const win = (deps.windowFor || windowFor)(settings, args[0]);
            windowNote = win.note || "";
            const tabs = settings.wt_window !== "new";
            if (tabs && (win.choice === "windows-terminal" || win.choice === "wsl-wt")) {
              // Windows Terminal tabs: switch to the tab that already shows
              // this, else open one and remember its place in the window.
              const key = tabKey(args);
              const open = listTabs(opts.home);
              const at = settings.wt_reuse === "switch" && args[0] !== "login" ? findTab(open, key) : -1;
              if (at >= 0) {
                try { (deps.focusTab || focusTab)(win.choice, at); switched = true; return; } catch { /* open a new tab instead */ }
              }
              const id = newTabId();
              pendingTabs.set(opts.home, [...(pendingTabs.get(opts.home) || []), { id, key, at: Date.now() }]);
              args = [...args, "--tab", id];
            }
            return launchFn(args, env, win.choice, { ...win.options, tabs, ...look });
          };
          const termEnv = { ...process.env, WAYFINDER_HOME: opts.home };

          if (route === "POST /api/whoami") return json(res, 200, await whoAmI(deps, client, account));
          if (route === "POST /api/reachability") return json(res, 200, await reachability(deps, client, account));

          if (route === "POST /api/instances") {
            try { return json(res, 200, await searchInstances(deps, client, account, typeof body.q === "string" ? body.q.slice(0, 256) : "")); } catch (e) { return json(res, 400, { error: e.message }); }
          }
          if (route === "POST /api/ssm-instances") {
            try { return json(res, 200, await listSsmInstances(deps, client, account)); } catch (e) { return json(res, 400, { error: e.message }); }
          }
          if (route === "POST /api/clusters") {
            try { return json(res, 200, await searchClusters(deps, client, account, typeof body.q === "string" ? body.q.slice(0, 256) : "")); } catch (e) { return json(res, 400, { error: e.message }); }
          }
          if (route === "POST /api/discover") {
            try { return json(res, 200, await discover(deps, client, account)); } catch (e) { return json(res, 400, { error: e.message }); }
          }

          if (route === "POST /api/login") {
            // Without the AWS CLI the sign-in window could only print an
            // error and close, so say so here instead.
            if (signinOf(client, account) === AUTH_SSO && deps.runner.lookPath && !deps.runner.lookPath("aws")) {
              return json(res, 400, { error: "The AWS CLI was not found on this laptop. Install it (Run doctor lists what is missing), then Sign in again" });
            }
            if (cloudOf(account) !== "aws") {
              try { launch(["login", account.name, "--pause"], termEnv); } catch (e) { return json(res, 500, { error: e.message }); }
              return json(res, 200, { ok: true, message: `A terminal window opened${windowNote ? " (" + windowNote.replace(/\.$/, "") + ")" : ""} to sign in to ${CLOUD_NAME[cloudOf(account)]}. Finish in your browser, then check again.` });
            }
            if (signinOf(client, account) !== AUTH_SSO) return json(res, 400, { error: "this account signs in with pasted credentials", paste: true });
            try { launch(["login", account.name, "--pause"], termEnv); } catch (e) { return json(res, 500, { error: e.message }); }
            return json(res, 200, { ok: true, message: `A terminal window opened${windowNote ? " (" + windowNote.replace(/\.$/, "") + ")" : ""} for ${client.client}'s SSO sign-in. Approve the request in your browser; it covers all ${ssoAccounts(client).length} SSO account(s).` });
          }

          if (route === "POST /api/credentials") {
            if (signinOf(client, account) !== AUTH_STS) return json(res, 400, { error: "this account does not sign in with pasted credentials" });
            let creds;
            try { creds = parseStsCredentials(body.text); } catch (e) { return json(res, 400, { error: e.message }); }
            writeStsCredentials(opts.home, client, account, creds);
            const who = await whoAmI(deps, client, account);
            if (!who.ok) {
              removeStsCredentials(opts.home, client, account);
              return json(res, 400, { error: `Sign-in check failed: ${who.reason}` });
            }
            return json(res, 200, who);
          }

          // POST /api/connect
          const target = findResource(client, account.name, String(body.resource || ""));
          if (!target) return json(res, 404, { error: `no resource named "${body.resource}" in account ${account.name}` });
          const action = ACTION_BY_TYPE[target.type];
          const reason = cleanReason(body.reason);
          if (isProd(account, prodEnvs(opts.home)) && !reason) return json(res, 400, { error: "a reason is required for production", needsReason: true });
          auditLog(opts.home, { client: client.client, account: account.name, resource: target.name, action, reason: reason || undefined, via: "ui" });
          const prod = isProd(account, prodEnvs(opts.home));
          const look = { prod, title: windowTitle(action, target, account, prod) };
          try { launch([action, account.name, target.name, "--audited", "--pause"], termEnv, look); } catch (e) { return json(res, 500, { error: e.message }); }
          if (switched) return json(res, 200, { ok: true, action, window: windowNote, switched: true, message: `${target.name} is already open: switched to its tab in the Wayfinder window. If that is the wrong tab, set "When it is already open" to "Open another tab" in Settings > Terminal.` });
          const shown = windowNote && action !== "kube" ? ` (${windowNote.replace(/\.$/, "")})` : "";
          return json(res, 200, { ok: true, action, window: windowNote,
            message: shown ? (action === "ssh" ? `Opened a terminal window for ${target.name}${shown}.` : `Opened a terminal window for ${target.name}${shown}. It shows the host, port and password${target.type === "rds" || target.mode === MODE_BASTION_FORWARD ? ", and keeps any tunnel open" : ""}.`) : action === "ssh" ? (target.os === "windows" ? `Opened a terminal window that starts Remote Desktop to ${target.name}.` : `Opened a terminal window with a shell on ${target.name}.`)
              : action === "kube" ? `Opened a terminal window with kubectl set up for ${target.name}.${windowNote ? " " + windowNote + (/\.$/.test(windowNote) ? "" : ".") : ""}`
                : `Opened a terminal window for ${target.name}. It shows the host, port and password${target.type === "rds" || target.mode === MODE_BASTION_FORWARD ? ", and keeps any tunnel open" : ""}.` });
        }
        default:
          return text(res, 404, "not found");
      }
    } catch (e) {
      return json(res, 500, { error: e.message });
    }
  };
}

// The key a browser's session cookie holds. Kept in <home>/state so a tab
// that is open when the UI restarts stays signed in and can reload itself.
// Only this user can read it (like the rest of <home>); the cookie stays
// HttpOnly, SameSite=Strict and ends when the browser closes. `ui
// --new-session` makes a new key, which signs out every open tab.
function loadUiSessionKey(home, fresh = false) {
  const dir = path.join(home, "state");
  const file = path.join(dir, "ui-session.key");
  if (!fresh) {
    try {
      const k = fs.readFileSync(file, "utf8").trim();
      if (/^[0-9a-f]{64}$/.test(k)) return k;
    } catch { /* make one */ }
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const k = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(file, k + "\n", { mode: 0o600 });
  return k;
}

// Background doctor for the UI: runs doctor for every account (all its
// resources at once) and keeps a status per resource, so lists can show
// what is broken. Doctor only reads (describe calls, DNS and TCP checks).
// Accounts that are not signed in are marked as such, not as failing.
function summarizeDoctor(report, client, account) {
  const results = report.results || [];
  const sectionOf = (r) => `${r.type.toUpperCase()} ${r.name}`;
  const own = new Set(resourcesIn(client, account.name).map(sectionOf));
  const shared = results.filter((x) => !own.has(x.section));
  const notSignedIn = results.some((x) => x.status === SKIP && /needs a working sign-in/.test(x.detail || ""));
  const signin = results.find((x) => x.section === SEC_SIGNIN && x.status === FAIL) || results.find((x) => /sign-?in/i.test(x.section) && x.status === FAIL);
  // A missing local tool (such as the Session Manager plugin) breaks every
  // connection whether or not the account is signed in, so it is not hidden
  // behind "Not signed in".
  const out = {};
  for (const r of resourcesIn(client, account.name)) {
    // The resource's own problems first, then shared ones (tools, network).
    // A bastion-forward resource also fails when its jump VM does.
    const jump = jumpVmOf(client, account, r);
    // Tools only count against the resources that use them: kubectl and
    // its sign-in plugins for clusters, az extensions for Bastion paths.
    const isKube = ACTION_BY_TYPE[r.type] === "kube";
    const viaBastion = r.type === "azure-vm" || !!jump;
    const applies = (x) => x.section !== SEC_TOOLS
      || (/^(kubectl|kubelogin|gke-gcloud-auth-plugin)$/.test(x.name) ? isKube : /^az extension /.test(x.name) ? viaBastion : true);
    const mine = results.filter((x) => x.section === sectionOf(r) || (jump && x.section === sectionOf(jump))).concat(shared.filter(applies));
    const toolFail = mine.find((x) => x.section === SEC_TOOLS && x.status === FAIL);
    if (notSignedIn && toolFail) {
      out[r.name] = { status: FAIL, summary: `${toolFail.name}: ${toolFail.detail || FAIL} (and not signed in)`, hint: toolFail.hint || "" };
      continue;
    }
    if (notSignedIn) {
      out[r.name] = { status: "skip", summary: "Not signed in" + (signin && signin.detail ? ": " + signin.detail : "") };
      continue;
    }
    const bad = mine.find((x) => x.status === FAIL) || mine.find((x) => x.status === WARN);
    out[r.name] = bad ? { status: bad.status, summary: `${bad.name}: ${bad.detail || bad.status}`, hint: bad.hint || "" }
      : { status: "pass", summary: "All checks passed" };
  }
  return out;
}

function makeHealthRunner(opts) {
  const st = { running: false, started: "", finished: "", total: 0, done: 0, results: {} };
  const record = (client, account, report) => {
    const checked = new Date().toISOString();
    for (const [name, v] of Object.entries(summarizeDoctor(report, client, account))) st.results[`${account.name}/${name}`] = { ...v, checked };
  };
  async function run(filter) {
    if (st.running) return false;
    let clients;
    try { clients = loadClientDirLenient(path.join(opts.home, "clients")).clients; } catch { clients = []; }
    const jobs = [];
    for (const c of clients) for (const a of c.accounts) if (!filter || filter(c, a)) if (resourcesIn(c, a.name).length) jobs.push([c, a]);
    Object.assign(st, { running: true, started: new Date().toISOString(), finished: "", total: jobs.length, done: 0 });
    const worker = async () => {
      for (let job = jobs.shift(); job; job = jobs.shift()) {
        const [c, a] = job;
        try { record(c, a, await doctor(opts.deps, c, a)); } catch (e) {
          for (const r of resourcesIn(c, a.name)) st.results[`${a.name}/${r.name}`] = { status: "skip", summary: "Could not check: " + e.message, checked: new Date().toISOString() };
        }
        st.done++;
      }
    };
    // Two accounts at a time, so a laptop and the cloud APIs are not flooded.
    await Promise.all([worker(), worker()]);
    st.running = false;
    st.finished = new Date().toISOString();
    return true;
  }
  return { state: st, run, record };
}

function listenUI(opts) {
  const server = http.createServer(createUIHandler(opts));
  server.requestTimeout = 180000;
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, "127.0.0.1", () => { server.removeListener("error", reject); resolve(server); });
  });
}

const uiLockFile = (home) => path.join(home, "state", "ui.json");

function writeUiLock(home, opts) {
  try {
    fs.mkdirSync(path.join(home, "state"), { recursive: true });
    fs.writeFileSync(uiLockFile(home), JSON.stringify({ pid: process.pid, port: opts.port, instance: opts.instance, started: new Date().toISOString() }));
  } catch { /* the lock only helps a later launch; the UI works without it */ }
}

function dropUiLock(home, instance) {
  try {
    const l = JSON.parse(fs.readFileSync(uiLockFile(home), "utf8"));
    if (l.instance === instance) fs.unlinkSync(uiLockFile(home));
  } catch { /* none */ }
}

function fetchIdentity(port) {
  return new Promise((resolve) => {
    const req = http.get({ host: "127.0.0.1", port, path: "/api/identity", timeout: 2000 }, (res) => {
      let b = "";
      res.on("data", (c) => { b += c; if (b.length > 4096) req.destroy(); });
      res.on("end", () => { try { resolve(JSON.parse(b)); } catch { resolve(null); } });
    });
    req.on("error", () => resolve(null));
    req.on("timeout", () => { req.destroy(); resolve(null); });
  });
}

// When the port is held by a Wayfinder UI from this same Wayfinder folder,
// stop it. Proven twice: the process on the port says it is Wayfinder, and
// its process id and instance match the lock file it wrote in this folder.
// Anything else on the port is left alone. Terminals and tunnels it opened
// are separate processes and keep running (they are listed under Sessions).
async function stopPreviousUI(opts, say) {
  const id = await fetchIdentity(opts.port);
  if (!id || id.app !== "wayfinder" || !Number.isInteger(id.pid) || id.pid === process.pid) return false;
  let lock = null;
  try { lock = JSON.parse(fs.readFileSync(uiLockFile(opts.home), "utf8")); } catch { /* none */ }
  if (!lock || lock.pid !== id.pid || lock.instance !== id.instance) return false;
  say(`Wayfinder ${id.version || ""} is already running on port ${opts.port}. Stopping it and starting a fresh one...\n`);
  try { process.kill(id.pid, "SIGTERM"); } catch (e) { if (e.code !== "ESRCH") return false; }
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 150));
    if (!await fetchIdentity(opts.port)) return true;
  }
  return false;
}

async function startUI(opts, say) {
  const inUse = () => new Error(`Port ${opts.port} is already in use by something that is not a Wayfinder UI started from this Wayfinder folder. Close it, or try --port ${opts.port + 1}.`);
  let server;
  try { server = await listenUI(opts); } catch (e) {
    if (e.code !== "EADDRINUSE") throw e;
    if (!say || !await stopPreviousUI(opts, say)) throw inUse();
    try { server = await listenUI(opts); } catch (e2) { throw e2.code === "EADDRINUSE" ? inUse() : e2; }
  }
  if (opts.home) {
    writeUiLock(opts.home, opts);
    server.on("close", () => dropUiLock(opts.home, opts.instance));
    for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
      try { process.once(sig, () => { dropUiLock(opts.home, opts.instance); process.exit(0); }); } catch { /* not on this platform */ }
    }
  }
  return server;
}

// Opens the default browser without a shell, so the URL is never
// interpreted by cmd.exe.
function openBrowser(url) {
  let cmd;
  let args;
  if (IS_WINDOWS) [cmd, args] = ["rundll32", ["url.dll,FileProtocolHandler", url]];
  else if (process.platform === "darwin") [cmd, args] = ["open", [url]];
  else [cmd, args] = ["xdg-open", [url]];
  // Inside WSL: the Windows default browser (see wslBrowser).
  let browser = null;
  try { browser = wslBrowser(); } catch { /* fall back to xdg-open */ }
  if (browser) [cmd, args] = [browser, [url]];
  const child = childProcess.spawn(cmd, args, { detached: true, stdio: "ignore", windowsHide: true });
  child.on("error", () => {});
  child.unref();
}

// ---------------------------------------------------------------------------
// 7. Local web UI page
// ---------------------------------------------------------------------------

// Brand icon (docs/brand/wayfinder-icon.svg): served as the UI's favicon.
const BRAND_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Wayfinder"><rect width="64" height="64" rx="15" fill="#0F3D3E"/><path d="M17.5 27.8 23.5 44 32 27.5 40.5 44 49 21" fill="none" stroke="#FFFFFF" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="15" cy="21" r="4.5" fill="none" stroke="#FFFFFF" stroke-width="3.5"/><circle cx="49" cy="21" r="5.5" fill="#34D399"/></svg>`;

const UI_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wayfinder</title>
<link rel="icon" type="image/svg+xml" href="favicon.svg">
<link rel="stylesheet" href="app.css">
<script src="app.js" defer></script>
</head>
<body>
<header class="topbar">
  <div class="brand"><svg class="logo-icon" width="32" height="22" viewBox="7 13 50 34" aria-hidden="true"><path d="M17.5 27.8 23.5 44 32 27.5 40.5 44 49 21" fill="none" stroke="#FFFFFF" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="15" cy="21" r="4.5" fill="none" stroke="#FFFFFF" stroke-width="3.5"/><circle cx="49" cy="21" r="5.5" fill="#34D399"/></svg><svg class="logo-word" height="19" viewBox="49 -1572 10287 1998" role="img" aria-label="Wayfinder"><path fill="#FFFFFF" d="M449 0 49 -1490H382L555 -757Q578 -654 597.5 -537.0Q617 -420 635 -305Q655 -420 676.0 -537.0Q697 -654 722 -757L904 -1490H1221L1402 -757Q1427 -655 1448.0 -539.0Q1469 -423 1489 -309Q1507 -423 1526.5 -539.0Q1546 -655 1569 -757L1742 -1490H2076L1675 0H1327L1129 -762Q1109 -843 1093.0 -932.5Q1077 -1022 1061 -1118Q1047 -1025 1032.0 -935.5Q1017 -846 995 -762L798 0Z M2544.5 22Q2384.5 22 2278.5 -62.5Q2172.5 -147 2172.5 -313Q2172.5 -438 2232.5 -509.0Q2292.5 -580 2388.5 -613.0Q2484.5 -646 2594.5 -656Q2738.5 -670 2802.0 -685.5Q2865.5 -701 2865.5 -756V-761Q2865.5 -832 2820.0 -871.0Q2774.5 -910 2690.5 -910Q2603.5 -910 2550.5 -872.5Q2497.5 -835 2479.5 -781L2204.5 -827Q2247.5 -972 2376.0 -1052.0Q2504.5 -1132 2691.5 -1132Q2811.5 -1132 2920.0 -1094.0Q3028.5 -1056 3097.0 -972.5Q3165.5 -889 3165.5 -753V0H2881.5V-155H2871.5Q2830.5 -77 2749.5 -27.5Q2668.5 22 2544.5 22ZM2629.5 -189Q2734.5 -189 2801.0 -250.0Q2867.5 -311 2867.5 -400V-521Q2849.5 -508 2809.0 -498.5Q2768.5 -489 2723.5 -481.5Q2678.5 -474 2645.5 -470Q2562.5 -458 2511.5 -423.0Q2460.5 -388 2460.5 -321Q2460.5 -256 2508.0 -222.5Q2555.5 -189 2629.5 -189Z M3393.0 396 3462.0 170 3499.0 179Q3590.0 204 3648.0 175.5Q3706.0 147 3716.0 63L3724.0 3L3304.0 -1118H3623.0L3811.0 -538Q3834.0 -465 3850.0 -392.5Q3866.0 -320 3882.0 -246Q3900.0 -321 3919.5 -393.5Q3939.0 -466 3963.0 -538L4159.0 -1118H4474.0L3999.0 132Q3948.0 267 3852.5 346.5Q3757.0 426 3589.0 426Q3529.0 426 3477.0 417.5Q3425.0 409 3393.0 396Z M5235.5 -1118V-889H5001.5V0H4702.5V-889H4505.5V-1118H4702.5V-1204Q4702.5 -1382 4806.5 -1471.0Q4910.5 -1560 5065.5 -1560Q5136.5 -1560 5194.5 -1549.0Q5252.5 -1538 5280.5 -1529L5226.5 -1303Q5208.5 -1308 5182.0 -1313.0Q5155.5 -1318 5126.5 -1318Q5057.5 -1318 5029.5 -1285.5Q5001.5 -1253 5001.5 -1194V-1118Z M5408.0 0V-1118H5708.0V0ZM5558.0 -1264Q5490.0 -1264 5442.0 -1309.0Q5394.0 -1354 5394.0 -1418Q5394.0 -1482 5442.0 -1527.0Q5490.0 -1572 5558.0 -1572Q5626.0 -1572 5674.5 -1527.0Q5723.0 -1482 5723.0 -1418Q5723.0 -1354 5674.5 -1309.0Q5626.0 -1264 5558.0 -1264Z M6242.6 -647V0H5942.6V-1118H6225.6L6229.6 -887Q6276.6 -1004 6362.6 -1068.0Q6448.6 -1132 6577.6 -1132Q6751.6 -1132 6856.6 -1020.0Q6961.6 -908 6961.6 -711V0H6661.6V-659Q6661.6 -763 6608.1 -822.0Q6554.6 -881 6459.6 -881Q6363.6 -881 6303.1 -819.5Q6242.6 -758 6242.6 -647Z M7606.1 19Q7477.1 19 7374.1 -47.5Q7271.1 -114 7210.6 -242.5Q7150.1 -371 7150.1 -557Q7150.1 -748 7212.1 -876.0Q7274.1 -1004 7377.1 -1068.0Q7480.1 -1132 7604.1 -1132Q7699.1 -1132 7762.1 -1100.0Q7825.1 -1068 7863.6 -1021.0Q7902.1 -974 7922.1 -930H7932.1V-1490H8232.1V0H7937.1V-179H7922.1Q7901.1 -134 7862.1 -88.5Q7823.1 -43 7760.1 -12.0Q7697.1 19 7606.1 19ZM7698.1 -222Q7812.1 -222 7875.1 -314.0Q7938.1 -406 7938.1 -558Q7938.1 -710 7875.6 -801.0Q7813.1 -892 7698.1 -892Q7580.1 -892 7519.1 -798.5Q7458.1 -705 7458.1 -558Q7458.1 -410 7519.6 -316.0Q7581.1 -222 7698.1 -222Z M8972.6 22Q8801.6 22 8677.6 -48.0Q8553.6 -118 8487.1 -247.0Q8420.6 -376 8420.6 -553Q8420.6 -726 8487.1 -856.0Q8553.6 -986 8674.1 -1059.0Q8794.6 -1132 8957.6 -1132Q9103.6 -1132 9222.6 -1070.0Q9341.6 -1008 9412.1 -882.0Q9482.6 -756 9482.6 -565V-481H8717.6Q8722.6 -344 8793.6 -274.0Q8864.6 -204 8977.6 -204Q9056.6 -204 9113.1 -237.5Q9169.6 -271 9193.6 -336L9465.6 -285Q9424.6 -146 9296.1 -62.0Q9167.6 22 8972.6 22ZM8719.6 -669H9193.6Q9182.6 -778 9123.6 -842.0Q9064.6 -906 8960.6 -906Q8852.6 -906 8790.6 -839.5Q8728.6 -773 8719.6 -669Z M9667.1 0V-1118H9957.1V-923H9969.1Q10000.1 -1026 10072.6 -1079.5Q10145.1 -1133 10239.1 -1133Q10290.1 -1133 10336.1 -1123V-855Q10316.1 -861 10277.6 -865.5Q10239.1 -870 10206.1 -870Q10102.1 -870 10034.6 -805.0Q9967.1 -740 9967.1 -636V0Z"/></svg><span id="version" class="version"></span></div>
  <label class="client-pick"><span class="sr">Client</span><select id="client"></select></label>
  <label class="account"><span class="sr">Account</span><select id="account"></select></label>
  <input id="search" type="search" placeholder="Search resources" aria-label="Search resources">
  <span id="signin-status" class="signin-status"></span>
  <button id="signin" class="btn" hidden>Sign in</button>
  <button id="doctor-account" class="btn">Run doctor</button>
</header>
<div id="toast" class="toast" hidden role="status"></div>
<div id="conn-banner" class="conn-banner" hidden role="status"></div>
<div id="modal" class="modal" hidden>
  <div class="modal-box" role="dialog" aria-modal="true" aria-labelledby="modal-title">
    <h2 id="modal-title"></h2>
    <p id="modal-text"></p>
    <input id="modal-input" type="text" maxlength="200" hidden>
    <div id="modal-body"></div>
    <input id="modal-file" type="file" accept=".yaml,.yml,.json" hidden>
    <textarea id="modal-area" rows="7" spellcheck="false" hidden></textarea>
    <div id="modal-error" class="error" hidden></div>
    <div class="modal-actions"><button id="modal-cancel" class="btn">Cancel</button><button id="modal-ok" class="btn primary">OK</button></div>
  </div>
</div>
<div id="demo-banner" class="demo-banner" hidden>SAMPLE DATA: demo mode. These clients, resources and sessions are examples; nothing connects to any cloud. <button id="demo-exit" class="btn small">Exit sample demo</button></div>
<div id="prod-banner" class="prod-banner" hidden>Production account. Connections will ask for a reason before they start.</div>
<div class="layout">
  <nav class="rail" aria-label="Views">
    <button class="nav" id="nav-overview" data-view="overview">Overview <span class="count" data-count="sessions" title="Active sessions"></span></button>
    <button class="nav active" data-view="favorites">Favorites <span class="count" data-count="favorites"></span></button>
    <div class="nav-head">Resources</div>
    <button class="nav" data-view="servers">Servers <span class="count" data-count="servers"></span></button>
    <button class="nav" data-view="databases">Databases <span class="count" data-count="databases"></span></button>
    <button class="nav" data-view="kubernetes">Kubernetes <span class="count" data-count="kubernetes"></span></button>
    <button class="nav" data-view="all">All <span class="count" data-count="all"></span></button>
    <div class="nav-head">Settings</div>
    <button class="nav" data-view="clients">Clients <span class="count" data-count="clients"></span></button>
    <button class="nav" data-view="accounts">Cloud accounts <span class="count" data-count="accounts"></span></button>
    <button class="nav" data-view="resources">Resources <span class="count" data-count="resources"></span></button>
    <button class="nav" data-view="environments">Environments</button>
    <button class="nav" data-view="groups">Groups</button>
    <button class="nav" data-view="terminal">Terminal</button>
    <div class="nav-head">Demo</div>
    <button class="nav demo-nav" id="demo-toggle" type="button">Sample demo</button>
  </nav>
  <main>
    <div id="error" class="error" hidden></div>
    <h1 id="view-title">Favorites</h1>
    <p id="empty" class="empty" hidden></p>
    <div id="groups"></div>
  </main>
  <aside id="panel" class="panel" hidden aria-live="polite">
    <div class="panel-head"><h2 id="panel-title">Doctor</h2><button id="panel-close" class="btn ghost">Close</button></div>
    <p id="panel-summary" class="summary"></p>
    <div id="panel-body"></div>
  </aside>
</div>
</body>
</html>
`;

const UI_CSS = `
:root {
  --bg: #f6f7f9; --surface: #fff; --text: #1d2330; --muted: #5d6677; --line: #e1e4ea;
  --accent: #0f6e6f; --accent-soft: #e3f1f0; --pass: #1f9d55; --warn: #c27c0e; --fail: #d13438; --skip: #9aa3b2; --prod: #d13438;
  font-family: "Segoe UI", system-ui, -apple-system, sans-serif; font-size: 14px; color: var(--text);
}
* { box-sizing: border-box; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.topbar :focus-visible { outline-color: #34d399; }
body { margin: 0; background: var(--bg); }
.sr { position: absolute; left: -9999px; }
.topbar { display: flex; align-items: center; gap: 12px; padding: 10px 16px; background: #0f3d3e; color: #fff; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 16px; white-space: nowrap; }
.brand svg { display: block; flex: none; }
.logo-word { width: auto; margin-top: 3px; }
.version { font-weight: 400; font-size: 12px; color: #aab3c5; margin-left: 4px; }
.topbar select, .topbar input { height: 32px; border-radius: 6px; border: 1px solid #2f6a6b; background: #165152; color: #fff; padding: 0 10px; font: inherit; }
.topbar select { min-width: 260px; }
.topbar #client { min-width: 170px; max-width: 220px; }
.topbar input { flex: 1; max-width: 420px; }
.btn { height: 32px; padding: 0 14px; border-radius: 6px; border: 1px solid var(--line); background: var(--surface); color: var(--text); font: inherit; cursor: pointer; white-space: nowrap; }
.btn:hover:not(:disabled) { border-color: var(--accent); color: var(--accent); }
.btn:disabled { opacity: .5; cursor: not-allowed; }
.btn.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
.btn.primary:hover:not(:disabled) { color: #fff; filter: brightness(1.1); }
.btn.ghost { border-color: transparent; background: transparent; }
.prod-banner { background: var(--prod); color: #fff; padding: 6px 16px; font-weight: 600; }
.layout { display: grid; grid-template-columns: 210px 1fr auto; min-height: calc(100vh - 52px); }
.rail { background: var(--surface); border-right: 1px solid var(--line); padding: 12px 8px; display: flex; flex-direction: column; gap: 2px; }
.nav { display: flex; justify-content: space-between; text-align: left; border: 0; background: transparent; padding: 8px 10px; border-radius: 6px; font: inherit; color: var(--text); cursor: pointer; }
.nav:hover { background: var(--bg); }
.nav.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
.nav-head { margin: 14px 10px 4px; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
.count { color: var(--muted); font-weight: 400; }
main { padding: 20px 28px; min-width: 0; }
h1 { font-size: 20px; margin: 0 0 16px; }
h3 { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 22px 0 8px; }
.empty { color: var(--muted); }
.error { background: #fdecec; border: 1px solid #f3b9ba; color: #8f1d20; padding: 10px 12px; border-radius: 6px; margin-bottom: 14px; white-space: pre-wrap; }
.list { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; }
.row { display: grid; grid-template-columns: 14px minmax(140px, 1.1fr) 70px minmax(160px, 2fr) auto; gap: 12px; align-items: center; padding: 10px 14px; border-top: 1px solid var(--line); }
.row:first-child { border-top: 0; }
.dot { width: 10px; height: 10px; border-radius: 50%; background: var(--skip); }
.dot.pass { background: var(--pass); } .dot.warn { background: var(--warn); } .dot.fail { background: var(--fail); }
.name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; }
.name small { display: block; font-weight: 400; color: var(--muted); }
.detail { color: var(--muted); font-family: Consolas, "SF Mono", monospace; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.badge { justify-self: start; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 10px; background: #e8ebf1; color: var(--muted); text-transform: uppercase; }
.badge.prod { background: var(--prod); color: #fff; }
.actions { display: flex; gap: 6px; align-items: center; }
.star { border: 0; background: transparent; font-size: 18px; cursor: pointer; color: #b8bfcc; padding: 0 4px; }
.star.on { color: #f2b84b; }
.panel { width: 440px; background: var(--surface); border-left: 1px solid var(--line); padding: 16px 18px; overflow-y: auto; max-height: calc(100vh - 52px); position: sticky; top: 0; }
.panel-head { display: flex; justify-content: space-between; align-items: center; }
.panel h2 { font-size: 16px; margin: 0; }
.summary { color: var(--muted); }
.section { margin-top: 14px; }
.section h4 { margin: 0 0 6px; font-size: 13px; }
.check { display: grid; grid-template-columns: 46px 1fr; gap: 8px; padding: 6px 0; border-top: 1px solid var(--line); }
.tag { font-size: 10px; font-weight: 700; text-align: center; border-radius: 4px; padding: 2px 0; color: #fff; height: fit-content; }
.tag.pass { background: var(--pass); } .tag.warn { background: var(--warn); } .tag.fail { background: var(--fail); } .tag.skip { background: var(--skip); }
.check .what { font-weight: 600; word-break: break-all; }
.check .why { color: var(--muted); }
.check .hint { margin-top: 3px; color: var(--text); background: #fff6e0; border-radius: 4px; padding: 4px 6px; }
.spinner { color: var(--muted); }
.topbar .signin-status { margin-left: auto; font-size: 12px; color: #aab3c5; white-space: nowrap; }
.topbar .signin-status.ok { color: #7fd6a2; }
.toast { position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%); background: #1d2330; color: #fff; padding: 10px 16px; border-radius: 8px; max-width: 640px; z-index: 20; box-shadow: 0 4px 16px rgba(0,0,0,.2); }
.toast.bad { background: var(--fail); }
.modal { position: fixed; inset: 0; background: rgba(20,24,33,.45); display: flex; align-items: center; justify-content: center; z-index: 10; }
.modal[hidden] { display: none; }
.modal-box { background: var(--surface); border-radius: 10px; padding: 20px 22px; width: 520px; max-width: calc(100vw - 32px); box-shadow: 0 12px 40px rgba(0,0,0,.25); }
.modal-box h2 { margin: 0 0 8px; font-size: 17px; }
.modal-box p { color: var(--muted); margin: 0 0 12px; }
.modal-box input, .modal-box textarea { width: 100%; font: inherit; padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px; }
.modal-box textarea { font-family: Consolas, "SF Mono", monospace; font-size: 12px; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }
#modal-file { margin-bottom: 8px; border: 0; padding: 0; }
.modal-box.wide { width: 820px; }
.disc { max-height: 52vh; overflow-y: auto; border: 1px solid var(--line); border-radius: 8px; }
.disc h4 { margin: 0; padding: 8px 12px; background: var(--bg); font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }
.disc label { display: grid; grid-template-columns: 22px 170px 1fr auto; gap: 8px; align-items: center; padding: 7px 12px; border-top: 1px solid var(--line); font-size: 13px; }
.disc label.added { color: var(--muted); }
.inst-list { margin-top: 8px; }
.inst-list label { grid-template-columns: 22px 220px 1fr auto; cursor: pointer; }
.import-list label { grid-template-columns: 22px 150px 1fr minmax(0, 260px); }
.import-list .note.bad { color: var(--bad, #b42318); }
.import-list .note.warn { color: #9a6700; }
.import-list .note.ok { color: var(--accent); }
.disc .mono { font-family: Consolas, "SF Mono", monospace; font-size: 12px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.disc .note { font-size: 11px; color: var(--warn); }
.toolbar { display: flex; gap: 8px; margin-bottom: 16px; }
[hidden] { display: none !important; }
.demo-banner { background: #5b3cc4; color: #fff; padding: 6px 16px; font-weight: 600; display: flex; align-items: center; gap: 12px; }
.demo-banner .btn { margin-left: auto; }
body.demo .topbar { border-bottom: 3px solid #8b6cf0; }
.demo-nav { color: #5b3cc4; font-weight: 600; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 8px; }
.tile { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }
.tile-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .05em; }
.tile-value { font-size: 28px; font-weight: 700; margin: 4px 0 2px; }
.tile-sub { font-size: 12px; color: var(--muted); }
.tile.bad .tile-value { color: var(--warn); }
.tile.good .tile-value { color: var(--pass); }
.cols { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
.kind { font-size: 10px; font-weight: 700; text-transform: uppercase; padding: 2px 6px; border-radius: 4px; color: #fff; background: #2f5bd3; vertical-align: 2px; }
.badge.inline { margin-left: 6px; vertical-align: 2px; }
.kind-tunnel { background: #0f8a7e; } .kind-kubernetes { background: #6a4fd6; } .kind-desktop { background: #b4561b; }
.welcome { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 28px; max-width: 640px; }
.welcome h2 { margin: 0 0 8px; font-size: 18px; }
.welcome p { color: var(--muted); margin: 0 0 18px; }
.client-card { display: grid; grid-template-columns: 1fr auto auto; gap: 16px; align-items: center; padding: 14px 16px; border-top: 1px solid var(--line); }
.client-card:first-child { border-top: 0; }
.client-card .meta { color: var(--muted); font-size: 12px; margin-top: 2px; }
.client-card .envs { display: flex; gap: 4px; margin-top: 6px; }
.client-link { border: 0; background: none; padding: 0; font: inherit; font-size: 15px; font-weight: 600; color: var(--accent); cursor: pointer; text-align: left; }
.client-link:hover { text-decoration: underline; }
.chip { display: inline-block; font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 12px; background: #e8ebf1; color: var(--muted); white-space: nowrap; }
.chip.ok { background: #e3f5ea; color: var(--pass); } .chip.off { background: #fdecec; color: var(--fail); } .chip.part { background: #fff3dc; color: var(--warn); }
.crumb { border: 0; background: none; padding: 0; color: var(--accent); font: inherit; cursor: pointer; }
.crumb:hover { text-decoration: underline; }
.linkish { border: 0; background: none; padding: 0; font: inherit; color: var(--accent); cursor: pointer; text-decoration: underline; }
.env-list { border: 1px solid var(--line); border-radius: 8px; margin-bottom: 10px; }
.env-row { display: flex; align-items: flex-end; gap: 12px; padding: 10px 12px; border-top: 1px solid var(--line); }
.env-row:first-child { border-top: 0; }
.env-row .spacer { flex: 1; }
.env-row .badge { margin-bottom: 8px; }
.check-label { display: flex; align-items: center; gap: 6px; height: 32px; font-size: 13px; }
.note-muted { color: var(--muted); font-size: 12px; margin-bottom: 8px; }
.env-actions { margin-top: 14px; }
.seg { display: inline-flex; align-items: center; gap: 0; border: 1px solid var(--line); border-radius: 6px; overflow: hidden; background: var(--surface); }
.seg-label { font-size: 12px; color: var(--muted); padding: 0 10px; }
.seg-btn { border: 0; border-left: 1px solid var(--line); background: var(--surface); font: inherit; font-size: 12px; padding: 5px 12px; cursor: pointer; color: var(--text); }
.seg-btn.on { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
.list-tools { display: flex; justify-content: flex-end; margin: -4px 0 -10px; }
.form-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.conn-banner { position: fixed; top: 0; left: 0; right: 0; z-index: 30; background: #c27c0e; color: #fff; font-weight: 600; padding: 8px 16px; text-align: center; }
.ssm-flag { display: inline-flex; align-items: center; gap: 4px; margin-left: 8px; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em;
  padding: 1px 6px; border-radius: 8px; vertical-align: 2px; background: #eef0f4; color: var(--muted); cursor: help; }
.ssm-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--skip); }
.ssm-flag.pass { background: #e3f5ea; color: var(--pass); } .ssm-flag.pass .ssm-dot { background: var(--pass); }
.ssm-flag.warn { background: #fff3dc; color: var(--warn); } .ssm-flag.warn .ssm-dot { background: var(--warn); }
.ssm-flag.fail { background: #fdecec; color: var(--fail); } .ssm-flag.fail .ssm-dot { background: var(--fail); }
.list-tools { gap: 8px; align-items: center; }
.head-tools { display: flex; gap: 8px; align-items: center; }
.doctor-bar { display: flex; align-items: center; gap: 14px; background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 8px 16px; margin-bottom: 16px; max-width: 1100px; }
.doctor-bar .spacer { flex: 1; }
.item-status { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--muted); margin: -4px 0 10px; }
.item-status .dot { flex: none; }
.item-status-text { flex: 0 1 auto; max-width: 60%; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.item-status.fail .item-status-text { color: var(--fail); font-weight: 600; } .item-status.warn .item-status-text { color: var(--warn); font-weight: 600; }
.item-status-hint { flex: 1 1 0; min-width: 0; color: var(--text); background: #fff6e0; border-radius: 4px; padding: 2px 6px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.item.item-error { border-color: #d64545; background: #fff5f5; box-shadow: 0 0 0 2px #f3b9ba; }
.item-error-text { color: #8f1d20; font-weight: 600; margin-bottom: 8px; }
.error .err-row { margin-top: 4px; } .error .err-row .linkish { color: #8f1d20; font-weight: 600; }
.item.item-fail { border-color: #f3b9ba; background: #fffafa; } .item.item-warn { border-color: #f1d79c; background: #fffdf6; }
.via-note { align-self: center; margin-top: 18px; }
.manage-bar { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; max-width: 1100px; align-items: flex-end; }
.manage-bar .spacer { flex: 1; }
.manage-bar .chip { margin-bottom: 6px; }
.type-head { margin: 16px 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
.type-head:first-of-type { margin-top: 4px; }
.table tr.group-row th { background: var(--bg); color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .06em; padding: 6px 8px; text-align: left; }
.page-help { color: var(--muted); margin: 0 0 12px; max-width: 1100px; }
.crumb-sep { color: var(--muted); margin: 0 8px; font-weight: 400; }
.table td.nowrap { white-space: nowrap; }
.detail-bar { align-items: center; max-width: 1100px; }
.detail-bar .spacer { flex: 1; }
main .tiles { max-width: 1100px; margin-bottom: 16px; }
.kv { display: grid; grid-template-columns: 180px 1fr; gap: 6px 14px; margin: 8px 0 14px; font-size: 13px; }
.signin-cloud { border-top: 1px solid var(--line); padding-top: 10px; margin-top: 12px; }
.signin-cloud h3 { margin: 0 0 4px; font-size: 14px; }
.signin-cloud .help { margin: 0 0 8px; }
.kv dt { color: var(--muted); } .kv dd { margin: 0; word-break: break-all; }
.pick-row { display: grid; grid-template-columns: 1fr auto auto; gap: 12px; align-items: center; padding: 9px 12px; border-top: 1px solid var(--line); }
.pick-row small { display: block; color: var(--muted); font-size: 12px; }
.targets, .picker { border: 1px solid var(--line); border-radius: 8px; }
.targets .pick-row:first-child, .picker .pick-row:first-child { border-top: 0; }
.table-wrap { overflow-x: auto; }
.table { width: 100%; border-collapse: collapse; font-size: 13px; }
.table th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); font-weight: 600; padding: 6px 8px; border-bottom: 1px solid var(--line); white-space: nowrap; }
.table td { padding: 8px; border-bottom: 1px solid var(--line); vertical-align: middle; }
.table tr:last-child td { border-bottom: 0; }
.table td.strong { font-weight: 600; } .table td small { display: block; font-weight: 400; color: var(--muted); }
.table td.mono { font-family: Consolas, "SF Mono", monospace; font-size: 12px; color: var(--muted); max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.table td.actions { display: table-cell; text-align: right; white-space: nowrap; } .table td.actions > * { margin-left: 6px; }
.table .dot { display: inline-block; }
.form { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; max-width: 1100px; }
.form h2 { font-size: 15px; margin: 0 0 4px; }
.form .help { color: var(--muted); margin: 0 0 12px; font-size: 13px; }
.fields { display: flex; flex-wrap: wrap; gap: 10px 14px; align-items: flex-end; }
.field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); }
.field input, .field select { height: 32px; font: inherit; font-size: 13px; color: var(--text); padding: 0 8px; border: 1px solid var(--line); border-radius: 6px; background: #fff; }
.item { border: 1px solid var(--line); border-radius: 8px; padding: 12px; margin-bottom: 10px; background: #fafbfc; }
.item .fields + .fields { margin-top: 10px; }
.btn.small { height: 28px; padding: 0 10px; font-size: 12px; }
.btn.danger:hover:not(:disabled) { border-color: var(--fail); color: var(--fail); }
.form-actions { display: flex; gap: 8px; max-width: 1100px; }
`;

// The browser script. It is written as a normal function so it is easy to
// read and review, and served as its source text. It runs in the browser,
// not in Node. Every value from the server is inserted with textContent,
// never as HTML.
function uiBrowserApp() {
  const state = {
    clients: [], problems: [], folder: "", draft: null, draftOriginal: null, draftError: "", demo: null, realView: "",
    accounts: [], resources: [], favorites: new Set(),
    account: "", clientPick: "", view: "favorites", search: "", health: {}, detail: "",
  };
  // Headings in list order: servers, then databases, then clusters.
  const TYPE_LABEL = { ec2: "EC2 instances", "azure-vm": "Azure VMs", "gcp-vm": "Google Cloud VMs",
    rds: "RDS databases", "azure-db": "Azure databases", "gcp-db": "Google Cloud databases",
    eks: "EKS clusters", aks: "AKS clusters", gke: "GKE clusters" };
  const KINDS = { servers: ["ec2", "azure-vm", "gcp-vm"], databases: ["rds", "azure-db", "gcp-db"], kubernetes: ["eks", "aks", "gke"] };
  const VIEW_TITLE = { favorites: "Favorites", servers: "Servers", databases: "Databases", kubernetes: "Kubernetes clusters", all: "All resources",
    clients: "Clients", client: "Client", accounts: "Cloud accounts", resources: "Resources", environments: "Environments", groups: "Groups", edit: "Client profile", overview: "Overview", terminal: "Terminal" };
  // Environments come from Settings; this is the list until they load.
  state.envs = [{ name: "dev" }, { name: "test" }, { name: "uat" }, { name: "staging" }, { name: "prod", prod: true }];
  // An account's environment choices: the list, plus its current value if
  // that was removed from the list, so editing never changes it silently.
  const envOptions = (cur) => state.envs.map((e) => [e.name, e.name + (e.prod ? " (production)" : "")])
    .concat(cur && !state.envs.some((e) => e.name === cur) ? [[cur, cur + " (not in list)"]] : []);
  // Groups come from Settings > Groups. null until that list is first saved:
  // then the groups resources already use stand in for it.
  state.groupList = null;
  const byName = (a, b) => a.localeCompare(b, undefined, { sensitivity: "base" });
  const usedGroups = () => {
    const m = new Map();
    for (const r of state.resources) { const g = String(r.res.group || "").trim(); if (g && !m.has(g.toLowerCase())) m.set(g.toLowerCase(), g); }
    return [...m.values()].sort(byName);
  };
  const groupNames = () => (state.groupList || usedGroups()).slice().sort(byName);
  // A resource's group choices: no group, the list, and its current value if
  // that was removed from the list (so editing never changes it silently).
  // New groups are added in Settings > Groups only.
  const groupOptions = (cur) => [["", "No group"]].concat(groupNames().map((g) => [g, g]))
    .concat(cur && !groupNames().some((g) => g === cur) ? [[cur, cur + " (not in list)"]] : []);
  const CLOUD_LABEL = { aws: "AWS", azure: "Azure", gcp: "Google Cloud", oci: "Oracle Cloud" };
  const TYPES_BY_CLOUD = { aws: ["ec2", "rds", "eks"], azure: ["azure-vm", "azure-db", "aks"], gcp: ["gcp-vm", "gcp-db", "gke"], oci: [] };
  const TYPE_OPTION = { ec2: "EC2 instance", rds: "RDS database", eks: "EKS cluster", "azure-vm": "Azure VM", "azure-db": "Azure database (private endpoint)",
    aks: "AKS cluster", "gcp-vm": "Google Cloud VM", "gcp-db": "Cloud SQL / database (private IP)", gke: "GKE cluster" };
  // Category pages: what one item is called, for buttons and headings.
  const KIND_NOUN = { servers: ["server", "servers"], databases: ["database", "databases"], kubernetes: ["Kubernetes cluster", "Kubernetes clusters"] };
  const KIND_TYPES_HELP = { servers: "EC2 instances, Azure VMs and Google Cloud VMs", databases: "RDS, Azure and Google Cloud databases", kubernetes: "EKS, AKS and GKE clusters" };
  const ACTION = { ec2: "ssh", "azure-vm": "ssh", "gcp-vm": "ssh", rds: "db", "azure-db": "db", "gcp-db": "db", eks: "kube", aks: "kube", gke: "kube" };
  const cloudOf = (a) => (a && a.cloud) || "aws";
  // How an AWS account signs in: its own choice, else the client's default.
  // Every SSO account of a client uses the client's one org SSO.
  const signinOf = (c, a) => cloudOf(a) !== "aws" ? "" : (a.signin || c.auth || "");
  const ssoAccountsOf = (c) => c.accounts.filter((a) => signinOf(c, a) === "sso");
  const connectLabel = (res) => (ACTION[res.type] === "ssh" ? (res.os === "windows" ? "Remote Desktop" : "Connect")
    : res.type === "rds" || res.mode === "bastion-forward" ? "Open tunnel" : ACTION[res.type] === "db" ? "Get details" : "Connect");
  const whereOf = (a) => ({ aws: () => a.region, azure: () => "Azure", gcp: () => "GCP " + a.project, oci: () => "OCI " + a.region }[cloudOf(a)]());
  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, ...children) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (v !== undefined && v !== null && v !== false) n.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children) {
      if (c !== null && c !== undefined) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return n;
  }

  async function api(p, opts = {}) {
    const init = { method: opts.method || "GET", headers: {} };
    if (opts.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    const r = await fetch(p, init);
    const data = await r.json().catch(() => ({ error: r.statusText }));
    if (!r.ok) throw new Error(data.error || r.statusText);
    return data;
  }

  const key = (r) => r.account + "/" + r.res.name;
  const isProd = (a) => a.env === "prod" || a.env === "production" || state.envs.some((e) => e.prod && e.name === a.env);
  const accountOf = (r) => state.accounts.find((a) => a.account.name === r.account).account;

  // An instance named by ID, or by its Name tag (looked up at connect).
  const instLabel = (id, name) => id || (name ? "Name tag \u201c" + name + "\u201d" : "?");
  function describe(res) {
    const via = res.mode === "ssm-forward" ? " via " + instLabel(res.via, res.via_name) : "";
    const win = res.os === "windows" ? "  (Windows, RDP)" : "";
    if (res.type === "ec2") return instLabel(res.instance_id, res.instance_name);
    if (res.type === "rds") return res.endpoint + ":" + res.port + via;
    if (res.type === "eks") return "cluster " + res.cluster + via;
    if (res.type === "azure-vm") return String(res.resource_id || "").split("/").pop() + " in " + (String(res.resource_id || "").split("/")[4] || "?") + " via Bastion" + win;
    if (res.type === "gcp-vm") return res.instance + " in " + res.zone + " via IAP" + win;
    const jump = res.mode === "bastion-forward" ? " via Bastion + " + (res.via || "jump VM") : "";
    if (res.type === "azure-db" || res.type === "gcp-db") return res.endpoint + ":" + res.port + jump + (res.db_auth === "token" ? "  token sign-in" : "");
    if (res.type === "aks") return "cluster " + res.cluster + " in " + res.resource_group + jump;
    if (res.type === "gke") return "cluster " + res.cluster + " in " + res.location;
    return "";
  }

  function visible() {
    const q = state.search.trim().toLowerCase();
    return state.resources.filter((r) => {
      if (state.account && r.account !== state.account) return false;
      if (state.clientPick && r.client !== state.clientPick) return false;
      if (state.view === "favorites" && !state.favorites.has(key(r))) return false;
      if (KINDS[state.view] && !KINDS[state.view].includes(r.res.type)) return false;
      if (q && ![r.res.name, r.account, r.client, r.res.group, describe(r.res)].join(" ").toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function updateCounts() {
    const inAccount = state.resources.filter((r) => (!state.account || r.account === state.account) && (!state.clientPick || r.client === state.clientPick));
    const counts = { favorites: inAccount.filter((r) => state.favorites.has(key(r))).length, all: inAccount.length };
    for (const k of Object.keys(KINDS)) counts[k] = inAccount.filter((r) => KINDS[k].includes(r.res.type)).length;
    counts.clients = state.clients.length;
    counts.sessions = currentSessions().length ? currentSessions().length + " live" : "";
    counts.accounts = state.accounts.length;
    counts.resources = state.resources.length;
    for (const c of document.querySelectorAll("[data-count]")) c.textContent = counts[c.dataset.count] || "";
  }

  function render() {
    $("view-title").textContent = VIEW_TITLE[state.view];
    updateCounts();
    document.body.classList.toggle("demo", !!state.demo);
    $("demo-banner").hidden = !state.demo;
    $("demo-toggle").textContent = state.demo ? "Exit sample demo" : "Sample demo";
    if (state.view === "overview") {
      $("empty").hidden = true;
      $("search").disabled = true;
      for (const b of document.querySelectorAll(".nav")) b.classList.toggle("active", b.dataset.view === "overview");
      $("prod-banner").hidden = true;
      return renderOverview();
    }
    const navView = state.view === "edit" || state.view === "client" ? "clients" : state.view;
    for (const b of document.querySelectorAll(".nav")) b.classList.toggle("active", b.dataset.view === navView);
    $("search").disabled = ["clients", "client", "edit", "terminal", "environments", "groups", "accounts", "resources"].includes(state.view);
    if (state.view === "terminal" || state.view === "environments" || state.view === "groups") {
      $("empty").hidden = true;
      $("prod-banner").hidden = true;
      return state.view === "terminal" ? renderTerminal() : state.view === "groups" ? renderGroupList() : renderEnvironments();
    }
    if (state.view === "accounts" || state.view === "resources") {
      $("empty").hidden = true;
      $("prod-banner").hidden = true;
      return renderManage(state.view);
    }
    // Servers, Databases and Kubernetes: Add or remove opens the same
    // editor, limited to that page's resource types.
    if (KINDS[state.view] && state.editKind === state.view && state.clients.length && !state.demo) {
      $("empty").hidden = true;
      $("prod-banner").hidden = true;
      $("search").disabled = true;
      return renderManage("resources", state.view);
    }
    if (state.view === "clients" || state.view === "client" || state.view === "edit") {
      $("empty").hidden = true;
      $("prod-banner").hidden = true;
      const counts = document.querySelector('[data-count="clients"]');
      if (counts) counts.textContent = state.clients.length || "";
      return state.view === "clients" ? renderClients() : state.view === "client" ? renderClientDetail() : renderEditor();
    }
    if (!state.clients.length) {
      $("empty").hidden = true;
      return renderWelcome();
    }

    const acct = state.accounts.find((a) => a.account.name === state.account);
    $("prod-banner").hidden = !(acct && isProd(acct.account));
    $("doctor-account").disabled = !state.account;
    $("doctor-account").title = state.account ? "" : "Pick an account first";

    const rows = visible();
    const groups = $("groups");
    groups.replaceChildren();
    $("empty").hidden = rows.length > 0;
    if (state.view === "favorites" && currentSessions().length) {
      groups.append(el("h3", null, "Active sessions"), sessionList());
      if (!rows.length) groups.append(el("h3", null, "Favorites"));
    }
    const editBtn = KINDS[state.view] ? el("button", { class: "btn small", title: "Add, change or remove " + KIND_NOUN[state.view][1] + " in a client's profile",
      onclick: () => {
        if (state.demo) return toast("Sample demo: exit the sample demo to add or remove your own " + KIND_NOUN[state.view][1] + ".");
        // Start from the saved profile, on the top bar's account if one is picked.
        state.editKind = state.view; state.problemsOnly = false; state.draft = null; state.manageKey = null;
        startManage(state.clientPick || (state.account && (state.accounts.find((x) => x.account.name === state.account) || {}).client) || state.clients[0].client);
        state.manageAccount = state.account && state.draft && state.draft.accounts.some((x) => x.name === state.account) ? state.account : "";
        render(); window.scrollTo(0, 0);
      } }, "Add or remove " + KIND_NOUN[state.view][1]) : null;
    if (!rows.length) {
      if (editBtn) groups.append(el("div", { class: "list-tools" }, editBtn));
      $("empty").textContent = state.view === "favorites"
        ? "No favorites yet. Open a resource list and click the star next to the ones you use often."
        : "No resources match.";
      // Keep the sessions (or the Add button) above the message.
      if (groups.childNodes.length) { groups.append(el("p", { class: "empty" }, $("empty").textContent)); $("empty").hidden = true; }
      return;
    }
    groups.append(el("div", { class: "list-tools" }, editBtn, ssmRefreshButton(rows), groupToggle()));
    ensureReach(rows);
    for (const g of groupKeys(rows.map((r) => groupKeyOf(r.res)))) {
      const inGroup = rows.filter((r) => groupKeyOf(r.res) === g)
        .sort((x, y) => typeRank(x.res.type) - typeRank(y.res.type) || x.res.name.localeCompare(y.res.name));
      groups.append(el("h3", null, groupTitle(g) + " ", el("span", { class: "count" }, "(" + inGroup.length + ")")));
      const list = el("div", { class: "list" });
      for (const r of inGroup) list.append(renderRow(r));
      groups.append(list);
    }
  }

  function renderRow(r) {
    const k = key(r);
    const acct = accountOf(r);
    const fav = state.favorites.has(k);
    const health = state.health[k] || "";
    return el("div", { class: "row" },
      el("span", { class: "dot " + health, title: healthText(k) }),
      el("div", { class: "name" }, r.res.name, ssmFlag(r), el("small", null, [r.account, state.groupBy === "group" ? TYPE_SHORT[r.res.type] : r.res.group].filter(Boolean).join(" \u00b7 "))),
      el("span", { class: "badge" + (isProd(acct) ? " prod" : "") }, acct.env || "-"),
      el("span", { class: "detail", title: describe(r.res) }, describe(r.res)),
      el("div", { class: "actions" },
        el("button", { class: "star" + (fav ? " on" : ""), title: fav ? "Remove from favorites" : "Add to favorites",
          "aria-pressed": fav ? "true" : "false", onclick: () => toggleFavorite(k) }, fav ? "\u2605" : "\u2606"),
        el("button", { class: "btn", onclick: () => runDoctor(r.account, r.res.name) }, "Diagnose"),
        el("button", { class: "btn primary", onclick: () => connect(r) }, connectLabel(r.res))));
  }

  function toast(msg, bad) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast" + (bad ? " bad" : "");
    t.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.hidden = true; }, 7000);
  }

  // Shows a dialog. onOk receives the typed value and may throw to keep the
  // dialog open with an error.
  function modal({ title, text, input, area, placeholder, okLabel, onOk, body, wide, noOk }) {
    $("modal-title").textContent = title;
    $("modal-body").replaceChildren(...(body ? [body] : []));
    document.querySelector(".modal-box").classList.toggle("wide", !!wide);
    $("modal-text").textContent = text || "";
    const field = input ? $("modal-input") : area ? $("modal-area") : null;
    $("modal-input").hidden = !input;
    $("modal-area").hidden = !area;
    $("modal-file").hidden = true;
    for (const f of [$("modal-input"), $("modal-area")]) { f.value = ""; f.placeholder = placeholder || ""; }
    $("modal-error").hidden = true;
    $("modal-ok").textContent = okLabel || "OK";
    $("modal-ok").hidden = !!noOk;
    $("modal-cancel").textContent = noOk ? "Close" : "Cancel";
    $("modal").hidden = false;
    if (field) field.focus();
    const close = () => { $("modal").hidden = true; $("modal-ok").onclick = null; $("modal-file").hidden = true; };
    $("modal-cancel").onclick = close;
    $("modal-ok").onclick = async () => {
      $("modal-ok").disabled = true;
      try {
        await onOk(field ? field.value : "");
        close();
      } catch (e) {
        $("modal-error").textContent = e.message;
        $("modal-error").hidden = false;
      } finally {
        $("modal-ok").disabled = false;
      }
    };
  }

  async function connect(r) {
    const acct = accountOf(r);
    const go = state.demo ? async (reason) => demoConnect(r, reason) : async (reason) => {
      const out = await api("/api/connect", { method: "POST", body: { account: r.account, resource: r.res.name, reason } });
      toast(out.message);
      // The new window registers its session once it starts.
      for (const ms of [2500, 6000, 12000]) setTimeout(refreshSessions, ms);
    };
    if (!isProd(acct)) {
      try { await go(""); } catch (e) { toast(e.message, true); }
      return;
    }
    modal({
      title: "Connect to production",
      text: r.res.name + " is in " + r.account + ", a production account. Enter the reason or ticket for this connection. It is saved in your local audit log.",
      input: true, placeholder: "e.g. INC-1234 checking failed orders", okLabel: connectLabel(r.res),
      onOk: async (reason) => {
        if (!reason.trim()) throw new Error("A reason is required for production.");
        await go(reason.trim());
      },
    });
  }

  async function refreshSignIn() {
    const status = $("signin-status");
    const btn = $("signin");
    status.textContent = "";
    status.className = "signin-status";
    btn.hidden = !state.account;
    if (!state.account) {
      if (!state.demo && state.accounts.length) status.textContent = "Pick an account to sign in";
      return;
    }
    if (state.demo) {
      const a = accountOf({ account: state.account });
      status.textContent = "Signed in: " + (cloudOf(a) === "aws" ? a.role + "/" : "") + "you@company.com";
      status.className = "signin-status ok";
      btn.textContent = "Sign in again";
      return;
    }
    const asked = state.account;
    status.textContent = "Checking sign-in\u2026";
    try {
      const who = await api("/api/whoami", { method: "POST", body: { account: asked } });
      if (asked !== state.account) return;
      if (who.ok) {
        status.textContent = "Signed in: " + who.arn.split("/").slice(-2).join("/");
        status.className = "signin-status ok";
        btn.textContent = "Sign in again";
      } else {
        status.textContent = "Not signed in (" + who.reason + ")";
        btn.textContent = "Sign in";
      }
    } catch (e) {
      status.textContent = "";
    }
  }

  // After a terminal window opens for sign-in, checks every few seconds so
  // the top bar shows "Signed in" without the person doing anything.
  let signInWatch = 0;
  function watchSignIn(name) {
    const id = ++signInWatch;
    let tries = 0;
    const tick = async () => {
      if (id !== signInWatch || ++tries > 60) return;
      try {
        const who = await api("/api/whoami", { method: "POST", body: { account: name } });
        if (who.ok) {
          if (name === state.account) refreshSignIn();
          afterSignIn(name);
          return toast("Signed in to " + name + ".");
        }
      } catch { /* try again */ }
      setTimeout(tick, 5000);
    };
    setTimeout(tick, 5000);
  }

  // A sign-in changes the status of the account, and for org SSO of every
  // SSO account of the same client.
  function afterSignIn(name) {
    const entry = state.accounts.find((a) => a.account.name === name);
    const c = entry && state.clients.find((x) => x.client === entry.client);
    const names = c && signinOf(c, entry.account) === "sso" ? ssoAccountsOf(c).map((a) => a.name) : [name];
    forgetSignIn(names);
    if (["clients", "client", "overview"].includes(state.view)) render();
  }

  // Signs in to one account: a paste box for STS clients, otherwise a
  // terminal window running `login`. name defaults to the top bar's account.
  async function signIn(name) {
    if (state.demo) return toast("Sample: in real use this opens SSO, Azure or Google sign-in, or a box to paste STS credentials.");
    if (typeof name !== "string") name = state.account;
    if (!name) return toast("Pick an account at the top first, or use Sign in on the Clients page.", true);
    const entry = state.accounts.find((a) => a.account.name === name);
    if (!entry) return toast("No account named " + name + ". Save the client first.", true);
    const client = state.clients.find((c) => c.client === entry.client);
    if (client && signinOf(client, entry.account) === "sts") {
      modal({
        title: "Sign in to " + name,
        text: "Paste the temporary credentials for this account from the client's SSO portal. Any format works: PowerShell, Command Prompt, macOS/Linux or the credentials-file block. They are saved only in Wayfinder's folder for this client and expire on their own.",
        area: true, placeholder: "$Env:AWS_ACCESS_KEY_ID=\"ASIA...\"\n$Env:AWS_SECRET_ACCESS_KEY=\"...\"\n$Env:AWS_SESSION_TOKEN=\"...\"",
        okLabel: "Sign in",
        onOk: async (text) => {
          const who = await api("/api/credentials", { method: "POST", body: { account: name, text } });
          toast("Signed in as " + who.arn);
          refreshSignIn();
          afterSignIn(name);
        },
      });
      return;
    }
    try {
      const out = await api("/api/login", { method: "POST", body: { account: name } });
      toast(out.message);
      watchSignIn(name);
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function toggleFavorite(k) {
    const next = new Set(state.favorites);
    if (next.has(k)) next.delete(k); else next.add(k);
    if (state.demo) {
      state.demo.favorites = [...next];
      state.favorites = next;
      return render();
    }
    try {
      state.favorites = new Set(await api("/api/favorites", { method: "PUT", body: [...next] }));
      render();
    } catch (e) {
      showError("Could not save favorites: " + e.message);
    }
  }

  async function runDoctor(account, resource) {
    $("panel").hidden = false;
    $("panel-title").textContent = "Doctor: " + (resource ? account + " / " + resource : account);
    $("panel-summary").textContent = "";
    $("panel-body").replaceChildren(el("p", { class: "spinner" }, "Checking the connection path\u2026"));
    try {
      const report = state.demo ? await new Promise((ok) => setTimeout(() => ok(demoReport(account, resource)), 600))
        : await api("/api/doctor", { method: "POST", body: resource ? { account, resource } : { account } });
      renderReport(report, account, resource);
    } catch (e) {
      $("panel-body").replaceChildren(el("div", { class: "error" }, e.message));
    }
  }

  function renderReport(report, account, resource) {
    const results = report.results || [];
    const n = (s) => results.filter((r) => r.status === s).length;
    $("panel-summary").textContent = n("pass") + " passed, " + n("warn") + " warnings, " + n("fail") + " failed, " + n("skip") + " skipped";
    const body = $("panel-body");
    body.replaceChildren();
    let section = null;
    let box = null;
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
    // Shared checks (tools, network, sign-in) count for every resource in
    // the account; resource sections only for that resource.
    const own = (r) => Object.keys(TYPE_LABEL).some((t) => r.section.startsWith(t.toUpperCase() + " "));
    const shared = results.filter((r) => !own(r));
    const worst = (l) => (l.some((r) => r.status === "fail") ? "fail" : l.some((r) => r.status === "warn") ? "warn" : "pass");
    for (const t of state.resources.filter((r) => r.account === account && (!resource || r.res.name === resource))) {
      const own = results.filter((r) => r.section === t.res.type.toUpperCase() + " " + t.res.name);
      state.health[key(t)] = worst(shared.concat(own));
    }
    render();
  }


  // ----- Client profiles -----

  function field(label, value, onInput, opts = {}) {
    let input;
    if (opts.options) {
      input = el("select", { "aria-label": label });
      for (const o of opts.options) {
        const [v, text] = Array.isArray(o) ? o : [o, o];
        const op = el("option", { value: v }, text);
        if (String(value || "") === v) op.selected = true;
        input.append(op);
      }
      input.addEventListener("change", () => onInput(input.value));
    } else {
      input = el("input", { type: opts.type || "text", placeholder: opts.placeholder || "", "aria-label": label });
      input.value = value === undefined || value === null ? "" : String(value);
      input.addEventListener("input", () => onInput(input.value));
      if (opts.onChange) input.addEventListener("change", opts.onChange);
    }
    if (opts.width) input.style.width = opts.width;
    return el("label", { class: "field", title: opts.hint || "" }, label, input);
  }

  function renderWelcome() {
    $("view-title").textContent = "Welcome to Wayfinder";
    $("groups").replaceChildren(el("div", { class: "welcome" },
      el("h2", null, "No client profiles yet"),
      el("p", null, "A client profile says which of a client's AWS accounts, Azure subscriptions and Google Cloud projects you work in, how you sign in, and which servers, databases and Kubernetes clusters you connect to. Add one here, or import the file your client's platform team gave you."),
      el("div", { class: "toolbar" },
        el("button", { class: "btn primary", onclick: () => editClient(null) }, "Add client"),
        el("button", { class: "btn", onclick: importClient }, "Import file or starter"))));
  }

  async function renderTerminal() {
    const groups = $("groups");
    groups.replaceChildren(el("p", { class: "spinner" }, "Loading\u2026"));
    let view;
    try {
      view = await api("/api/settings");
    } catch (e) {
      return groups.replaceChildren(el("div", { class: "error" }, e.message));
    }
    if (state.view !== "terminal") return;
    const pick = { terminal: view.settings.terminal, shell: view.settings.shell, wsl_distro: view.settings.wsl_distro || "", kube_prompt: view.settings.kube_prompt || "short", wt_window: view.settings.wt_window || "tabs", wt_reuse: view.settings.wt_reuse || "switch" };
    const distros = (view.wslDistros || []).slice();
    if (pick.wsl_distro && !distros.includes(pick.wsl_distro)) distros.push(pick.wsl_distro);
    const distroOptions = [["", "Default distribution"]].concat(distros.map((d) => [d, d + ((view.wslDistros || []).includes(d) ? "" : " (not found)")]));
    const wslHelp = el("p", { class: "help" }, "WSL: Kubernetes connections open bash in the chosen Linux distribution. Inside it, kubectl, helm, k9s, kubelogin, aws, az and gcloud run the Windows tools " +
      "(through WSL interop), because those are the ones Wayfinder signed in and they can reach its tunnels on localhost. Your Linux tools stay available with: command kubectl. " +
      "Kubernetes connections open in Windows Terminal with the distribution's own profile (its font and colours) when Windows Terminal is installed; without it they open in the plain console window. " +
      "Other connections and Sign in still open the terminal window chosen here: Session Manager, Remote Desktop and database tunnels are Windows programs. Needs WSL with bash and Windows interop turned on (the default).");
    const wslWindowNote = view.wslWindow ? el("p", { class: "help" }, (view.platform === "win32" ? "Right now Kubernetes Connect opens: " : "Wayfinder is running inside WSL. Connect and Sign in open: ") + view.wslWindow) : null;
    const distroField = field("WSL distribution", pick.wsl_distro, (v) => { pick.wsl_distro = v; }, { options: distroOptions });
    const showWsl = () => { const on = pick.shell === "wsl"; distroField.style.display = on ? "" : "none"; wslHelp.style.display = on ? "" : "none"; if (wslWindowNote && view.platform === "win32") wslWindowNote.style.display = on ? "" : "none"; };
    const options = (list) => list.map((c) => [c.value, c.label + (c.found ? "" : " (not found)")]);
    const os = { win32: "Windows", darwin: "macOS", linux: "Linux" }[view.platform];
    groups.replaceChildren(el("div", { class: "form" },
      el("h2", null, "Terminal and shell"),
      el("p", { class: "help" }, "Choose the terminal window that Connect and Sign in open, and the shell that Kubernetes connections open with kubectl set up. " +
        "Saved on this laptop only. Showing the choices for " + os + "."),
      el("div", { class: "fields" },
        field("Terminal window", pick.terminal, (v) => { pick.terminal = v; }, { options: options(view.terminal) }),
        field("Shell for Kubernetes", pick.shell, (v) => { pick.shell = v; showWsl(); }, { options: options(view.shell) }),
        view.platform === "win32" ? distroField : null,
        field("Windows Terminal", pick.wt_window, (v) => { pick.wt_window = v; }, { options: [["tabs", "Each Connect as a new tab in one window"], ["new", "A new window for each Connect"]] }),
        field("When it is already open", pick.wt_reuse, (v) => { pick.wt_reuse = v; }, { options: [["switch", "Switch to its tab (best effort)"], ["new-tab", "Open another tab"]] }),
        field("Kubernetes prompt", pick.kube_prompt, (v) => { pick.kube_prompt = v; }, { options: [["short", "Short: [cluster] folder$"], ["full", "[cluster] then your own prompt"], ["off", "Your own prompt, unchanged"]] })),
      view.platform === "win32" ? wslHelp : null,
      wslWindowNote,
      view.platform === "win32" ? el("p", { class: "help" }, "Git Bash's own window is not offered for Connect because interactive cloud sessions can misbehave in it; pick Git Bash as the shell and Windows Terminal as the window instead.") : null,
      el("div", { class: "form-actions" },
        el("button", { class: "btn primary", onclick: async () => {
          if (state.demo) return toast("Sample demo: settings are not changed.");
          try {
            await api("/api/settings", { method: "PUT", body: view.platform === "win32" ? pick : { terminal: pick.terminal, shell: pick.shell, kube_prompt: pick.kube_prompt, wt_window: pick.wt_window, wt_reuse: pick.wt_reuse } });
            toast("Saved. Connect opens " + view.terminal.find((c) => c.value === pick.terminal).label + "; Kubernetes opens " +
              (pick.shell === "wsl" ? "WSL (" + (pick.wsl_distro || "default distribution") + ")" : view.shell.find((c) => c.value === pick.shell).label) + ".");
          } catch (e) {
            toast(e.message, true);
          }
        } }, "Save"))));
    showWsl();
  }

  // Settings > Environments: the list offered for accounts, and which ones
  // are production (connections ask for a reason and are logged with it).
  function renderEnvironments() {
    const groups = $("groups");
    const list = state.envDraft || (state.envDraft = state.envs.map((e) => ({ ...e })));
    const used = (name) => state.accounts.filter((a) => a.account.env === name).length;
    const box = el("div", { class: "form" },
      el("h2", null, "Environments"),
      el("p", { class: "help" }, "The environments you can pick for an account, in this order. Mark the ones that are production: connecting to their accounts asks for a reason or ticket, " +
        "which goes in your audit log, and they are shown in red. prod and production are always production. Removing an environment does not change accounts that use it. Saved on this laptop only."));
    const rows = el("div", { class: "env-list" });
    list.forEach((e, i) => {
      const prodBox = el("input", { type: "checkbox", "aria-label": "Production" });
      prodBox.checked = !!e.prod || e.name === "prod" || e.name === "production";
      prodBox.disabled = e.name === "prod" || e.name === "production";
      prodBox.addEventListener("change", () => { e.prod = prodBox.checked; render(); });
      const badge = el("span", { class: "badge" + (prodBox.checked ? " prod" : "") });
      const count = el("span", { class: "note-muted" });
      const show = () => { const n = e.name ? used(e.name) : 0; badge.textContent = e.name || "-"; count.textContent = n ? "used by " + n + " account" + (n === 1 ? "" : "s") : "not used"; };
      show();
      rows.append(el("div", { class: "env-row" },
        // Updated in place: a re-render on blur would swallow a click on Save.
        field("Name", e.name, (v) => { e.name = v.trim().toLowerCase(); show(); }, { placeholder: "e.g. qa", width: "180px" }),
        el("label", { class: "check-label" }, prodBox, " Production"),
        badge,
        count,
        el("span", { class: "spacer" }),
        el("button", { class: "btn small", disabled: i === 0, title: "Move up", onclick: () => { list.splice(i - 1, 0, list.splice(i, 1)[0]); render(); } }, "\u2191"),
        el("button", { class: "btn small", disabled: i === list.length - 1, title: "Move down", onclick: () => { list.splice(i + 1, 0, list.splice(i, 1)[0]); render(); } }, "\u2193"),
        el("button", { class: "btn small danger", disabled: list.length === 1, onclick: () => { list.splice(i, 1); render(); } }, "Remove")));
    });
    box.append(rows,
      el("button", { class: "btn small", onclick: () => { list.push({ name: "" }); render(); } }, "Add environment"),
      el("div", { class: "form-actions env-actions" },
        el("button", { class: "btn primary", onclick: saveEnvironments }, "Save"),
        el("button", { class: "btn", onclick: () => { state.envDraft = null; render(); } }, "Undo changes")));
    groups.replaceChildren(box);
  }

  async function saveEnvironments() {
    const list = state.envDraft.filter((e) => e.name);
    if (state.demo) {
      state.envs = list.map((e) => ({ ...e }));
      state.envDraft = null;
      render();
      return toast("Sample demo: changed for this demo only.");
    }
    try {
      const view = await api("/api/settings", { method: "PUT", body: { environments: list } });
      state.envs = view.settings.environments;
      state.envDraft = null;
      toast("Saved " + state.envs.length + " environments.");
      render();
    } catch (e) {
      toast(e.message, true);
    }
  }

  // Settings > Groups: the group names offered when adding a resource.
  function renderGroupList() {
    const groups = $("groups");
    const list = state.groupDraft || (state.groupDraft = groupNames().map((name) => ({ name })));
    const used = (name) => state.resources.filter((r) => String(r.res.group || "").trim().toLowerCase() === name.trim().toLowerCase()).length;
    const box = el("div", { class: "form" },
      el("h2", null, "Groups"),
      el("p", { class: "help" }, "The groups you can pick for a resource, such as Web tier or Data. Resource lists are shown by group. " +
        (state.groupList ? "" : "This list starts with the groups your resources already use; save it to keep it. ") +
        "Removing a group does not change resources that use it. Saved on this laptop only."));
    const rows = el("div", { class: "env-list" });
    list.forEach((g, i) => {
      const count = el("span", { class: "note-muted" });
      const show = () => { const n = g.name.trim() ? used(g.name) : 0; count.textContent = n ? "used by " + n + " resource" + (n === 1 ? "" : "s") : "not used"; };
      show();
      rows.append(el("div", { class: "env-row" },
        // Updated in place: a re-render on blur would swallow a click on Save.
        field("Name", g.name, (v) => { g.name = v; show(); }, { placeholder: "e.g. Web tier", width: "220px" }),
        count,
        el("span", { class: "spacer" }),
        el("button", { class: "btn small danger", onclick: () => { list.splice(i, 1); render(); } }, "Remove")));
    });
    if (!list.length) rows.append(el("p", { class: "empty" }, "No groups yet. Add the groups you want to pick for resources."));
    box.append(rows,
      el("button", { class: "btn small", onclick: () => { list.push({ name: "" }); render(); } }, "Add group"),
      el("div", { class: "form-actions env-actions" },
        el("button", { class: "btn primary", onclick: saveGroupList }, "Save"),
        el("button", { class: "btn", onclick: () => { state.groupDraft = null; render(); } }, "Undo changes")));
    groups.replaceChildren(box);
  }

  async function saveGroupList() {
    const list = state.groupDraft.map((g) => g.name.trim().replace(/\s+/g, " ")).filter(Boolean);
    const seen = new Set();
    for (const g of list) {
      if (g.length > 40) return toast("Group \"" + g.slice(0, 40) + "\u2026\" is too long: use up to 40 characters.", true);
      if (seen.has(g.toLowerCase())) return toast("Group \"" + g + "\" is listed twice.", true);
      seen.add(g.toLowerCase());
    }
    if (state.demo) {
      state.groupList = list;
      state.groupDraft = null;
      render();
      return toast("Sample demo: changed for this demo only.");
    }
    try {
      const view = await api("/api/settings", { method: "PUT", body: { groups: list } });
      state.groupList = view.settings.groups;
      state.groupDraft = null;
      toast("Saved " + state.groupList.length + " group" + (state.groupList.length === 1 ? "" : "s") + ".");
      render();
    } catch (e) {
      toast(e.message, true);
    }
  }

  // ---- Clients list and client detail ----

  const SIGNIN_LABEL = { sso: "AWS SSO", sts: "AWS temporary keys", azure: "Microsoft Entra ID", gcp: "Google account", oci: "Oracle Cloud sign-in" };
  const signinKind = (c, a) => cloudOf(a) === "aws" ? (signinOf(c, a) || "sso") : cloudOf(a);
  const TYPE_SHORT = { ec2: "EC2", rds: "RDS", eks: "EKS", "azure-vm": "Azure VM", "azure-db": "Azure DB", aks: "AKS", "gcp-vm": "GCP VM", "gcp-db": "Cloud SQL", gke: "GKE" };
  // Resource lists are grouped by the resources' Group (default) or by type.
  // The choice is kept in this browser.
  state.groupBy = (() => { try { return localStorage.getItem("wayfinder.groupBy") === "type" ? "type" : "group"; } catch { return "group"; } })();
  const groupKeyOf = (res) => (state.groupBy === "type" ? res.type : String(res.group || "").trim());
  const groupTitle = (k) => (state.groupBy === "type" ? TYPE_LABEL[k] || k : k || "Ungrouped");
  // Keys in display order: types in list order; groups A-Z, Ungrouped last.
  function groupKeys(keys) {
    const uniq = [...new Set(keys)];
    if (state.groupBy === "type") return Object.keys(TYPE_LABEL).filter((t) => uniq.includes(t)).concat(uniq.filter((k) => !TYPE_LABEL[k]));
    return uniq.filter(Boolean).sort((a, b) => a.localeCompare(b)).concat(uniq.includes("") ? [""] : []);
  }
  const typeRank = (t) => Object.keys(TYPE_LABEL).indexOf(t);
  function groupToggle() {
    const pick = (v) => () => {
      state.groupBy = v;
      try { localStorage.setItem("wayfinder.groupBy", v); } catch { /* not kept */ }
      render();
    };
    return el("div", { class: "seg", role: "group", "aria-label": "Group resources by" },
      el("span", { class: "seg-label" }, "Group by"),
      el("button", { class: "seg-btn" + (state.groupBy === "group" ? " on" : ""), "aria-pressed": state.groupBy === "group" ? "true" : "false", onclick: pick("group") }, "Group"),
      el("button", { class: "seg-btn" + (state.groupBy === "type" ? " on" : ""), "aria-pressed": state.groupBy === "type" ? "true" : "false", onclick: pick("type") }, "Type"));
  }

  // ---- Doctor status (run in the background when the UI starts) ----
  state.healthInfo = {};
  state.healthRun = { running: false, done: 0, total: 0 };
  state.problemsOnly = false;
  function healthText(k) {
    const i = state.healthInfo[k];
    const s = state.health[k];
    if (i && i.summary) return { pass: "OK: ", warn: "Warning: ", fail: "Failing: ", skip: "" }[i.status] + i.summary + (i.checked ? " (checked " + minutesAgo(Date.parse(i.checked)) + " ago)" : "");
    return s ? "Last doctor result: " + s : "Not checked yet";
  }
  let healthSeen = "";
  async function pollHealth() {
    if (state.demo) return;
    let h;
    try { h = await api("/api/health"); } catch { return; }
    const sig = JSON.stringify([h.running, h.done, h.finished, h.results]);
    if (sig === healthSeen) return;
    healthSeen = sig;
    state.healthRun = { running: h.running, done: h.done, total: h.total, finished: h.finished };
    for (const [k, v] of Object.entries(h.results || {})) {
      state.healthInfo[k] = v;
      if (v.status === "skip") delete state.health[k]; else state.health[k] = v.status;
    }
    if (["favorites", "servers", "databases", "kubernetes", "all", "client", "resources", "overview"].includes(state.view) && !document.querySelector("input:focus, select:focus")) render();
  }
  function doctorBar(d) {
    const keys = d.resources.filter((r) => !state.manageAccount || r.account === state.manageAccount).map((r) => r.account + "/" + r.name);
    const problems = keys.filter((k) => ["warn", "fail"].includes(state.health[k])).length;
    const run = state.healthRun;
    const box = el("label", { class: "check-label" });
    const cb = el("input", { type: "checkbox" });
    cb.checked = state.problemsOnly;
    cb.addEventListener("change", () => { state.problemsOnly = cb.checked; render(); });
    box.append(cb, " Problems only (" + problems + ")");
    const startCb = el("input", { type: "checkbox" });
    startCb.checked = state.doctorOnStart !== false;
    startCb.addEventListener("change", async () => {
      if (state.demo) return toast("Sample demo: settings are not changed.");
      try { await api("/api/settings", { method: "PUT", body: { doctor_on_start: startCb.checked } }); state.doctorOnStart = startCb.checked; toast(startCb.checked ? "Doctor runs when Wayfinder starts." : "Doctor no longer runs when Wayfinder starts."); }
      catch (e) { toast(e.message, true); }
    });
    return el("div", { class: "doctor-bar" },
      box,
      el("span", { class: "note-muted" }, run.running ? "Doctor is checking " + run.done + " of " + run.total + " accounts\u2026"
        : run.finished ? "Doctor last ran " + minutesAgo(Date.parse(run.finished)) + " ago" : state.demo ? "" : "Doctor has not run yet"),
      el("span", { class: "spacer" }),
      el("label", { class: "check-label", title: "Read-only checks of every resource when the UI starts" }, startCb, " Run doctor when Wayfinder starts"),
      el("button", { class: "btn small", disabled: !!run.running, onclick: async () => {
        if (state.demo) return toast("Sample: in real use this checks every resource of " + state.manageKey + " in the background.");
        try { toast((await api("/api/health/run", { method: "POST", body: { client: state.manageKey } })).message); } catch (e) { toast(e.message, true); }
        healthSeen = "";
        setTimeout(pollHealth, 500);
      } }, run.running ? "Doctor running\u2026" : "Re-run doctor"));
  }

  // ---- SSM status flags ----
  // A small flag on each server, and on each database or cluster reached
  // through an SSM forward, saying whether its instance (or the via/bastion
  // instance) is running with the SSM agent online. Read-only checks, kept
  // for a minute per account.
  const reach = {};
  const SSM_STOPPED = ["stopped", "stopping", "terminated", "shutting-down"];
  // The key reachability results use: the instance ID, or "name:<tag>" for
  // an instance named by its Name tag (looked up on the server).
  const refKey = (id, name) => id || (name ? "name:" + name : "");
  const ssmTargetOf = (res) => (res.type === "ec2" ? refKey(res.instance_id, res.instance_name)
    : (res.type === "rds" || res.type === "eks") && res.mode === "ssm-forward" ? refKey(res.via, res.via_name) : "");

  function ensureReach(rows, force) {
    const accounts = [...new Set(rows.filter((r) => ssmTargetOf(r.res)).map((r) => r.account))];
    for (const name of accounts) {
      const cur = reach[name];
      if (!force && cur && (cur.pending || Date.now() - cur.at < 60000)) continue;
      reach[name] = { ...(cur || {}), pending: true, at: Date.now() };
      (async () => {
        let data;
        if (state.demo) {
          await new Promise((ok) => setTimeout(ok, 300));
          data = { signedIn: true, instances: {} };
          for (const r of state.resources.filter((x) => x.account === name)) {
            const id = ssmTargetOf(r.res);
            if (!id) continue;
            const h = state.health[key(r)];
            data.instances[id] = h === "fail" ? { state: "stopped", ping: "ConnectionLost" } : h === "warn" ? { state: "running", ping: "ConnectionLost", lastPing: new Date(Date.now() - 3 * 3600e3).toISOString() } : { state: "running", ping: "Online" };
          }
        } else {
          try { data = await api("/api/reachability", { method: "POST", body: { account: name } }); } catch (e) { data = { signedIn: false, reason: e.message, instances: {} }; }
        }
        reach[name] = { pending: false, at: Date.now(), data };
        if (!["clients", "edit", "terminal", "environments", "groups", "accounts", "resources", "overview"].includes(state.view)) render();
      })();
    }
  }

  function ssmStatus(r) {
    const id = ssmTargetOf(r.res);
    if (!id) return null;
    const via = r.res.type !== "ec2";
    const byName = id.startsWith("name:");
    const rc = reach[r.account];
    const found = byName && rc && rc.data && (rc.data.instances || {})[id];
    const shown = byName ? "\u201c" + id.slice(5) + "\u201d" + (found && found.id ? " (" + found.id + ")" : "") : id;
    const what = via ? "Via instance " + shown : "Instance " + shown;
    if (!rc || !rc.data) return { cls: "unknown", text: rc && rc.pending ? "Checking SSM\u2026" : "SSM not checked yet" };
    const d = rc.data;
    if (!d.signedIn) return { cls: "unknown", text: "Not signed in to " + r.account + (d.reason ? " (" + d.reason + ")" : "") + ", so SSM was not checked" };
    const i = (d.instances || {})[id];
    if (i && i.error) return { cls: "fail", text: "Name tag lookup: " + i.error };
    if (i && i.note && i.ping === "Online") return { cls: "warn", text: what + " is " + (i.state || "up") + " and its SSM agent is online. " + i.note };
    if (!i || (!i.state && !i.ping)) return { cls: "unknown", text: "Could not check " + what + ((d.problems || []).length ? ": " + d.problems.join("; ") : "") };
    if (SSM_STOPPED.includes(i.state)) return { cls: "fail", text: what + " is " + i.state };
    if (i.ping === "Online") return { cls: "pass", text: what + " is " + (i.state || "up") + " and its SSM agent is online" };
    if (i.ping === "NotRegistered") return { cls: "warn", text: what + " is " + (i.state || "not found") + " but not registered with SSM (agent not running, or no instance role)" };
    return { cls: "warn", text: what + " is " + (i.state || "up") + " but its SSM agent is " + (i.ping || "unknown").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase() +
      (i.lastPing ? " (last seen " + minutesAgo(Date.parse(i.lastPing)) + " ago)" : "") };
  }

  function ssmFlag(r) {
    const st = ssmStatus(r);
    if (!st) return null;
    return el("span", { class: "ssm-flag " + st.cls, title: st.text, "aria-label": "SSM: " + st.text }, el("span", { class: "ssm-dot" }), r.res.type === "ec2" ? "SSM" : "via");
  }

  function ssmRefreshButton(rows) {
    if (!rows.some((r) => ssmTargetOf(r.res))) return null;
    return el("button", { class: "btn small", title: "Check again whether these instances are running with the SSM agent online", onclick: () => {
      ensureReach(rows, true);
      render();
    } }, "Check SSM");
  }

  const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");
  const accountIdOf = (a) => ({ aws: a.id, azure: a.subscription, gcp: a.project, oci: a.tenancy && "tenancy " + a.tenancy }[cloudOf(a)] || "");

  // How a resource is reached, in words.
  function connectionOf(res, a) {
    const rdp = res.os === "windows" ? " (Remote Desktop)" : "";
    if (res.type === "ec2") return "SSM Session Manager" + rdp;
    if (res.type === "rds" || res.type === "eks") return res.mode === "ssm-forward" ? "SSM forward via " + instLabel(res.via, res.via_name) : "Direct (private network)";
    if (res.type === "azure-vm") return "Azure Bastion" + (a && a.bastion ? " " + a.bastion : " (not set)") + rdp;
    if (res.type === "gcp-vm") return "IAP tunnel" + rdp;
    if (res.type === "azure-db" || res.type === "aks") return res.mode === "bastion-forward" ? "Bastion" + (a && a.bastion ? " " + a.bastion : "") + " + jump VM " + (res.via || (a && a.jump_vm) || "?") : "Direct (private network)";
    if (res.type === "gcp-db") return "Private IP";
    return "Direct (private network)";
  }

  // Sign-in status per account: { ok, who, reason, at }. Checked when a
  // Clients page shows, and again after a sign-in.
  const signinState = {};
  async function checkAccounts(names, force) {
    const todo = names.filter((n) => force || !signinState[n] || (!signinState[n].checking && Date.now() - signinState[n].at > 60000));
    if (!todo.length) return;
    for (const n of todo) signinState[n] = { ...(signinState[n] || {}), checking: true, at: Date.now() };
    await Promise.all(todo.map(async (n) => {
      let s;
      if (state.demo) {
        const entry = state.accounts.find((a) => a.account.name === n);
        s = entry && entry.account.signin === "sts" ? { ok: false, reason: "credentials expired" } : { ok: true, who: (entry && entry.account.role ? entry.account.role + "/" : "") + "you@company.com" };
      } else {
        try {
          const who = await api("/api/whoami", { method: "POST", body: { account: n } });
          s = who.ok ? { ok: true, who: who.arn.split("/").slice(-2).join("/") } : { ok: false, reason: who.reason };
        } catch (e) {
          s = { ok: false, reason: e.message };
        }
      }
      signinState[n] = { ...s, at: Date.now() };
    }));
    if (["clients", "client", "overview"].includes(state.view)) render();
  }
  function forgetSignIn(names) { for (const n of names) delete signinState[n]; }

  function statusChip(names) {
    const known = names.map((n) => signinState[n]).filter((s) => s && s.ok !== undefined);
    if (!names.length) return el("span", { class: "chip" }, "No accounts");
    if (known.length < names.length) return el("span", { class: "chip" }, "Checking sign-in\u2026");
    const ok = known.filter((s) => s.ok).length;
    if (ok === names.length) return el("span", { class: "chip ok" }, names.length === 1 ? "Signed in" : "Signed in \u00b7 all " + names.length);
    if (!ok) return el("span", { class: "chip off" }, "Not signed in");
    return el("span", { class: "chip part" }, "Signed in \u00b7 " + ok + " of " + names.length);
  }

  // The separate sign-ins a client needs: one for its org SSO (covering
  // every SSO account), then one per pasted-STS, Azure or GCP account.
  function signInTargets(c) {
    const targets = [];
    const sso = ssoAccountsOf(c);
    if (sso.length) targets.push({ label: "AWS SSO", sub: plural(sso.length, "account") + ": " + sso.map((a) => a.name).join(", "), accounts: sso.map((a) => a.name), run: () => signIn(sso[0].name) });
    // Azure: one Entra ID sign-in per tenant covers all its subscriptions.
    const tenants = {};
    for (const a of c.accounts.filter((x) => cloudOf(x) === "azure")) (tenants[String(a.tenant || "").toLowerCase()] = tenants[String(a.tenant || "").toLowerCase()] || []).push(a);
    for (const list of Object.values(tenants)) {
      targets.push({ label: "Microsoft Entra ID" + (list[0].tenant ? " \u00b7 " + list[0].tenant : ""), sub: plural(list.length, "subscription") + ": " + list.map((a) => a.name).join(", "),
        accounts: list.map((a) => a.name), run: () => signIn(list[0].name) });
    }
    // Oracle Cloud: one browser sign-in per tenancy.
    const tenancies = {};
    for (const a of c.accounts.filter((x) => cloudOf(x) === "oci")) (tenancies[String(a.tenancy || "").toLowerCase()] = tenancies[String(a.tenancy || "").toLowerCase()] || []).push(a);
    for (const list of Object.values(tenancies)) {
      targets.push({ label: "Oracle Cloud" + (list[0].tenancy ? " \u00b7 " + list[0].tenancy : ""), sub: plural(list.length, "account") + ": " + list.map((a) => a.name).join(", "),
        accounts: list.map((a) => a.name), run: () => signIn(list[0].name) });
    }
    for (const a of c.accounts.filter((x) => signinKind(c, x) !== "sso" && cloudOf(x) !== "azure" && cloudOf(x) !== "oci")) {
      targets.push({ label: a.name, sub: SIGNIN_LABEL[signinKind(c, a)], accounts: [a.name], run: () => signIn(a.name) });
    }
    return targets;
  }

  function clientSignIn(c) {
    const targets = signInTargets(c);
    if (!targets.length) return toast("Add an account to " + c.client + " first.", true);
    if (targets.length === 1) return targets[0].run();
    const box = el("div", { class: "picker" });
    for (const t of targets) {
      const s = t.accounts.map((n) => signinState[n]);
      const done = s.every((x) => x && x.ok);
      box.append(el("div", { class: "pick-row" },
        el("div", null, el("div", { class: "name" }, t.label), el("small", null, t.sub)),
        statusChip(t.accounts),
        el("button", { class: "btn small" + (done ? "" : " primary"), onclick: () => { $("modal").hidden = true; t.run(); } }, done ? "Sign in again" : "Sign in")));
    }
    modal({ title: "Sign in to " + c.client, text: "This client needs " + targets.length + " separate sign-ins. Pick one.", body: box, noOk: true });
  }

  function openClient(name) {
    state.detail = name;
    pickClient(name);
    state.view = "client";
    window.scrollTo(0, 0);
    render();
  }

  function renderClients() {
    const groups = $("groups");
    groups.replaceChildren(el("div", { class: "toolbar" },
      el("button", { class: "btn primary", onclick: () => editClient(null) }, "Add client"),
      el("button", { class: "btn", onclick: importClient }, "Import"),
      el("button", { class: "btn", onclick: exportClients }, "Export")));
    if (state.problems.length) {
      groups.append(el("div", { class: "error" }, "Some client files could not be read:\n" +
        state.problems.map((p) => p.file + ": " + p.error.replace(/^[^:]*: /, "")).join("\n")));
    }
    if (!state.clients.length) {
      groups.append(el("p", { class: "empty" }, "No client profiles yet. Add one, or import a file."));
      return;
    }
    const list = el("div", { class: "list" });
    for (const c of state.clients) {
      const names = c.accounts.map((a) => a.name);
      const methods = [...new Set(c.accounts.map((a) => SIGNIN_LABEL[signinKind(c, a)]))];
      const envs = [...new Set(c.accounts.map((a) => a.env).filter(Boolean))];
      list.append(el("div", { class: "client-card" },
        el("div", null,
          el("button", { class: "client-link", title: "Open " + c.client, onclick: () => openClient(c.client) }, c.client),
          el("div", { class: "meta" }, [
            [...new Set(c.accounts.map((a) => CLOUD_LABEL[cloudOf(a)]))].join(", ") || "No cloud yet",
            plural(c.accounts.length, "account"),
            plural(c.resources.length, "resource"),
          ].join(" \u00b7 ")),
          el("div", { class: "meta" }, "Sign-in: " + (methods.join(" + ") || "none")),
          envs.length ? el("div", { class: "envs" }, ...envs.map((e) => el("span", { class: "badge" + (e === "prod" || e === "production" ? " prod" : "") }, e))) : null),
        statusChip(names),
        el("div", { class: "actions" },
          el("button", { class: "btn primary", title: signInTargets(c).map((t) => t.label + " (" + t.sub + ")").join("\n"), onclick: () => clientSignIn(c) }, "Sign in"),
          el("button", { class: "btn", onclick: () => openClient(c.client) }, "Details"),
          el("button", { class: "btn", onclick: () => editClient(c.client) }, "Edit"),
          el("button", { class: "btn danger", onclick: () => deleteClient(c.client) }, "Delete"))));
    }
    groups.append(list);
    groups.append(el("p", { class: "empty" }, "Click a client's name to see its sign-in, accounts and resources. Profiles are saved as YAML files in " + state.folder));
    checkAccounts(state.clients.flatMap((c) => c.accounts.map((a) => a.name)));
  }

  function renderClientDetail() {
    const groups = $("groups");
    const c = state.clients.find((x) => x.client === state.detail);
    if (!c) { state.view = "clients"; return render(); }
    $("view-title").replaceChildren(el("button", { class: "crumb", onclick: () => { state.view = "clients"; render(); } }, "Clients"), el("span", { class: "crumb-sep" }, "/"), c.client);
    const names = c.accounts.map((a) => a.name);
    const ok = names.filter((n) => signinState[n] && signinState[n].ok).length;
    const prodCount = c.accounts.filter(isProd).length;

    groups.replaceChildren(
      el("div", { class: "toolbar detail-bar" },
        statusChip(names),
        el("span", { class: "spacer" }),
        el("button", { class: "btn primary", onclick: () => clientSignIn(c) }, "Sign in"),
        el("button", { class: "btn", onclick: () => editClient(c.client) }, "Edit client"),
        el("button", { class: "btn danger", onclick: () => deleteClient(c.client) }, "Delete")),
      el("div", { class: "tiles" },
        tile("Accounts", c.accounts.length, [...new Set(c.accounts.map((a) => CLOUD_LABEL[cloudOf(a)]))].join(", ")),
        tile("Resources", c.resources.length, Object.keys(KINDS).map((k) => c.resources.filter((r) => KINDS[k].includes(r.type)).length + " " + k).join(", ")),
        tile("Signed in", ok + " / " + names.length, ok === names.length && names.length ? "all accounts ready" : "use Sign in", ok === names.length && names.length ? "good" : "bad"),
        tile("Production", prodCount, prodCount ? "ask for a reason on connect" : "no prod accounts")));

    // Sign-in method
    const signin = el("div", { class: "form" }, el("h2", null, "Sign-in"));
    const kv = el("dl", { class: "kv" });
    const row = (k, v) => kv.append(el("dt", null, k), el("dd", null, v));
    const sso = ssoAccountsOf(c);
    if (c.accounts.some((a) => cloudOf(a) === "aws")) row("Default AWS sign-in", c.auth === "sts" ? "Temporary keys (STS), pasted per account" : "AWS SSO (IAM Identity Center)");
    if (sso.length) {
      row("SSO start URL", c.sso ? c.sso.start_url : "not set");
      row("SSO region", c.sso ? c.sso.region : "not set");
      row("AWS SSO accounts", sso.map((a) => a.name).join(", ") + "  (one sign-in covers all)");
    }
    const sts = c.accounts.filter((a) => signinKind(c, a) === "sts");
    if (sts.length) row("AWS temporary keys", sts.map((a) => a.name).join(", ") + "  (paste keys per account)");
    const az = c.accounts.filter((a) => cloudOf(a) === "azure");
    if (az.length) row("Microsoft Entra ID", az.map((a) => a.name + (a.tenant ? " \u00b7 tenant " + a.tenant : "")).join(", ") + "  (browser sign-in, one per tenant)");
    const gc = c.accounts.filter((a) => cloudOf(a) === "gcp");
    if (gc.length) row("Google account", gc.map((a) => a.name).join(", ") + "  (browser sign-in, covers all projects)");
    const oc = c.accounts.filter((a) => cloudOf(a) === "oci");
    if (oc.length) row("Oracle Cloud sign-in", oc.map((a) => a.name + (a.tenancy ? " \u00b7 tenancy " + a.tenancy : "")).join(", ") + "  (browser sign-in, one per tenancy, kept up to 12 hours)");
    row("Profile file", (state.folder ? state.folder.replace(/[\\/]+$/, "") + (state.folder.includes("\\") ? "\\" : "/") : "") + c.file);
    signin.append(kv);
    const targets = el("div", { class: "targets" });
    for (const t of signInTargets(c)) {
      targets.append(el("div", { class: "pick-row" },
        el("div", null, el("div", { class: "name" }, t.label), el("small", null, t.sub)),
        statusChip(t.accounts),
        el("button", { class: "btn small", onclick: t.run }, t.accounts.every((n) => signinState[n] && signinState[n].ok) ? "Sign in again" : "Sign in")));
    }
    signin.append(targets);
    groups.append(signin);

    // Accounts
    const acc = el("div", { class: "form" }, el("h2", null, "Accounts"));
    const at = el("table", { class: "table" }, el("thead", null, el("tr", null,
      ...["Account", "Region / tenant", "Sign-in and role", "Bastion", "Status", ""].map((h) => el("th", null, h)))));
    const atb = el("tbody");
    for (const a of c.accounts) {
      const s = signinState[a.name];
      atb.append(el("tr", null,
        el("td", { class: "strong nowrap" }, a.name, " ", el("span", { class: "badge" + (isProd(a) ? " prod" : "") }, a.env || "-"),
          el("small", null, CLOUD_LABEL[cloudOf(a)] + " \u00b7 " + (accountIdOf(a) || "no ID"))),
        el("td", null, cloudOf(a) === "aws" || cloudOf(a) === "oci" ? a.region : cloudOf(a) === "azure" ? (a.tenant || "") : ""),
        el("td", null, SIGNIN_LABEL[signinKind(c, a)], a.role ? el("small", null, "Role " + a.role) : null),
        el("td", { class: "mono" }, cloudOf(a) === "azure" ? [a.bastion, a.bastion_group].filter(Boolean).join(" in ") : a.bastion || (a.bastion_name ? instLabel("", a.bastion_name) : "")),
        el("td", { title: s && !s.ok ? s.reason || "" : s && s.who || "" }, !s || s.ok === undefined ? el("span", { class: "chip" }, "Checking\u2026")
          : s.ok ? el("span", { class: "chip ok" }, "Signed in") : el("span", { class: "chip off" }, "Not signed in")),
        el("td", { class: "actions" },
          el("button", { class: "btn small", onclick: () => signIn(a.name) }, s && s.ok ? "Sign in again" : "Sign in"),
          el("button", { class: "btn small", title: "Check tools, network and sign-in for " + a.name, onclick: () => runDoctor(a.name) }, "Diagnose"),
          cloudOf(a) === "oci" ? null : el("button", { class: "btn small", title: "Find servers, databases and clusters in " + a.name, onclick: () => discoverFromDetail(c, a) }, "Discover"))));
    }
    at.append(atb);
    acc.append(c.accounts.length ? el("div", { class: "table-wrap" }, at) : el("p", { class: "empty" }, "No accounts yet. Use Edit client to add one."));
    groups.append(acc);

    // Resources
    const clientRows = c.resources.map((r) => ({ client: c.client, account: r.account, res: r }));
    const res = el("div", { class: "form" }, el("div", { class: "form-head" }, el("h2", null, "Resources"),
      el("div", { class: "head-tools" }, ssmRefreshButton(clientRows), groupToggle())));
    ensureReach(clientRows);
    const rt = el("table", { class: "table" }, el("thead", null, el("tr", null,
      ...["", "Name", "Type", "Account", "Connection", "Target", ""].map((h) => el("th", null, h)))));
    const rtb = el("tbody");
    const order = Object.keys(TYPE_LABEL);
    const gOrder = groupKeys(c.resources.map(groupKeyOf));
    const sorted = c.resources.slice().sort((x, y) => gOrder.indexOf(groupKeyOf(x)) - gOrder.indexOf(groupKeyOf(y)) ||
      order.indexOf(x.type) - order.indexOf(y.type) || x.account.localeCompare(y.account) || x.name.localeCompare(y.name));
    let lastGroup = null;
    for (const r of sorted) {
      if (groupKeyOf(r) !== lastGroup) {
        lastGroup = groupKeyOf(r);
        rtb.append(el("tr", { class: "group-row" }, el("th", { colspan: "7" }, groupTitle(lastGroup) + " (" + c.resources.filter((x) => groupKeyOf(x) === lastGroup).length + ")")));
      }
      const a = c.accounts.find((x) => x.name === r.account);
      const row = { client: c.client, account: r.account, res: r };
      const k = key(row);
      const fav = state.favorites.has(k);
      rtb.append(el("tr", null,
        el("td", null, el("span", { class: "dot " + (state.health[k] || ""), title: healthText(k) })),
        el("td", { class: "strong nowrap" }, r.name, ssmFlag(row), r.group ? el("small", null, r.group) : null),
        el("td", { class: "nowrap" }, TYPE_SHORT[r.type] || r.type),
        el("td", { class: "nowrap" }, r.account, " ", el("span", { class: "badge" + (a && isProd(a) ? " prod" : "") }, (a && a.env) || "-")),
        el("td", null, connectionOf(r, a)),
        el("td", { class: "mono", title: describe(r) }, describe(r)),
        el("td", { class: "actions" },
          el("button", { class: "star" + (fav ? " on" : ""), title: fav ? "Remove from favorites" : "Add to favorites", "aria-pressed": fav ? "true" : "false",
            onclick: () => toggleFavorite(k) }, fav ? "\u2605" : "\u2606"),
          el("button", { class: "btn small", onclick: () => runDoctor(r.account, r.name) }, "Diagnose"),
          el("button", { class: "btn small primary", onclick: () => connect(row) }, connectLabel(r)))));
    }
    rt.append(rtb);
    res.append(c.resources.length ? el("div", { class: "table-wrap" }, rt)
      : el("p", { class: "empty" }, "No resources yet. Use Discover on an account, or Edit client to add them."));
    groups.append(res);
    checkAccounts(names);
  }

  function tile(label, value, sub, mood) {
    return el("div", { class: "tile" + (mood ? " " + mood : "") }, el("div", { class: "tile-label" }, label), el("div", { class: "tile-value" }, String(value)), el("div", { class: "tile-sub" }, sub));
  }

  // Discover from the detail page: open the editor and run Discover there,
  // so the found resources can be reviewed before saving.
  function discoverFromDetail(c, a) {
    if (state.demo) return toast("Sample: in real use Discover lists this account's servers, databases and clusters to add.");
    editClient(c.client);
    const d = draftAccount(a.name);
    if (d) discoverInto(d);
  }

  function editClient(name) {
    if (state.demo) return toast("Sample data can't be edited. Exit the sample demo to manage your own clients.");
    const c = state.clients.find((x) => x.client === name);
    ssmCache.clear();
    state.draftOriginal = c ? c.client : null;
    state.manageKey = null;
    state.draft = draftOf(c);
    state.draftError = ""; state.draftRowErrors = {};
    state.view = "edit";
    render();
  }

  // An editable copy of a saved client, or a new empty one.
  function draftOf(c) {
    if (c) {
      const d = JSON.parse(JSON.stringify({ client: c.client, auth: { method: c.auth || "sso", sso: c.sso || { start_url: "", region: "" } },
        accounts: c.accounts.map((a) => cloudOf(a) === "aws" ? { ...a, signin: signinOf({ auth: c.auth || "sso" }, a) } : a), resources: c.resources }));
      // In the draft an AWS instance is one value plus how it is named:
      // bastion + bastionBy, instance_id + instanceBy, via + viaBy, where By
      // is "name" for a Name tag. draftForSave turns them back into the
      // file's keys (bastion_name, instance_name, via_name).
      for (const a of d.accounts) if (a.bastion_name) { a.bastion = a.bastion_name; a.bastionBy = "name"; delete a.bastion_name; }
      for (const r of d.resources) {
        if (r.instance_name) { r.instance_id = r.instance_name; r.instanceBy = "name"; delete r.instance_name; }
        if (r.via_name) { r.via = r.via_name; r.viaBy = "name"; delete r.via_name; }
        // An Azure VM can also be entered as its name and resource group.
        if (r.type === "azure-vm" && r.resource_id) { const p = String(r.resource_id).split("/"); r.vmName = p[8] || ""; r.vmGroup = p[4] || ""; }
      }
      // SSM forward resources that use their account's bastion host keep
      // following it when the bastion changes.
      for (const r of d.resources) {
        const a = d.accounts.find((x) => x.name === r.account);
        if (r.mode === "ssm-forward" && a && a.bastion && (!r.via || (r.via === a.bastion && (r.viaBy || "id") === (a.bastionBy || "id")))) {
          r.via = a.bastion; r.viaBy = a.bastionBy; r.viaFromBastion = true;
        }
      }
      return d;
    }
    return { client: "", auth: { method: "sso", sso: { start_url: "", region: "" } },
      accounts: [{ name: "", cloud: "aws", id: "", region: "", role: "", signin: "sso", env: "dev" }], resources: [] };
  }

  // ---- Settings > Cloud accounts and Settings > Resources ----
  // Both edit one client at a time through the same draft and the same save
  // as the client editor, so they read and write the same client file.

  function startManage(name) {
    const c = state.clients.find((x) => x.client === name);
    state.manageKey = c ? c.client : null;
    state.draftOriginal = state.manageKey;
    state.draft = c ? draftOf(c) : null;
    state.draftBase = state.draft ? JSON.stringify(draftForSave()) : "";
    state.draftError = ""; state.draftRowErrors = {};
    if (state.manageAccount && !(state.draft && state.draft.accounts.some((a) => a.name === state.manageAccount))) state.manageAccount = "";
  }
  const manageDirty = () => !!(state.manageKey && state.draft && JSON.stringify(draftForSave()) !== state.draftBase);

  function switchManageClient(name, onCancel) {
    const go = () => { state.manageAccount = ""; startManage(name); pickClient(name); render(); };
    if (name === state.manageKey) return render();
    if (!manageDirty()) return go();
    modal({ title: "Discard unsaved changes?", text: "You have unsaved changes to " + state.manageKey + ". Switching to " + name + " discards them.",
      okLabel: "Discard and switch", onOk: async () => go() });
    $("modal-cancel").onclick = () => { $("modal").hidden = true; if (onCancel) onCancel(); };
  }

  // kind is "accounts" or "resources" (the Settings pages). cat is set when
  // a Servers, Databases or Kubernetes page edits only its own types.
  function renderManage(kind, cat) {
    const groups = $("groups");
    groups.replaceChildren();
    if (!state.clients.length) {
      groups.append(el("p", { class: "empty" }, "No clients yet. Add a client first."),
        el("button", { class: "btn primary", onclick: () => editClient(null) }, "Add client"));
      return;
    }
    // Follow the top bar's client unless there are unsaved changes here.
    const wanted = state.clientPick && !manageDirty() ? state.clientPick : state.manageKey || state.clientPick || state.clients[0].client;
    if (state.manageKey !== wanted || !state.draft) startManage(wanted);
    if (!state.draft) startManage(state.clients[0].client);
    const d = state.draft;
    const clientSel = field("Client", state.manageKey, (v) => switchManageClient(v, () => render()),
      { options: state.clients.map((c) => [c.client, c.client]), width: "220px" });
    const bar = el("div", { class: "fields manage-bar" }, clientSel);
    if (kind === "resources") {
      const inCat = (r) => !cat || KINDS[cat].includes(r.type);
      const named = d.accounts.filter((a) => a.name && (!cat || TYPES_BY_CLOUD[cloudOf(a)].length));
      if (cat && state.manageAccount && !named.some((a) => a.name === state.manageAccount)) state.manageAccount = "";
      const noun = cat ? KIND_NOUN[cat][1] : "resources";
      bar.append(field("Account", state.manageAccount, (v) => { state.manageAccount = v; render(); },
        { options: [["", "All accounts (" + d.resources.filter(inCat).length + " " + noun + ")"]].concat(named.map((a) =>
          [a.name, a.name + " (" + CLOUD_LABEL[cloudOf(a)] + ", " + d.resources.filter((r) => r.account === a.name && inCat(r)).length + ")"])), width: "300px" }));
      if (cat) {
        // Discover in the chosen account (or the only one), this page's types only.
        const target = state.manageAccount || (named.length === 1 ? named[0].name : "");
        bar.append(el("button", { class: "btn", title: target ? "Saves any changes, then finds " + noun + " in " + target : "Pick an account first",
          disabled: !target, onclick: () => saveThenDiscover(target, false, cat) }, "Discover " + noun));
      }
    }
    const dirty = manageDirty();
    bar.append(...[el("span", { class: "spacer" }),
      dirty ? el("span", { class: "chip part" }, "Unsaved changes") : null,
      el("button", { class: "btn primary", disabled: !dirty, onclick: saveManage }, "Save changes"),
      el("button", { class: "btn", disabled: !dirty, onclick: () => { startManage(state.manageKey); render(); } }, "Undo changes"),
      cat ? el("button", { class: "btn", title: "Back to the " + KIND_NOUN[cat][1] + " list", onclick: () => leaveCategoryEdit(cat) }, "Done")
        : el("button", { class: "btn", onclick: () => openClient(state.manageKey) }, "Client page")].filter(Boolean));
    groups.append(el("p", { class: "help page-help" }, cat
      ? "Add or remove " + KIND_NOUN[cat][1] + " for one client at a time. Only " + KIND_TYPES_HELP[cat] + " can be added here; other resources are in their own pages and in Settings > Resources. Changes are saved to the client's profile file."
      : kind === "accounts"
      ? "Pick a client to see and edit only its AWS accounts, Azure subscriptions and Google Cloud projects. Changes are saved to the client's profile file."
      : "Pick a client, then an account, to see and edit only that account's servers, databases and clusters. Changes are saved to the client's profile file."), bar);
    const errBox = saveErrorBox();
    if (errBox) groups.append(errBox);
    const box = el("div");
    groups.append(box);
    if (kind === "resources" && !cat) box.append(doctorBar(d));
    renderEditor({ only: kind, kind: cat, account: kind === "resources" ? state.manageAccount : "", into: box, problemsOnly: kind === "resources" && !cat && state.problemsOnly });
    if (kind === "resources" && state.problemsOnly && !box.querySelector(".item")) box.append(el("p", { class: "empty" }, "No problems found in the last doctor run" + (state.manageAccount ? " for " + state.manageAccount : "") + "."));
    // Edits mark the page as changed without re-rendering every keystroke.
    box.addEventListener("input", refreshDirty);
    box.addEventListener("change", refreshDirty);
  }

  // Back to a category list; asks first when there are unsaved changes.
  function leaveCategoryEdit(cat) {
    const go = () => { state.editKind = null; startManage(state.manageKey); render(); };
    if (!manageDirty()) return go();
    modal({ title: "Discard unsaved changes?", text: "You have unsaved changes to " + state.manageKey + ". Save them first, or discard them and go back to the " + KIND_NOUN[cat][1] + " list.",
      okLabel: "Discard changes", onOk: async () => go() });
  }

  function refreshDirty() {
    const dirty = manageDirty();
    const btns = document.querySelectorAll(".manage-bar .btn");
    if (btns[0]) btns[0].disabled = !dirty;
    if (btns[1]) btns[1].disabled = !dirty;
    const chip = document.querySelector(".manage-bar .chip");
    if (dirty && !chip) btns[0].before(el("span", { class: "chip part" }, "Unsaved changes"));
    if (!dirty && chip) chip.remove();
  }

  async function saveManage() {
    if (state.demo) return toast("Sample data can't be saved. Exit the sample demo to manage your own clients.");
    try {
      const out = await api("/api/client", { method: "PUT", body: { client: draftForSave(), original: state.manageKey } });
      await load();
      forgetSignIn(state.accounts.filter((a) => a.client === out.client).map((a) => a.account.name));
      startManage(out.client);
      toast("Saved " + out.client + ".");
      render();
    } catch (e) {
      setSaveError(e.message);
      render();
      window.scrollTo(0, 0);
    }
  }

  const draftAccount = (name) => state.draft && state.draft.accounts.find((x) => x.name === name);

  // Keeps a resource's type valid for its account's cloud.
  function fitType(r) {
    const types = TYPES_BY_CLOUD[cloudOf(draftAccount(r.account))];
    if (types.length && !types.includes(r.type)) {
      const kind = Object.keys(KINDS).find((k) => KINDS[k].includes(r.type));
      r.type = types.find((t) => kind && KINDS[kind].includes(t)) || types[0];
    }
  }

  // The client editor. opts.only shows just "accounts" or "resources" (the
  // Settings pages); opts.account limits resources to one account; opts.kind
  // ("servers", "databases" or "kubernetes") limits them to that category.
  function renderEditor(opts = {}) {
    const d = state.draft;
    const groups = opts.into || $("groups");
    if (!opts.into) groups.replaceChildren();
    // The Settings pages show the save error above their own bar.
    const errBox = opts.into ? null : saveErrorBox();
    if (errBox) groups.append(errBox);
    const hasAws = d.accounts.some((a) => cloudOf(a) === "aws");

    // Client and sign-in, one block per cloud the client uses.
    const SIGNIN_OPTIONS = [["sso", "AWS SSO (IAM Identity Center)"], ["sts", "Temporary keys (STS), pasted per account"]];
    const usesSso = d.accounts.some((a) => cloudOf(a) === "aws" && (a.signin || d.auth.method) === "sso");
    const azureAccounts = d.accounts.filter((a) => cloudOf(a) === "azure");
    const gcpAccounts = d.accounts.filter((a) => cloudOf(a) === "gcp");
    const ociAccounts = d.accounts.filter((a) => cloudOf(a) === "oci");
    const cloudBlock = (title, help, ...rest) => el("div", { class: "signin-cloud" }, el("h3", null, title), el("p", { class: "help" }, help), ...rest);
    const blocks = [];
    if (hasAws) blocks.push(cloudBlock("AWS",
      "AWS SSO uses the client's one IAM Identity Center portal: every AWS account set to AWS SSO shares it, so one Sign in covers them all. " +
      "Temporary keys (STS) are the access keys you copy from the client's portal, pasted one account at a time.",
      el("div", { class: "fields" },
        field("Default AWS sign-in", d.auth.method, (v) => {
          // Accounts that followed the old default follow the new one.
          for (const a of d.accounts) if (cloudOf(a) === "aws" && (a.signin || d.auth.method) === d.auth.method) a.signin = v;
          d.auth.method = v;
          render();
        }, { options: SIGNIN_OPTIONS, hint: "For new accounts; each account can choose below" }),
        usesSso ? field("SSO start URL", d.auth.sso.start_url, (v) => { d.auth.sso.start_url = v; }, { placeholder: "https://acme.awsapps.com/start", width: "300px", hint: "The client's one SSO portal" }) : null,
        usesSso ? field("SSO region", d.auth.sso.region, (v) => { d.auth.sso.region = v; }, { placeholder: "ap-south-1", width: "130px" }) : null)));
    if (azureAccounts.length) {
      const tenants = [...new Set(azureAccounts.map((a) => String(a.tenant || "").trim()).filter(Boolean))];
      const missing = azureAccounts.filter((a) => !String(a.tenant || "").trim()).map((a) => a.name || "(unnamed)");
      blocks.push(cloudBlock("Azure",
        "Microsoft Entra ID: you sign in with your client identity in the browser (az login), once per tenant; that covers every subscription in the tenant. " +
        "Set the tenant on each subscription below.",
        el("dl", { class: "kv" },
          el("dt", null, "Entra ID tenants"), el("dd", null, tenants.length ? tenants.join(", ") : "none set yet"),
          missing.length ? el("dt", null, "No tenant yet") : null, missing.length ? el("dd", null, missing.join(", ")) : null)));
    }
    if (gcpAccounts.length) blocks.push(cloudBlock("Google Cloud",
      "Google account: you sign in with your client Google identity in the browser (gcloud auth login). One sign-in covers every project of this client."));
    if (ociAccounts.length) {
      const tenancies = [...new Set(ociAccounts.map((a) => String(a.tenancy || "").trim()).filter(Boolean))];
      blocks.push(cloudBlock("Oracle Cloud",
        "Oracle Cloud sign-in: you sign in to the client's tenancy in the browser (oci session authenticate), once per tenancy. " +
        "OCI sessions last 1 hour; Wayfinder refreshes them for up to 12 hours. Connecting to OCI servers, databases and OKE comes in a later version.",
        el("dl", { class: "kv" }, el("dt", null, "Tenancies"), el("dd", null, tenancies.length ? tenancies.join(", ") : "none set yet"))));
    }
    if (opts.only !== "resources") groups.append(el("div", { class: "form" },
      el("h2", null, opts.only ? "Sign-in" : "Client and sign-in"),
      opts.only ? null : el("div", { class: "fields" },
        field("Client name", d.client, (v) => { d.client = v.toLowerCase(); }, { placeholder: "acme", width: "160px", hint: "Lowercase letters, digits and dashes" })),
      ...(blocks.length ? blocks : [el("p", { class: "help" }, "Add a cloud account below; the sign-in options for its cloud appear here.")])));

    // Accounts
    const accounts = el("div", { class: "form" },
      el("h2", null, "Cloud accounts"),
      el("p", { class: "help" }, "One entry per AWS account, Azure subscription, Google Cloud project or Oracle Cloud tenancy and region. Accounts in a production environment ask for a reason before connecting. ",
        el("button", { class: "linkish", onclick: () => { state.view = "environments"; render(); } }, "Edit the environment list")));
    d.accounts.forEach((a, i) => {
      const cloud = cloudOf(a);
      const fields = [
        field("Cloud", cloud, (v) => {
          a.cloud = v;
          for (const r of d.resources) if (r.account === a.name) fitType(r);
          render();
        }, { options: [["aws", "AWS account"], ["azure", "Azure subscription"], ["gcp", "Google Cloud project"], ["oci", "Oracle Cloud tenancy"]] }),
        // Re-render when the name is finished, so resource account lists update.
        field("Name", a.name, (v) => { a.name = v.toLowerCase(); }, { placeholder: cloud === "aws" ? "acme-prod" : cloud === "azure" ? "acme-azure-prod" : cloud === "oci" ? "acme-oci-prod" : "acme-gcp-dev", width: "150px", onChange: render }),
      ];
      if (cloud === "aws") {
        fields.push(
          field("Account ID", a.id, (v) => { a.id = v; }, { placeholder: "123456789012", width: "130px" }),
          field("Region", a.region, (v) => { a.region = v; }, { placeholder: "ap-south-1", width: "120px" }),
          field("Sign-in", a.signin || d.auth.method, (v) => { a.signin = v; render(); }, { options: [["sso", "AWS SSO (client's)"], ["sts", "Temporary keys (STS)"]] }),
          field((a.signin || d.auth.method) === "sso" ? "Role (permission set)" : "Role (optional)", a.role, (v) => { a.role = v; }, { placeholder: "ReadOnlyEngineer", width: "170px" }),
          field("Environment", a.env, (v) => { a.env = v; }, { options: envOptions(a.env) }),
          ...instanceFields("Bastion host (optional)", a, "bastion", "bastionBy", { account: () => a.name,
            onChange: () => { for (const r of d.resources) if (r.account === a.name && r.mode === "ssm-forward") prefillVia(r); render(); },
            hint: "SSM-managed instance used for SSM forward connections in this account" }));
      } else if (cloud === "azure") {
        fields.push(
          field("Subscription ID", a.subscription, (v) => { a.subscription = v; }, { placeholder: "0b1c2d3e-....", width: "290px" }),
          field("Tenant (ID or domain)", a.tenant, (v) => { a.tenant = v; }, { placeholder: "contoso.onmicrosoft.com", width: "200px" }),
          field("Environment", a.env, (v) => { a.env = v; }, { options: envOptions(a.env) }),
          field("Azure Bastion (optional)", a.bastion, (v) => { a.bastion = v; }, { placeholder: "bas-hub", width: "150px", hint: "Bastion used to reach VMs (Standard or Premium, native client on)" }),
          field("Bastion resource group", a.bastion_group, (v) => { a.bastion_group = v; }, { placeholder: "rg-network-hub", width: "150px" }),
          field("Jump VM (optional)", a.jump_vm || "", (v) => { a.jump_vm = v || undefined; render(); }, { options: jumpVmOptions(a.name, "None"),
            hint: "Linux VM used for 'Through Bastion + jump VM' databases and clusters in this account" }));
      } else if (cloud === "oci") {
        fields.push(
          field("Tenancy name", a.tenancy, (v) => { a.tenancy = v; }, { placeholder: "acmecorp", width: "160px", hint: "What you type on the OCI sign-in page" }),
          field("Region", a.region, (v) => { a.region = v; }, { placeholder: "us-ashburn-1", width: "140px" }),
          field("Compartment OCID (optional)", a.compartment || "", (v) => { a.compartment = v || undefined; }, { placeholder: "ocid1.compartment.oc1..aaaa...", width: "260px" }),
          field("Environment", a.env, (v) => { a.env = v; }, { options: envOptions(a.env) }));
      } else {
        fields.push(
          field("Project ID", a.project, (v) => { a.project = v; }, { placeholder: "acme-dev-123", width: "170px" }),
          field("Environment", a.env, (v) => { a.env = v; }, { options: envOptions(a.env) }));
      }
      if (cloud !== "oci") fields.push(
        el("button", { class: "btn small", title: "Saves any changes, then finds this account's servers, databases and clusters in " + CLOUD_LABEL[cloud],
          onclick: () => saveThenDiscover(a.name, opts.only === "accounts") }, "Discover resources"));
      fields.push(
        el("button", { class: "btn small danger", onclick: () => {
          const owned = d.resources.filter((r) => a.name && r.account === a.name).length;
          const remove = () => { d.accounts.splice(i, 1); d.resources = d.resources.filter((r) => !a.name || r.account !== a.name); render(); };
          if (!owned) return remove();
          modal({ title: "Remove " + a.name + "?", text: "Its " + owned + " resource" + (owned === 1 ? "" : "s") + " will be removed too. Nothing changes until you save.",
            okLabel: "Remove", onOk: async () => remove() });
        } }, "Remove"));
      accounts.append(el("div", { class: "item" }, el("div", { class: "fields" }, ...fields)));
    });
    accounts.append(el("button", { class: "btn small", onclick: () => {
      const last = d.accounts[d.accounts.length - 1];
      d.accounts.push(last && cloudOf(last) === "oci" ? { name: "", cloud: "oci", env: "dev", tenancy: last.tenancy, region: last.region }
        : last && cloudOf(last) !== "aws" ? { name: "", cloud: cloudOf(last), env: "dev", tenant: last.tenant }
        : { name: "", cloud: "aws", id: "", region: last ? last.region : "", role: "", signin: d.auth.method, env: "dev" });
      render();
    } }, "Add account"));
    if (opts.only !== "resources") groups.append(accounts);
    if (opts.only === "accounts") return;

    // Resources
    const accountOptions = [["", "Choose…"]].concat(d.accounts.filter((a) => a.name && TYPES_BY_CLOUD[cloudOf(a)].length).map((a) => [a.name, a.name + " (" + CLOUD_LABEL[cloudOf(a)] + ")"]));
    const kindTypes = opts.kind ? KINDS[opts.kind] : null;
    const resources = el("div", { class: "form" },
      el("div", { class: "form-head" }, el("h2", null, opts.kind ? VIEW_TITLE[opts.kind] : "Resources"), groupToggle()),
      el("p", { class: "help" }, opts.kind ? "Pick the account first; the type follows its cloud. " + ({
        servers: "AWS servers connect with SSM Session Manager, Azure VMs through the account's Azure Bastion, Google Cloud VMs through IAP.",
        databases: "AWS: direct means your laptop reaches the database over the private network, SSM forward tunnels through an SSM-managed instance (the via instance). Azure databases go direct or through the Bastion and a Linux jump VM.",
        kubernetes: "AWS: direct means your laptop reaches the cluster over the private network, SSM forward tunnels through an SSM-managed instance (the via instance). AKS goes direct or through the Bastion and a Linux jump VM." }[opts.kind]) : "Pick the account first; the types follow its cloud. AWS: direct means your laptop reaches the database or cluster over the private network, " +
        "SSM forward tunnels through an SSM-managed instance (the via instance). Azure VMs connect through the account's Azure Bastion; Azure databases and AKS go direct or through the Bastion and a Linux jump VM. Google Cloud VMs connect through IAP."));
    const named = d.accounts.filter((a) => a.name);
    // Grouped by type (EC2, RDS, EKS, Azure VMs, ...), in the list order.
    const byType = {};
    d.resources.forEach((r, i) => {
      if (opts.account && r.account !== opts.account) return;
      if (kindTypes && !kindTypes.includes(r.type)) return;
      if (opts.problemsOnly && !["warn", "fail"].includes(state.health[r.account + "/" + r.name])) return;
      if (!r.account && named.length === 1) r.account = named[0].name;
      fitType(r);
      const types = TYPES_BY_CLOUD[cloudOf(draftAccount(r.account))].filter((t) => !kindTypes || kindTypes.includes(t));
      const common = el("div", { class: "fields" },
        field("Account", r.account, (v) => { r.account = v; fitType(r); if (r.mode === "ssm-forward") prefillVia(r, !r.viaTyped); render(); }, { options: accountOptions }),
        field("Type", r.type, (v) => { r.type = v; render(); }, { options: types.map((t) => [t, TYPE_OPTION[t]]) }),
        field("Name", r.name, (v) => { r.name = v.toLowerCase(); }, { placeholder: "web-01", width: "150px" }),
        field("Group (optional)", r.group || "", (v) => { r.group = v; render(); },
          { options: groupOptions(String(r.group || "")), hint: "Resources are listed by group. The choices come from Settings > Groups" }),
        el("button", { class: "btn small danger", onclick: () => { d.resources.splice(i, 1); render(); } }, "Remove"));
      const specific = el("div", { class: "fields" });
      const modeFields = () => {
        specific.append(field("Connection", r.mode || "direct", (v) => { r.mode = v; if (v === "ssm-forward") prefillVia(r, !r.viaTyped); render(); }, { options: [["direct", "Direct (private network)"], ["ssm-forward", "SSM forward"]] }));
        if (r.mode === "ssm-forward") {
          const b = bastionOf(r.account);
          const typed = () => {
            r.viaTyped = true;
            r.viaFromBastion = !!b && String(r.via || "").trim() === b.v && (r.viaBy || "id") === b.by;
          };
          specific.append(...instanceFields("Via instance", r, "via", "viaBy", { account: () => r.account, onInput: typed, onBy: () => { typed(); render(); },
            skipAuto: () => !!bastionOf(r.account), hint: b ? "Defaults to the account's bastion host" : "", placeholder: b && (r.viaBy || "id") === b.by ? b.v : "" }));
          specific.append(el("span", { class: "note-muted via-note" }, r.viaFromBastion ? "Bastion host of " + r.account
            : b ? "" : "Tip: set a bastion host on the account (Cloud accounts) to fill this in"));
          if (b && !r.viaFromBastion && r.via) specific.append(el("button", { class: "linkish via-note", onclick: () => { r.viaTyped = false; prefillVia(r, true); render(); } }, "Use bastion " + instLabel(b.by === "name" ? "" : b.v, b.by === "name" ? b.v : "")));
        }
      };
      // Azure databases and clusters: direct, or through Azure Bastion and
      // a jump VM (one of the account's Linux azure-vm resources).
      const azureModeFields = (portHint) => {
        const acct = draftAccount(r.account) || {};
        specific.append(field("Connection", r.mode || "direct", (v) => { r.mode = v; render(); },
          { options: [["direct", "Direct (private network / VPN)"], ["bastion-forward", "Through Azure Bastion + jump VM"]] }));
        if (r.mode !== "bastion-forward") return;
        specific.append(field("Jump VM", r.via || "", (v) => { r.via = v || undefined; }, { options: jumpVmOptions(r.account, acct.jump_vm ? "Account default (" + acct.jump_vm + ")" : "Choose…") }),
          field("Local port (optional)", r.local_port, (v) => { r.local_port = v; }, { placeholder: portHint, width: "110px" }));
        if (!acct.bastion) specific.append(el("span", { class: "note" }, "Set the Azure Bastion on this account to connect."));
        else if (!r.via && !acct.jump_vm) specific.append(el("span", { class: "note" }, "Pick a jump VM, or add a Linux Azure VM to this account first."));
      };
      const engines = [["", "Choose…"], ["postgres", "PostgreSQL"], ["mysql", "MySQL"], ["mariadb", "MariaDB"], ["aurora-postgresql", "Aurora PostgreSQL"], ["aurora-mysql", "Aurora MySQL"], ["sqlserver", "SQL Server"], ["oracle", "Oracle"]];
      const osField = () => field("Operating system", r.os || "linux", (v) => { r.os = v === "linux" ? undefined : v; }, { options: [["linux", "Linux (shell)"], ["windows", "Windows (Remote Desktop)"]] });
      if (r.type === "ec2") {
        specific.append(...instanceFields("Instance", r, "instance_id", "instanceBy", { account: () => r.account, onBy: render }));
        if (r.instanceBy === "name") specific.append(el("span", { class: "note-muted via-note" }, "Looked up when you connect; if several instances share the tag, Wayfinder uses the running one or asks for the ID"));
      } else if (r.type === "rds") {
        specific.append(
          field("Endpoint", r.endpoint, (v) => { r.endpoint = v; }, { placeholder: "orders.xxxx.ap-south-1.rds.amazonaws.com", width: "320px" }),
          field("Port", r.port, (v) => { r.port = v; }, { placeholder: "5432", width: "80px" }),
          field("Engine", r.engine, (v) => { r.engine = v; }, { options: engines }),
          field("Database user", r.db_user, (v) => { r.db_user = v; }, { placeholder: "app_readonly", width: "140px" }),
          field("Password from", r.db_auth || "iam", (v) => { r.db_auth = v; render(); }, { options: [["iam", "IAM auth token"], ["secret", "Secrets Manager"]] }));
        if (r.db_auth === "secret") specific.append(field("Secret ID", r.secret_id, (v) => { r.secret_id = v; }, { placeholder: "prod/orders/readonly", width: "200px" }));
        modeFields();
        if (r.mode === "ssm-forward") specific.append(field("Local port (optional)", r.local_port, (v) => { r.local_port = v; }, { placeholder: "15432", width: "110px" }));
      } else if (r.type === "eks") {
        specific.append(...clusterFields(r, "acme-prod-main", "200px"));
        modeFields();
      } else if (r.type === "azure-vm") {
        specific.append(field("Identify by", r.vmBy || "id", (v) => { r.vmBy = v === "id" ? undefined : v; render(); },
          { options: [["id", "Resource ID"], ["name", "VM name + resource group"]], hint: "Name and resource group make the resource ID from the account's subscription" }));
        if (r.vmBy === "name") {
          specific.append(
            field("VM name", r.vmName, (v) => { r.vmName = v.trim(); }, { placeholder: "app-01", width: "160px" }),
            field("Resource group", r.vmGroup, (v) => { r.vmGroup = v.trim(); }, { placeholder: "rg-app", width: "160px" }), osField());
        } else {
          specific.append(field("VM resource ID", r.resource_id, (v) => { r.resource_id = v; }, { placeholder: "/subscriptions/.../resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/app-01", width: "520px" }), osField());
        }
        if (!(draftAccount(r.account) || {}).bastion) specific.append(el("span", { class: "note" }, "Set the Azure Bastion on this account to connect."));
      } else if (r.type === "gcp-vm") {
        specific.append(
          field("Instance name", r.instance, (v) => { r.instance = v; }, { placeholder: "web-01", width: "160px" }),
          field("Zone", r.zone, (v) => { r.zone = v; }, { placeholder: "europe-west2-a", width: "150px" }), osField());
      } else if (r.type === "azure-db" || r.type === "gcp-db") {
        specific.append(
          field(r.type === "azure-db" ? "Private endpoint host" : "Private IP or host", r.endpoint, (v) => { r.endpoint = v; },
            { placeholder: r.type === "azure-db" ? "orders.postgres.database.azure.com" : "10.20.0.5", width: "290px" }),
          field("Port", r.port, (v) => { r.port = v; }, { placeholder: "5432", width: "80px" }),
          field("Engine", r.engine, (v) => { r.engine = v; }, { options: engines.filter((e) => !/aurora|oracle/.test(e[0])) }),
          field("Database user", r.db_user, (v) => { r.db_user = v; }, { placeholder: "you@client.com", width: "160px" }),
          field("Password from", r.db_auth || "password", (v) => { r.db_auth = v; }, { options: [["password", "My own password"],
            ["token", r.type === "azure-db" ? "Entra ID token" : "Google sign-in token (IAM auth)"]] }));
        if (r.type === "azure-db") azureModeFields(String(Number(r.port) + 10000 <= 65535 && Number(r.port) ? Number(r.port) + 10000 : 15432));
      } else if (r.type === "aks") {
        specific.append(
          ...clusterFields(r, "aks-prod", "180px"),
          field("Resource group", r.resource_group, (v) => { r.resource_group = v; }, { placeholder: "rg-aks", width: "160px" }));
        azureModeFields("16443");
      } else if (r.type === "gke") {
        specific.append(
          ...clusterFields(r, "gke-prod", "180px"),
          field("Location (region or zone)", r.location, (v) => { r.location = v; }, { placeholder: "europe-west2", width: "160px" }));
      }
      const g = groupKeyOf(r);
      const hk = r.account + "/" + r.name;
      const hs = state.health[hk] || "";
      const statusLine = opts.only === "resources" && r.name && r.account ? el("div", { class: "item-status " + (hs || "none") },
        el("span", { class: "dot " + hs }),
        el("span", { class: "item-status-text" }, healthText(hk)),
        (state.healthInfo[hk] || {}).hint && hs !== "pass" ? el("span", { class: "item-status-hint", title: state.healthInfo[hk].hint }, state.healthInfo[hk].hint) : null,
        el("button", { class: "btn small", title: "Run doctor for this resource and show every check", onclick: () => runDoctor(r.account, r.name) }, "Diagnose")) : null;
      const rowErr = (state.draftRowErrors || {})[i];
      const errLine = rowErr ? el("div", { class: "item-error-text" }, "Not saved: " + rowErr.join("; ")) : null;
      (byType[g] = byType[g] || []).push(el("div", { class: "item" + (rowErr ? " item-error" : hs === "fail" ? " item-fail" : hs === "warn" ? " item-warn" : ""), "data-res": String(i) }, errLine, statusLine, common, specific));
    });
    for (const g of groupKeys(Object.keys(byType))) {
      resources.append(el("h4", { class: "type-head" }, groupTitle(g) + " ", el("span", { class: "count" }, "(" + byType[g].length + ")")), ...byType[g]);
    }
    resources.append(el("button", { class: "btn small", onclick: () => {
      const acct = named.length === 1 ? named[0] : null;
      const pick = opts.account ? draftAccount(opts.account) : acct;
      const cloudTypes = TYPES_BY_CLOUD[cloudOf(pick)];
      d.resources.push({ type: (kindTypes && cloudTypes.find((t) => kindTypes.includes(t))) || cloudTypes[0], name: "", account: pick ? pick.name : "" });
      render();
    } }, opts.kind ? "Add " + KIND_NOUN[opts.kind][0] : "Add resource"));
    if (opts.kind && !resources.querySelector(".item")) resources.querySelector("h2").after(el("p", { class: "empty" },
      "No " + KIND_NOUN[opts.kind][1] + (opts.account ? " in " + opts.account : " for " + d.client) + " yet. Use Add " + KIND_NOUN[opts.kind][0] + " or Discover " + KIND_NOUN[opts.kind][1] + "."));
    groups.append(resources);
    if (opts.only) return;

    groups.append(el("div", { class: "form-actions" },
      el("button", { class: "btn primary", onclick: saveDraft }, "Save client"),
      el("button", { class: "btn", onclick: () => {
        if (state.draftOriginal) { state.detail = state.draftOriginal; state.view = "client"; } else state.view = "clients";
        render();
      } }, "Cancel")));
  }

  // True when the draft differs from the saved client (or it is new).
  function draftChanged() {
    const saved = state.clients.find((c) => c.client === state.draftOriginal);
    if (!saved) return true;
    const now = JSON.stringify(draftForSave());
    const keep = state.draft;
    state.draft = draftOf(saved);
    const base = JSON.stringify(draftForSave());
    state.draft = keep;
    return now !== base;
  }

  // Saves the draft and stays on the page. Shows the error and resolves
  // false if the client does not validate.
  async function saveInPlace() {
    try {
      const out = await api("/api/client", { method: "PUT", body: { client: draftForSave(), original: state.draftOriginal || undefined } });
      await load();
      forgetSignIn(state.accounts.filter((a) => a.client === out.client).map((a) => a.account.name));
      if (state.view === "accounts" || state.view === "resources" || (KINDS[state.view] && state.editKind === state.view)) {
        startManage(out.client);
        pickClient(out.client);
      } else {
        state.draftOriginal = out.client;
        state.draft = draftOf(state.clients.find((c) => c.client === out.client));
      }
      state.draftError = ""; state.draftRowErrors = {};
      render();
      return true;
    } catch (e) {
      setSaveError(e.message);
      render();
      window.scrollTo(0, 0);
      toast("Not saved, so Discover did not run. See the problems above.", true);
      return false;
    }
  }

  // Discover saves unsaved changes first, so a new or edited account can be
  // searched straight away. From the Cloud accounts page the finds show on
  // the Resources page.
  async function saveThenDiscover(name, toResources, kind) {
    if (state.demo) return toast("Sample: in real use Discover lists this account's servers, databases and clusters to add.");
    if (!name) return toast("Give the account a name first.", true);
    if (draftChanged()) {
      toast("Saving " + (state.draft.client || "the client") + " before Discover\u2026");
      if (!await saveInPlace()) return;
    }
    if (toResources) { state.manageAccount = name; state.view = "resources"; render(); }
    const a = draftAccount(name);
    if (!a) return toast("No account named " + name + " after saving.", true);
    discoverInto(a, kind);
  }

  // kind limits the finds to one category (Servers, Databases or Kubernetes).
  async function discoverInto(a, kind) {
    const saved = state.clients.find((c) => c.client === state.draftOriginal);
    if (!saved || !saved.accounts.some((x) => x.name === a.name)) {
      return toast("Save the client first, then sign in to " + (a.name || "the account") + " and use Discover.", true);
    }
    toast("Looking up resources in " + a.name + "…");
    let found;
    try {
      found = await api("/api/discover", { method: "POST", body: { account: a.name } });
    } catch (e) {
      return toast(e.message + (/sign in/.test(e.message) ? ". Pick the account at the top and use Sign in." : ""), true);
    }
    $("toast").hidden = true;
    const draftNames = new Set(state.draft.resources.filter((r) => r.account === a.name).map((r) => r.name));
    const box = el("div", { class: "disc" });
    const picks = [];
    const section = (title, items) => {
      if (!items.length) return;
      box.append(el("h4", null, title + " (" + items.length + ")"));
      for (const it of items) {
        const already = it.added || draftNames.has(it.name);
        const cb = el("input", { type: "checkbox", disabled: already });
        if (!already) picks.push({ cb, it });
        box.append(el("label", { class: already ? "added" : "" }, cb, el("span", null, it.name), el("span", { class: "mono", title: it.detail }, it.detail),
          el("span", { class: "note" }, already ? "already added" : it.note || "")));
      }
    };
    if (kind) for (const k of ["servers", "databases", "clusters"]) if (k !== (kind === "kubernetes" ? "clusters" : kind)) found[k] = [];
    section("Servers", found.servers);
    section("Databases", found.databases);
    section("Kubernetes clusters", found.clusters);
    if (!found.servers.length && !found.databases.length && !found.clusters.length) box.append(el("p", { class: "empty" }, kind ? "No " + KIND_NOUN[kind][1] + " found in this account." : "Nothing found in this account."));
    const text = "Tick the resources to add to " + a.name + ". You can rename them and set connection details after adding." +
      (found.problems.length ? " Skipped: " + found.problems.join("; ") : "");
    modal({
      title: "Discovered in " + a.name, text, body: box, wide: true, okLabel: "Add selected",
      onOk: async () => {
        const chosen = picks.filter((p) => p.cb.checked).map((p) => p.it);
        for (const it of chosen) state.draft.resources.push(JSON.parse(JSON.stringify(it.resource)));
        toast(chosen.length ? "Added " + chosen.length + " resource(s). Review them, then " + (state.view === "edit" ? "Save client." : "Save changes.") : "Nothing selected.");
        render();
      },
    });
  }

  // The account's bastion host, used to prefill SSM forward connections.
  // Returns { v, by } (by is "id" or "name"), or null.
  function bastionOf(name) {
    const a = draftAccount(name);
    return a && cloudOf(a) === "aws" && a.bastion && String(a.bastion).trim() ? { v: String(a.bastion).trim(), by: a.bastionBy || "id" } : null;
  }
  // An AWS instance field with a choice of how to name it: by instance ID
  // or by its Name tag. obj[key] is the value, obj[byKey] is "name" for a
  // Name tag (left out for an ID).
  // SSM-managed (online) instances per account for the dropdowns, fetched
  // once per editor session: { status: "loading"|"ok"|"error", items }.
  const ssmCache = new Map();
  const autoPicked = new WeakMap(); // obj -> keys already defaulted, so clearing sticks
  const bastionLike = (i) => /bastion/i.test(i.name || "");
  // The most suitable "bastion" instance: exact name, then a whole word
  // (prod-bastion-01), then a shorter name; names that mention the
  // account's environment or a part of its name rank higher.
  function bestBastion(items, accountName) {
    const a = draftAccount(accountName) || {};
    const hints = [a.env].concat(String(accountName || "").split(/[^a-z0-9]+/i)).map((x) => String(x || "").toLowerCase()).filter((x) => x.length > 1);
    const score = (i) => {
      const n = String(i.name || "").toLowerCase();
      const words = n.split(/[^a-z0-9]+/);
      let sc = n === "bastion" ? 100 : words.includes("bastion") ? 50 : 0;
      for (const h of new Set(hints)) if (words.includes(h) || n.includes(h)) sc += 10;
      return sc - n.length / 100;
    };
    return items.filter(bastionLike).sort((x, y) => score(y) - score(x) || x.name.localeCompare(y.name))[0];
  }
  function ssmList(accountName) {
    const saved = state.clients.find((c) => c.client === state.draftOriginal);
    if (!accountName || state.demo || !saved || !saved.accounts.some((x) => x.name === accountName)) return null;
    let c = ssmCache.get(accountName);
    if (!c) {
      c = { status: "loading", items: [] };
      ssmCache.set(accountName, c);
      api("/api/ssm-instances", { method: "POST", body: { account: accountName } })
        .then((r) => { c.status = "ok"; c.items = r.instances || []; })
        .catch((e) => { c.status = "error"; c.error = e.message; })
        .finally(() => { if (state.draft) render(); });
    }
    return c;
  }
  function instanceFields(label, obj, key, byKey, opts = {}) {
    const byName = obj[byKey] === "name";
    const list = ssmList(opts.account ? opts.account() : "");
    const useList = list && list.status === "ok" && list.items.length > 0;
    if (useList) {
      // Default to the first instance with "bastion" in its name, once, and
      // only into an empty field: a saved choice is never replaced.
      const done = autoPicked.get(obj) || new Set();
      autoPicked.set(obj, done);
      if (!done.has(key) && !String(obj[key] || "").trim() && !(opts.skipAuto && opts.skipAuto())) {
        done.add(key);
        const first = bestBastion(list.items, opts.account ? opts.account() : "");
        if (first) {
          // By Name tag when it has one, so a replacement instance (an
          // Auto Scaling group's new bastion) keeps working: the tag is
          // looked up at connect time. A shared tag is still pinned by ID.
          const shared = list.items.filter((i) => i.name === first.name).length > 1;
          if (first.name && !shared) { obj[key] = first.name; obj[byKey] = "name"; } else { obj[key] = first.id; obj[byKey] = undefined; }
          setTimeout(() => { if (opts.onInput) opts.onInput(); if (opts.onChange) opts.onChange(); else render(); }, 0);
        }
      }
    }
    const cur = String(obj[key] || "").trim();
    const valueOf = (i) => (obj[byKey] === "name" && i.name ? i.name : i.id);
    const options = [["", list && list.status === "loading" ? "Loading SSM instances\u2026" : "(none)"]];
    let found = false;
    if (useList) for (const i of list.items) {
      const v = valueOf(i);
      if (v === cur) found = true;
      options.push([v, (i.name || "(no Name tag)") + "  " + i.id + (i.ip ? "  " + i.ip : "")]);
    }
    if (cur && !found) options.push([cur, cur + (useList ? "  (not an online SSM instance)" : "")]);
    return [
      field(label, byName ? "name" : "id", (v) => { obj[byKey] = v === "name" ? "name" : undefined; (opts.onBy || render)(); },
        { options: [["id", "By instance ID"], ["name", "By Name tag"]], hint: "Name tag: the instance's \u201cName\u201d tag, looked up when you connect" }),
      useList
        ? field(byName ? "Name tag" : "Instance ID", cur, (v) => { obj[key] = v.trim(); if (opts.onInput) opts.onInput(); if (opts.onChange) opts.onChange(); else render(); },
          { options, width: "300px", hint: (opts.hint ? opts.hint + ". " : "") + "SSM-managed instances that are online" })
        : field(byName ? "Name tag" : "Instance ID", obj[key], (v) => { obj[key] = v.trim(); if (opts.onInput) opts.onInput(); },
          { placeholder: opts.placeholder || (byName ? "bastion-01" : "i-0abc1234def567890"), width: "210px", onChange: opts.onChange,
            hint: (opts.hint || "") + (list && list.status === "error" ? " (could not list SSM instances: " + list.error + ")" : "") }),
      ...[el("button", { class: "btn small via-note", title: "List the account's EC2 instances whose Name tag or ID contains what you typed, and pick one",
        onmousedown: (e) => e.preventDefault(),
        onclick: () => findInstance(opts.account ? opts.account() : "", obj, key, byKey, opts) }, "Discover")],
    ];
  }
  // The Discover button of an instance field: searches the account's EC2
  // instances by part of a Name tag (or ID) and fills the field with the
  // one picked: its Name tag when the field is by Name tag, else its ID.
  async function findInstance(accountName, obj, key, byKey, opts) {
    const saved = state.clients.find((c) => c.client === state.draftOriginal);
    if (!accountName) return toast("Name the account first.", true);
    if (state.demo) return toast("Discover needs a real account; the sample demo has none.", true);
    if (!saved || !saved.accounts.some((x) => x.name === accountName)) {
      return toast("Save the client first, then sign in to " + accountName + " and use Discover.", true);
    }
    const q = el("input", { type: "text", placeholder: "Part of a Name tag or instance ID (empty lists all)", "aria-label": "Search instances" });
    q.value = String(obj[key] || "");
    q.style.width = "100%";
    const list = el("div", { class: "disc inst-list" });
    const status = el("p", { class: "help" });
    let picked = null;
    const search = async () => {
      picked = null;
      status.textContent = "Looking up instances in " + accountName + "\u2026";
      list.replaceChildren();
      let found;
      try {
        found = await api("/api/instances", { method: "POST", body: { account: accountName, q: q.value } });
      } catch (e) {
        status.textContent = e.message + (/sign in/.test(e.message) ? ". Pick the account at the top and use Sign in." : "");
        return;
      }
      status.textContent = (found.total ? found.total + " instance" + (found.total === 1 ? "" : "s") + " in " + accountName + (found.q ? " matching \u201c" + found.q + "\u201d" : "") +
        (found.total > found.instances.length ? " (first " + found.instances.length + " shown; type more to narrow it)" : "")
        : "No live instance in " + accountName + (found.q ? " has \u201c" + found.q + "\u201d in its Name tag or ID." : ".")) +
        (found.problems.length ? " " + found.problems.join("; ") : "");
      for (const i of found.instances) {
        const radio = el("input", { type: "radio", name: "inst-pick" });
        radio.addEventListener("change", () => { picked = i; });
        const notes = [];
        if (i.sameName > 1) notes.push(i.sameName + " instances share this Name tag");
        if (!i.name) notes.push("no Name tag");
        if (i.ssm && i.ssm !== "Online") notes.push("SSM: " + i.ssm);
        list.append(el("label", { class: i.state === "running" ? "" : "added" }, radio, el("span", null, i.name || "(no Name tag)"),
          el("span", { class: "mono", title: [i.id, i.state, i.ip].join("  ") }, [i.id, i.state, i.ip].filter(Boolean).join("  ")),
          el("span", { class: "note" }, notes.join(", "))));
      }
    };
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); search(); } });
    const body = el("div", null, el("div", { class: "fields" }, el("label", { class: "field", style: "flex: 1" }, "Search", q),
      el("button", { class: "btn small via-note", onclick: search }, "Search")), status, list);
    modal({
      title: "Find an instance in " + accountName, body, wide: true, okLabel: "Use selected",
      text: obj[byKey] === "name" ? "Pick an instance to use its Name tag. An instance without one is used by its ID." : "Pick an instance to use its ID.",
      onOk: async () => {
        if (!picked) throw new Error("Pick an instance first.");
        if (obj[byKey] === "name" && picked.name) obj[key] = picked.name;
        else { obj[key] = picked.id; obj[byKey] = undefined; }
        if (obj[byKey] === "name" && picked.sameName > 1) toast(picked.sameName + " instances share the Name tag \u201c" + picked.name + "\u201d: Wayfinder uses the one that is running, or asks you for the ID if several are.");
        if (opts.onInput) opts.onInput();
        if (opts.onChange) opts.onChange(); else render();
      },
    });
    search();
  }
  // A cluster name field (EKS, AKS, GKE) with a Discover button that
  // searches the account's clusters by part of the name.
  function clusterFields(r, placeholder, width) {
    return [
      field("Cluster name", r.cluster, (v) => { r.cluster = v.trim(); }, { placeholder, width }),
      el("button", { class: "btn small via-note", title: "List the account's clusters whose name contains what you typed, and pick one",
        onmousedown: (e) => e.preventDefault(),
        onclick: () => findCluster(r) }, "Discover"),
    ];
  }

  // The Discover button of a cluster name field: fills the cluster name
  // (and, for AKS, the resource group; for GKE, the location), and the
  // resource's Name when it is still empty.
  async function findCluster(r) {
    const accountName = r.account || "";
    const saved = state.clients.find((c) => c.client === state.draftOriginal);
    if (!accountName) return toast("Pick the account first.", true);
    if (state.demo) return toast("Discover needs a real account; the sample demo has none.", true);
    if (!saved || !saved.accounts.some((x) => x.name === accountName)) {
      return toast("Save the client first, then sign in to " + accountName + " and use Discover.", true);
    }
    const kind = { eks: "EKS", aks: "AKS", gke: "GKE" }[r.type] || "Kubernetes";
    const q = el("input", { type: "text", placeholder: "Part of a cluster name (empty lists all)", "aria-label": "Search clusters" });
    q.value = String(r.cluster || "");
    q.style.width = "100%";
    const list = el("div", { class: "disc inst-list" });
    const status = el("p", { class: "help" });
    let picked = null;
    const search = async () => {
      picked = null;
      status.textContent = "Looking up " + kind + " clusters in " + accountName + "…";
      list.replaceChildren();
      let found;
      try {
        found = await api("/api/clusters", { method: "POST", body: { account: accountName, q: q.value } });
      } catch (e) {
        status.textContent = e.message + (/sign in/.test(e.message) ? ". Pick the account at the top and use Sign in." : "");
        return;
      }
      status.textContent = (found.total ? found.total + " " + kind + " cluster" + (found.total === 1 ? "" : "s") + " in " + accountName + (found.q ? " matching “" + found.q + "”" : "") +
        (found.total > found.clusters.length ? " (first " + found.clusters.length + " shown; type more to narrow it)" : "")
        : "No " + kind + " cluster in " + accountName + (found.q ? " has “" + found.q + "” in its name." : ".")) +
        (found.problems.length ? " " + found.problems.join("; ") : "");
      for (const c of found.clusters) {
        const radio = el("input", { type: "radio", name: "cluster-pick" });
        radio.addEventListener("change", () => { picked = c; });
        const where = c.resource_group || c.location || "";
        const detail = [where, c.status, c.version && "v" + c.version].filter(Boolean).join("  ");
        const notes = [];
        if (c.private === false) notes.push(r.type === "gke" ? "no private endpoint" : "public API server only");
        else if (c.private && c.public) notes.push("public and private API server");
        const live = !c.status || /^(ACTIVE|RUNNING|Running|Succeeded)$/.test(c.status);
        list.append(el("label", { class: live ? "" : "added" }, radio, el("span", null, c.name),
          el("span", { class: "mono", title: detail }, detail), el("span", { class: "note" }, notes.join(", "))));
      }
    };
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); search(); } });
    const body = el("div", null, el("div", { class: "fields" }, el("label", { class: "field", style: "flex: 1" }, "Search", q),
      el("button", { class: "btn small via-note", onclick: search }, "Search")), status, list);
    modal({
      title: "Find " + (kind === "AKS" || kind === "EKS" ? "an " : "a ") + kind + " cluster in " + accountName, body, wide: true, okLabel: "Use selected",
      text: r.type === "aks" ? "Pick a cluster to fill its name and resource group." : r.type === "gke" ? "Pick a cluster to fill its name and location." : "Pick a cluster to fill its name.",
      onOk: async () => {
        if (!picked) throw new Error("Pick a cluster first.");
        r.cluster = picked.name;
        if (r.type === "aks" && picked.resource_group) r.resource_group = picked.resource_group;
        if (r.type === "gke" && picked.location) r.location = picked.location;
        if (!r.name) r.name = picked.name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 55);
        render();
      },
    });
    search();
  }
  // Fills an SSM forward resource's via instance from its account's bastion
  // host: when empty, when it already follows the bastion, or when force is
  // set (Connection just switched to SSM forward, or the account changed,
  // and the via was not typed by hand).
  function prefillVia(r, force) {
    const b = bastionOf(r.account);
    if (b && (force || !r.via || r.viaFromBastion)) { r.via = b.v; r.viaBy = b.by === "name" ? "name" : undefined; r.viaFromBastion = true; }
    else if (!b && r.viaFromBastion) { r.via = ""; r.viaBy = undefined; r.viaFromBastion = false; }
  }

  // Linux Azure VMs in an account, as options for a jump VM.
  function jumpVmOptions(account, empty) {
    const d = state.draft;
    return [["", empty]].concat(d.resources.filter((x) => x.account === account && x.type === "azure-vm" && x.os !== "windows" && x.name).map((x) => [x.name, x.name]));
  }

  function draftForSave() {
    const d = JSON.parse(JSON.stringify(state.draft));
    // Back to the file's keys: a Name tag goes in bastion_name,
    // instance_name or via_name; an Azure VM given by name and resource
    // group becomes its resource ID.
    for (const a of d.accounts) {
      if (cloudOf(a) === "aws" && a.bastionBy === "name") { a.bastion_name = a.bastion; delete a.bastion; }
    }
    for (const r of d.resources) {
      const acct = d.accounts.find((a) => a.name === r.account);
      if (r.mode === "ssm-forward" && acct && r.via && (r.viaBy === "name" ? acct.bastion_name : acct.bastion) === String(r.via).trim()) delete r.via; // follows the bastion
      if (r.instanceBy === "name") { r.instance_name = r.instance_id; delete r.instance_id; }
      if (r.viaBy === "name") { r.via_name = r.via; delete r.via; }
      if (typeof r.group === "string") { r.group = r.group.trim().replace(/\s+/g, " "); if (!r.group) delete r.group; }
      if (r.type === "azure-vm" && r.vmBy === "name") {
        r.resource_id = r.vmName && r.vmGroup && acct && acct.subscription
          ? "/subscriptions/" + String(acct.subscription).trim() + "/resourceGroups/" + r.vmGroup + "/providers/Microsoft.Compute/virtualMachines/" + r.vmName : "";
      }
    }
    const ACCOUNT_KEEP = { aws: ["id", "region", "role", "signin", "bastion", "bastion_name"], azure: ["cloud", "subscription", "tenant", "bastion", "bastion_group", "jump_vm"], gcp: ["cloud", "project"], oci: ["cloud", "tenancy", "region", "compartment"] };
    for (const a of d.accounts) {
      const keep = ["name", "env"].concat(ACCOUNT_KEEP[cloudOf(a)]);
      for (const k of Object.keys(a)) if (!keep.includes(k)) delete a[k];
    }
    if (!d.accounts.some((a) => cloudOf(a) === "aws")) delete d.auth;
    else {
      // Keep the client's one SSO only if some account uses it, and write
      // signin only where an account differs from the client default.
      if (!d.accounts.some((a) => cloudOf(a) === "aws" && (a.signin || d.auth.method) === "sso")) delete d.auth.sso;
      for (const a of d.accounts) if (a.signin === d.auth.method) delete a.signin;
    }
    for (const r of d.resources) {
      const keep = { ec2: ["instance_id", "instance_name"], rds: ["endpoint", "port", "engine", "db_user", "db_auth", "secret_id", "mode", "via", "via_name", "local_port"],
        eks: ["cluster", "endpoint", "mode", "via", "via_name"], "azure-vm": ["resource_id", "os"], "gcp-vm": ["instance", "zone", "os"],
        "azure-db": ["endpoint", "port", "engine", "db_user", "db_auth", "mode", "via", "local_port"], "gcp-db": ["endpoint", "port", "engine", "db_user", "db_auth"],
        aks: ["cluster", "resource_group", "mode", "via", "local_port"], gke: ["cluster", "location"] }[r.type] || [];
      for (const k of Object.keys(r)) if (!["name", "type", "account", "group"].includes(k) && !keep.includes(k)) delete r[k];
      if (TYPES_BY_CLOUD.aws.includes(r.type)) {
        // A via that is the account's bastion host was left out above, so
        // the resource keeps following the bastion when it changes.
        if (r.mode !== "ssm-forward") { delete r.via; delete r.via_name; delete r.local_port; }
        if (r.mode === "direct") delete r.mode;
        if (r.db_auth !== "secret") delete r.secret_id;
      } else {
        if (r.db_auth === "password") delete r.db_auth;
        if (r.mode !== "bastion-forward") { delete r.via; delete r.local_port; }
        if (r.mode === "direct") delete r.mode;
        // A via that is the account's jump VM is left out of the file, so
        // the resource follows the account's jump VM when it changes.
        const acct = d.accounts.find((a) => a.name === r.account);
        if (r.mode === "bastion-forward" && acct && acct.jump_vm && r.via === acct.jump_vm) delete r.via;
      }
    }
    // A row that was added but never filled in (no name and nothing that
    // says which server, database or cluster) is left out of the file, so
    // it can't block the save. saveIndex maps each saved resource back to
    // its row in the draft, so save errors can point at the right row.
    state.saveIndex = [];
    d.resources = d.resources.filter((r, i) => {
      const blank = !String(r.name || "").trim() && Object.keys(r).every((k) =>
        ["name", "type", "account", "group", "mode", "db_auth", "os"].includes(k) || String(r[k] == null ? "" : r[k]).trim() === "");
      if (!blank) state.saveIndex.push(i);
      return !blank;
    });
    return d;
  }

  // Turns the server's "resources[7] (name): ..." problems into words that
  // name the row as it shows on the page, and remembers which rows to mark.
  function resRowLabel(i) {
    const r = state.draft && state.draft.resources[i];
    if (!r) return "Resource " + (i + 1);
    const same = state.draft.resources.filter((x) => x.account === r.account && x.type === r.type);
    const type = TYPE_OPTION[r.type] || r.type || "resource";
    return (r.name ? type + " \u201c" + r.name + "\u201d" : "New " + type + " (no name yet)") +
      (same.length > 1 ? ", " + (same.indexOf(r) + 1) + " of " + same.length : "") + " in " + (r.account || "no account");
  }
  function setSaveError(msg) {
    state.draftRowErrors = {};
    const lines = String(msg || "").split("\n").map((line) => {
      const m = /^(\s*-\s*)resources\[(\d+)\](?: \([^)]*\))?: (.*)$/.exec(line);
      if (!m) return line;
      const i = (state.saveIndex || [])[Number(m[2])];
      const idx = i === undefined ? Number(m[2]) : i;
      (state.draftRowErrors[idx] = state.draftRowErrors[idx] || []).push(m[3]);
      return null;
    }).filter((l) => l !== null);
    const head = lines.filter((l) => !/^invalid client file:\s*$/.test(l));
    state.draftError = head.length ? "Not saved:\n" + head.join("\n") : Object.keys(state.draftRowErrors).length ? "Not saved." : String(msg || "");
  }
  // The save error box: general problems as text, then one line per
  // resource row with a problem; clicking it scrolls to the marked row.
  function saveErrorBox() {
    const rows = state.draftRowErrors || {};
    const idxs = Object.keys(rows).map(Number).sort((a, b) => a - b);
    if (!state.draftError && !idxs.length) return null;
    const box = el("div", { class: "error" }, state.draftError);
    if (idxs.length) box.append(el("div", null, "Fix the highlighted resource" + (idxs.length > 1 ? "s" : "") + " below, or remove " + (idxs.length > 1 ? "them" : "it") + ":"));
    for (const i of idxs) {
      box.append(el("div", { class: "err-row" }, el("button", { class: "linkish", onclick: () => showResRow(i) }, resRowLabel(i)),
        ": " + rows[i].join("; ")));
    }
    return box;
  }
  function showResRow(i) {
    let row = document.querySelector('[data-res="' + i + '"]');
    const r = state.draft && state.draft.resources[i];
    if (!row && r) {
      if (state.view === "resources" || state.editKind === state.view) { state.manageAccount = r.account && state.draft.accounts.some((a) => a.name === r.account) ? r.account : ""; state.problemsOnly = false; }
      render();
      row = document.querySelector('[data-res="' + i + '"]');
    }
    if (row) { row.scrollIntoView({ behavior: "smooth", block: "center" }); const f = row.querySelector("input, select"); if (f) f.focus({ preventScroll: true }); }
  }

  async function saveDraft() {
    try {
      const out = await api("/api/client", { method: "PUT", body: { client: draftForSave(), original: state.draftOriginal || undefined } });
      await load();
      // Point the top bar at the saved client's first account, so its
      // sign-in status and Sign in button show straight away.
      const first = state.accounts.find((a) => a.client === out.client);
      if (first && !state.accounts.some((a) => a.client === out.client && a.account.name === state.account)) {
        state.account = first.account.name;
      }
      state.clientPick = out.client;
      fillPickers();
      toast("Saved client " + out.client + ". Use Sign in to connect to its accounts.");
      forgetSignIn(state.accounts.filter((a) => a.client === out.client).map((a) => a.account.name));
      state.detail = out.client;
      state.view = "client";
      render();
      refreshSignIn();
    } catch (e) {
      setSaveError(e.message);
      render();
      window.scrollTo(0, 0);
    }
  }

  function deleteClient(name) {
    if (state.demo) return toast("Sample data can't be edited. Exit the sample demo to manage your own clients.");
    modal({
      title: "Delete client " + name + "?",
      text: "This removes its profile file. Your sign-in, favorites and audit log are not changed.",
      okLabel: "Delete",
      onOk: async () => {
        await api("/api/client", { method: "DELETE", body: { client: name } });
        toast("Deleted client " + name + ".");
        await load();
        state.view = "clients";
        render();
      },
    });
  }

  // Import: a starter file someone exported, or one client profile. The
  // first step reads the file; the second shows what it holds and lets the
  // engineer pick. Imported clients become their own files.
  function importClient() {
    if (state.demo) return toast("Sample data can't be edited. Exit the sample demo to manage your own clients.");
    modal({
      title: "Import clients",
      text: "Choose a starter file a colleague exported from Wayfinder (wayfinder-starter-....json), or a single client profile (YAML or JSON). You can also paste its contents. Imported clients become your own: change them as you like afterwards.",
      area: true, placeholder: "{ \"kind\": \"wayfinder-starter\", ... }  or  version: 1\nclient: acme\n...", okLabel: "Next",
      onOk: async (text) => {
        if (!text.trim()) throw new Error("Choose a file or paste its contents.");
        const preview = await api("/api/import/preview", { method: "POST", body: { text } });
        setTimeout(() => showImportPreview(text, preview), 0);
      },
    });
    const file = $("modal-file");
    file.value = "";
    file.accept = ".json,.yaml,.yml";
    file.hidden = false;
    file.onchange = () => {
      const f = file.files[0];
      if (!f) return;
      if (f.size > 2 * 1024 * 1024) { $("modal-area").value = ""; $("modal-error").textContent = "That file is too large (over 2 MB)."; $("modal-error").hidden = false; return; }
      const reader = new FileReader();
      reader.onload = () => { $("modal-area").value = String(reader.result); };
      reader.readAsText(f);
    };
  }

  function showImportPreview(text, preview) {
    const box = el("div", { class: "disc import-list" });
    const picks = [];
    const label = { new: "new", exists: "replaces your client of this name", clash: "", invalid: "" };
    box.append(el("h4", null, "Clients (" + preview.clients.length + ")"));
    for (const c of preview.clients) {
      const bad = c.status === "invalid" || c.status === "clash";
      const cb = el("input", { type: "checkbox", disabled: bad });
      cb.checked = c.status === "new";
      if (!bad) picks.push({ cb, c });
      const what = bad ? "" : c.accounts + " account" + (c.accounts === 1 ? "" : "s") + ", " + c.resources + " resource" + (c.resources === 1 ? "" : "s") +
        (c.clouds && c.clouds.length ? " (" + c.clouds.map((x) => CLOUD_LABEL[x] || x).join(", ") + ")" : "");
      box.append(el("label", { class: bad ? "added" : "" }, cb, el("span", null, c.client), el("span", { class: "mono" }, what),
        el("span", { class: "note" + (bad ? " bad" : c.status === "exists" ? " warn" : " ok") }, bad ? c.error : label[c.status])));
    }
    let envCb = null;
    if (preview.environments.length) {
      envCb = el("input", { type: "checkbox" });
      envCb.checked = true;
      box.append(el("h4", null, "Environments"),
        el("label", null, envCb, el("span", null, "Add " + preview.environments.length), el("span", { class: "mono" },
          preview.environments.map((e) => e.name + (e.prod ? " (production)" : "")).join(", ")), el("span", { class: "note" }, "yours are kept")));
    }
    modal({
      title: "Import clients", wide: true, body: box, okLabel: "Import selected",
      text: "Tick what to import. Existing clients are only replaced if you tick them. Sign-ins are not part of the file: sign in after importing.",
      onOk: async () => {
        const chosen = picks.filter((p) => p.cb.checked).map((p) => p.c.client);
        if (!chosen.length && !(envCb && envCb.checked)) throw new Error("Nothing is ticked.");
        const out = await api("/api/import", { method: "POST", body: { text, only: chosen, replace: true, environments: !!(envCb && envCb.checked) } });
        const done = out.results.filter((r) => r.action === "added" || r.action === "replaced");
        const failed = out.results.filter((r) => r.action === "failed");
        const parts = [];
        if (done.length) parts.push("Imported " + done.map((r) => r.client + (r.action === "replaced" ? " (replaced)" : "")).join(", ") + ".");
        if (out.environments.length) parts.push("Added environments " + out.environments.join(", ") + ".");
        if (failed.length) parts.push("Not imported: " + failed.map((r) => r.client + " (" + r.error + ")").join("; ") + ".");
        toast(parts.join(" ") || "Nothing imported.", failed.length > 0);
        await load();
        state.view = "clients";
        render();
      },
    });
  }

  // Export: one file with the chosen clients' profiles (and environments)
  // to share with other engineers as a starting point.
  function exportClients() {
    if (state.demo) return toast("Sample demo: export works with your own clients.");
    if (!state.clients.length) return toast("There are no clients to export yet.", true);
    const box = el("div", { class: "disc import-list" });
    box.append(el("h4", null, "Clients"));
    const picks = state.clients.map((c) => {
      const cb = el("input", { type: "checkbox" });
      cb.checked = true;
      box.append(el("label", null, cb, el("span", null, c.client),
        el("span", { class: "mono" }, c.accounts.length + " account" + (c.accounts.length === 1 ? "" : "s") + ", " + c.resources.length + " resource" + (c.resources.length === 1 ? "" : "s")), el("span")));
      return { cb, c };
    });
    const envCb = el("input", { type: "checkbox" });
    envCb.checked = true;
    box.append(el("h4", null, "Settings"), el("label", null, envCb, el("span", null, "Environments"),
      el("span", { class: "mono" }, state.envs.map((e) => e.name + (e.prod ? " (production)" : "")).join(", ")), el("span")));
    modal({
      title: "Export starter file", wide: true, body: box, okLabel: "Download",
      text: "Makes one file with the ticked client profiles: sign-in settings, accounts and resources. Share it with other engineers; they use Import on the Clients page. It holds no keys, passwords or sign-ins, but it does list account ids and resource names, so share it only with your team.",
      onOk: async () => {
        const chosen = picks.filter((p) => p.cb.checked).map((p) => p.c.client);
        if (!chosen.length) throw new Error("Tick at least one client.");
        const q = "/api/export?clients=" + encodeURIComponent(chosen.join(",")) + (envCb.checked ? "" : "&environments=0");
        const r = await fetch(q);
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
        const name = (/filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "") || [])[1] || "wayfinder-starter.json";
        const url = URL.createObjectURL(await r.blob());
        const a = el("a", { href: url, download: name });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
        toast("Downloaded " + name + " with " + chosen.length + " client" + (chosen.length === 1 ? "" : "s") + ".");
      },
    });
  }

  // ----- Sample demo -----
  // Sample data for showing Wayfinder fully built and in use, without any
  // AWS access. Nothing in demo mode calls the server or connects anywhere.

  function demoData() {
    let n = 0;
    const iid = () => "i-0" + (0x3a7c91e5d2b4f6 + (n++) * 0x1f3d5b7).toString(16).slice(-15).padStart(15, "0");
    const via = {};
    const clients = [
      { client: "acme-retail", auth: "sso", sso: { start_url: "https://acme-retail.awsapps.com/start", region: "ap-south-1" }, file: "acme-retail.yaml",
        accounts: [
          { name: "acme-dev", id: "411122223333", region: "ap-south-1", role: "DeveloperAccess", env: "dev" },
          { name: "acme-uat", id: "411122224444", region: "ap-south-1", role: "DeveloperAccess", env: "uat" },
          { name: "acme-prod", id: "411122225555", region: "ap-south-1", role: "ReadOnlyEngineer", env: "prod" },
          { name: "acme-partner", id: "411122226666", region: "ap-south-1", signin: "sts", env: "test" },
        ], resources: [] },
      { client: "globex-bank", auth: "sts", file: "globex-bank.yaml",
        accounts: [
          { name: "globex-nonprod", id: "522233334444", region: "eu-west-2", role: "PlatformEngineer", env: "test" },
          { name: "globex-prod", id: "522233335555", region: "eu-west-2", role: "PlatformReadOnly", env: "prod" },
        ], resources: [] },
      { client: "initech-health", auth: "sso", sso: { start_url: "https://initech.awsapps.com/start", region: "us-east-1" }, file: "initech-health.yaml",
        accounts: [
          { name: "initech-dev", id: "633344445555", region: "us-east-1", role: "EngineerAccess", env: "dev" },
          { name: "initech-staging", id: "633344446666", region: "us-east-1", role: "EngineerAccess", env: "staging" },
          { name: "initech-prod", id: "633344447777", region: "us-east-1", role: "SupportReadOnly", env: "prod" },
        ], resources: [] },
      { client: "stark-logistics", auth: "", file: "stark-logistics.yaml",
        accounts: [
          { name: "stark-azure-prod", cloud: "azure", subscription: "5d3c2b1a-0f9e-4d8c-b7a6-958473625140", tenant: "starklogistics.onmicrosoft.com", env: "prod",
            bastion: "bas-stark-hub", bastion_group: "rg-hub" },
          { name: "stark-gcp-dev", cloud: "gcp", project: "stark-dev-2207", env: "dev" },
          { name: "stark-oci-dev", cloud: "oci", tenancy: "starklogistics", region: "uk-london-1", env: "dev" },
        ], resources: [] },
    ];
    const add = (client, r) => clients.find((c) => c.client === client).resources.push(r);
    const ec2 = (client, account, name, group) => add(client, { type: "ec2", name, account, group, instance_id: iid() });
    const rds = (client, account, name, engine, port, group, mode, dbAuth) => {
      const region = clients.find((c) => c.client === client).accounts.find((a) => a.name === account).region;
      if (mode === "ssm-forward" && !via[account]) via[account] = iid();
      add(client, { type: "rds", name, account, group, engine, port, endpoint: name + ".c9xk2mfa1b.". concat(region, ".rds.amazonaws.com"),
        db_user: "app_readonly", db_auth: dbAuth || "iam", mode: mode === "ssm-forward" ? mode : undefined, via: mode === "ssm-forward" ? via[account] : undefined });
    };
    const eks = (client, account, name, mode) => {
      if (mode === "ssm-forward" && !via[account]) via[account] = iid();
      add(client, { type: "eks", name, account, cluster: name, mode: mode === "ssm-forward" ? mode : undefined, via: mode === "ssm-forward" ? via[account] : undefined, group: "Kubernetes" });
    };

    ec2("acme-retail", "acme-prod", "web-01", "Storefront");
    ec2("acme-retail", "acme-prod", "web-02", "Storefront");
    ec2("acme-retail", "acme-prod", "api-01", "Order API");
    ec2("acme-retail", "acme-prod", "api-02", "Order API");
    ec2("acme-retail", "acme-prod", "batch-01", "Batch jobs");
    rds("acme-retail", "acme-prod", "orders-db", "postgres", 5432, "Order API", "ssm-forward");
    rds("acme-retail", "acme-prod", "catalog-db", "mysql", 3306, "Storefront", "direct", "secret");
    eks("acme-retail", "acme-prod", "acme-prod-main", "ssm-forward");
    ec2("acme-retail", "acme-uat", "uat-web-01", "Storefront");
    rds("acme-retail", "acme-uat", "uat-orders-db", "postgres", 5432, "Order API", "direct");
    eks("acme-retail", "acme-uat", "acme-uat-main", "direct");
    ec2("acme-retail", "acme-dev", "dev-tools-01", "Developer tools");
    eks("acme-retail", "acme-dev", "acme-dev-main", "direct");

    ec2("globex-bank", "globex-prod", "payments-app-01", "Payments");
    ec2("globex-bank", "globex-prod", "payments-app-02", "Payments");
    rds("globex-bank", "globex-prod", "ledger-db", "aurora-postgresql", 5432, "Payments", "ssm-forward", "secret");
    eks("globex-bank", "globex-prod", "globex-prod-eks", "ssm-forward");
    ec2("globex-bank", "globex-nonprod", "kyc-worker-01", "KYC");
    rds("globex-bank", "globex-nonprod", "kyc-db", "mysql", 3306, "KYC", "direct", "secret");

    ec2("initech-health", "initech-prod", "claims-01", "Claims");
    rds("initech-health", "initech-prod", "claims-db", "postgres", 5432, "Claims", "ssm-forward");
    eks("initech-health", "initech-prod", "initech-prod-eks", "direct");
    ec2("initech-health", "initech-staging", "stg-claims-01", "Claims");
    rds("initech-health", "initech-staging", "stg-claims-db", "postgres", 5432, "Claims", "direct");
    ec2("initech-health", "initech-dev", "dev-jumpbox", "Developer tools");

    const azVm = (name, group, os) => add("stark-logistics", { type: "azure-vm", name, account: "stark-azure-prod", group, os,
      resource_id: "/subscriptions/5d3c2b1a-0f9e-4d8c-b7a6-958473625140/resourceGroups/rg-" + group.toLowerCase().replace(/ /g, "-") + "/providers/Microsoft.Compute/virtualMachines/" + name });
    azVm("route-planner-01", "Routing");
    azVm("route-planner-02", "Routing");
    azVm("ops-win-01", "Operations", "windows");
    add("stark-logistics", { type: "azure-db", name: "shipments-pg", account: "stark-azure-prod", group: "Routing", engine: "postgres", port: 5432,
      endpoint: "shipments-pg.postgres.database.azure.com", db_user: "you@starklogistics.com", db_auth: "token" });
    add("stark-logistics", { type: "aks", name: "aks-stark-prod", account: "stark-azure-prod", cluster: "aks-stark-prod", resource_group: "rg-aks", group: "Kubernetes" });
    add("stark-logistics", { type: "gcp-vm", name: "tracking-worker-01", account: "stark-gcp-dev", instance: "tracking-worker-01", zone: "europe-west2-a", group: "Tracking" });
    add("stark-logistics", { type: "gcp-db", name: "tracking-sql", account: "stark-gcp-dev", engine: "postgres", port: 5432, endpoint: "10.62.0.5", db_user: "you@starklogistics.com", db_auth: "token", group: "Tracking" });
    add("stark-logistics", { type: "gke", name: "gke-stark-dev", account: "stark-gcp-dev", cluster: "gke-stark-dev", location: "europe-west2", group: "Kubernetes" });

    const health = {};
    for (const c of clients) for (const r of c.resources) health[r.account + "/" + r.name] = "pass";
    health["acme-prod/batch-01"] = "fail";
    health["acme-prod/catalog-db"] = "warn";
    health["globex-nonprod/kyc-worker-01"] = "warn";
    health["stark-gcp-dev/tracking-worker-01"] = "warn";

    const now = Date.now();
    const min = 60000;
    return {
      clients, health,
      favorites: ["acme-prod/web-01", "acme-prod/api-01", "acme-prod/orders-db", "acme-prod/acme-prod-main", "globex-prod/ledger-db", "initech-prod/claims-01",
        "stark-azure-prod/route-planner-01", "stark-azure-prod/aks-stark-prod", "stark-gcp-dev/gke-stark-dev"],
      sessions: [
        { id: 1, kind: "Shell", account: "acme-prod", resource: "api-01", detail: "SSM shell", started: now - 12 * min },
        { id: 2, kind: "Tunnel", account: "acme-prod", resource: "orders-db", detail: "localhost:15432 → orders-db:5432", started: now - 41 * min },
        { id: 3, kind: "Kubernetes", account: "acme-uat", resource: "acme-uat-main", detail: "kubectl context acme-uat-main", started: now - 7 * min },
      ],
      activity: [
        { time: now - 7 * min, user: "priya.n", action: "kube", account: "acme-uat", resource: "acme-uat-main" },
        { time: now - 12 * min, user: "priya.n", action: "ssh", account: "acme-prod", resource: "api-01", reason: "INC-20418 order API latency" },
        { time: now - 41 * min, user: "priya.n", action: "db", account: "acme-prod", resource: "orders-db", reason: "INC-20418 slow query check" },
        { time: now - 64 * min, user: "arun.v", action: "ssh", account: "stark-azure-prod", resource: "route-planner-01", reason: "INC-881 routing job stuck" },
        { time: now - 95 * min, user: "rahul.k", action: "ssh", account: "globex-prod", resource: "payments-app-02", reason: "CHG-7731 patch verification" },
        { time: now - 180 * min, user: "rahul.k", action: "login", account: "globex-prod" },
        { time: now - 26 * 60 * min, user: "meera.s", action: "db", account: "initech-prod", resource: "claims-db", reason: "SR-5520 data fix review" },
      ],
      nextId: 4,
    };
  }

  function demoReport(account, resource) {
    const key = account + "/" + (resource || "");
    const acct = state.accounts.find((a) => a.account.name === account).account;
    const client = state.clients.find((c) => c.accounts.some((a) => a.name === account));
    const R = (section, name, status, detail, hint) => ({ section, name, status, detail, hint });
    if (cloudOf(acct) !== "aws") return demoCloudReport(client, acct, resource, R);
    const results = [
      R("Local tools", "AWS CLI", "pass", "version 2.22.1"),
      R("Local tools", "Session Manager plugin", "pass", "installed"),
      R("Local tools", "kubectl", "pass", "installed"),
      R("Private network path to AWS APIs", "HTTPS proxy", "pass", "set; the AWS CLI sends API calls through http://proxy.corp.local:8080"),
    ];
    let ip = 20;
    for (const svc of ["sts", "ssm", "ssmmessages", "ec2messages", "eks"]) {
      results.push(R("Private network path to AWS APIs", svc + "." + acct.region + ".amazonaws.com", "pass", "private IP 10.40.0." + (ip++) + ", port 443 reachable"));
    }
    results.push(R("Sign-in", "Credentials", "pass", "signed in as arn:aws:sts::" + acct.id + ":assumed-role/" + acct.role + "/you@company.com"));
    const targets = state.resources.filter((r) => r.account === account && (!resource || r.res.name === resource));
    for (const t of targets) {
      const sec = t.res.type.toUpperCase() + " " + t.res.name;
      const h = state.health[t.account + "/" + t.res.name];
      if (t.res.type === "ec2") {
        if (h === "fail") results.push(R(sec, "SSM agent on " + t.res.instance_id, "fail", "SSM agent status is ConnectionLost",
          "The agent has lost contact. Check the instance is running and its route to the SSM endpoints"));
        else if (h === "warn") results.push(R(sec, "SSM agent on " + t.res.instance_id, "warn", "online, agent 3.2.582 (an update is available)", "Ask the client to update the SSM agent"));
        else results.push(R(sec, "SSM agent on " + t.res.instance_id, "pass", "online, agent 3.3.1802"));
      } else if (t.res.type === "rds") {
        if (t.res.mode === "ssm-forward") results.push(R(sec, "Tunnel instance " + t.res.via, "pass", "online, agent 3.3.1802"));
        else if (h === "warn") results.push(R(sec, t.res.endpoint, "warn", "reachable, but resolves to public IP 3.110.24.17",
          "Traffic would leave the private network. Ask the client's network team for DNS forwarding to the VPC"));
        else results.push(R(sec, t.res.endpoint, "pass", "private IP 10.40.12.8, port " + t.res.port + " reachable"));
      } else {
        results.push(R(sec, "Cluster lookup", "pass", "ACTIVE, Kubernetes 1.31"));
        results.push(t.res.mode === "ssm-forward" ? R(sec, "Tunnel instance " + t.res.via, "pass", "online, agent 3.3.1802")
          : R(sec, t.res.cluster + ".gr7." + acct.region + ".eks.amazonaws.com", "pass", "private IP 10.40.8.14, port 443 reachable"));
      }
    }
    void key;
    return { client: client.client, account, results };
  }

  function demoCloudReport(client, acct, resource, R) {
    const az = cloudOf(acct) === "azure";
    const net = "Path to " + CLOUD_LABEL[cloudOf(acct)] + " sign-in and management";
    const results = [
      az ? R("Local tools", "Azure CLI", "pass", "version 2.67.0") : R("Local tools", "Google Cloud CLI", "pass", "version 502.0.0"),
      az ? R("Local tools", "az extension bastion", "pass", "installed") : R("Local tools", "gke-gcloud-auth-plugin", "pass", "installed"),
      R("Local tools", "kubectl", "pass", "installed"),
      R(net, "HTTPS proxy", "pass", "set; requests go through http://proxy.corp.local:8080"),
    ];
    for (const h of az ? ["login.microsoftonline.com", "management.azure.com"] : ["oauth2.googleapis.com", "compute.googleapis.com", "tunnel.cloudproxy.app"]) {
      results.push(R(net, h, "pass", "reachable through the proxy"));
    }
    results.push(R("Sign-in", "Credentials", "pass", "signed in as you@starklogistics.com"));
    if (az) results.push(R("Azure Bastion " + acct.bastion, "Native client support", "pass", "SKU Standard, native client on"));
    for (const t of state.resources.filter((r) => r.account === acct.name && (!resource || r.res.name === resource))) {
      const sec = t.res.type.toUpperCase() + " " + t.res.name;
      const h = state.health[t.account + "/" + t.res.name];
      if (t.res.type === "azure-vm") results.push(R(sec, "Power state", "pass", "VM running"));
      else if (t.res.type === "gcp-vm") {
        results.push(R(sec, "Status", "pass", "RUNNING"));
        results.push(h === "warn" ? R(sec, "IAP access", "warn", "the firewall has no rule for 35.235.240.0/20 on port 22", "Ask the client to allow IAP's range to port 22")
          : R(sec, "IAP access", "pass", "firewall allows IAP"));
      } else if (t.res.type === "aks" || t.res.type === "gke") {
        results.push(R(sec, "Cluster lookup", "pass", (t.res.type === "aks" ? "Running" : "RUNNING") + ", Kubernetes 1.31"));
        results.push(R(sec, t.res.type === "aks" ? "aks-stark-prod-dns-1a2b.privatelink.uksouth.azmk8s.io" : "10.62.8.2", "pass", "private IP 10.62.8.2, port 443 reachable"));
      } else {
        results.push(R(sec, t.res.endpoint, "pass", "private IP 10.62.4.7, port " + t.res.port + " reachable"));
      }
    }
    return { client: client.client, account: acct.name, results };
  }

  function minutesAgo(t) {
    const m = Math.max(0, Math.round((Date.now() - t) / 60000));
    if (m < 1) return "under a minute";
    if (m < 60) return m + " min";
    const h = Math.floor(m / 60);
    return h < 24 ? h + " h " + (m % 60) + " min" : Math.floor(h / 24) + " d";
  }

  function demoConnect(r, reason) {
    const action = ACTION[r.res.type];
    const kind = { ssh: r.res.os === "windows" ? "Desktop" : "Shell", db: "Tunnel", kube: "Kubernetes" }[action];
    const port = r.res.type === "rds" ? (r.res.port + 10000) : 0;
    const detail = action === "ssh" ? ({ ec2: "SSM shell", "azure-vm": "Azure Bastion", "gcp-vm": "IAP tunnel" }[r.res.type] + (r.res.os === "windows" ? " (Remote Desktop)" : ""))
      : action === "db" ? (r.res.mode === "ssm-forward" ? "localhost:" + port + " → " + r.res.name + ":" + r.res.port : r.res.endpoint + ":" + r.res.port + " (direct)")
        : "kubectl context " + r.res.cluster;
    state.demo.sessions.unshift({ id: state.demo.nextId++, kind, account: r.account, resource: r.res.name, detail, started: Date.now() });
    state.demo.activity.unshift({ time: Date.now(), user: "you", action, account: r.account, resource: r.res.name, reason: reason || undefined });
    toast("Sample: in real use this opens a terminal window. " + kind + " to " + r.res.name + " added to Active sessions.");
    render();
  }

  // Active sessions: sample ones in the demo, else the ones the server finds
  // (each ssh, db and kube window records itself while it runs).
  const currentSessions = () => (state.demo ? state.demo.sessions : state.sessions || []);
  const startedAt = (t) => (typeof t === "string" ? Date.parse(t) : t);

  let sessionsSeen = "";
  async function refreshSessions() {
    if (state.demo) return;
    let got;
    try { got = await api("/api/sessions"); } catch { return; }
    const sig = JSON.stringify(got);
    if (sig === sessionsSeen || state.demo) return;
    sessionsSeen = sig;
    state.sessions = got.sessions;
    state.activity = got.activity;
    updateCounts();
    if (state.view === "overview" || state.view === "favorites") render();
  }

  async function endSessionNow(s) {
    if (state.demo) {
      state.demo.sessions = state.demo.sessions.filter((x) => x.id !== s.id);
      toast("Sample: " + s.kind.toLowerCase() + " to " + s.resource + " closed.");
      return render();
    }
    try {
      const out = await api("/api/sessions/end", { method: "POST", body: { id: s.id } });
      toast(out.message);
    } catch (e) {
      toast(e.message, true);
    }
    refreshSessions();
  }

  function sessionList() {
    const box = el("div", { class: "list" });
    const list = currentSessions();
    if (!list.length) box.append(el("div", { class: "client-card" }, el("div", { class: "meta" }, "No active sessions. Connect to a server, database or cluster and it shows here while its window is open."), el("span")));
    for (const s of list) {
      const prod = isProd({ env: s.env || (state.accounts.find((a) => a.account.name === s.account) || { account: {} }).account.env });
      box.append(el("div", { class: "client-card" },
        el("div", null,
          el("div", { class: "name" }, el("span", { class: "kind kind-" + s.kind.toLowerCase() }, s.kind), " " + s.resource, prod ? el("span", { class: "badge prod inline" }, "prod") : null),
          el("div", { class: "meta" }, [s.client, s.account, s.detail, "open " + minutesAgo(startedAt(s.started))].filter(Boolean).join(" · "))),
        el("div", { class: "actions" }, el("button", { class: "btn danger", disabled: s.endable === false,
          title: s.endable === false ? "Started on the other side (Windows or WSL); close its window there" : "Ends the session and closes its window",
          onclick: () => endSessionNow(s) }, "Disconnect"))));
    }
    return box;
  }

  function renderOverview() {
    const groups = $("groups");
    groups.replaceChildren();
    const all = state.resources;
    const sessions = currentSessions();
    const names = state.accounts.map((a) => a.account.name);
    if (!state.demo) checkAccounts(names);
    const known = names.filter((n) => signinState[n] && signinState[n].ok !== undefined);
    const okCount = names.filter((n) => signinState[n] && signinState[n].ok).length;
    const counts = { pass: 0, warn: 0, fail: 0 };
    for (const r of all) counts[state.health[key(r)] || "pass"]++;
    const prodAccounts = state.accounts.filter((a) => isProd(a.account)).length;
    groups.append(el("div", { class: "tiles" },
      tile("Clients", state.clients.length, state.clients.filter((c) => c.accounts.some((a) => cloudOf(a) !== "aws")).length + " multi-cloud · " + state.clients.filter((c) => c.accounts.some((a) => signinOf(c, a) === "sts")).length + " using pasted STS"),
      tile("Cloud accounts", state.accounts.length, ["aws", "azure", "gcp", "oci"].map((c) => state.accounts.filter((a) => cloudOf(a.account) === c).length + " " + (c === "gcp" ? "GCP" : c === "oci" ? "OCI" : CLOUD_LABEL[c])).join(" · ")),
      tile("Resources", all.length, Object.keys(KINDS).map((k) => all.filter((r) => KINDS[k].includes(r.res.type)).length + " " + k).join(" · ")),
      state.demo
        ? tile("Healthy", all.length ? Math.round((counts.pass / all.length) * 100) + "%" : "-", counts.warn + " warnings · " + counts.fail + " failing", counts.fail ? "bad" : "")
        : tile("Signed in", known.length < names.length ? "…" : okCount + " / " + names.length, known.length < names.length ? "checking sign-in" : okCount === names.length && names.length ? "all accounts ready" : "use Sign in below",
          known.length === names.length && names.length ? (okCount === names.length ? "good" : "bad") : ""),
      tile("Active sessions", sessions.length, "shells, tunnels, clusters"),
      state.demo ? tile("Static keys on laptops", 0, "SSO, Entra ID, Google sign-in, short-lived STS", "good")
        : tile("Production accounts", prodAccounts, prodAccounts ? "ask for a reason on connect" : "none")));

    if (!state.clients.length) {
      groups.append(el("p", { class: "empty" }, "No clients yet. Add one under Settings, Clients."));
      return;
    }

    const attention = all.filter((r) => ["warn", "fail"].includes(state.health[key(r)]));
    if (attention.length) {
      groups.append(el("h3", null, "Needs attention (last Diagnose)"));
      const list = el("div", { class: "list" });
      for (const r of attention) list.append(renderRow(r));
      groups.append(list);
    }

    const cols = el("div", { class: "cols" });
    cols.append(el("div", null, el("h3", null, "Active sessions"), sessionList()));
    const signin = el("div", { class: "list" });
    for (const c of state.clients) {
      signin.append(el("div", { class: "client-card" },
        el("div", null,
          el("button", { class: "client-link", onclick: () => openClient(c.client) }, c.client),
          el("div", { class: "meta" }, signInTargets(c).map((t) => t.label + (t.label === "AWS SSO" ? "" : " (" + t.sub + ")")).join(" · ") || "No accounts")),
        el("div", { class: "actions" }, statusChip(c.accounts.map((a) => a.name)),
          el("button", { class: "btn", onclick: () => clientSignIn(c) }, "Sign in"))));
    }
    cols.append(el("div", null, el("h3", null, "Sign-in by client"), signin));
    groups.append(cols);

    const activity = state.demo ? state.demo.activity : state.activity || [];
    const act = el("div", { class: "list" });
    if (!activity.length) act.append(el("div", { class: "client-card" }, el("div", { class: "meta" }, "Nothing yet. Connections and sign-ins you make are logged here."), el("span")));
    for (const a of activity.slice(0, 10)) {
      act.append(el("div", { class: "client-card" },
        el("div", null,
          el("div", { class: "name" }, a.action + " · " + (a.resource ? a.resource + " in " : "") + a.account),
          el("div", { class: "meta" }, (a.user || "") + " · " + minutesAgo(startedAt(a.time)) + " ago" + (a.reason ? " · " + a.reason : ""))),
        el("span")));
    }
    groups.append(el("h3", null, "Recent activity (audit log)"), act);
  }

  function setDemo(on) {
    for (const n of Object.keys(signinState)) delete signinState[n];
    for (const n of Object.keys(reach)) delete reach[n];
    state.manageKey = null;
    state.manageAccount = "";
    state.clientPick = "";
    if (on) {
      state.demo = demoData();
      state.realView = state.view;
      state.view = "overview";
      state.account = "";
      history.replaceState(null, "", "#demo");
    } else {
      state.demo = null;
      state.view = state.realView && state.realView !== "overview" ? state.realView : "favorites";
      state.account = "";
      history.replaceState(null, "", "#");
    }
    $("panel").hidden = true;
    load();
  }

  function loadDemo() {
    const d = state.demo;
    state.clients = d.clients;
    state.problems = [];
    state.folder = "(sample data)";
    state.accounts = [];
    state.resources = [];
    for (const c of d.clients) {
      for (const a of c.accounts) state.accounts.push({ client: c.client, account: a });
      for (const r of c.resources) state.resources.push({ client: c.client, account: r.account, res: r });
    }
    state.favorites = new Set(d.favorites);
    state.health = d.health;
    state.lastDemoHealth = d.health;
    state.groupList = null;
    $("version").textContent = "sample";
  }

  function showError(msg) {
    $("error").textContent = msg;
    $("error").hidden = !msg;
  }

  // The top bar's client and account pickers. Picking a client limits the
  // account list and every resource view to that client.
  function fillPickers() {
    if (state.clientPick && !state.clients.some((c) => c.client === state.clientPick)) state.clientPick = "";
    if (state.account && state.clientPick && !state.accounts.some((a) => a.client === state.clientPick && a.account.name === state.account)) state.account = "";
    const cs = $("client");
    cs.replaceChildren(el("option", { value: "" }, "All clients"), ...state.clients.map((c) => el("option", { value: c.client }, c.client)));
    cs.value = state.clientPick;
    const sel = $("account");
    sel.replaceChildren(el("option", { value: "" }, state.clientPick ? "All " + state.clientPick + " accounts" : "All accounts"));
    for (const { client, account } of state.accounts) {
      if (state.clientPick && client !== state.clientPick) continue;
      sel.append(el("option", { value: account.name }, (state.clientPick ? "" : client + " \u00b7 ") + account.name + " (" + (account.env || "no env") + ", " + whereOf(account) + ")"));
    }
    sel.value = state.account;
  }

  function pickClient(name) {
    if (state.clientPick === name) return;
    state.clientPick = name;
    fillPickers();
    refreshSignIn();
  }

  async function load() {
    if (state.demo) {
      loadDemo();
      fillPickers();
      showError("");
      render();
      return;
    }
    try {
      const [data, favs, settings] = await Promise.all([api("/api/clients"), api("/api/favorites"), api("/api/settings").catch(() => null)]);
      if (settings && settings.settings.environments) state.envs = settings.settings.environments;
      if (settings) state.groupList = Array.isArray(settings.settings.groups) ? settings.settings.groups : null;
      if (settings) state.doctorOnStart = settings.settings.doctor_on_start !== false;
      healthSeen = "";
      pollHealth();
      $("version").textContent = data.version || "";
      showError("");
      if (state.health === state.lastDemoHealth) state.health = {};
      state.clients = data.clients;
      state.problems = data.problems || [];
      state.folder = data.folder || "";
      state.accounts = [];
      state.resources = [];
      if (state.problems.length) showError(state.problems.length + " client file(s) could not be read. Open Clients to see why.");
      for (const c of data.clients) {
        for (const a of c.accounts) state.accounts.push({ client: c.client, account: a });
        for (const r of c.resources) state.resources.push({ client: c.client, account: r.account, res: r });
      }
      state.favorites = new Set(favs);
      if (!state.favorites.size && state.view === "favorites") state.view = "all";
      if (state.account && !state.accounts.some((a) => a.account.name === state.account)) state.account = "";
      fillPickers();
      render();
      refreshSignIn();
      sessionsSeen = "";
      refreshSessions();
    } catch (e) {
      showError("Could not load: " + e.message);
    }
  }

  for (const b of document.querySelectorAll(".nav[data-view]")) b.addEventListener("click", () => { state.view = b.dataset.view; state.editKind = null; state.envDraft = null; state.groupDraft = null; render(); });
  $("account").addEventListener("change", (e) => {
    state.account = e.target.value;
    const entry = state.accounts.find((a) => a.account.name === state.account);
    if (entry && !state.clientPick) { state.clientPick = entry.client; fillPickers(); }
    render();
    refreshSignIn();
  });
  $("client").addEventListener("change", (e) => {
    // On the Cloud accounts and Resources pages, the page follows the client.
    if ((state.view === "accounts" || state.view === "resources") && e.target.value) {
      return switchManageClient(e.target.value, () => { e.target.value = state.clientPick; });
    }
    pickClient(e.target.value);
    // On a client's page, picking another client opens that one.
    if (state.view === "client" && state.clientPick) state.detail = state.clientPick;
    if (state.view === "client" && !state.clientPick) state.view = "clients";
    render();
  });
  $("signin").addEventListener("click", signIn);
  $("demo-toggle").addEventListener("click", () => setDemo(!state.demo));
  setInterval(() => { if (!document.hidden) { refreshSessions(); pollHealth(); } }, 5000);
  // Keeps in touch with the server: shows a banner while it is stopped and
  // reloads the page when it is started again (it then answers with a new
  // instance id). Checks even in a background tab, so a restarted server
  // finds this tab instead of opening a new one.
  let instance = "";
  async function ping() {
    let r;
    try { r = await fetch("/api/ping", { headers: { "X-Wayfinder-Tab": "1" }, cache: "no-store" }); } catch { r = null; }
    const banner = $("conn-banner");
    if (!r) {
      banner.textContent = "Wayfinder is not running. Start it again (node wayfinder.cjs ui) and this tab reconnects by itself.";
      banner.hidden = false;
      return;
    }
    if (r.status === 401) {
      banner.textContent = "Wayfinder was restarted with a new sign-in. Open the link it printed.";
      banner.hidden = false;
      return;
    }
    let got = {};
    try { got = await r.json(); } catch { /* keep going */ }
    if (instance && got.instance && got.instance !== instance) return location.reload();
    if (got.instance) instance = got.instance;
    banner.hidden = true;
  }
  ping();
  setInterval(ping, 1500);
  $("demo-exit").addEventListener("click", () => setDemo(false));
  if (location.hash === "#demo") { state.demo = demoData(); state.view = "overview"; }
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("modal").hidden = true; });
  $("search").addEventListener("input", (e) => { state.search = e.target.value; render(); });
  $("doctor-account").addEventListener("click", () => state.account && runDoctor(state.account));
  $("panel-close").addEventListener("click", () => { $("panel").hidden = true; });
  load();
}

const UI_SCRIPT = `"use strict";\n(${uiBrowserApp.toString()})();\n`;

// ---------------------------------------------------------------------------
// 8. Command line
// ---------------------------------------------------------------------------

const USAGE = `Wayfinder ${VERSION}: private, keyless access to client cloud resources.

Usage:
  node wayfinder.cjs <command> [arguments]

Commands:
  login <account>                  Sign in: AWS SSO or temporary keys (STS), Microsoft Entra ID (az), Google account (gcloud)
  login <client>                   Sign in to the client's one org SSO and each of its Entra tenants; covers every account that uses them
  ssh <account> <resource>         Shell on a VM: EC2 through SSM, Azure through Bastion, GCP through IAP
                                   (Windows VMs: Remote Desktop)
  db <account> <resource>          Reach a database (tunnel if needed) and copy its password or token
  kube <account> <resource>        Open a shell with kubectl set up for an EKS, AKS or GKE cluster
  discover <account>               List the account's VMs, databases and clusters from the cloud
  list [account]                   Show accounts and resources from your client files
  doctor [--json] <account> [resource]
                                   Check every step of the connection path
  ui [--port ${DEFAULT_PORT}] [--no-browser] [--new-session]  Start the local web UI on 127.0.0.1
  settings [terminal|shell|wsl-distro|kube-prompt|wt-window <choice>]
                                   Show or set the terminal window Connect opens, the shell kube opens,
                                   and (Windows) the WSL distribution for the wsl shell
  export [client...] [--out <file>] [--no-environments]
                                   Write a starter file with client profiles (all, or those named),
                                   their accounts and resources, and your environments, to share
  import <file> [client...] [--replace] [--no-environments]
                                   Add the clients in a starter file (or one client file) to your own;
                                   --replace overwrites clients you already have
  validate <file>...               Check client files (for platform teams)
  version                          Print the version and this file's SHA-256 checksum

Options for ssh, db and kube:
  --reason "<ticket>"              Reason for production connections (asked if missing)
  --show-password                  db: print the password instead of copying it
  --print                          kube: only write the kubeconfig and print its path
  --shell <choice>                 kube: shell to open this time (see settings)
  --device-code                    login (Azure, GCP): sign in on another device when no browser opens here

Global option (before the command):
  --home <dir>   Wayfinder folder (default: WAYFINDER_HOME, or .wayfinder in your user folder)

Client files go in <home>/clients/ as .yaml or .json. See examples/acme.yaml.
`;

function resolveHome(io, flag) {
  if (flag) return path.resolve(flag);
  const env = io.getenv("WAYFINDER_HOME");
  if (env) return path.resolve(env);
  return path.join(io.homedir(), ".wayfinder");
}

function describeResource(r) {
  const parts = [];
  if (r.type === "ec2") parts.push(refLabel(ec2Ref(r)));
  if (r.type === "rds") parts.push(`${r.endpoint}:${r.port}`, modeOf(r));
  if (r.type === "eks") parts.push(`cluster ${r.cluster}`, modeOf(r));
  if (r.type === "azure-vm") parts.push(r.resource_id.split("/").slice(-1)[0] + ` (group ${r.resource_id.split("/")[4]})`, r.os === "windows" ? "windows" : "linux");
  if (r.type === "gcp-vm") parts.push(`${r.instance} in ${r.zone}`, r.os === "windows" ? "windows" : "linux");
  if (r.type === "azure-db" || r.type === "gcp-db") parts.push(`${r.endpoint}:${r.port}`);
  if (r.type === "aks") parts.push(`cluster ${r.cluster} (group ${r.resource_group})`);
  if (r.type === "gke") parts.push(`cluster ${r.cluster} in ${r.location}`);
  if (r.group) parts.push(`group: ${r.group}`);
  return parts.join(", ");
}

function loadClientsOrSay(io, home) {
  const dir = path.join(home, "clients");
  let clients;
  try {
    clients = loadClientDir(dir);
  } catch (e) {
    io.err(e.message + "\n");
    return null;
  }
  if (!clients.length) {
    io.err(`No client profiles yet. Add one in the UI (node wayfinder.cjs ui, then Clients), or put a file in ${dir}\n`);
    return null;
  }
  return clients;
}

/**
 * Runs the command line and resolves with the exit code.
 * io: { out, err, getenv, homedir, runner, net, openBrowser, onServer }
 */
async function main(argv, io) {
  const args = [...argv];
  let homeFlag = "";
  while (args.length && args[0].startsWith("--")) {
    const a = args.shift();
    if (a === "--home") homeFlag = args.shift() || "";
    else if (a.startsWith("--home=")) homeFlag = a.slice(7);
    else if (a === "--help") { io.out(USAGE); return 0; }
    else if (a === "--version") { io.out(`wayfinder ${VERSION}\n`); return 0; }
    else { io.err(`unknown option ${a}\n\n${USAGE}`); return 2; }
  }
  const cmd = args.shift();
  if (!cmd) { io.err(USAGE); return 2; }
  const home = () => resolveHome(io, homeFlag);
  const deps = () => ({ home: home(), runner: io.runner, net: io.net, getenv: io.getenv,
    launchTerminal: io.launchTerminal, copyToClipboard: io.copyToClipboard, waitForPort: io.waitForPort });

  switch (cmd) {
    case "version": {
      // The checksum lets anyone compare this copy with the release's SHA256SUMS.txt.
      let sum = "unknown";
      try { sum = crypto.createHash("sha256").update(fs.readFileSync(__filename)).digest("hex"); } catch { /* keep unknown */ }
      io.out(`wayfinder ${VERSION}\nsha256 ${sum}  wayfinder.cjs\n`);
      return 0;
    }

    case "help":
    case "-h":
      io.out(USAGE);
      return 0;

    case "validate": {
      if (!args.length) { io.err("usage: node wayfinder.cjs validate <file>...\n"); return 2; }
      let code = 0;
      for (const f of args) {
        try {
          const c = loadClientFile(f);
          io.out(`${f}: OK (client ${c.client}, ${c.accounts.length} accounts, ${c.resources.length} resources)\n`);
        } catch (e) {
          io.err(e.message + "\n");
          code = 1;
        }
      }
      return code;
    }

    case "export": {
      let out = "";
      let envs = true;
      const names = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--out" || a === "-o") out = args[++i] || "";
        else if (a.startsWith("--out=")) out = a.slice(6);
        else if (a === "--no-environments") envs = false;
        else if (a.startsWith("-")) { io.err("usage: node wayfinder.cjs export [client...] [--out <file>] [--no-environments]\n"); return 2; }
        else names.push(a);
      }
      let data;
      try { data = exportStarter(home(), names, { environments: envs }); } catch (e) { io.err(e.message + "\n"); return 1; }
      const file = path.resolve(out || starterFileName());
      try { fs.writeFileSync(file, JSON.stringify(data, null, 2) + "\n", { flag: out ? "w" : "wx" }); } catch (e) {
        io.err(e.code === "EEXIST" ? `${file} already exists. Use --out <file> to choose another name or overwrite it.\n` : `${file}: ${e.message}\n`);
        return 1;
      }
      const n = data.clients.reduce((t, c) => [t[0] + c.accounts.length, t[1] + c.resources.length], [0, 0]);
      io.out(`Wrote ${file}\n  ${data.clients.length} client(s): ${data.clients.map((c) => c.client).join(", ")}; ${n[0]} account(s), ${n[1]} resource(s)${envs ? "; environments" : ""}\n` +
        "It holds no keys, passwords or sign-ins. It does list account ids and resource names, so share it only with your team.\n" +
        "Others import it with: node wayfinder.cjs import <file>   (or Import on the UI's Clients page)\n");
      return 0;
    }

    case "import": {
      let replace = false;
      let envs = true;
      const pos = [];
      for (const a of args) {
        if (a === "--replace") replace = true;
        else if (a === "--no-environments") envs = false;
        else if (a.startsWith("-")) { io.err("usage: node wayfinder.cjs import <file> [client...] [--replace] [--no-environments]\n"); return 2; }
        else pos.push(a);
      }
      if (!pos.length) { io.err("usage: node wayfinder.cjs import <file> [client...] [--replace] [--no-environments]\n"); return 2; }
      const [file, ...only] = pos;
      let parsed;
      try { parsed = parseStarter(fs.readFileSync(file, "utf8")); } catch (e) { io.err(`${file}: ${e.code === "ENOENT" ? "file not found" : e.message}\n`); return 1; }
      const names = parsed.clients.map((c) => (isObj(c) ? c.client : ""));
      for (const n of only) if (!names.includes(n)) { io.err(`${file} has no client named "${n}" (it has: ${names.join(", ")})\n`); return 1; }
      const { results, environments } = importStarter(home(), parsed, { only: only.length ? only : undefined, replace, environments: envs });
      let failed = 0;
      for (const r of results) {
        if (r.action === "failed") failed++;
        const msg = { added: "added", replaced: "replaced your copy", skipped: r.error ? `skipped: ${r.error} (use --replace to overwrite)` : "skipped", failed: `not imported: ${r.error}` }[r.action];
        io[r.action === "failed" ? "err" : "out"](`  ${r.client}: ${msg}\n`);
      }
      if (environments.length) io.out(`  environments added: ${environments.join(", ")}\n`);
      const done = results.filter((r) => r.action === "added" || r.action === "replaced").length;
      io.out(done ? `Imported ${done} client(s). They are now your own files in ${path.join(home(), "clients")}; change them as you like, and sign in before connecting.\n` : "No clients imported.\n");
      return failed ? 1 : 0;
    }

    case "list": {
      if (args.length > 1) { io.err("usage: node wayfinder.cjs list [account]\n"); return 2; }
      const clients = loadClientsOrSay(io, home());
      if (!clients) return 1;
      if (args[0]) {
        try { findAccount(clients, args[0]); } catch (e) { io.err(e.message + "\n"); return 1; }
      }
      for (const c of clients) {
        for (const a of c.accounts) {
          if (args[0] && a.name !== args[0]) continue;
          const where = { aws: () => `${a.id}, ${a.region}`, azure: () => `Azure subscription ${a.subscription}`, gcp: () => `GCP project ${a.project}`, oci: () => `OCI tenancy ${a.tenancy}, ${a.region}` }[cloudOf(a)]();
          io.out(`${a.name}  (client ${c.client}, ${where}, ${isProd(a, prodEnvs(home())) ? "PROD" : a.env || "no env"})\n`);
          for (const t of TYPES_BY_CLOUD[cloudOf(a)]) {
            const rs = resourcesIn(c, a.name).filter((r) => r.type === t);
            if (!rs.length) continue;
            io.out(`  ${t.toUpperCase()}\n`);
            for (const r of rs) io.out(`    ${r.name.padEnd(24)} ${describeResource(r)}\n`);
          }
          io.out("\n");
        }
      }
      return 0;
    }

    case "doctor": {
      const asJSON = args.includes("--json");
      const pos = args.filter((a) => !a.startsWith("-"));
      if (pos.length < 1 || pos.length > 2 || args.some((a) => a.startsWith("-") && a !== "--json")) {
        io.err("usage: node wayfinder.cjs doctor [--json] <account> [resource]\n");
        return 2;
      }
      const clients = loadClientsOrSay(io, home());
      if (!clients) return 1;
      let found;
      try { found = findAccount(clients, pos[0]); } catch (e) { io.err(e.message + "\n"); return 1; }
      let resource;
      if (pos[1]) {
        resource = findResource(found.client, found.account.name, pos[1]);
        if (!resource) { io.err(`no resource named "${pos[1]}" in account ${found.account.name}\n`); return 1; }
      }
      const report = await doctor(deps(), found.client, found.account, resource);
      io.out(asJSON ? JSON.stringify(report, null, 2) + "\n" : formatReport(report));
      return countStatus(report, FAIL) ? 1 : 0;
    }

    case "ui": {
      let port = DEFAULT_PORT;
      let browser = true;
      let fresh = false;
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--no-browser" || a === "--no-open") browser = false;
        else if (a === "--new-session") fresh = true;
        else if (a === "--port") port = Number(args[++i]);
        else if (a.startsWith("--port=")) port = Number(a.slice(7));
        else { io.err("usage: node wayfinder.cjs ui [--port 9000] [--no-browser] [--new-session]\n"); return 2; }
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) { io.err("--port must be between 1 and 65535\n"); return 2; }
      const token = crypto.randomBytes(32).toString("hex");
      let server;
      let tabSeen = false;
      try {
        const session = loadUiSessionKey(home(), fresh);
        server = await startUI({ port, token, session, instance: crypto.randomBytes(8).toString("hex"), onTab: () => { tabSeen = true; },
          doctorOnStart: loadSettings(home()).doctor_on_start !== false,
          home: home(), deps: deps(), version: VERSION }, io.noReplace ? null : (m) => io.out(m));
      } catch (e) {
        io.err(e.message + "\n");
        return 1;
      }
      const url = `http://127.0.0.1:${port}/?token=${token}`;
      io.out(`Wayfinder UI is running. Open this link (it works only while this window is open):\n\n  ${url}\n\nPress Ctrl+C to stop.\n`);
      // A Wayfinder tab that was open before the restart reconnects and
      // reloads by itself within a couple of seconds; open a new tab only
      // if none does.
      if (browser && io.openBrowser) {
        setTimeout(() => {
          if (tabSeen) io.out("An open Wayfinder tab reconnected; it has reloaded.\n");
          else io.openBrowser(url);
        }, io.reconnectWaitMs === undefined ? 3500 : io.reconnectWaitMs);
      }
      if (io.onServer) io.onServer(server, url);
      return new Promise((resolve) => server.on("close", () => resolve(0)));
    }

    case "settings": {
      const view = settingsView(home());
      if (args.length === 0) {
        for (const kind of ["terminal", "shell"]) {
          io.out(`${kind}: ${view.settings[kind]}\n`);
          for (const c of view[kind]) io.out(`  ${c.value === view.settings[kind] ? "*" : " "} ${c.value.padEnd(18)} ${c.label}${c.found ? "" : " (not found)"}\n`);
        }
        if (view.platform === "win32") {
          io.out(`wsl-distro: ${view.settings.wsl_distro || "default"}${view.wslDistros.length ? "   (installed: " + view.wslDistros.join(", ") + ")" : "   (no WSL distribution found)"}\n`);
        }
        io.out(`wt-window: ${view.settings.wt_window}   (tabs: every Connect is a tab in one Windows Terminal window, new: a new window each time)\n`);
        io.out(`wt-reuse: ${view.settings.wt_reuse}   (switch: Connect to something already open switches to its tab, new-tab: always a new tab)\n`);
        io.out(`kube-prompt: ${view.settings.kube_prompt}   (short: [cluster] folder$, full: [cluster] + your prompt, off: your prompt)\n`);
        if (view.wslWindow) io.out(`${view.platform === "win32" ? "UI Connect for Kubernetes opens" : "UI Connect and Sign in open (WSL)"}: ${view.wslWindow}\n`);
        io.out("\nChange with: node wayfinder.cjs settings terminal <choice>   or   settings shell <choice>" +
          (view.platform === "win32" ? "   or   settings wsl-distro <name|default>" : "") + "\n");
        return 0;
      }
      if (args.length !== 2 || !["terminal", "shell", "wsl-distro", "kube-prompt", "wt-window", "wt-reuse"].includes(args[0])) { io.err("usage: node wayfinder.cjs settings [terminal|shell|wsl-distro|kube-prompt|wt-window|wt-reuse <choice>]\n"); return 2; }
      try {
        const key = { "wsl-distro": "wsl_distro", "kube-prompt": "kube_prompt", "wt-window": "wt_window", "wt-reuse": "wt_reuse" }[args[0]] || args[0];
        const saved = saveSettings(home(), { [key]: args[1] });
        io.out(`${args[0]} set to ${saved[key] || "default"}\n`);
        return 0;
      } catch (e) {
        io.err(e.message + "\n");
        return 2;
      }
    }

    case "discover": {
      if (args.length !== 1) { io.err("usage: node wayfinder.cjs discover <account>\n"); return 2; }
      const clients = loadClientsOrSay(io, home());
      if (!clients) return 1;
      let found;
      try {
        const { client, account } = findAccount(clients, args[0]);
        found = await discover(deps(), client, account);
      } catch (e) {
        io.err(e.message + "\n");
        return 1;
      }
      const all = [...found.servers, ...found.databases, ...found.clusters];
      const items = all.filter((i) => !i.added);
      io.out(`Found ${found.servers.length} servers, ${found.databases.length} databases and ${found.clusters.length} Kubernetes clusters in ${found.account}; ${items.length} not yet in your profile.\n`);
      const known = all.filter((i) => i.added);
      if (known.length) io.out(`Already in your profile: ${known.map((i) => i.name).join(", ")}\n`);
      for (const pr of found.problems) io.err(`  skipped ${pr}\n`);
      const notes = all.filter((i) => i.note);
      for (const i of notes) io.out(`  Note: ${i.name}: ${i.note}\n`);
      if (items.length) {
        io.out("\nAdd these under resources: in your client file (or use Discover in the UI):\n\n");
        const lines = [];
        for (const it of items) {
          let first = true;
          for (const k of KEYS.resource) {
            const v = it.resource[k];
            if (v === undefined) continue;
            if (k === "secret_id" && !v) { lines.push(`    secret_id: ""  # fill in the Secrets Manager secret holding the DB password`); continue; }
            lines.push(`${first ? "  - " : "    "}${k}: ${JSON.stringify(v)}`);
            first = false;
          }
        }
        io.out(lines.join("\n") + "\n");
      }
      return 0;
    }

    case "login":
    case "ssh":
    case "db":
    case "kube": {
      const flags = { reason: "", showPassword: false, audited: false, pause: false, print: false, deviceCode: false, shell: "" };
      const pos = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--reason") flags.reason = args[++i] || "";
        else if (a.startsWith("--reason=")) flags.reason = a.slice(9);
        else if (a === "--show-password" && cmd === "db") flags.showPassword = true;
        else if (a === "--print" && cmd === "kube") flags.print = true;
        else if (a === "--device-code" && cmd === "login") flags.deviceCode = true;
        else if (a === "--shell" && cmd === "kube") {
          flags.shell = args[++i] || "";
          const allowed = SHELL_CHOICES[platformKey(process.platform)].map((c) => c[0]);
          if (!allowed.includes(flags.shell)) { io.err(`--shell must be one of: ${allowed.join(", ")}\n`); return 2; }
        }
        else if (a === "--audited") flags.audited = true;
        else if (a === "--pause") flags.pause = true;
        else if (a === "--tab") flags.tab = args[++i] || "";
        else if (a.startsWith("-")) { io.err(`unknown option ${a}\n`); return 2; }
        else pos.push(a);
      }
      const need = cmd === "login" ? 1 : 2;
      if (pos.length !== need) {
        io.err(cmd === "login" ? "usage: node wayfinder.cjs login <account | client>\n"
          : `usage: node wayfinder.cjs ${cmd} <account> <resource> [--reason "ticket"]${cmd === "db" ? " [--show-password]" : cmd === "kube" ? " [--print]" : ""}\n`);
        return 2;
      }
      const clients = loadClientsOrSay(io, home());
      if (!clients) return 1;
      // The Windows Terminal tab this runs in (see startTab).
      const tab = flags.tab && io.ownProcess ? startTab(home(), flags.tab, tabKey([cmd, ...pos])) : null;
      let code;
      try {
        // login also takes a client name: it signs in to that client's one
        // org SSO, which covers every account that uses it.
        // It also signs in once to each Entra tenant of the client's Azure
        // accounts (one az login covers every subscription in a tenant).
        const byClient = cmd === "login" && !clients.some((c) => c.accounts.some((a) => a.name === pos[0])) ? clients.find((c) => c.client === pos[0]) : null;
        const targets = byClient ? [...ssoAccounts(byClient).slice(0, 1), ...azureTenantAccounts(byClient), ...ociTenancyAccounts(byClient)] : [];
        if (byClient && !targets.length) throw new Error(`client ${byClient.client} has no SSO, Azure or Oracle Cloud accounts; sign in per account: node wayfinder.cjs login <account>`);
        const { client, account } = byClient ? { client: byClient, account: targets[0] } : findAccount(clients, pos[0]);
        if (byClient) {
          code = 0;
          for (const t of targets) if (await login(deps(), io, client, t, flags) !== 0) code = 1;
        } else if (cmd === "login") {
          code = await login(deps(), io, client, account, flags);
        } else {
          const res = findResource(client, account.name, pos[1]);
          if (!res) throw new Error(`no resource named "${pos[1]}" in account ${account.name}`);
          const run = { ssh: sshCommand, db: dbCommand, kube: kubeCommand }[cmd];
          // Shown under Active sessions in the UI while it runs.
          const session = flags.print ? null : startSession(home(), cmd, client, account, res);
          if (session && io.ownProcess) endOnSignal(session);
          try { code = await run(deps(), io, flags, client, account, res); } finally { if (session) session.end(); }
        }
      } catch (e) {
        io.err(e.message + "\n");
        code = 1;
      }
      if (flags.pause && code !== 0) {
        if (tab) tab.update({ failed: true });
        await io.prompt("\nPress Enter to close this window.");
      }
      if (tab) tab.end();
      return code;
    }


    default:
      io.err(`unknown command "${cmd}"\n\n${USAGE}`);
      return 2;
  }
}

module.exports = {
  startTab, listTabs, findTab, tabKey, newTabId, focusTab,
  shellProfileName,
  VERSION, parseYaml, YamlError, parseClient, validateClient, ValidationError, loadClientFile, loadClientDir,
  findAccount, findResource, resolveCommand, tunnelKubeconfig, bastionForwardArgs, knownLocations, renderAwsConfig, writeAwsConfig, awsPaths, awsEnv, mergeEnv, withKnownToolDirs, isPrivateIP,
  startSession, listSessions, endSession, readAudit, loadUiSessionKey, reachability, ssmTargets, summarizeDoctor, makeHealthRunner,
  doctor, formatReport, createUIHandler, startUI, saveFavorites, loadFavorites, main, UI_SCRIPT, UI_HTML,
  exportStarter, parseStarter, previewStarter, importStarter, starterFileName, STARTER_KIND,
  clientToYaml, cleanClientInput, saveClientProfile, deleteClientProfile, loadClientDirLenient, parseClientText,
  kubeCommand, kubeconfigFor, discover, toResourceName, planShell, wslenvFor, windowTitle, cleanTitle, KUBE_BASHRC, wslBrowser, WSL_BROWSER_SH, windowFor, wslProfileName, stripJsonComments, parseWslList, WSL_BASHRC, planTerminal, loadSettings, saveSettings, settingsView, checkGroups, groupsInUse, rememberGroups, cloudEnv, doctorCloud, ACTION_BY_TYPE, TYPES_BY_CLOUD,
  parseStsCredentials, upsertIniSection, writeStsCredentials, whoAmI, login, sshCommand, dbCommand, launchTerminal,
  findByNameTags, pickByNameTag, resolveInstance, searchInstances, listSsmInstances, searchClusters,
};

if (require.main === module) {
  const [major] = process.versions.node.split(".").map(Number);
  if (major < 18) {
    process.stderr.write(`Wayfinder needs Node.js 18 or later; this is ${process.version}.\n`);
    process.exit(1);
  }
  const io = {
    out: (s) => process.stdout.write(s),
    err: (s) => process.stderr.write(s),
    interactive: !!process.stdin.isTTY,
    ownProcess: true, // this io is the real process: signals may end it
    getenv: (k) => process.env[k],
    homedir: os.homedir,
    runner: systemRunner,
    net: systemNet,
    openBrowser,
    launchTerminal,
    copyToClipboard,
    prompt: (question) => new Promise((resolve) => {
      const rl = require("node:readline").createInterface({ input: process.stdin, output: process.stdout });
      rl.question(question, (answer) => { rl.close(); resolve(answer); });
      rl.once("close", () => resolve(""));
    }),
    // Reads lines until an empty line after some text, or end of input.
    readBlock: () => new Promise((resolve) => {
      const rl = require("node:readline").createInterface({ input: process.stdin });
      const lines = [];
      rl.on("line", (l) => {
        if (l.trim() === "" && lines.length) rl.close();
        else if (l.trim() !== "") lines.push(l);
      });
      rl.once("close", () => resolve(lines.join("\n")));
    }),
    onServer: (server) => process.on("SIGINT", () => { server.close(); server.closeAllConnections?.(); }),
  };
  main(process.argv.slice(2), io).then((code) => process.exit(code), (e) => {
    process.stderr.write(`wayfinder: ${e.stack || e.message}\n`);
    process.exit(1);
  });
}
