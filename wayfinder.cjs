#!/usr/bin/env node
/*
 * Wayfinder: private, keyless access to client cloud resources.
 *
 * One file, no npm packages, no build step. Needs Node.js 18 or later.
 *
 *   node wayfinder.cjs list [account]
 *   node wayfinder.cjs doctor [--json] <account> [resource]
 *   node wayfinder.cjs validate <file>...
 *   node wayfinder.cjs ui [--port 9000] [--no-browser]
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

const VERSION = "0.8.0";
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

const KEYS = {
  client: ["version", "client", "auth", "accounts", "resources"],
  auth: ["method", "sso"],
  sso: ["start_url", "region"],
  account: ["name", "id", "region", "role", "env", "bastion"],
  resource: ["name", "type", "account", "group", "instance_id", "endpoint", "port", "engine", "db_user",
    "db_auth", "secret_id", "cluster", "mode", "via", "local_port"],
};

const RE = {
  name: /^[a-z0-9][a-z0-9-]{0,62}$/,
  accountId: /^[0-9]{12}$/,
  region: /^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]$/,
  instance: /^(i|mi)-[0-9a-f]{8,17}$/,
  role: /^[A-Za-z0-9+=,.@_-]{1,64}$/,
  host: /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/,
};

class ValidationError extends Error {
  constructor(problems) {
    super("invalid client file:\n  - " + problems.join("\n  - "));
    this.problems = problems;
  }
}

const isProd = (account) => account.env === "prod" || account.env === "production";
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

  const auth = isObj(c.auth) ? c.auth : {};
  if (!isObj(c.auth)) add("auth is required");
  else unknown(auth, KEYS.auth, "auth");
  if (auth.method === AUTH_SSO) {
    if (!isObj(auth.sso)) {
      add("auth.sso is required when auth.method is sso");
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
  } else if (auth.method === AUTH_STS) {
    if (auth.sso !== undefined) add("auth.sso must be empty when auth.method is sts");
  } else if (isObj(c.auth)) {
    add(`auth.method must be "sso" or "sts", got "${str(auth.method)}"`);
  }

  const accounts = Array.isArray(c.accounts) ? c.accounts : [];
  if (!accounts.length) add("at least one account is required");
  const accountNames = new Set();
  const bastions = new Map();
  accounts.forEach((a, i) => {
    if (!isObj(a)) return add(`accounts[${i}]: must be a map`);
    const where = `accounts[${i}] (${str(a.name)})`;
    unknown(a, KEYS.account, where);
    if (!RE.name.test(str(a.name))) add(`${where}: name must be lowercase letters, digits and dashes`);
    if (accountNames.has(a.name)) add(`${where}: duplicate account name`);
    accountNames.add(a.name);
    if (typeof a.id !== "string" || !RE.accountId.test(a.id)) add(`${where}: id must be a 12-digit AWS account ID in quotes, like "123456789012"`);
    if (!RE.region.test(str(a.region))) add(`${where}: region "${str(a.region)}" is not an AWS region`);
    if (auth.method === AUTH_SSO && !a.role) add(`${where}: role (the SSO permission set) is required with sso sign-in`);
    if (a.role && !RE.role.test(str(a.role))) add(`${where}: role "${str(a.role)}" has characters AWS does not allow`);
    if (a.env !== undefined && typeof a.env !== "string") add(`${where}: env must be text such as dev or prod`);
    if (a.bastion !== undefined) {
      if (!RE.instance.test(str(a.bastion))) add(`${where}: bastion "${str(a.bastion)}" is not an EC2 or managed instance ID`);
      else bastions.set(a.name, a.bastion);
    }
  });

  const resources = c.resources === undefined || c.resources === null ? [] : c.resources;
  if (!Array.isArray(resources)) add("resources must be a list");
  const seen = new Set();
  (Array.isArray(resources) ? resources : []).forEach((r, i) => {
    if (!isObj(r)) return add(`resources[${i}]: must be a map`);
    const where = `resources[${i}] (${str(r.name)})`;
    unknown(r, KEYS.resource, where);
    if (!RE.name.test(str(r.name))) add(`${where}: name must be lowercase letters, digits and dashes`);
    if (!accountNames.has(r.account)) add(`${where}: account "${str(r.account)}" is not listed under accounts`);
    const k = `${r.account}/${r.name}`;
    if (seen.has(k)) add(`${where}: duplicate resource name in account ${str(r.account)}`);
    seen.add(k);
    for (const p of ["port", "local_port"]) {
      if (r[p] !== undefined && !(Number.isInteger(r[p]) && r[p] >= 1 && r[p] <= 65535)) add(`${where}: ${p} must be between 1 and 65535`);
    }
    if (r.via !== undefined && !RE.instance.test(str(r.via))) add(`${where}: via "${str(r.via)}" is not an EC2 or managed instance ID`);
    if (r.endpoint !== undefined && !RE.host.test(str(r.endpoint))) add(`${where}: endpoint must be a hostname without scheme or port`);

    const checkMode = () => {
      const mode = modeOf(r);
      if (mode === MODE_DIRECT) {
        if (r.via !== undefined) add(`${where}: via is only used with mode ssm-forward`);
      } else if (mode === MODE_SSM_FORWARD) {
        // The account's bastion host is the default tunnel instance.
        if (r.via === undefined && bastions.has(r.account)) r.via = bastions.get(r.account);
        if (r.via === undefined) add(`${where}: via (an SSM-managed instance in the VPC) is required for mode ssm-forward, or set a bastion on the account`);
      } else {
        add(`${where}: mode must be "direct" or "ssm-forward"`);
      }
    };
    switch (r.type) {
      case "ec2":
        if (!RE.instance.test(str(r.instance_id))) add(`${where}: instance_id "${str(r.instance_id)}" is not an EC2 or managed instance ID`);
        if (r.mode !== undefined || r.via !== undefined) add(`${where}: mode and via do not apply to ec2`);
        break;
      case "rds":
        if (r.endpoint === undefined) add(`${where}: endpoint is required for rds`);
        if (r.port === undefined) add(`${where}: port is required for rds`);
        if (r.db_auth !== undefined && r.db_auth !== "iam" && r.db_auth !== "secret") add(`${where}: db_auth must be "iam" or "secret"`);
        if (r.db_auth === "secret" && !r.secret_id) add(`${where}: secret_id is required when db_auth is secret`);
        checkMode();
        break;
      case "eks":
        if (!r.cluster) add(`${where}: cluster is required for eks`);
        checkMode();
        break;
      default:
        add(`${where}: type must be ec2, rds or eks, got "${str(r.type)}"`);
    }
  });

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
  const lines = ["# Wayfinder client profile. Edit it in the Wayfinder UI (Clients), or by hand.", `version: ${SCHEMA_VERSION}`, `client: ${q(c.client)}`, "auth:", `  method: ${q(c.auth.method)}`];
  if (c.auth.method === AUTH_SSO) lines.push("  sso:", `    start_url: ${q(c.auth.sso.start_url)}`, `    region: ${q(c.auth.sso.region)}`);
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
  list("resources", c.resources || [], KEYS.resource);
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
    if (isObj(data.auth) && data.auth.method === AUTH_STS) delete data.auth.sso;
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
  const sso = client.auth.method === AUTH_SSO;
  for (const a of client.accounts) {
    out.push("", `[profile ${a.name}]`, `region = ${a.region}`);
    if (sso) out.push(`sso_session = ${ssoSessionName(client)}`, `sso_account_id = ${a.id}`, `sso_role_name = ${a.role}`);
  }
  if (sso) {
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

function knownLocations(name) {
  if (!IS_WINDOWS) return [];
  const pf = process.env.ProgramFiles || "C:\\Program Files";
  if (name === "aws") return [path.join(pf, "Amazon", "AWSCLIV2", "aws.exe")];
  if (name === "session-manager-plugin") return [path.join(pf, "Amazon", "SessionManagerPlugin", "bin", "session-manager-plugin.exe")];
  return [];
}

function lookPath(name) {
  const exts = IS_WINDOWS ? [".exe", ".com"] : [""];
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

// The real runner. run() resolves with { stdout, stderr, code } and rejects
// only when the tool cannot be started.
const systemRunner = {
  lookPath,
  run(envOverrides, name, args, { timeoutMs = 60000 } = {}) {
    const file = lookPath(name);
    if (!file) return Promise.reject(new Error(`${name} not found`));
    return new Promise((resolve, reject) => {
      childProcess.execFile(file, args, {
        env: mergeEnv(process.env, envOverrides),
        timeout: timeoutMs,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true,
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

// Runs a tool attached to this terminal (shells, tunnels, SSO sign-in).
// Ctrl+C goes to the tool; Wayfinder waits for it to finish.
systemRunner.interactive = function interactive(envOverrides, name, args) {
  const file = lookPath(name);
  if (!file) return Promise.reject(new Error(`${name} not found`));
  return new Promise((resolve, reject) => {
    const ignore = () => {};
    process.on("SIGINT", ignore);
    const child = childProcess.spawn(file, args, { env: mergeEnv(process.env, envOverrides), stdio: "inherit" });
    child.on("error", (e) => { process.removeListener("SIGINT", ignore); reject(e); });
    child.on("close", (code) => { process.removeListener("SIGINT", ignore); resolve(code === null ? 1 : code); });
  });
};

// Starts a tool in the background (the kube tunnel). stop() ends it.
systemRunner.background = function background(envOverrides, name, args) {
  const file = lookPath(name);
  if (!file) throw new Error(`${name} not found`);
  const child = childProcess.spawn(file, args, { env: mergeEnv(process.env, envOverrides), stdio: "ignore", windowsHide: true });
  child.on("error", () => {});
  return {
    stop() {
      if (child.exitCode !== null) return;
      if (IS_WINDOWS) {
        // End the whole tree: the AWS CLI starts session-manager-plugin.
        childProcess.spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true }).on("error", () => {});
      } else {
        child.kill();
      }
    },
  };
};

// Opens the user's shell attached to this terminal, with extra environment.
// label is a validated context name shown in the prompt.
systemRunner.shell = function shell(envOverrides, label) {
  const env = mergeEnv(process.env, envOverrides);
  let file;
  let args = [];
  if (IS_WINDOWS) {
    file = lookPath("pwsh") || lookPath("powershell");
    if (file) {
      const safe = String(label).replace(/[^A-Za-z0-9._-]/g, "");
      args = ["-NoLogo", "-NoExit", "-Command",
        `$host.UI.RawUI.WindowTitle = 'wayfinder: ${safe}'; function global:prompt { '[${safe}] ' + (Get-Location) + '> ' }`];
    } else {
      file = process.env.ComSpec || "cmd.exe";
    }
  } else {
    file = process.env.SHELL || "/bin/sh";
  }
  return new Promise((resolve, reject) => {
    const ignore = () => {};
    process.on("SIGINT", ignore);
    const child = childProcess.spawn(file, args, { env, stdio: "inherit" });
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

/**
 * Runs every check for an account, or for one resource in it.
 * deps: { home, runner, net, getenv }
 */
async function doctor(deps, client, account, resource) {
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

  // checkHost resolves a host and opens a TCP connection. soft: failures
  // are warnings (a proxy will carry the traffic). wantPrivate: a public IP
  // is a warning, because client networks allow no internet traffic.
  async function checkHost(section, host, port, { soft = false, wantPrivate = false, hint = "" } = {}) {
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
        hint: "Check the route from your network and the security group on the endpoint" });
    }
    if (wantPrivate && kind === "public IP") {
      return add({ section, name: host, status: WARN, detail: `reachable, but resolves to public IP ${ips[0]}`,
        hint: "Traffic would leave the private network. " + hint });
    }
    add({ section, name: host, status: PASS, detail: `${kind} ${ips[0]}, port ${port} reachable` });
  }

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
  if (client.auth.method === AUTH_SSO) {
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

  for (const res of resources) {
    const section = `${res.type.toUpperCase()} ${res.name}`;
    const needsSignIn = (name) => {
      if (!signedIn) add({ section, name, status: SKIP, detail: "needs a working sign-in" });
      return signedIn;
    };
    if (res.type === "ec2") {
      if (needsSignIn("SSM agent")) await checkManaged(section, `SSM agent on ${res.instance_id}`, res.instance_id);
    } else if (res.type === "rds") {
      if (modeOf(res) === MODE_SSM_FORWARD) {
        if (needsSignIn("Tunnel instance")) await checkManaged(section, `Tunnel instance ${res.via}`, res.via);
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
        if (needsSignIn("Tunnel instance")) await checkManaged(section, `Tunnel instance ${res.via}`, res.via);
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
  if (isProd(account)) {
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
  if (client.auth.method === AUTH_SSO) {
    io.out(`Not signed in to ${account.name} (${who.reason}). Starting SSO sign-in...\n`);
    return (await login(deps, io, client, account)) === 0;
  }
  io.err(`Not signed in to ${account.name} (${who.reason}). Run: node wayfinder.cjs login ${account.name}\n`);
  return false;
}

async function login(deps, io, client, account) {
  if (client.auth.method === AUTH_SSO) {
    const env = awsEnv(writeAwsConfig(deps.home, client), account);
    io.out(`Signing in to ${client.client} through SSO. A browser window will open; approve the request there.\n`);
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
    if (client.auth.method === AUTH_STS) removeStsCredentials(deps.home, client, account);
    io.err(`Sign-in check failed: ${who.reason}\n`);
    return 1;
  }
  io.out(`Signed in to ${account.name} as ${who.arn}\n`);
  return 0;
}

async function sshCommand(deps, io, opts, client, account, res) {
  if (res.type !== "ec2") {
    io.err(`${res.name} is ${res.type.toUpperCase()}; ssh works with EC2 instances. Use db for databases.\n`);
    return 2;
  }
  if (!await confirmAndAudit(deps, io, opts, client, account, res, "ssh")) return 1;
  if (!await ensureSignedIn(deps, io, client, account)) return 1;
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  io.out(`Opening a shell on ${res.name} (${res.instance_id}) in ${account.name}. Type exit to close it.\n`);
  const code = await deps.runner.interactive(env, "aws", ["ssm", "start-session", "--target", res.instance_id]);
  if (code !== 0) io.err(`The session ended with an error. Run: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
  return code === 0 ? 0 : 1;
}

async function dbCommand(deps, io, opts, client, account, res) {
  if (res.type !== "rds") {
    io.err(`${res.name} is ${res.type.toUpperCase()}; db works with RDS databases.\n`);
    return 2;
  }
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
  io.out(`\nOpening a tunnel through ${res.via}. Keep this window open while you work; press Ctrl+C to close the tunnel.\n\n`);
  const code = await deps.runner.interactive(env, "aws", ["ssm", "start-session", "--target", res.via,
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
  if (res.type !== "eks") {
    io.err(`${res.name} is ${res.type.toUpperCase()}; kube works with EKS clusters.\n`);
    return 2;
  }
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
      io.out(`Opening a tunnel to the ${res.cluster} API through ${res.via} on localhost:${port}...\n`);
      tunnel = deps.runner.background(env, "aws", ["ssm", "start-session", "--target", res.via,
        "--document-name", "AWS-StartPortForwardingSessionToRemoteHost",
        "--parameters", `host=${cluster.endpoint},portNumber=443,localPortNumber=${port}`]);
      if (!await (deps.waitForPort || waitForPort)(port, 30000)) {
        tunnel.stop();
        io.err(`The tunnel did not open. Run: node wayfinder.cjs doctor ${account.name} ${res.name}\n`);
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
  io.out(`\nConnected to ${res.cluster} (Kubernetes ${cluster.version}) in ${account.name}${isProd(account) ? " [PRODUCTION]" : ""}.\n` +
    `A new shell is starting with KUBECONFIG set to the context ${context}. Try: kubectl get nodes\n` +
    `Type exit to leave${forward ? " and close the tunnel" : ""}.\n\n`);
  let code;
  try {
    code = await deps.runner.shell({ KUBECONFIG: file, WAYFINDER_CONTEXT: context }, context);
  } finally {
    if (tunnel) tunnel.stop();
  }
  io.out(`Left ${context}${forward ? "; the tunnel is closed" : ""}.\n`);
  return code === 0 ? 0 : 1;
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

async function discover(deps, client, account) {
  const who = await whoAmI(deps, client, account);
  if (!who.ok) throw new Error(`sign in to ${account.name} first (${who.reason})`);
  const env = awsEnv(writeAwsConfig(deps.home, client), account);
  const out = { account: account.name, ec2: [], rds: [], eks: [], problems: [] };
  const call = async (label, args) => {
    let r;
    try { r = await deps.runner.run(env, "aws", [...args, "--output", "json"], { timeoutMs: 120000 }); } catch (e) { out.problems.push(`${label}: ${e.message}`); return null; }
    if (r.code !== 0) { out.problems.push(`${label}: ${firstLine(r.stderr)}`); return null; }
    try { return JSON.parse(r.stdout || "{}"); } catch { out.problems.push(`${label}: could not read the response`); return null; }
  };
  const taken = new Set(resourcesIn(client, account.name).map((r) => r.name));
  const existing = (pred) => resourcesIn(client, account.name).some(pred);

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
      out.ec2.push({
        type: "ec2", name: toResourceName(tag ? tag.Value : i.InstanceId, taken), label: tag ? tag.Value : "",
        instance_id: i.InstanceId, private_ip: i.PrivateIpAddress || "", ssm: managed.get(i.InstanceId) || "not managed",
        added: existing((r) => r.instance_id === i.InstanceId),
      });
    }
  }
  for (const c of (dbClusters && dbClusters.DBClusters) || []) {
    if (!c.Endpoint) continue;
    out.rds.push({
      type: "rds", name: toResourceName(c.DBClusterIdentifier, taken), endpoint: c.Endpoint, port: c.Port, engine: c.Engine,
      iam: !!c.IAMDatabaseAuthenticationEnabled, secret_id: (c.MasterUserSecret && c.MasterUserSecret.SecretArn) || "",
      added: existing((r) => r.endpoint === c.Endpoint),
    });
  }
  for (const d of (dbs && dbs.DBInstances) || []) {
    if (d.DBClusterIdentifier || !d.Endpoint) continue; // Aurora members are reached through their cluster
    out.rds.push({
      type: "rds", name: toResourceName(d.DBInstanceIdentifier, taken), endpoint: d.Endpoint.Address, port: d.Endpoint.Port, engine: d.Engine,
      iam: !!d.IAMDatabaseAuthenticationEnabled, public: !!d.PubliclyAccessible,
      secret_id: (d.MasterUserSecret && d.MasterUserSecret.SecretArn) || "", added: existing((r) => r.endpoint === d.Endpoint.Address),
    });
  }
  for (const name of (eks && eks.clusters) || []) {
    out.eks.push({ type: "eks", name: toResourceName(name, taken), cluster: name, added: existing((r) => r.type === "eks" && r.cluster === name) });
  }
  return out;
}

// Turns a discovered item into a client-file resource.
function discoveredToResource(item, account) {
  if (item.type === "ec2") return { name: item.name, type: "ec2", account, instance_id: item.instance_id };
  if (item.type === "rds") {
    const r = { name: item.name, type: "rds", account, endpoint: item.endpoint, port: item.port, engine: item.engine };
    // Without IAM auth the password comes from Secrets Manager: the
    // RDS-managed master secret when there is one, else the user fills it in.
    if (!item.iam) Object.assign(r, { db_auth: "secret", secret_id: item.secret_id || "" });
    return r;
  }
  return { name: item.name, type: "eks", account, cluster: item.cluster };
}

// Opens a new terminal window running a Wayfinder command, for the UI's
// Connect buttons. Arguments are restricted to names and flags, so nothing
// in them can be interpreted by the shell that starts the window.
const SAFE_ARG = /^[A-Za-z0-9][A-Za-z0-9._-]*$|^--[a-z-]+$/;
function launchTerminal(args, env) {
  for (const a of args) if (!SAFE_ARG.test(a)) throw new Error(`refusing to launch with argument ${JSON.stringify(a)}`);
  const node = process.execPath;
  const script = __filename;
  let child;
  if (IS_WINDOWS) {
    const q = (s) => `"${s}"`;
    const line = `"start "Wayfinder" ${q(node)} ${q(script)} ${args.map(q).join(" ")}"`;
    child = childProcess.spawn(process.env.ComSpec || "cmd.exe", ["/d", "/s", "/c", line],
      { windowsVerbatimArguments: true, detached: true, stdio: "ignore", env });
  } else if (process.platform === "darwin") {
    const sh = (s) => `'${s.replace(/'/g, "'\\''")}'`;
    const cmd = `WAYFINDER_HOME=${sh(env.WAYFINDER_HOME)} ${sh(node)} ${sh(script)} ${args.join(" ")}`;
    child = childProcess.spawn("osascript", ["-e", `tell application "Terminal" to do script ${JSON.stringify(cmd)}`, "-e", 'tell application "Terminal" to activate'],
      { detached: true, stdio: "ignore", env });
  } else {
    const term = lookPath("x-terminal-emulator") || lookPath("gnome-terminal") || lookPath("xterm");
    if (!term) throw new Error("no terminal program found; run the command yourself: node wayfinder.cjs " + args.join(" "));
    child = childProcess.spawn(term, ["-e", node, script, ...args], { detached: true, stdio: "ignore", env });
  }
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

  function send(res, code, body, type) {
    res.writeHead(code, { ...SECURITY_HEADERS, "Content-Type": type });
    res.end(body);
  }
  const json = (res, code, v) => send(res, code, JSON.stringify(v), "application/json; charset=utf-8");
  const text = (res, code, msg) => send(res, code, msg + "\n", "text/plain; charset=utf-8");

  function readJSON(req) {
    return new Promise((resolve, reject) => {
      if (!String(req.headers["content-type"] || "").startsWith("application/json")) {
        return reject(new Error("Content-Type must be application/json"));
      }
      let size = 0;
      const chunks = [];
      req.on("data", (c) => {
        size += c.length;
        if (size > 64 * 1024) {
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

      // Swap the launch token for a cookie, then drop it from the URL.
      const tok = url.searchParams.get("token");
      if (tok && url.pathname === "/") {
        if (!tokenOK(tok)) return text(res, 401, "This link is invalid or from an earlier run. Use the link printed by `node wayfinder.cjs ui`.");
        res.writeHead(303, { ...SECURITY_HEADERS, Location: "/",
          "Set-Cookie": `${COOKIE}=${opts.token}; Path=/; HttpOnly; SameSite=Strict` });
        return res.end();
      }
      if (!tokenOK(parseCookies(req.headers.cookie)[COOKIE])) {
        return text(res, 401, "Not signed in to this Wayfinder UI. Open the link printed by `node wayfinder.cjs ui`.");
      }
      if (req.method !== "GET" && req.method !== "HEAD") {
        const origin = String(req.headers.origin || "");
        if (!origin.startsWith("http://") || !allowedHosts.has(origin.slice(7))) return text(res, 403, "forbidden origin");
      }

      const route = `${req.method} ${url.pathname}`;
      switch (route) {
        case "GET /":
        case "GET /index.html":
          return send(res, 200, UI_HTML, "text/html; charset=utf-8");
        case "GET /app.css":
          return send(res, 200, UI_CSS, "text/css; charset=utf-8");
        case "GET /app.js":
          return send(res, 200, UI_SCRIPT, "text/javascript; charset=utf-8");
        case "GET /api/clients": {
          const { clients, problems } = loadClientDirLenient(clientsDir);
          return json(res, 200, {
            version: opts.version, folder: clientsDir, problems,
            clients: clients.map((c) => ({ client: c.client, auth: c.auth.method, sso: c.auth.sso, file: path.basename(c.path),
              accounts: c.accounts, resources: c.resources })),
          });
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
          return json(res, 200, await doctor(opts.deps, found.client, found.account, resource));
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
            const saved = saveClientProfile(clientsDir, data, original);
            return json(res, 200, { ok: true, client: saved.client });
          } catch (e) {
            return json(res, 400, { error: e.message, problems: e.problems });
          }
        }
        case "POST /api/whoami":
        case "POST /api/discover":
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
          const launch = deps.launchTerminal || launchTerminal;
          const termEnv = { ...process.env, WAYFINDER_HOME: opts.home };

          if (route === "POST /api/whoami") return json(res, 200, await whoAmI(deps, client, account));

          if (route === "POST /api/discover") {
            try { return json(res, 200, await discover(deps, client, account)); } catch (e) { return json(res, 400, { error: e.message }); }
          }

          if (route === "POST /api/login") {
            if (client.auth.method !== AUTH_SSO) return json(res, 400, { error: "this client signs in with pasted credentials", paste: true });
            try { launch(["login", account.name, "--pause"], termEnv); } catch (e) { return json(res, 500, { error: e.message }); }
            return json(res, 200, { ok: true, message: "A terminal window opened for SSO sign-in. Approve the request in your browser, then check again." });
          }

          if (route === "POST /api/credentials") {
            if (client.auth.method !== AUTH_STS) return json(res, 400, { error: "this client signs in with SSO" });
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
          const action = { ec2: "ssh", rds: "db", eks: "kube" }[target.type];
          const reason = cleanReason(body.reason);
          if (isProd(account) && !reason) return json(res, 400, { error: "a reason is required for production", needsReason: true });
          auditLog(opts.home, { client: client.client, account: account.name, resource: target.name, action, reason: reason || undefined, via: "ui" });
          try { launch([action, account.name, target.name, "--audited", "--pause"], termEnv); } catch (e) { return json(res, 500, { error: e.message }); }
          return json(res, 200, { ok: true, action,
            message: action === "ssh" ? `Opened a terminal window with a shell on ${target.name}.`
              : action === "kube" ? `Opened a terminal window with kubectl set up for ${target.name}.`
                : `Opened a terminal window for ${target.name}. It shows the host, port and password, and keeps any tunnel open.` });
        }
        default:
          return text(res, 404, "not found");
      }
    } catch (e) {
      return json(res, 500, { error: e.message });
    }
  };
}

function startUI(opts) {
  const server = http.createServer(createUIHandler(opts));
  server.requestTimeout = 180000;
  return new Promise((resolve, reject) => {
    server.once("error", (e) => {
      reject(e.code === "EADDRINUSE"
        ? new Error(`Port ${opts.port} is already in use (is another Wayfinder UI running?). Try --port ${opts.port + 1}.`)
        : e);
    });
    server.listen(opts.port, "127.0.0.1", () => resolve(server));
  });
}

// Opens the default browser without a shell, so the URL is never
// interpreted by cmd.exe.
function openBrowser(url) {
  let cmd;
  let args;
  if (IS_WINDOWS) [cmd, args] = ["rundll32", ["url.dll,FileProtocolHandler", url]];
  else if (process.platform === "darwin") [cmd, args] = ["open", [url]];
  else [cmd, args] = ["xdg-open", [url]];
  const child = childProcess.spawn(cmd, args, { detached: true, stdio: "ignore", windowsHide: true });
  child.on("error", () => {});
  child.unref();
}

// ---------------------------------------------------------------------------
// 7. Local web UI page
// ---------------------------------------------------------------------------

const UI_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wayfinder</title>
<link rel="stylesheet" href="app.css">
<script src="app.js" defer></script>
</head>
<body>
<header class="topbar">
  <div class="brand"><span class="mark" aria-hidden="true">&#9670;</span> Wayfinder <span id="version" class="version"></span></div>
  <label class="account"><span class="sr">Account</span><select id="account"></select></label>
  <input id="search" type="search" placeholder="Search resources" aria-label="Search resources">
  <span id="signin-status" class="signin-status"></span>
  <button id="signin" class="btn" hidden>Sign in</button>
  <button id="doctor-account" class="btn">Run doctor</button>
</header>
<div id="toast" class="toast" hidden role="status"></div>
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
<div id="demo-banner" class="demo-banner" hidden>SAMPLE DATA: demo mode. These clients, resources and sessions are examples; nothing connects to AWS. <button id="demo-exit" class="btn small">Exit sample demo</button></div>
<div id="prod-banner" class="prod-banner" hidden>Production account. Connections will ask for a reason before they start.</div>
<div class="layout">
  <nav class="rail" aria-label="Views">
    <button class="nav" id="nav-overview" data-view="overview" hidden>Overview</button>
    <button class="nav active" data-view="favorites">Favorites <span class="count" data-count="favorites"></span></button>
    <div class="nav-head">Resources</div>
    <button class="nav" data-view="ec2">EC2 instances <span class="count" data-count="ec2"></span></button>
    <button class="nav" data-view="rds">RDS databases <span class="count" data-count="rds"></span></button>
    <button class="nav" data-view="eks">EKS clusters <span class="count" data-count="eks"></span></button>
    <button class="nav" data-view="all">All <span class="count" data-count="all"></span></button>
    <div class="nav-head">Settings</div>
    <button class="nav" data-view="clients">Clients <span class="count" data-count="clients"></span></button>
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
  --accent: #2f5bd3; --pass: #1f9d55; --warn: #c27c0e; --fail: #d13438; --skip: #9aa3b2; --prod: #d13438;
  font-family: "Segoe UI", system-ui, -apple-system, sans-serif; font-size: 14px; color: var(--text);
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); }
.sr { position: absolute; left: -9999px; }
.topbar { display: flex; align-items: center; gap: 12px; padding: 10px 16px; background: #1d2330; color: #fff; }
.brand { font-weight: 600; font-size: 16px; white-space: nowrap; }
.mark { color: #f2b84b; }
.version { font-weight: 400; font-size: 12px; color: #aab3c5; margin-left: 4px; }
.topbar select, .topbar input { height: 32px; border-radius: 6px; border: 1px solid #3a4356; background: #2a3242; color: #fff; padding: 0 10px; font: inherit; }
.topbar select { min-width: 260px; }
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
.nav.active { background: #e8eefc; color: var(--accent); font-weight: 600; }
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
.kind { font-size: 10px; font-weight: 700; text-transform: uppercase; padding: 2px 6px; border-radius: 4px; color: #fff; background: var(--accent); vertical-align: 2px; }
.kind-tunnel { background: #0f8a7e; } .kind-kubernetes { background: #6a4fd6; }
.welcome { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 28px; max-width: 640px; }
.welcome h2 { margin: 0 0 8px; font-size: 18px; }
.welcome p { color: var(--muted); margin: 0 0 18px; }
.client-card { display: grid; grid-template-columns: 1fr auto; gap: 8px; align-items: center; padding: 14px 16px; border-top: 1px solid var(--line); }
.client-card:first-child { border-top: 0; }
.client-card .meta { color: var(--muted); font-size: 12px; margin-top: 2px; }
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
    account: "", view: "favorites", search: "", health: {},
  };
  const TYPE_LABEL = { ec2: "EC2 instances", rds: "RDS databases", eks: "EKS clusters" };
  const VIEW_TITLE = { favorites: "Favorites", ec2: "EC2 instances", rds: "RDS databases", eks: "EKS clusters", all: "All resources",
    clients: "Clients", edit: "Client profile", overview: "Overview" };
  const ENVS = ["dev", "test", "uat", "staging", "prod"];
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
  const isProd = (a) => a.env === "prod" || a.env === "production";
  const accountOf = (r) => state.accounts.find((a) => a.account.name === r.account).account;

  function describe(res) {
    const via = res.mode === "ssm-forward" ? " via " + res.via : "";
    if (res.type === "ec2") return res.instance_id;
    if (res.type === "rds") return res.endpoint + ":" + res.port + via;
    if (res.type === "eks") return "cluster " + res.cluster + via;
    return "";
  }

  function visible() {
    const q = state.search.trim().toLowerCase();
    return state.resources.filter((r) => {
      if (state.account && r.account !== state.account) return false;
      if (state.view === "favorites" && !state.favorites.has(key(r))) return false;
      if (TYPE_LABEL[state.view] && r.res.type !== state.view) return false;
      if (q && ![r.res.name, r.account, r.client, r.res.group, describe(r.res)].join(" ").toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function updateCounts() {
    const inAccount = state.resources.filter((r) => !state.account || r.account === state.account);
    const counts = { favorites: inAccount.filter((r) => state.favorites.has(key(r))).length, all: inAccount.length };
    for (const t of Object.keys(TYPE_LABEL)) counts[t] = inAccount.filter((r) => r.res.type === t).length;
    counts.clients = state.clients.length;
    for (const c of document.querySelectorAll("[data-count]")) c.textContent = counts[c.dataset.count] || "";
  }

  function render() {
    $("view-title").textContent = VIEW_TITLE[state.view];
    updateCounts();
    document.body.classList.toggle("demo", !!state.demo);
    $("demo-banner").hidden = !state.demo;
    $("nav-overview").hidden = !state.demo;
    $("demo-toggle").textContent = state.demo ? "Exit sample demo" : "Sample demo";
    if (state.view === "overview" && state.demo) {
      $("empty").hidden = true;
      for (const b of document.querySelectorAll(".nav")) b.classList.toggle("active", b.dataset.view === "overview");
      $("prod-banner").hidden = true;
      return renderOverview();
    }
    const navView = state.view === "edit" ? "clients" : state.view;
    for (const b of document.querySelectorAll(".nav")) b.classList.toggle("active", b.dataset.view === navView);
    $("search").disabled = state.view === "clients" || state.view === "edit";
    if (state.view === "clients" || state.view === "edit") {
      $("empty").hidden = true;
      const counts = document.querySelector('[data-count="clients"]');
      if (counts) counts.textContent = state.clients.length || "";
      return state.view === "clients" ? renderClients() : renderEditor();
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
    if (!rows.length) {
      $("empty").textContent = state.view === "favorites"
        ? "No favorites yet. Open a resource list and click the star next to the ones you use often."
        : "No resources match.";
      return;
    }
    if (state.demo && state.view === "favorites" && state.demo.sessions.length) {
      groups.append(el("h3", null, "Active sessions"), sessionList());
    }
    for (const t of Object.keys(TYPE_LABEL)) {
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
      el("div", { class: "name" }, r.res.name, el("small", null, [r.account, r.res.group].filter(Boolean).join(" \u00b7 "))),
      el("span", { class: "badge" + (isProd(acct) ? " prod" : "") }, acct.env || "-"),
      el("span", { class: "detail", title: describe(r.res) }, describe(r.res)),
      el("div", { class: "actions" },
        el("button", { class: "star" + (fav ? " on" : ""), title: fav ? "Remove from favorites" : "Add to favorites",
          "aria-pressed": fav ? "true" : "false", onclick: () => toggleFavorite(k) }, fav ? "\u2605" : "\u2606"),
        el("button", { class: "btn", onclick: () => runDoctor(r.account, r.res.name) }, "Diagnose"),
        el("button", { class: "btn primary", onclick: () => connect(r) }, CONNECT_LABEL[r.res.type])));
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
  function modal({ title, text, input, area, placeholder, okLabel, onOk, body, wide }) {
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
    };
    if (!isProd(acct)) {
      try { await go(""); } catch (e) { toast(e.message, true); }
      return;
    }
    modal({
      title: "Connect to production",
      text: r.res.name + " is in " + r.account + ", a production account. Enter the reason or ticket for this connection. It is saved in your local audit log.",
      input: true, placeholder: "e.g. INC-1234 checking failed orders", okLabel: CONNECT_LABEL[r.res.type],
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
    if (!state.account) return;
    if (state.demo) {
      const a = accountOf({ account: state.account });
      status.textContent = "Signed in: " + a.role + "/you@company.com";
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

  async function signIn() {
    if (state.demo) return toast("Sample: in real use this opens SSO sign-in, or a box to paste STS credentials.");
    const entry = state.accounts.find((a) => a.account.name === state.account);
    if (!entry) return;
    const client = state.clients.find((c) => c.client === entry.client);
    if (client && client.auth === "sts") {
      modal({
        title: "Sign in to " + state.account,
        text: "Paste the temporary credentials for this account from the client's SSO portal. Any format works: PowerShell, Command Prompt, macOS/Linux or the credentials-file block. They are saved only in Wayfinder's folder for this client and expire on their own.",
        area: true, placeholder: "$Env:AWS_ACCESS_KEY_ID=\"ASIA...\"\n$Env:AWS_SECRET_ACCESS_KEY=\"...\"\n$Env:AWS_SESSION_TOKEN=\"...\"",
        okLabel: "Sign in",
        onOk: async (text) => {
          const who = await api("/api/credentials", { method: "POST", body: { account: state.account, text } });
          toast("Signed in as " + who.arn);
          refreshSignIn();
        },
      });
      return;
    }
    try {
      const out = await api("/api/login", { method: "POST", body: { account: state.account } });
      toast(out.message);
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
    const shared = results.filter((r) => !/^(EC2|RDS|EKS) /.test(r.section));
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
      el("p", null, "A client profile says how you sign in to a client (org SSO or pasted STS credentials) and which AWS accounts, EC2 instances, RDS databases and EKS clusters you connect to. Add one here, or import the file your client's platform team gave you."),
      el("div", { class: "toolbar" },
        el("button", { class: "btn primary", onclick: () => editClient(null) }, "Add client"),
        el("button", { class: "btn", onclick: importClient }, "Import file"))));
  }

  function renderClients() {
    const groups = $("groups");
    groups.replaceChildren(el("div", { class: "toolbar" },
      el("button", { class: "btn primary", onclick: () => editClient(null) }, "Add client"),
      el("button", { class: "btn", onclick: importClient }, "Import file")));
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
      list.append(el("div", { class: "client-card" },
        el("div", null,
          el("div", { class: "name" }, c.client),
          el("div", { class: "meta" }, [
            c.auth === "sso" ? "Org SSO" : "Pasted STS credentials",
            c.accounts.length + " account" + (c.accounts.length === 1 ? "" : "s"),
            c.resources.length + " resource" + (c.resources.length === 1 ? "" : "s"),
            c.file,
          ].join(" · "))),
        el("div", { class: "actions" },
          el("button", { class: "btn", onclick: () => editClient(c.client) }, "Edit"),
          el("button", { class: "btn danger", onclick: () => deleteClient(c.client) }, "Delete"))));
    }
    groups.append(list);
    groups.append(el("p", { class: "empty" }, "Profiles are saved as YAML files in " + state.folder));
  }

  function editClient(name) {
    if (state.demo) return toast("Sample data can't be edited. Exit the sample demo to manage your own clients.");
    const c = state.clients.find((x) => x.client === name);
    state.draftOriginal = c ? c.client : null;
    state.draft = c
      ? JSON.parse(JSON.stringify({ client: c.client, auth: { method: c.auth, sso: c.sso || { start_url: "", region: "" } }, accounts: c.accounts, resources: c.resources }))
      : { client: "", auth: { method: "sso", sso: { start_url: "", region: "" } },
        accounts: [{ name: "", id: "", region: "", role: "", env: "dev" }], resources: [] };
    state.draftError = "";
    state.view = "edit";
    render();
  }

  function renderEditor() {
    const d = state.draft;
    const groups = $("groups");
    groups.replaceChildren();
    if (state.draftError) groups.append(el("div", { class: "error" }, state.draftError));

    // Client and sign-in
    const sso = d.auth.method === "sso";
    groups.append(el("div", { class: "form" },
      el("h2", null, "Client and sign-in"),
      el("p", { class: "help" }, "Org SSO uses the client's AWS IAM Identity Center. Pasted STS credentials are the temporary keys you copy from the client's SSO portal."),
      el("div", { class: "fields" },
        field("Client name", d.client, (v) => { d.client = v.toLowerCase(); }, { placeholder: "acme", width: "160px", hint: "Lowercase letters, digits and dashes" }),
        field("Sign-in", d.auth.method, (v) => { d.auth.method = v; render(); }, { options: [["sso", "Org SSO (IAM Identity Center)"], ["sts", "Pasted STS credentials"]] }),
        sso ? field("SSO start URL", d.auth.sso.start_url, (v) => { d.auth.sso.start_url = v; }, { placeholder: "https://acme.awsapps.com/start", width: "300px" }) : null,
        sso ? field("SSO region", d.auth.sso.region, (v) => { d.auth.sso.region = v; }, { placeholder: "ap-south-1", width: "130px" }) : null)));

    // Accounts
    const accounts = el("div", { class: "form" },
      el("h2", null, "AWS accounts"),
      el("p", { class: "help" }, sso ? "Role is the SSO permission set you use in that account. Accounts marked prod ask for a reason before connecting."
        : "Accounts marked prod ask for a reason before connecting."));
    d.accounts.forEach((a, i) => {
      accounts.append(el("div", { class: "item" }, el("div", { class: "fields" },
        // Re-render when the name is finished, so resource account lists update.
        field("Name", a.name, (v) => { a.name = v.toLowerCase(); }, { placeholder: "acme-prod", width: "150px", onChange: render }),
        field("Account ID", a.id, (v) => { a.id = v; }, { placeholder: "123456789012", width: "130px" }),
        field("Region", a.region, (v) => { a.region = v; }, { placeholder: "ap-south-1", width: "120px" }),
        field(sso ? "Role (permission set)" : "Role (optional)", a.role, (v) => { a.role = v; }, { placeholder: "ReadOnlyEngineer", width: "170px" }),
        field("Environment", a.env, (v) => { a.env = v; }, { options: ENVS }),
        field("Bastion host (optional)", a.bastion, (v) => { a.bastion = v; }, { placeholder: "i-0abc...", width: "190px",
          onChange: () => { for (const r of d.resources) if (r.account === a.name && r.mode === "ssm-forward") prefillVia(r); render(); },
          hint: "SSM-managed instance used for SSM forward connections in this account" }),
        el("button", { class: "btn small", title: "Find this account's EC2, RDS and EKS resources in AWS", onclick: () => discoverInto(a) }, "Discover"),
        el("button", { class: "btn small danger", onclick: () => { d.accounts.splice(i, 1); render(); } }, "Remove"))));
    });
    accounts.append(el("button", { class: "btn small", onclick: () => { d.accounts.push({ name: "", id: "", region: d.accounts[0] ? d.accounts[0].region : "", role: "", env: "dev" }); render(); } }, "Add account"));
    groups.append(accounts);

    // Resources
    const accountOptions = [["", "Choose…"]].concat(d.accounts.filter((a) => a.name).map((a) => [a.name, a.name]));
    const resources = el("div", { class: "form" },
      el("h2", null, "Resources"),
      el("p", { class: "help" }, "Direct means your laptop reaches the database or cluster over the private network. SSM forward tunnels through an SSM-managed instance in the VPC (the via instance)."));
    const named = d.accounts.filter((a) => a.name);
    d.resources.forEach((r, i) => {
      if (!r.account && named.length === 1) r.account = named[0].name;
      const common = el("div", { class: "fields" },
        field("Type", r.type, (v) => { r.type = v; render(); }, { options: [["ec2", "EC2 instance"], ["rds", "RDS database"], ["eks", "EKS cluster"]] }),
        field("Name", r.name, (v) => { r.name = v.toLowerCase(); }, { placeholder: "web-01", width: "150px" }),
        field("Account", r.account, (v) => { r.account = v; if (r.mode === "ssm-forward") { prefillVia(r); render(); } }, { options: accountOptions }),
        field("Group (optional)", r.group, (v) => { r.group = v; }, { placeholder: "Web tier", width: "140px" }),
        el("button", { class: "btn small danger", onclick: () => { d.resources.splice(i, 1); render(); } }, "Remove"));
      const specific = el("div", { class: "fields" });
      const modeFields = () => {
        specific.append(field("Connection", r.mode || "direct", (v) => { r.mode = v; if (v === "ssm-forward") prefillVia(r); render(); }, { options: [["direct", "Direct (private network)"], ["ssm-forward", "SSM forward"]] }));
        if (r.mode === "ssm-forward") specific.append(field("Via instance", r.via, (v) => { r.via = v; r.viaFromBastion = false; }, { placeholder: bastionOf(r.account) || "i-0abc...", width: "190px",
          hint: bastionOf(r.account) ? "Defaults to the account's bastion host" : "" }));
      };
      if (r.type === "ec2") {
        specific.append(field("Instance ID", r.instance_id, (v) => { r.instance_id = v; }, { placeholder: "i-0abc1234def567890", width: "210px" }));
      } else if (r.type === "rds") {
        specific.append(
          field("Endpoint", r.endpoint, (v) => { r.endpoint = v; }, { placeholder: "orders.xxxx.ap-south-1.rds.amazonaws.com", width: "320px" }),
          field("Port", r.port, (v) => { r.port = v; }, { placeholder: "5432", width: "80px" }),
          field("Engine", r.engine, (v) => { r.engine = v; }, { options: [["", "Choose…"], ["postgres", "PostgreSQL"], ["mysql", "MySQL"], ["mariadb", "MariaDB"], ["aurora-postgresql", "Aurora PostgreSQL"], ["aurora-mysql", "Aurora MySQL"], ["sqlserver", "SQL Server"], ["oracle", "Oracle"]] }),
          field("Database user", r.db_user, (v) => { r.db_user = v; }, { placeholder: "app_readonly", width: "140px" }),
          field("Password from", r.db_auth || "iam", (v) => { r.db_auth = v; render(); }, { options: [["iam", "IAM auth token"], ["secret", "Secrets Manager"]] }));
        if (r.db_auth === "secret") specific.append(field("Secret ID", r.secret_id, (v) => { r.secret_id = v; }, { placeholder: "prod/orders/readonly", width: "200px" }));
        modeFields();
        if (r.mode === "ssm-forward") specific.append(field("Local port (optional)", r.local_port, (v) => { r.local_port = v; }, { placeholder: "15432", width: "110px" }));
      } else {
        specific.append(field("Cluster name", r.cluster, (v) => { r.cluster = v; }, { placeholder: "acme-prod-main", width: "200px" }));
        modeFields();
      }
      resources.append(el("div", { class: "item" }, common, specific));
    });
    resources.append(el("button", { class: "btn small", onclick: () => {
      d.resources.push({ type: "ec2", name: "", account: d.accounts.length === 1 ? d.accounts[0].name : "" });
      render();
    } }, "Add resource"));
    groups.append(resources);

    groups.append(el("div", { class: "form-actions" },
      el("button", { class: "btn primary", onclick: saveDraft }, "Save client"),
      el("button", { class: "btn", onclick: () => { state.view = "clients"; render(); } }, "Cancel")));
  }

  async function discoverInto(a) {
    const saved = state.clients.find((c) => c.client === state.draftOriginal);
    if (!saved || !saved.accounts.some((x) => x.name === a.name)) {
      return toast("Save the client first, then sign in to " + (a.name || "the account") + " and use Discover.", true);
    }
    toast("Looking up resources in " + a.name + "\u2026");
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
    const section = (title, items, line) => {
      if (!items.length) return;
      box.append(el("h4", null, title + " (" + items.length + ")"));
      for (const it of items) {
        const already = it.added || draftNames.has(it.name);
        const cb = el("input", { type: "checkbox", disabled: already });
        if (!already) picks.push({ cb, it });
        box.append(el("label", { class: already ? "added" : "" }, cb, el("span", null, it.name), el("span", { class: "mono", title: line(it) }, line(it)),
          already ? el("span", { class: "note" }, "already added") : it.type === "ec2" && it.ssm !== "Online" ? el("span", { class: "note" }, "SSM: " + it.ssm)
            : it.public ? el("span", { class: "note" }, "public endpoint") : el("span")));
      }
    };
    section("EC2 instances", found.ec2, (i) => i.instance_id + (i.label ? "  " + i.label : "") + (i.private_ip ? "  " + i.private_ip : ""));
    section("RDS databases", found.rds, (r) => r.endpoint + ":" + r.port + "  " + r.engine + (r.iam ? "  IAM auth" : ""));
    section("EKS clusters", found.eks, (c) => c.cluster);
    if (!found.ec2.length && !found.rds.length && !found.eks.length) box.append(el("p", { class: "empty" }, "Nothing found in this account and region."));
    const text = "Tick the resources to add to " + a.name + ". You can rename them and set connection details after adding." +
      (found.problems.length ? " Skipped: " + found.problems.join("; ") : "");
    modal({
      title: "Discovered in " + a.name, text, body: box, wide: true, okLabel: "Add selected",
      onOk: async () => {
        const chosen = picks.filter((p) => p.cb.checked).map((p) => p.it);
        for (const it of chosen) {
          const r = { account: a.name, name: it.name, type: it.type };
          if (it.type === "ec2") r.instance_id = it.instance_id;
          if (it.type === "rds") Object.assign(r, { endpoint: it.endpoint, port: it.port, engine: it.engine, db_auth: it.iam ? "iam" : "secret", secret_id: it.iam ? "" : (it.secret_id || "") });
          if (it.type === "eks") r.cluster = it.cluster;
          state.draft.resources.push(r);
        }
        toast(chosen.length ? "Added " + chosen.length + " resource(s). Review them, then Save client." : "Nothing selected.");
        render();
      },
    });
  }

  // The account's bastion host, used to prefill SSM forward connections.
  function bastionOf(name) {
    const a = state.draft && state.draft.accounts.find((x) => x.name === name);
    return a && a.bastion ? String(a.bastion).trim() : "";
  }
  function prefillVia(r) {
    const b = bastionOf(r.account);
    if (!r.via || r.viaFromBastion) { r.via = b; r.viaFromBastion = !!b; }
  }

  function draftForSave() {
    const d = JSON.parse(JSON.stringify(state.draft));
    if (d.auth.method !== "sso") delete d.auth.sso;
    for (const r of d.resources) {
      const keep = { ec2: ["instance_id"], rds: ["endpoint", "port", "engine", "db_user", "db_auth", "secret_id", "mode", "via", "local_port"],
        eks: ["cluster", "endpoint", "mode", "via"] }[r.type] || [];
      for (const k of Object.keys(r)) if (!["name", "type", "account", "group"].includes(k) && !keep.includes(k)) delete r[k];
      if (r.mode !== "ssm-forward") { delete r.via; delete r.local_port; }
      if (r.mode === "direct") delete r.mode;
      if (r.db_auth !== "secret") delete r.secret_id;
    }
    return d;
  }

  async function saveDraft() {
    try {
      const out = await api("/api/client", { method: "PUT", body: { client: draftForSave(), original: state.draftOriginal || undefined } });
      toast("Saved client " + out.client + ".");
      await load();
      state.view = "clients";
      render();
    } catch (e) {
      state.draftError = e.message;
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

  function importClient() {
    if (state.demo) return toast("Sample data can't be edited. Exit the sample demo to manage your own clients.");
    const file = $("modal-file");
    file.value = "";
    file.hidden = false;
    file.onchange = () => {
      const f = file.files[0];
      if (!f) return;
      if (f.size > 60000) { $("modal-area").value = "That file is too large to be a client profile."; return; }
      const reader = new FileReader();
      reader.onload = () => { $("modal-area").value = String(reader.result); };
      reader.readAsText(f);
    };
    const send = async (text, replace) => {
      const out = await api("/api/client/import", { method: "POST", body: { text, replace } });
      toast("Imported client " + out.client + ".");
      await load();
      state.view = "clients";
      render();
    };
    let confirmReplace = false;
    modal({
      title: "Import a client profile",
      text: "Choose the YAML or JSON file from the client's platform team, or paste its contents.",
      area: true, placeholder: "version: 1\nclient: acme\n...", okLabel: "Import",
      onOk: async (text) => {
        try {
          await send(text, false);
        } catch (e) {
          if (!/already exists/.test(e.message)) throw e;
          if (!confirmReplace) throw new Error(e.message + ". Click Import again to replace it.");
          await send(text, true);
        } finally {
          confirmReplace = true;
        }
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

    const health = {};
    for (const c of clients) for (const r of c.resources) health[r.account + "/" + r.name] = "pass";
    health["acme-prod/batch-01"] = "fail";
    health["acme-prod/catalog-db"] = "warn";
    health["globex-nonprod/kyc-worker-01"] = "warn";

    const now = Date.now();
    const min = 60000;
    return {
      clients, health,
      favorites: ["acme-prod/web-01", "acme-prod/api-01", "acme-prod/orders-db", "acme-prod/acme-prod-main", "globex-prod/ledger-db", "initech-prod/claims-01"],
      sessions: [
        { id: 1, kind: "Shell", account: "acme-prod", resource: "api-01", detail: "SSM shell", started: now - 12 * min },
        { id: 2, kind: "Tunnel", account: "acme-prod", resource: "orders-db", detail: "localhost:15432 → orders-db:5432", started: now - 41 * min },
        { id: 3, kind: "Kubernetes", account: "acme-uat", resource: "acme-uat-main", detail: "kubectl context acme-uat-main", started: now - 7 * min },
      ],
      activity: [
        { time: now - 7 * min, user: "priya.n", action: "kube", account: "acme-uat", resource: "acme-uat-main" },
        { time: now - 12 * min, user: "priya.n", action: "ssh", account: "acme-prod", resource: "api-01", reason: "INC-20418 order API latency" },
        { time: now - 41 * min, user: "priya.n", action: "db", account: "acme-prod", resource: "orders-db", reason: "INC-20418 slow query check" },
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

  function minutesAgo(t) {
    const m = Math.max(0, Math.round((Date.now() - t) / 60000));
    if (m < 1) return "under a minute";
    if (m < 60) return m + " min";
    const h = Math.floor(m / 60);
    return h < 24 ? h + " h " + (m % 60) + " min" : Math.floor(h / 24) + " d";
  }

  function demoConnect(r, reason) {
    const kind = { ec2: "Shell", rds: "Tunnel", eks: "Kubernetes" }[r.res.type];
    const port = r.res.type === "rds" ? (r.res.port + 10000) : 0;
    const detail = r.res.type === "ec2" ? "SSM shell" : r.res.type === "rds"
      ? (r.res.mode === "ssm-forward" ? "localhost:" + port + " → " + r.res.name + ":" + r.res.port : r.res.endpoint + ":" + r.res.port + " (direct)")
      : "kubectl context " + r.res.cluster;
    state.demo.sessions.unshift({ id: state.demo.nextId++, kind, account: r.account, resource: r.res.name, detail, started: Date.now() });
    state.demo.activity.unshift({ time: Date.now(), user: "you", action: { ec2: "ssh", rds: "db", eks: "kube" }[r.res.type], account: r.account, resource: r.res.name, reason: reason || undefined });
    toast("Sample: in real use this opens a terminal window. " + kind + " to " + r.res.name + " added to Active sessions.");
    render();
  }

  function sessionList() {
    const box = el("div", { class: "list" });
    if (!state.demo.sessions.length) box.append(el("div", { class: "client-card" }, el("div", { class: "meta" }, "No active sessions."), el("span")));
    for (const s of state.demo.sessions) {
      box.append(el("div", { class: "client-card" },
        el("div", null,
          el("div", { class: "name" }, el("span", { class: "kind kind-" + s.kind.toLowerCase() }, s.kind), " " + s.resource),
          el("div", { class: "meta" }, s.account + " · " + s.detail + " · open " + minutesAgo(s.started))),
        el("div", { class: "actions" }, el("button", { class: "btn danger", onclick: () => {
          state.demo.sessions = state.demo.sessions.filter((x) => x.id !== s.id);
          toast("Sample: " + s.kind.toLowerCase() + " to " + s.resource + " closed.");
          render();
        } }, "Disconnect"))));
    }
    return box;
  }

  function renderOverview() {
    const groups = $("groups");
    groups.replaceChildren();
    const all = state.resources;
    const counts = { pass: 0, warn: 0, fail: 0 };
    for (const r of all) counts[state.health[key(r)] || "pass"]++;
    const tile = (label, value, sub, cls) => el("div", { class: "tile " + (cls || "") }, el("div", { class: "tile-label" }, label), el("div", { class: "tile-value" }, String(value)), el("div", { class: "tile-sub" }, sub));
    groups.append(el("div", { class: "tiles" },
      tile("Clients", state.clients.length, state.clients.filter((c) => c.auth === "sso").length + " SSO · " + state.clients.filter((c) => c.auth === "sts").length + " STS"),
      tile("AWS accounts", state.accounts.length, state.accounts.filter((a) => isProd(a.account)).length + " production"),
      tile("Resources", all.length, ["ec2", "rds", "eks"].map((t) => all.filter((r) => r.res.type === t).length + " " + t.toUpperCase()).join(" · ")),
      tile("Healthy", Math.round((counts.pass / all.length) * 100) + "%", counts.warn + " warnings · " + counts.fail + " failing", counts.fail ? "bad" : ""),
      tile("Active sessions", state.demo.sessions.length, "shells, tunnels, clusters"),
      tile("Static keys on laptops", 0, "SSO and short-lived STS only", "good")));

    const attention = all.filter((r) => ["warn", "fail"].includes(state.health[key(r)]));
    groups.append(el("h3", null, "Needs attention"));
    const list = el("div", { class: "list" });
    for (const r of attention) list.append(renderRow(r));
    groups.append(list);

    const cols = el("div", { class: "cols" });
    cols.append(el("div", null, el("h3", null, "Active sessions"), sessionList()));
    const act = el("div", { class: "list" });
    for (const a of state.demo.activity.slice(0, 8)) {
      act.append(el("div", { class: "client-card" },
        el("div", null,
          el("div", { class: "name" }, a.action + " · " + (a.resource ? a.resource + " in " : "") + a.account),
          el("div", { class: "meta" }, a.user + " · " + minutesAgo(a.time) + " ago" + (a.reason ? " · " + a.reason : ""))),
        el("span")));
    }
    cols.append(el("div", null, el("h3", null, "Recent activity (audit log)"), act));
    groups.append(cols);
  }

  function setDemo(on) {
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
    $("version").textContent = "sample";
  }

  function showError(msg) {
    $("error").textContent = msg;
    $("error").hidden = !msg;
  }

  async function load() {
    if (state.demo) {
      loadDemo();
      const sel = $("account");
      sel.replaceChildren(el("option", { value: "" }, "All accounts"));
      for (const { client, account } of state.accounts) {
        sel.append(el("option", { value: account.name }, client + " \u00b7 " + account.name + " (" + account.env + ", " + account.region + ")"));
      }
      sel.value = state.account;
      showError("");
      render();
      return;
    }
    try {
      const [data, favs] = await Promise.all([api("/api/clients"), api("/api/favorites")]);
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
      const sel = $("account");
      sel.replaceChildren(el("option", { value: "" }, "All accounts"));
      for (const { client, account } of state.accounts) {
        sel.append(el("option", { value: account.name }, client + " \u00b7 " + account.name + " (" + (account.env || "no env") + ", " + account.region + ")"));
      }
      sel.value = state.account;
      render();
    } catch (e) {
      showError("Could not load: " + e.message);
    }
  }

  for (const b of document.querySelectorAll(".nav[data-view]")) b.addEventListener("click", () => { state.view = b.dataset.view; render(); });
  $("account").addEventListener("change", (e) => { state.account = e.target.value; render(); refreshSignIn(); });
  $("signin").addEventListener("click", signIn);
  $("demo-toggle").addEventListener("click", () => setDemo(!state.demo));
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
  login <account>                  Sign in (org SSO, or paste temporary STS credentials)
  ssh <account> <resource>         Open a shell on an EC2 instance through SSM
  db <account> <resource>          Reach an RDS database (tunnel if needed) and copy its password
  kube <account> <resource>        Open a shell with kubectl set up for an EKS cluster (tunnel if needed)
  discover <account>               List the account's EC2, RDS and EKS resources from AWS
  list [account]                   Show accounts and resources from your client files
  doctor [--json] <account> [resource]
                                   Check every step of the connection path
  ui [--port ${DEFAULT_PORT}] [--no-browser]  Start the local web UI on 127.0.0.1
  validate <file>...               Check client files (for platform teams)
  version                          Print the version

Options for ssh, db and kube:
  --reason "<ticket>"              Reason for production connections (asked if missing)
  --show-password                  db: print the password instead of copying it
  --print                          kube: only write the kubeconfig and print its path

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
  if (r.type === "ec2") parts.push(r.instance_id);
  if (r.type === "rds") parts.push(`${r.endpoint}:${r.port}`, modeOf(r));
  if (r.type === "eks") parts.push(`cluster ${r.cluster}`, modeOf(r));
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
    case "version":
      io.out(`wayfinder ${VERSION}\n`);
      return 0;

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
          io.out(`${a.name}  (client ${c.client}, ${a.id}, ${a.region}, ${isProd(a) ? "PROD" : a.env || "no env"})\n`);
          for (const t of ["ec2", "eks", "rds"]) {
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
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--no-browser") browser = false;
        else if (a === "--port") port = Number(args[++i]);
        else if (a.startsWith("--port=")) port = Number(a.slice(7));
        else { io.err("usage: node wayfinder.cjs ui [--port 9000] [--no-browser]\n"); return 2; }
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) { io.err("--port must be between 1 and 65535\n"); return 2; }
      const token = crypto.randomBytes(32).toString("hex");
      let server;
      try {
        server = await startUI({ port, token, home: home(), deps: deps(), version: VERSION });
      } catch (e) {
        io.err(e.message + "\n");
        return 1;
      }
      const url = `http://127.0.0.1:${port}/?token=${token}`;
      io.out(`Wayfinder UI is running. Open this link (it works only while this window is open):\n\n  ${url}\n\nPress Ctrl+C to stop.\n`);
      if (browser && io.openBrowser) io.openBrowser(url);
      if (io.onServer) io.onServer(server, url);
      return new Promise((resolve) => server.on("close", () => resolve(0)));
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
      const items = [...found.ec2, ...found.rds, ...found.eks].filter((i) => !i.added);
      io.out(`Found ${found.ec2.length} EC2, ${found.rds.length} RDS and ${found.eks.length} EKS in ${found.account}; ${items.length} not yet in your profile.\n`);
      for (const pr of found.problems) io.err(`  skipped ${pr}\n`);
      const unmanaged = found.ec2.filter((i) => i.ssm !== "Online");
      if (unmanaged.length) io.out(`  Note: ${unmanaged.length} EC2 instance(s) are not online in SSM, so ssh will not work for them yet.\n`);
      if (items.length) {
        io.out("\nAdd these under resources: in your client file (or use Discover in the UI):\n\n");
        const lines = [];
        for (const it of items) {
          const r = discoveredToResource(it, found.account);
          let first = true;
          for (const k of KEYS.resource) {
            if (r[k] === undefined) continue;
            if (k === "secret_id" && !r[k]) { lines.push(`    secret_id: ""  # fill in the Secrets Manager secret holding the DB password`); continue; }
            lines.push(`${first ? "  - " : "    "}${k}: ${JSON.stringify(r[k])}`);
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
      const flags = { reason: "", showPassword: false, audited: false, pause: false, print: false };
      const pos = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--reason") flags.reason = args[++i] || "";
        else if (a.startsWith("--reason=")) flags.reason = a.slice(9);
        else if (a === "--show-password" && cmd === "db") flags.showPassword = true;
        else if (a === "--print" && cmd === "kube") flags.print = true;
        else if (a === "--audited") flags.audited = true;
        else if (a === "--pause") flags.pause = true;
        else if (a.startsWith("-")) { io.err(`unknown option ${a}\n`); return 2; }
        else pos.push(a);
      }
      const need = cmd === "login" ? 1 : 2;
      if (pos.length !== need) {
        io.err(cmd === "login" ? "usage: node wayfinder.cjs login <account>\n"
          : `usage: node wayfinder.cjs ${cmd} <account> <resource> [--reason "ticket"]${cmd === "db" ? " [--show-password]" : cmd === "kube" ? " [--print]" : ""}\n`);
        return 2;
      }
      const clients = loadClientsOrSay(io, home());
      if (!clients) return 1;
      let code;
      try {
        const { client, account } = findAccount(clients, pos[0]);
        if (cmd === "login") {
          code = await login(deps(), io, client, account);
        } else {
          const res = findResource(client, account.name, pos[1]);
          if (!res) throw new Error(`no resource named "${pos[1]}" in account ${account.name}`);
          const run = { ssh: sshCommand, db: dbCommand, kube: kubeCommand }[cmd];
          code = await run(deps(), io, flags, client, account, res);
        }
      } catch (e) {
        io.err(e.message + "\n");
        code = 1;
      }
      if (flags.pause && code !== 0) await io.prompt("\nPress Enter to close this window.");
      return code;
    }


    default:
      io.err(`unknown command "${cmd}"\n\n${USAGE}`);
      return 2;
  }
}

module.exports = {
  VERSION, parseYaml, YamlError, parseClient, validateClient, ValidationError, loadClientFile, loadClientDir,
  findAccount, findResource, renderAwsConfig, writeAwsConfig, awsPaths, awsEnv, mergeEnv, isPrivateIP,
  doctor, formatReport, createUIHandler, startUI, saveFavorites, loadFavorites, main, UI_SCRIPT,
  clientToYaml, cleanClientInput, saveClientProfile, deleteClientProfile, loadClientDirLenient, parseClientText,
  kubeCommand, kubeconfigFor, discover, discoveredToResource, toResourceName,
  parseStsCredentials, upsertIniSection, writeStsCredentials, whoAmI, login, sshCommand, dbCommand, launchTerminal,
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
