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

const VERSION = "0.2.0";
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
  account: ["name", "id", "region", "role", "env"],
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
        if (r.via === undefined) add(`${where}: via (an SSM-managed instance in the VPC) is required for mode ssm-forward`);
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
  const login = `Sign in with \`node wayfinder.cjs login ${account.name}\` (coming next; see the README for the interim command)`;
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
          const out = { version: opts.version, clients: [] };
          try {
            const clients = loadClientDir(clientsDir);
            if (!clients.length) out.error = `No client files found. Put your client's file in ${clientsDir} and reload.`;
            out.clients = clients.map((c) => ({ client: c.client, auth: c.auth.method, accounts: c.accounts, resources: c.resources }));
          } catch (e) {
            out.error = e.message;
          }
          return json(res, 200, out);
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
  <button id="doctor-account" class="btn">Run doctor</button>
</header>
<div id="prod-banner" class="prod-banner" hidden>Production account. Connections will ask for a reason before they start.</div>
<div class="layout">
  <nav class="rail" aria-label="Views">
    <button class="nav active" data-view="favorites">Favorites <span class="count" data-count="favorites"></span></button>
    <div class="nav-head">Resources</div>
    <button class="nav" data-view="ec2">EC2 instances <span class="count" data-count="ec2"></span></button>
    <button class="nav" data-view="rds">RDS databases <span class="count" data-count="rds"></span></button>
    <button class="nav" data-view="eks">EKS clusters <span class="count" data-count="eks"></span></button>
    <button class="nav" data-view="all">All <span class="count" data-count="all"></span></button>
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
.topbar .btn { margin-left: auto; }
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
`;

// The browser script. It is written as a normal function so it is easy to
// read and review, and served as its source text. It runs in the browser,
// not in Node. Every value from the server is inserted with textContent,
// never as HTML.
function uiBrowserApp() {
  const state = {
    accounts: [], resources: [], favorites: new Set(),
    account: "", view: "favorites", search: "", health: {},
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

  function render() {
    $("view-title").textContent = VIEW_TITLE[state.view];
    for (const b of document.querySelectorAll(".nav")) b.classList.toggle("active", b.dataset.view === state.view);
    const inAccount = state.resources.filter((r) => !state.account || r.account === state.account);
    const counts = { favorites: inAccount.filter((r) => state.favorites.has(key(r))).length, all: inAccount.length };
    for (const t of Object.keys(TYPE_LABEL)) counts[t] = inAccount.filter((r) => r.res.type === t).length;
    for (const c of document.querySelectorAll("[data-count]")) c.textContent = counts[c.dataset.count] || "";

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
        el("button", { class: "btn primary", disabled: true, title: "Coming in the next release" }, CONNECT_LABEL[r.res.type])));
  }

  async function toggleFavorite(k) {
    const next = new Set(state.favorites);
    if (next.has(k)) next.delete(k); else next.add(k);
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
      const report = await api("/api/doctor", { method: "POST", body: resource ? { account, resource } : { account } });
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

  function showError(msg) {
    $("error").textContent = msg;
    $("error").hidden = !msg;
  }

  async function load() {
    try {
      const [data, favs] = await Promise.all([api("/api/clients"), api("/api/favorites")]);
      $("version").textContent = data.version || "";
      if (data.error) showError(data.error);
      for (const c of data.clients) {
        for (const a of c.accounts) state.accounts.push({ client: c.client, account: a });
        for (const r of c.resources) state.resources.push({ client: c.client, account: r.account, res: r });
      }
      state.favorites = new Set(favs);
      if (!state.favorites.size) state.view = "all";
      const sel = $("account");
      sel.replaceChildren(el("option", { value: "" }, "All accounts"));
      for (const { client, account } of state.accounts) {
        sel.append(el("option", { value: account.name }, client + " \u00b7 " + account.name + " (" + (account.env || "no env") + ", " + account.region + ")"));
      }
      render();
    } catch (e) {
      showError("Could not load: " + e.message);
    }
  }

  for (const b of document.querySelectorAll(".nav")) b.addEventListener("click", () => { state.view = b.dataset.view; render(); });
  $("account").addEventListener("change", (e) => { state.account = e.target.value; render(); });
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
  list [account]                   Show accounts and resources from your client files
  doctor [--json] <account> [resource]
                                   Check every step of the connection path
  ui [--port ${DEFAULT_PORT}] [--no-browser]  Start the local web UI on 127.0.0.1
  validate <file>...               Check client files (for platform teams)
  version                          Print the version

Coming next: login, ssh, db, kube.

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
    io.err(`No client files found. Put your client's file in ${dir}\n`);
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
  const deps = () => ({ home: home(), runner: io.runner, net: io.net, getenv: io.getenv });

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

    case "login":
    case "ssh":
    case "db":
    case "kube":
      io.err(`wayfinder ${cmd} is not available yet. It is planned for the next release.\n`);
      return 2;

    default:
      io.err(`unknown command "${cmd}"\n\n${USAGE}`);
      return 2;
  }
}

module.exports = {
  VERSION, parseYaml, YamlError, parseClient, validateClient, ValidationError, loadClientFile, loadClientDir,
  findAccount, findResource, renderAwsConfig, writeAwsConfig, awsPaths, awsEnv, mergeEnv, isPrivateIP,
  doctor, formatReport, createUIHandler, startUI, saveFavorites, loadFavorites, main, UI_SCRIPT,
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
    onServer: (server) => process.on("SIGINT", () => { server.close(); server.closeAllConnections?.(); }),
  };
  main(process.argv.slice(2), io).then((code) => process.exit(code), (e) => {
    process.stderr.write(`wayfinder: ${e.stack || e.message}\n`);
    process.exit(1);
  });
}
