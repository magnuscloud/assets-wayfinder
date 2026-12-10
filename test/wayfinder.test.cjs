"use strict";
// Run with: node --test test/wayfinder.test.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const w = require("../wayfinder.cjs");

const EXAMPLE = path.join(__dirname, "..", "examples", "acme.yaml");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "wf-"));

// ---------- YAML reader ----------

test("yaml: maps, lists, scalars and comments", () => {
  const v = w.parseYaml(`
# comment
a: 1
b: "two # not a comment"
c: 'it''s'
d: true
e:
  - x: 1
    y: hello world # trailing
  - plain
f:
- 3
g: https://example.com/start
h: []
`);
  assert.deepEqual(v, {
    a: 1, b: "two # not a comment", c: "it's", d: true,
    e: [{ x: 1, y: "hello world" }, "plain"], f: [3], g: "https://example.com/start", h: [],
  });
});

test("yaml: errors have line numbers", () => {
  assert.throws(() => w.parseYaml("a: 1\n\tb: 2"), /line 2: use spaces/);
  assert.throws(() => w.parseYaml("a: 1\na: 2"), /line 2: duplicate key "a"/);
  assert.throws(() => w.parseYaml("a: {x: 1}"), /line 1: this YAML feature/);
  assert.throws(() => w.parseYaml("a: 1\n    b: 2"), /line 2: unexpected indentation/);
  assert.throws(() => w.parseYaml("just text"), /line 1: expected "key: value"/);
});

// ---------- client files ----------

test("example client file is valid", () => {
  const c = w.loadClientFile(EXAMPLE);
  assert.equal(c.client, "acme");
  assert.equal(c.accounts.length, 2);
  assert.equal(c.resources.length, 5);
  assert.equal(w.findResource(c, "acme-dev", "eks-dev").mode, "ssm-forward");
});

const MINIMAL = `
version: 1
client: acme
auth:
  method: sts
accounts:
  - name: acme-dev
    id: "111111111111"
    region: eu-west-1
`;

test("sts sign-in needs no role", () => {
  assert.ok(w.parseClient(MINIMAL));
});

const res = (body) => MINIMAL + "resources:\n" + body;
const invalid = {
  "unknown key": [MINIMAL + "extra: 1\n", 'unknown key "extra"'],
  "unquoted account id": [MINIMAL.replace('"111111111111"', "111111111111"), "12-digit AWS account ID in quotes"],
  "bad region": [MINIMAL.replace("eu-west-1", "europe"), "not an AWS region"],
  "sso without block": [MINIMAL.replace("method: sts", "method: sso"), "auth.sso (the client's one org SSO"],
  "sso account in sts client without block": [MINIMAL.replace("eu-west-1\n", "eu-west-1\n    role: Dev\n    signin: sso\n"), "auth.sso (the client's one org SSO"],
  "bad account signin": [MINIMAL.replace("eu-west-1\n", "eu-west-1\n    signin: password\n"), 'signin must be "sso" or "sts"'],
  "unused sso block": [MINIMAL.replace("method: sts", "method: sts\n  sso:\n    start_url: https://x.awsapps.com/start\n    region: eu-west-1"), "auth.sso must be empty"],
  "bad method": [MINIMAL.replace("method: sts", "method: password"), "auth.method must be"],
  "sso without role": [MINIMAL.replace("method: sts", "method: sso\n  sso:\n    start_url: https://x.awsapps.com/start\n    region: eu-west-1"), "role (the SSO permission set) is required"],
  "unknown account": [res("  - name: web\n    type: ec2\n    account: nope\n    instance_id: i-0abc1234def567890\n"), 'account "nope" is not listed'],
  "bad instance": [res("  - name: web\n    type: ec2\n    account: acme-dev\n    instance_id: web-01\n"), "instance_id"],
  "forward without via": [res("  - name: k\n    type: eks\n    account: acme-dev\n    cluster: main\n    mode: ssm-forward\n"), "via (an SSM-managed instance"],
  "rds needs port": [res("  - name: db\n    type: rds\n    account: acme-dev\n    endpoint: db.example.internal\n"), "port is required"],
  "secret needs id": [res("  - name: db\n    type: rds\n    account: acme-dev\n    endpoint: db.example.internal\n    port: 5432\n    db_auth: secret\n"), "secret_id is required"],
  "endpoint with scheme": [res("  - name: db\n    type: rds\n    account: acme-dev\n    endpoint: https://db.example.internal\n    port: 5432\n"), "hostname without scheme"],
  "unknown type": [res("  - name: x\n    type: vm\n    account: acme-dev\n"), "type must be"],
};
for (const [name, [yaml, want]] of Object.entries(invalid)) {
  test(`validation: ${name}`, () => {
    assert.throws(() => w.parseClient(yaml), (e) => e.message.includes(want) || assert.fail(e.message));
  });
}

test("client folder: duplicate accounts are rejected, JSON is accepted", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "a.yaml"), MINIMAL);
  fs.writeFileSync(path.join(dir, "notes.txt"), "ignored");
  assert.equal(w.loadClientDir(dir).length, 1);
  const json = JSON.stringify({ version: 1, client: "other", auth: { method: "sts" }, accounts: [{ name: "acme-dev", id: "222222222222", region: "eu-west-1" }] });
  fs.writeFileSync(path.join(dir, "b.json"), json);
  assert.throws(() => w.loadClientDir(dir), /defined in both/);
  assert.deepEqual(w.loadClientDir(path.join(dir, "missing")), []);
});

// ---------- AWS config isolation ----------

test("aws config: sso profiles and session", () => {
  const cfg = w.renderAwsConfig(w.loadClientFile(EXAMPLE));
  assert.match(cfg, /\[profile acme-prod\]\nregion = ap-south-1\nsso_session = wayfinder-acme\nsso_account_id = 222222222222\nsso_role_name = ReadOnlyEngineer\n/);
  assert.match(cfg, /\[sso-session wayfinder-acme\]\nsso_start_url = https:\/\/acme.awsapps.com\/start\nsso_region = ap-south-1\n/);
});

test("aws config: sts has no sso settings, env isolates the account", () => {
  const c = w.parseClient(MINIMAL);
  assert.doesNotMatch(w.renderAwsConfig(c), /sso/);
  const home = tmp();
  const p = w.writeAwsConfig(home, c);
  assert.equal(p.config, path.join(home, "state", "acme", "aws", "config"));
  assert.ok(fs.existsSync(p.config));
  const env = w.mergeEnv({ PATH: "/bin", AWS_PROFILE: "personal", AWS_ACCESS_KEY_ID: "AKIA..." }, w.awsEnv(p, c.accounts[0]));
  assert.equal(env.AWS_PROFILE, "acme-dev");
  assert.equal(env.AWS_CONFIG_FILE, p.config);
  assert.equal(env.AWS_ACCESS_KEY_ID, undefined);
  assert.equal(env.PATH, "/bin");
});

test("private IP detection", () => {
  for (const ip of ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "fd00::1"]) assert.ok(w.isPrivateIP(ip), ip);
  for (const ip of ["13.200.92.183", "172.32.0.1", "8.8.8.8"]) assert.ok(!w.isPrivateIP(ip), ip);
});

// ---------- doctor ----------

const CALLER_PROD = JSON.stringify({ Account: "222222222222", Arn: "arn:aws:sts::222222222222:assumed-role/ReadOnlyEngineer/dev@example.com" });
const SSM_ONLINE = JSON.stringify({ InstanceInformationList: [{ InstanceId: "i-0abc1234def567890", PingStatus: "Online", AgentVersion: "3.3.0" }] });
const EKS_ACTIVE = JSON.stringify({ cluster: { endpoint: "https://ABC.gr7.ap-south-1.eks.amazonaws.com", status: "ACTIVE", version: "1.31",
  resourcesVpcConfig: { endpointPrivateAccess: true, endpointPublicAccess: false } } });

function fakeRunner(responses, tools = ["aws", "session-manager-plugin", "kubectl"]) {
  const calls = [];
  const interactiveCalls = [];
  return {
    calls,
    interactiveCalls,
    interactiveCode: 0,
    async interactive(env, name, args) {
      interactiveCalls.push({ line: [name, ...args].join(" "), env });
      return this.interactiveCode;
    },
    backgroundCalls: [],
    background(env, name, args) {
      const call = { line: [name, ...args].join(" "), env, stopped: false };
      this.backgroundCalls.push(call);
      return { stop() { call.stopped = true; } };
    },
    shellCalls: [],
    async shell(env, label, choice, wslDistro) {
      this.shellCalls.push({ env, label, choice, wslDistro });
      return 0;
    },
    lookPath: (n) => (tools.includes(n) ? n : null),
    async run(env, name, args) {
      const line = [name, ...args].join(" ");
      calls.push({ line, env });
      for (const [prefix, r] of responses) if (line.startsWith(prefix)) return { stdout: "", stderr: "", code: 0, ...r };
      throw new Error("no fake response for " + line);
    },
  };
}
const healthy = () => fakeRunner([
  ["aws --version", { stdout: "aws-cli/2.22.1 Python/3.12.6 Windows/10 exe/AMD64" }],
  ["aws sts", { stdout: CALLER_PROD }],
  ["aws ssm", { stdout: SSM_ONLINE }],
  ["aws eks", { stdout: EKS_ACTIVE }],
]);
function fakeNet({ noDNS = [], noDial = [], publicHosts = [] } = {}) {
  return {
    async lookup(h) {
      if (noDNS.includes(h)) throw new Error("ENOTFOUND");
      return [publicHosts.includes(h) ? "52.95.1.1" : "10.1.2.3"];
    },
    async dial(h) { if (noDial.includes(h)) throw new Error("timeout"); },
  };
}
async function runDoctor(runner, netImpl, env, account, resourceName) {
  const c = w.loadClientFile(EXAMPLE);
  const a = c.accounts.find((x) => x.name === account);
  const r = resourceName ? w.findResource(c, account, resourceName) : undefined;
  return w.doctor({ home: tmp(), runner, net: netImpl, getenv: (k) => (env || {})[k] }, c, a, r);
}
const find = (report, name) => report.results.find((r) => r.name.includes(name)) || assert.fail(`no result ${name}`);

test("doctor: healthy prod account passes, using the isolated profile", async () => {
  const runner = healthy();
  const r = await runDoctor(runner, fakeNet(), {}, "acme-prod");
  assert.deepEqual(r.results.filter((x) => x.status !== "pass"), []);
  assert.match(find(r, "Credentials").detail, /ReadOnlyEngineer/);
  assert.match(find(r, "ABC.gr7").detail, /private IP/);
  for (const c of runner.calls.filter((x) => x.line.startsWith("aws sts"))) {
    assert.equal(c.env.AWS_PROFILE, "acme-prod");
    assert.equal(c.env.AWS_ACCESS_KEY_ID, null);
  }
});

test("doctor: not signed in skips resource checks", async () => {
  const runner = fakeRunner([["aws --version", { stdout: "aws-cli/2.22.1" }],
    ["aws sts", { code: 255, stderr: "Error loading SSO Token: Token for wayfinder-acme does not exist" }]]);
  const r = await runDoctor(runner, fakeNet(), {}, "acme-prod", "web-01");
  assert.equal(find(r, "Credentials").status, "fail");
  assert.equal(find(r, "Credentials").detail, "not signed in");
  assert.equal(find(r, "SSM agent").status, "skip");
});

test("doctor: credentials for another account fail", async () => {
  const r = await runDoctor(healthy(), fakeNet(), {}, "acme-dev", "billing-db");
  assert.equal(find(r, "Credentials").status, "fail");
  assert.match(find(r, "Credentials").detail, /222222222222/);
});

test("doctor: SSM agent not registered", async () => {
  const runner = fakeRunner([["aws --version", { stdout: "aws-cli/2.22.1" }], ["aws sts", { stdout: CALLER_PROD }],
    ["aws ssm", { stdout: '{"InstanceInformationList":[]}' }]]);
  const res = find(await runDoctor(runner, fakeNet(), {}, "acme-prod", "web-01"), "SSM agent");
  assert.equal(res.status, "fail");
  assert.match(res.hint, /AmazonSSMManagedInstanceCore/);
});

test("doctor: DNS failures are failures without a proxy, warnings with one; proxy password hidden", async () => {
  const n = fakeNet({ noDNS: ["ssmmessages.ap-south-1.amazonaws.com"] });
  assert.equal(find(await runDoctor(healthy(), n, {}, "acme-prod", "web-01"), "ssmmessages").status, "fail");
  const r = await runDoctor(healthy(), n, { HTTPS_PROXY: "http://user:secret@proxy.acme.local:8080" }, "acme-prod", "web-01");
  assert.equal(find(r, "ssmmessages").status, "warn");
  assert.doesNotMatch(find(r, "HTTPS proxy").detail, /secret/);
});

test("doctor: public API endpoint without a proxy warns", async () => {
  const n = fakeNet({ publicHosts: ["ssm.ap-south-1.amazonaws.com"] });
  assert.equal(find(await runDoctor(healthy(), n, {}, "acme-prod", "web-01"), "ssm.ap-south-1").status, "warn");
  assert.equal(find(await runDoctor(healthy(), n, { HTTPS_PROXY: "http://p:8080" }, "acme-prod", "web-01"), "ssm.ap-south-1").status, "pass");
});

test("doctor: unreachable RDS port", async () => {
  const n = fakeNet({ noDial: ["orders.abcdefghij.ap-south-1.rds.amazonaws.com"] });
  const res = find(await runDoctor(healthy(), n, {}, "acme-prod", "orders-db"), "orders.abcdefghij");
  assert.equal(res.status, "fail");
  assert.match(res.detail, /port 5432 is not reachable/);
});

test("doctor: EKS with private access off", async () => {
  const runner = fakeRunner([["aws --version", { stdout: "aws-cli/2.22.1" }], ["aws sts", { stdout: CALLER_PROD }],
    ["aws eks", { stdout: EKS_ACTIVE.replace('"endpointPrivateAccess":true', '"endpointPrivateAccess":false') }]]);
  assert.equal(find(await runDoctor(runner, fakeNet(), {}, "acme-prod", "eks-main"), "Private endpoint").status, "fail");
});

test("doctor: missing tools and AWS CLI v1", async () => {
  const runner = fakeRunner([["aws --version", { stdout: "aws-cli/1.29.0 Python/3.8" }], ["aws sts", { stdout: CALLER_PROD }],
    ["aws eks", { stdout: EKS_ACTIVE }]], ["aws"]);
  const r = await runDoctor(runner, fakeNet(), {}, "acme-prod", "eks-main");
  for (const n of ["AWS CLI", "Session Manager plugin", "kubectl"]) assert.equal(find(r, n).status, "fail", n);
});

// ---------- command line ----------

function cliHome() {
  const home = tmp();
  fs.mkdirSync(path.join(home, "clients"));
  fs.copyFileSync(EXAMPLE, path.join(home, "clients", "acme.yaml"));
  return home;
}
async function cli(args, home, extra = {}) {
  let out = "";
  let err = "";
  const io = { out: (s) => { out += s; }, err: (s) => { err += s; }, getenv: (k) => (k === "WAYFINDER_HOME" ? home : undefined),
    homedir: () => "/nonexistent", runner: healthy(), net: fakeNet(),
    prompt: async () => "", readBlock: async () => "", copyToClipboard: async () => true, ...extra };
  const code = await w.main(args, io);
  return { code, out, err, runner: io.runner };
}

test("cli: list one account", async () => {
  const { code, out } = await cli(["list", "acme-prod"], cliHome());
  assert.equal(code, 0);
  assert.match(out, /acme-prod {2}\(client acme, 222222222222, ap-south-1, PROD\)/);
  assert.match(out, / {2}EC2\n {4}web-01/);
  assert.doesNotMatch(out, /acme-dev/);
});

test("cli: doctor exit codes and JSON", async () => {
  const home = cliHome();
  let r = await cli(["doctor", "acme-prod", "web-01", "--json"], home);
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(JSON.parse(r.out).account, "acme-prod");
  r = await cli(["doctor", "acme-dev"], home);
  assert.equal(r.code, 1);
  r = await cli(["doctor", "nope"], home);
  assert.equal(r.code, 1);
  assert.match(r.err, /no account named "nope"/);
});

test("cli: planned commands, no client files, validate", async () => {
  assert.equal((await cli(["teleport", "acme-prod"], cliHome())).code, 2);
  const r = await cli(["--home", tmp(), "list"], cliHome());
  assert.equal(r.code, 1);
  assert.match(r.err, /No client profiles yet/);
  assert.equal((await cli(["validate", EXAMPLE], cliHome())).code, 0);
});

// ---------- local UI ----------

const TOKEN = "test-token-0123456789";
async function withUI(fn) {
  const home = cliHome();
  const handler = w.createUIHandler({ port: 9000, token: TOKEN, home, version: "test",
    deps: { home, runner: healthy(), net: fakeNet(), getenv: () => undefined } });
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const req = (method, p, { body, cookie = true, host = "127.0.0.1:9000", origin, type = "application/json" } = {}) =>
    new Promise((resolve, reject) => {
      const headers = { Host: host };
      if (cookie) headers.Cookie = `wayfinder_session=${TOKEN}`;
      if (origin) headers.Origin = origin;
      if (body !== undefined) headers["Content-Type"] = type;
      const r = http.request({ host: "127.0.0.1", port, method, path: p, headers }, (res) => {
        let data = "";
        res.on("data", (c) => { data += c; });
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
      });
      r.on("error", reject);
      if (body !== undefined) r.write(typeof body === "string" ? body : JSON.stringify(body));
      r.end();
    });
  try {
    await fn(req);
  } finally {
    server.close();
  }
}
const ORIGIN = "http://127.0.0.1:9000";

test("ui: token link becomes a strict cookie", () => withUI(async (req) => {
  const r = await req("GET", `/?token=${TOKEN}`, { cookie: false });
  assert.equal(r.status, 303);
  assert.match(r.headers["set-cookie"][0], /HttpOnly; SameSite=Strict/);
  assert.equal((await req("GET", "/?token=wrong", { cookie: false })).status, 401);
}));

test("ui: requests need the cookie and a local Host", () => withUI(async (req) => {
  assert.equal((await req("GET", "/api/clients", { cookie: false })).status, 401);
  assert.equal((await req("GET", "/api/clients", { host: "evil.example:9000" })).status, 403);
  assert.equal((await req("GET", "/api/clients", { host: "localhost:9000" })).status, 200);
  const page = await req("GET", "/");
  assert.equal(page.status, 200);
  assert.match(page.body, /Wayfinder/);
  assert.match(page.headers["content-security-policy"], /script-src 'self'/);
  const js = await req("GET", "/app.js");
  assert.match(js.body, /function uiBrowserApp/);
}));

test("ui: writes need the UI's own origin and JSON", () => withUI(async (req) => {
  const body = ["acme-prod/web-01"];
  assert.equal((await req("PUT", "/api/favorites", { body })).status, 403);
  assert.equal((await req("PUT", "/api/favorites", { body, origin: "https://evil.example" })).status, 403);
  assert.equal((await req("PUT", "/api/favorites", { body, origin: ORIGIN, type: "text/plain" })).status, 400);
}));

test("ui: clients and favorites", () => withUI(async (req) => {
  const clients = JSON.parse((await req("GET", "/api/clients")).body);
  assert.equal(clients.clients[0].client, "acme");
  assert.equal(clients.clients[0].resources.length, 5);
  const saved = await req("PUT", "/api/favorites", { body: ["acme-prod/web-01", "acme-prod/web-01", "acme-dev/eks-dev"], origin: ORIGIN });
  assert.equal(saved.status, 200);
  assert.deepEqual(JSON.parse((await req("GET", "/api/favorites")).body), ["acme-prod/web-01", "acme-dev/eks-dev"]);
  assert.equal((await req("PUT", "/api/favorites", { body: ["../etc/passwd"], origin: ORIGIN })).status, 400);
}));

test("ui: doctor endpoint", () => withUI(async (req) => {
  const r = await req("POST", "/api/doctor", { body: { account: "acme-prod", resource: "web-01" }, origin: ORIGIN });
  assert.equal(r.status, 200);
  assert.equal(JSON.parse(r.body).account, "acme-prod");
  assert.equal((await req("POST", "/api/doctor", { body: { account: "nope" }, origin: ORIGIN })).status, 404);
  assert.equal((await req("POST", "/api/doctor", { body: { account: "acme-prod", resource: "nope" }, origin: ORIGIN })).status, 404);
}));

test("browser script parses", () => {
  assert.doesNotThrow(() => new Function(w.UI_SCRIPT));
});

test("clients page has a sign in per client and a client page", () => {
  // The browser code is checked in a real browser by hand; here we make sure
  // the pieces are wired: per-client Sign in, clickable name, detail view.
  assert.match(w.UI_SCRIPT, /function clientSignIn\(c\)/);
  assert.match(w.UI_SCRIPT, /class: "client-link"[^\n]*openClient\(c\.client\)/);
  assert.match(w.UI_SCRIPT, /state\.view === "client" \? renderClientDetail\(\)/);
  for (const section of ['"Sign-in"', '"Accounts"', '"Resources"']) assert.ok(w.UI_SCRIPT.includes('el("h2", null, ' + section + ')'), section);
});

test("settings has Cloud accounts and Resources pages that reuse the client editor", () => {
  assert.match(w.UI_HTML, /data-view="accounts">Cloud accounts/);
  assert.match(w.UI_HTML, /data-view="resources">Resources/);
  assert.match(w.UI_SCRIPT, /renderEditor\(\{ only: kind, kind: cat, account: kind === "resources" \? state\.manageAccount : "", into: box,/);
  // Saves go through the same API as the client editor, keyed by the client.
  assert.match(w.UI_SCRIPT, /api\("\/api\/client", \{ method: "PUT", body: \{ client: draftForSave\(\), original: state\.manageKey \} \}\)/);
  assert.match(w.UI_SCRIPT, /if \(opts\.account && r\.account !== opts\.account\) return;/);
  // Resources are grouped by type, with a heading and count per group.
  assert.match(w.UI_SCRIPT, /class: "type-head"/);
  assert.match(w.UI_SCRIPT, /class: "group-row"/);
});

test("Servers, Databases and Kubernetes pages add and remove only their own types", () => {
  // Each category list has an Add or remove button that opens the shared
  // editor limited to that category.
  assert.match(w.UI_SCRIPT, /"Add or remove " \+ KIND_NOUN\[state\.view\]\[1\]/);
  assert.match(w.UI_SCRIPT, /state\.editKind === state\.view && state\.clients\.length && !state\.demo\) \{[\s\S]{0,160}renderManage\("resources", state\.view\)/);
  // Rows of other categories are hidden, the Type choices are only this
  // category's types, and new rows start as this category's type.
  assert.match(w.UI_SCRIPT, /if \(kindTypes && !kindTypes\.includes\(r\.type\)\) return;/);
  assert.match(w.UI_SCRIPT, /TYPES_BY_CLOUD\[cloudOf\(draftAccount\(r\.account\)\)\]\.filter\(\(t\) => !kindTypes \|\| kindTypes\.includes\(t\)\)/);
  assert.match(w.UI_SCRIPT, /type: \(kindTypes && cloudTypes\.find\(\(t\) => kindTypes\.includes\(t\)\)\) \|\| cloudTypes\[0\]/);
  // Discover from a category page only offers that category.
  assert.match(w.UI_SCRIPT, /saveThenDiscover\(target, false, cat\)/);
  // Leaving the editor resets it; nav clicks leave edit mode.
  assert.match(w.UI_SCRIPT, /state\.view = b\.dataset\.view; state\.editKind = null;/);
});

test("top bar has a client picker before the account picker", () => {
  assert.match(w.UI_HTML, /<select id="client"><\/select><\/label>\s*<label class="account">/);
  assert.match(w.UI_SCRIPT, /"All clients"/);
  assert.match(w.UI_SCRIPT, /state\.clientPick && r\.client !== state\.clientPick/);
});

// ---------- step 2: login, ssh, db ----------

const KEY = "ASIAXXXXEXAMPLE12345";
const SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const TOKEN_STS = "IQoJb3JpZ2luX2VjEXAMPLE".repeat(4);

test("sts credentials: every portal format, temporary keys only", () => {
  const formats = [
    `$Env:AWS_ACCESS_KEY_ID="${KEY}"\n$Env:AWS_SECRET_ACCESS_KEY="${SECRET}"\n$Env:AWS_SESSION_TOKEN="${TOKEN_STS}"`,
    `SET AWS_ACCESS_KEY_ID=${KEY}\r\nSET AWS_SECRET_ACCESS_KEY=${SECRET}\r\nSET AWS_SESSION_TOKEN=${TOKEN_STS}`,
    `export AWS_ACCESS_KEY_ID="${KEY}"\nexport AWS_SECRET_ACCESS_KEY="${SECRET}"\nexport AWS_SESSION_TOKEN="${TOKEN_STS}"`,
    `[222222222222_ReadOnlyEngineer]\naws_access_key_id=${KEY}\naws_secret_access_key=${SECRET}\naws_session_token=${TOKEN_STS}`,
  ];
  for (const f of formats) assert.equal(w.parseStsCredentials(f).AWS_SESSION_TOKEN, TOKEN_STS);
  assert.throws(() => w.parseStsCredentials(formats[0].replace(KEY, "AKIAXXXXEXAMPLE12345")), /long-lived access key/);
  assert.throws(() => w.parseStsCredentials(`$Env:AWS_ACCESS_KEY_ID="${KEY}"`), /missing AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN/);
});

test("ini sections are replaced and removed without touching others", () => {
  const a = w.upsertIniSection("[other]\nx = 1\n", "acme-dev", { k: "v1" });
  const b = w.upsertIniSection(a, "acme-dev", { k: "v2" });
  assert.equal(b, "[other]\nx = 1\n\n[acme-dev]\nk = v2\n");
  assert.equal(w.upsertIniSection(b, "acme-dev", null), "[other]\nx = 1\n");
});

function stsHome() {
  const home = tmp();
  fs.mkdirSync(path.join(home, "clients"));
  fs.writeFileSync(path.join(home, "clients", "acme.yaml"), MINIMAL.replace("accounts:", `accounts:
  - name: acme-prod
    id: "222222222222"
    region: eu-west-1
    env: prod`) + `resources:
  - name: web-01
    type: ec2
    account: acme-prod
    instance_id: i-0abc1234def567890
`);
  return home;
}

test("login with pasted STS credentials writes only the isolated file", async () => {
  const home = stsHome();
  const pasted = `$Env:AWS_ACCESS_KEY_ID="${KEY}"\n$Env:AWS_SECRET_ACCESS_KEY="${SECRET}"\n$Env:AWS_SESSION_TOKEN="${TOKEN_STS}"`;
  const r = await cli(["login", "acme-prod"], home, { readBlock: async () => pasted });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Signed in to acme-prod as arn:aws:sts::222222222222/);
  const creds = fs.readFileSync(path.join(home, "state", "acme", "aws", "credentials"), "utf8");
  assert.match(creds, /\[acme-prod\]\naws_access_key_id = ASIAXXXXEXAMPLE12345\n/);
});

test("login with credentials for the wrong account removes them", async () => {
  const home = stsHome();
  const pasted = `$Env:AWS_ACCESS_KEY_ID="${KEY}"\n$Env:AWS_SECRET_ACCESS_KEY="${SECRET}"\n$Env:AWS_SESSION_TOKEN="${TOKEN_STS}"`;
  const r = await cli(["login", "acme-dev"], home, { readBlock: async () => pasted });
  assert.equal(r.code, 1);
  assert.match(r.err, /signed in to account 222222222222/);
  assert.doesNotMatch(fs.readFileSync(path.join(home, "state", "acme", "aws", "credentials"), "utf8"), /acme-dev/);
});

test("login with SSO runs aws sso login with the client's session", async () => {
  const r = await cli(["login", "acme-prod"], cliHome());
  assert.equal(r.code, 0, r.err);
  assert.equal(r.runner.interactiveCalls[0].line, "aws sso login --sso-session wayfinder-acme");
  assert.equal(r.runner.interactiveCalls[0].env.AWS_PROFILE, "acme-prod");
});

test("ssh on prod needs a reason and is audited", async () => {
  const home = cliHome();
  let r = await cli(["ssh", "acme-prod", "web-01"], home);
  assert.equal(r.code, 1);
  assert.match(r.err, /reason is required/);
  assert.equal(r.runner.interactiveCalls.length, 0);

  r = await cli(["ssh", "acme-prod", "web-01"], home, { prompt: async () => "INC-42 checking logs" });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.runner.interactiveCalls[0].line, "aws ssm start-session --target i-0abc1234def567890");
  const audit = fs.readFileSync(path.join(home, "audit.log"), "utf8").trim().split("\n").map(JSON.parse);
  assert.equal(audit.length, 1);
  assert.equal(audit[0].action, "ssh");
  assert.equal(audit[0].reason, "INC-42 checking logs");
});

test("ssh refuses non-EC2 resources", async () => {
  assert.equal((await cli(["ssh", "acme-prod", "orders-db", "--reason", "x"], cliHome())).code, 2);
});

test("db direct: IAM token copied to clipboard, no tunnel", async () => {
  let copied = "";
  const runner = healthy();
  const r = await cli(["db", "acme-prod", "orders-db", "--reason", "INC-1"], cliHome(), {
    runner: fakeRunner([["aws sts", { stdout: CALLER_PROD }], ["aws rds generate-db-auth-token", { stdout: "orders.host:5432/?Action=connect&X-Amz-Signature=abc\n" }]]),
    copyToClipboard: async (t) => { copied = t; return true; },
  });
  assert.equal(r.code, 0, r.err);
  assert.equal(copied, "orders.host:5432/?Action=connect&X-Amz-Signature=abc");
  assert.match(r.out, /Host: orders\.abcdefghij\.ap-south-1\.rds\.amazonaws\.com\n {2}Port: 5432\n {2}User: app_readonly/);
  assert.match(r.out, /copied to your clipboard \(IAM auth token/);
  assert.doesNotMatch(r.out, /X-Amz-Signature/);
  assert.equal(r.runner.interactiveCalls.length, 0);
});

test("db ssm-forward: secret password and port-forward tunnel", async () => {
  const caller = JSON.stringify({ Account: "111111111111", Arn: "arn:aws:sts::111111111111:assumed-role/DeveloperAccess/me" });
  const r = await cli(["db", "acme-dev", "billing-db", "--show-password"], cliHome(), {
    runner: fakeRunner([["aws sts", { stdout: caller }],
      ["aws secretsmanager get-secret-value", { stdout: JSON.stringify({ username: "billing_ro", password: "s3cr3t" }) }]]),
  });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Host: localhost\n {2}Port: \d+\n {2}User: billing_ro\n {2}Password: s3cr3t/);
  assert.match(r.out, /mysql -h localhost/);
  const tunnel = r.runner.interactiveCalls[0].line;
  assert.match(tunnel, /^aws ssm start-session --target i-0fed9876cba543210 --document-name AWS-StartPortForwardingSessionToRemoteHost --parameters host=billing\.abcdefghij\.ap-south-1\.rds\.amazonaws\.com,portNumber=3306,localPortNumber=\d+$/);
});

test("not signed in with SSO starts sign-in first", async () => {
  let n = 0;
  const runner = fakeRunner([]);
  runner.run = async (env, name, args) => {
    n++;
    return n === 1 ? { code: 255, stdout: "", stderr: "Error loading SSO Token" } : { code: 0, stdout: CALLER_PROD, stderr: "" };
  };
  const r = await cli(["ssh", "acme-prod", "web-01", "--reason", "x"], cliHome(), { runner });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(runner.interactiveCalls.map((c) => c.line.split(" ").slice(0, 3).join(" ")), ["aws sso login", "aws ssm start-session"]);
});

// Connect from the UI opens a terminal window; with pasted STS credentials it
// must ask for them there rather than stop with "Run: login".
test("not signed in with STS asks for credentials in an interactive window", async () => {
  let n = 0;
  const runner = fakeRunner([]);
  runner.run = async () => {
    n++;
    return n === 1 ? { code: 255, stdout: "", stderr: "Unable to locate credentials" } : { code: 0, stdout: CALLER_PROD, stderr: "" };
  };
  const pasted = `$Env:AWS_ACCESS_KEY_ID="${KEY}"\n$Env:AWS_SECRET_ACCESS_KEY="${SECRET}"\n$Env:AWS_SESSION_TOKEN="${TOKEN_STS}"`;
  const home = stsHome();
  const r = await cli(["ssh", "acme-prod", "web-01", "--reason", "x"], home, { runner, interactive: true, readBlock: async () => pasted });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Paste the temporary credentials/);
  assert.match(fs.readFileSync(path.join(home, "state", "acme", "aws", "credentials"), "utf8"), /\[acme-prod\]/);
  assert.equal(runner.interactiveCalls[0].line, "aws ssm start-session --target i-0abc1234def567890");
});

test("not signed in with STS and no terminal says how to sign in", async () => {
  const runner = fakeRunner([["aws sts", { code: 255, stderr: "Unable to locate credentials" }]]);
  const r = await cli(["ssh", "acme-prod", "web-01", "--reason", "x"], stsHome(), { runner });
  assert.equal(r.code, 1);
  assert.match(r.err, /Run: node wayfinder.cjs login acme-prod/);
  assert.equal(runner.interactiveCalls.length, 0);
});

test("launchTerminal refuses unsafe arguments", () => {
  assert.throws(() => w.launchTerminal(["ssh", "acme&calc"], {}), /refusing/);
  assert.throws(() => w.launchTerminal(["ssh", "\"x\""], {}), /refusing/);
});

async function withUI2(home, fn, runner = healthy()) {
  const launched = [];
  const handler = w.createUIHandler({ port: 9000, token: TOKEN, home, version: "test",
    deps: { home, runner, net: fakeNet(), getenv: () => undefined, launchTerminal: (args, env, choice) => launched.push({ args, env, choice }) } });
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const post = (p, body) => new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port, method: "POST", path: p,
      headers: { Host: "127.0.0.1:9000", Cookie: `wayfinder_session=${TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json" } }, (res) => {
      let data = "";
      res.on("data", (c) => { data += c; });
      res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(data) }));
    });
    r.on("error", reject);
    r.end(JSON.stringify(body));
  });
  try { await fn(post, launched); } finally { server.close(); }
}

test("ui: connect opens a terminal, prod needs a reason, audit is written", async () => {
  const home = cliHome();
  await withUI2(home, async (post, launched) => {
    let r = await post("/api/connect", { account: "acme-prod", resource: "web-01" });
    assert.equal(r.status, 400);
    assert.equal(r.body.needsReason, true);
    r = await post("/api/connect", { account: "acme-prod", resource: "web-01", reason: "INC-7\nmore" });
    assert.equal(r.status, 200);
    assert.deepEqual(launched[0].args, ["ssh", "acme-prod", "web-01", "--audited", "--pause"]);
    assert.equal(launched[0].env.WAYFINDER_HOME, home);
    r = await post("/api/connect", { account: "acme-dev", resource: "billing-db" });
    assert.equal(r.status, 200);
    assert.equal(launched[1].args[0], "db");
    r = await post("/api/connect", { account: "acme-dev", resource: "eks-dev" });
    assert.equal(r.status, 200);
    assert.deepEqual(launched[2].args, ["kube", "acme-dev", "eks-dev", "--audited", "--pause"]);
    const audit = fs.readFileSync(path.join(home, "audit.log"), "utf8").trim().split("\n").map(JSON.parse);
    assert.equal(audit[0].reason, "INC-7 more");
    assert.equal(audit[0].via, "ui");
  });
});

test("ui: SSO sign-in opens a terminal; whoami reports the identity", async () => {
  await withUI2(cliHome(), async (post, launched) => {
    const r = await post("/api/login", { account: "acme-prod" });
    assert.equal(r.status, 200);
    assert.deepEqual(launched[0].args, ["login", "acme-prod", "--pause"]);
    const who = await post("/api/whoami", { account: "acme-prod" });
    assert.equal(who.body.ok, true);
    assert.match(who.body.arn, /ReadOnlyEngineer/);
  });
});

test("ui: SSO sign-in without the AWS CLI says so instead of opening a window", async () => {
  const runner = fakeRunner([], ["kubectl"]);
  await withUI2(cliHome(), async (post, launched) => {
    const r = await post("/api/login", { account: "acme-prod" });
    assert.equal(r.status, 400);
    assert.match(r.body.error, /AWS CLI was not found/);
    assert.equal(launched.length, 0);
  }, runner);
});

test("ui: STS sign-in asks the page for pasted credentials", async () => {
  await withUI2(stsHome(), async (post, launched) => {
    const r = await post("/api/login", { account: "acme-prod" });
    assert.equal(r.status, 400);
    assert.equal(r.body.paste, true);
    assert.equal(launched.length, 0);
  });
});

test("ui: pasted STS credentials are checked and saved", async () => {
  const home = stsHome();
  await withUI2(home, async (post) => {
    assert.equal((await post("/api/credentials", { account: "acme-prod", text: "nonsense" })).status, 400);
    const text = `export AWS_ACCESS_KEY_ID="${KEY}"\nexport AWS_SECRET_ACCESS_KEY="${SECRET}"\nexport AWS_SESSION_TOKEN="${TOKEN_STS}"`;
    const r = await post("/api/credentials", { account: "acme-prod", text });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.match(fs.readFileSync(path.join(home, "state", "acme", "aws", "credentials"), "utf8"), /\[acme-prod\]/);
  });
});

// ---------- one org SSO per client, sign-in chosen per account ----------

const MIXED = `
version: 1
client: acme
auth:
  method: sso
  sso:
    start_url: https://acme.awsapps.com/start
    region: ap-south-1
accounts:
  - name: acme-prod
    id: "222222222222"
    region: ap-south-1
    role: ReadOnlyEngineer
    env: prod
  - name: acme-dev
    id: "111111111111"
    region: ap-south-1
    role: DeveloperAccess
  - name: acme-vendor
    id: "333333333333"
    region: eu-west-1
    signin: sts
resources: []
`;

test("one sso per client: SSO accounts share one session, STS accounts have none", () => {
  const c = w.parseClient(MIXED);
  const cfg = w.renderAwsConfig(c);
  assert.equal(cfg.match(/\[sso-session /g).length, 1);
  assert.match(cfg, /\[profile acme-dev\]\nregion = ap-south-1\nsso_session = wayfinder-acme\n/);
  assert.match(cfg, /\[profile acme-prod\]\nregion = ap-south-1\nsso_session = wayfinder-acme\n/);
  assert.match(cfg, /\[profile acme-vendor\]\nregion = eu-west-1\n(?!sso)/);
  // An STS client can still use its one SSO for chosen accounts.
  const sts = w.parseClient(MIXED.replace("method: sso", "method: sts").replace("    signin: sts\n", "").replace("    role: DeveloperAccess\n", "    role: DeveloperAccess\n    signin: sso\n"));
  assert.deepEqual(w.renderAwsConfig(sts).match(/sso_account_id = \d+/g), ["sso_account_id = 111111111111"]);
});

test("one sso per client: login <client> signs in once; login on an STS account asks for a paste", async () => {
  const home = tmp();
  fs.mkdirSync(path.join(home, "clients"));
  fs.writeFileSync(path.join(home, "clients", "acme.yaml"), MIXED);
  let r = await cli(["login", "acme"], home);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.runner.interactiveCalls.map((c) => c.line), ["aws sso login --sso-session wayfinder-acme"]);
  assert.match(r.out, /One sign-in covers all its SSO accounts: acme-prod, acme-dev\./);
  r = await cli(["login", "acme-prod"], home);
  assert.equal(r.runner.interactiveCalls[0].line, "aws sso login --sso-session wayfinder-acme");
  r = await cli(["login", "acme-vendor"], home, { readBlock: async () => "nonsense" });
  assert.equal(r.code, 1);
  assert.match(r.out, /Paste the temporary credentials/);
  assert.equal(r.runner.interactiveCalls.length, 0);
  fs.writeFileSync(path.join(home, "clients", "acme.yaml"), MINIMAL);
  r = await cli(["login", "acme"], home);
  assert.equal(r.code, 1);
  assert.match(r.err, /no SSO, Azure or Oracle Cloud accounts/);
});

test("one sso per client: saving drops a redundant signin and an unused SSO block", () => {
  const dir = tmp();
  const input = w.parseClient(MIXED);
  input.accounts[1].signin = "sso";
  w.saveClientProfile(dir, JSON.parse(JSON.stringify({ ...input, path: undefined })));
  const yaml = fs.readFileSync(path.join(dir, "acme.yaml"), "utf8");
  assert.equal(yaml.match(/signin:/g).length, 1);
  assert.match(yaml, /signin: "sts"/);
  const allSts = { client: "beta", auth: { method: "sso", sso: { start_url: "https://b.awsapps.com/start", region: "us-east-1" } },
    accounts: [{ name: "beta-dev", id: "444444444444", region: "us-east-1", signin: "sts" }] };
  const saved = w.saveClientProfile(dir, allSts);
  assert.equal(saved.auth.sso, undefined);
});

test("ui: in a mixed client, STS accounts take a paste and SSO accounts open the client's one SSO sign-in", async () => {
  const home = tmp();
  fs.mkdirSync(path.join(home, "clients"));
  fs.writeFileSync(path.join(home, "clients", "acme.yaml"), MIXED);
  await withUI2(home, async (post, launched) => {
    let r = await post("/api/login", { account: "acme-vendor" });
    assert.equal(r.status, 400);
    assert.equal(r.body.paste, true);
    r = await post("/api/login", { account: "acme-dev" });
    assert.equal(r.status, 200);
    assert.match(r.body.message, /covers all 2 SSO account/);
    assert.deepEqual(launched[0].args, ["login", "acme-dev", "--pause"]);
    r = await post("/api/credentials", { account: "acme-dev", text: "x" });
    assert.match(r.body.error, /does not sign in with pasted credentials/);
  });
});

// ---------- client profiles in the UI ----------

async function api2(home, method, p, body, runner = healthy()) {
  const handler = w.createUIHandler({ port: 9000, token: TOKEN, home, version: "test",
    deps: { home, runner, net: fakeNet(), getenv: () => undefined, launchTerminal: () => {} } });
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    return await new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: server.address().port, method, path: p,
        headers: { Host: "127.0.0.1:9000", Cookie: `wayfinder_session=${TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json",
          "Content-Length": body === undefined ? 0 : Buffer.byteLength(JSON.stringify(body)) } }, (res) => {
        let data = "";
        res.on("data", (c) => { data += c; });
        res.on("end", () => { try { resolve({ status: res.statusCode, body: JSON.parse(data) }); } catch { resolve({ status: res.statusCode, body: { raw: data } }); } });
      });
      r.on("error", reject);
      r.end(body === undefined ? undefined : JSON.stringify(body));
    });
  } finally {
    server.close();
  }
}

const NEW_CLIENT = {
  client: "globex", auth: { method: "sts", sso: { start_url: "", region: "" } },
  accounts: [{ name: "globex-prod", id: "333333333333", region: "us-east-1", role: "", env: "prod" }],
  resources: [{ type: "rds", name: "billing", account: "globex-prod", endpoint: "billing.x.us-east-1.rds.amazonaws.com", port: "5432", engine: "postgres", db_user: "ro", db_auth: "iam", mode: "" }],
};

test("ui profiles: first run has no clients and no error", async () => {
  const home = tmp();
  const r = await api2(home, "GET", "/api/clients");
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.clients, []);
  assert.deepEqual(r.body.problems, []);
});

test("ui profiles: add, rename, delete", async () => {
  const home = tmp();
  let r = await api2(home, "PUT", "/api/client", { client: NEW_CLIENT });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const file = path.join(home, "clients", "globex.yaml");
  const saved = w.loadClientFile(file);
  assert.equal(saved.resources[0].port, 5432);
  assert.equal(saved.auth.sso, undefined);
  assert.equal(saved.resources[0].mode, undefined);

  r = await api2(home, "PUT", "/api/client", { client: { ...NEW_CLIENT, client: "globex-corp" }, original: "globex" });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(!fs.existsSync(file));
  assert.ok(fs.existsSync(path.join(home, "clients", "globex-corp.yaml")));

  r = await api2(home, "DELETE", "/api/client", { client: "globex-corp" });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(fs.readdirSync(path.join(home, "clients")), []);
});

test("ui profiles: invalid input lists every problem; duplicates are refused", async () => {
  const home = cliHome();
  let r = await api2(home, "PUT", "/api/client", { client: { ...NEW_CLIENT, accounts: [{ name: "x", id: "12", region: "nowhere" }] } });
  assert.equal(r.status, 400);
  assert.match(r.body.error, /12-digit/);
  assert.match(r.body.error, /not an AWS region/);
  r = await api2(home, "PUT", "/api/client", { client: { ...NEW_CLIENT, client: "acme" } });
  assert.match(r.body.error, /already exists/);
  r = await api2(home, "PUT", "/api/client", { client: { ...NEW_CLIENT, accounts: [{ ...NEW_CLIENT.accounts[0], name: "acme-prod" }],
    resources: [{ ...NEW_CLIENT.resources[0], account: "acme-prod" }] } });
  assert.match(r.body.error, /already used by client acme/);
});

test("ui profiles: import YAML or JSON, replace only when asked", async () => {
  const home = tmp();
  const text = fs.readFileSync(EXAMPLE, "utf8");
  let r = await api2(home, "POST", "/api/client/import", { text });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.client, "acme");
  r = await api2(home, "POST", "/api/client/import", { text });
  assert.equal(r.status, 409);
  r = await api2(home, "POST", "/api/client/import", { text, replace: true });
  assert.equal(r.status, 200);
  r = await api2(home, "POST", "/api/client/import", { text: JSON.stringify({ ...w.parseYaml(text), client: "acme2", accounts: [{ name: "a2", id: "444444444444", region: "eu-west-1", role: "R" }], resources: [] }) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  r = await api2(home, "POST", "/api/client/import", { text: "client: [bad" });
  assert.equal(r.status, 400);
});

test("ui profiles: a broken file is reported, the others still load", async () => {
  const home = cliHome();
  fs.writeFileSync(path.join(home, "clients", "broken.yaml"), "version: 1\nclient: Bad Name\n");
  const r = await api2(home, "GET", "/api/clients");
  assert.equal(r.body.clients.length, 1);
  assert.equal(r.body.problems[0].file, "broken.yaml");
});

test("written YAML round-trips and cannot be broken by values", () => {
  const c = w.loadClientFile(EXAMPLE);
  c.resources[0].group = 'Web "tier"\nclient: evil # x';
  const back = w.parseClient(w.clientToYaml(c));
  assert.equal(back.client, "acme");
  assert.equal(back.resources[0].group, c.resources[0].group);
});

// ---------- step 3: kube ----------

const EKS_FULL = JSON.stringify({ cluster: { endpoint: "https://ABC123.gr7.ap-south-1.eks.amazonaws.com", status: "ACTIVE", version: "1.31",
  certificateAuthority: { data: "LS0tLS1CRUdJTiBDRVJU" }, resourcesVpcConfig: { endpointPrivateAccess: true, endpointPublicAccess: false } } });
const CALLER_DEV = JSON.stringify({ Account: "111111111111", Arn: "arn:aws:sts::111111111111:assumed-role/DeveloperAccess/me" });

test("kube direct --print writes an isolated kubeconfig using aws eks get-token", async () => {
  const home = cliHome();
  const r = await cli(["kube", "acme-prod", "eks-main", "--reason", "CHG-1", "--print"], home, {
    runner: fakeRunner([["aws sts", { stdout: CALLER_PROD }], ["aws eks describe-cluster", { stdout: EKS_FULL }]]),
  });
  assert.equal(r.code, 0, r.err);
  const file = path.join(home, "state", "acme", "kube", "acme-prod-eks-main.json");
  assert.match(r.out, /acme-prod-eks-main\.json/);
  const cfg = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.equal(cfg["current-context"], "acme-prod-eks-main");
  assert.equal(cfg.clusters[0].cluster.server, "https://ABC123.gr7.ap-south-1.eks.amazonaws.com");
  assert.equal(cfg.clusters[0].cluster["tls-server-name"], undefined);
  const exec = cfg.users[0].user.exec;
  assert.deepEqual(exec.args, ["eks", "get-token", "--cluster-name", "acme-prod-main", "--region", "ap-south-1", "--output", "json"]);
  assert.deepEqual(exec.env.map((e) => e.name), ["AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_PROFILE"]);
  assert.equal(exec.env[2].value, "acme-prod");
  assert.equal(r.runner.shellCalls.length, 0);
  assert.equal(r.runner.backgroundCalls.length, 0);
});

test("kube direct opens a shell with KUBECONFIG set", async () => {
  const home = cliHome();
  const r = await cli(["kube", "acme-prod", "eks-main", "--reason", "CHG-1"], home, {
    runner: fakeRunner([["aws sts", { stdout: CALLER_PROD }], ["aws eks describe-cluster", { stdout: EKS_FULL }]]),
  });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.runner.shellCalls[0].label, "acme-prod-eks-main");
  assert.match(r.runner.shellCalls[0].env.KUBECONFIG, /acme-prod-eks-main\.json$/);
});

test("kube ssm-forward tunnels to the API and closes the tunnel on exit", async () => {
  const home = cliHome();
  const r = await cli(["kube", "acme-dev", "eks-dev"], home, {
    runner: fakeRunner([["aws sts", { stdout: CALLER_DEV }], ["aws eks describe-cluster", { stdout: EKS_FULL }]]),
    waitForPort: async () => true,
  });
  assert.equal(r.code, 0, r.err);
  const t = r.runner.backgroundCalls[0];
  assert.match(t.line, /^aws ssm start-session --target i-0fed9876cba543210 --document-name AWS-StartPortForwardingSessionToRemoteHost --parameters host=ABC123\.gr7\.ap-south-1\.eks\.amazonaws\.com,portNumber=443,localPortNumber=(\d+)$/);
  const port = /localPortNumber=(\d+)/.exec(t.line)[1];
  assert.equal(t.stopped, true);
  const cfg = JSON.parse(fs.readFileSync(path.join(home, "state", "acme", "kube", "acme-dev-eks-dev.json"), "utf8"));
  assert.equal(cfg.clusters[0].cluster.server, `https://localhost:${port}`);
  assert.equal(cfg.clusters[0].cluster["tls-server-name"], "ABC123.gr7.ap-south-1.eks.amazonaws.com");
});

test("kube: tunnel that never opens is stopped and reported", async () => {
  const r = await cli(["kube", "acme-dev", "eks-dev"], cliHome(), {
    runner: fakeRunner([["aws sts", { stdout: CALLER_DEV }], ["aws eks describe-cluster", { stdout: EKS_FULL }]]),
    waitForPort: async () => false,
  });
  assert.equal(r.code, 1);
  assert.match(r.err, /tunnel did not open/);
  assert.equal(r.runner.backgroundCalls[0].stopped, true);
  assert.equal(r.runner.shellCalls.length, 0);
});

test("kube: private access off, wrong type, prod without reason", async () => {
  let r = await cli(["kube", "acme-prod", "eks-main", "--reason", "x"], cliHome(), {
    runner: fakeRunner([["aws sts", { stdout: CALLER_PROD }], ["aws eks describe-cluster", { stdout: EKS_FULL.replace('"endpointPrivateAccess":true', '"endpointPrivateAccess":false') }]]),
  });
  assert.equal(r.code, 1);
  assert.match(r.err, /private endpoint access is off/);
  assert.equal((await cli(["kube", "acme-prod", "web-01", "--reason", "x"], cliHome())).code, 2);
  r = await cli(["kube", "acme-prod", "eks-main"], cliHome());
  assert.equal(r.code, 1);
  assert.match(r.err, /reason is required/);
});

// ---------- discover ----------

const discoveryRunner = () => fakeRunner([
  ["aws sts", { stdout: CALLER_PROD }],
  ["aws ec2 describe-instances", { stdout: JSON.stringify({ Reservations: [{ Instances: [
    { InstanceId: "i-0abc1234def567890", PrivateIpAddress: "10.0.1.5", Tags: [{ Key: "Name", Value: "web-01" }] },
    { InstanceId: "i-0bbb2222ccc333444", PrivateIpAddress: "10.0.1.6", Tags: [{ Key: "Name", Value: "Batch Worker" }] },
    { InstanceId: "i-0ddd5555eee666777", PrivateIpAddress: "10.0.1.7" },
  ] }] }) }],
  ["aws ssm describe-instance-information", { stdout: JSON.stringify({ InstanceInformationList: [
    { InstanceId: "i-0abc1234def567890", PingStatus: "Online" },
    { InstanceId: "i-0bbb2222ccc333444", PingStatus: "Online" },
  ] }) }],
  ["aws rds describe-db-instances", { stdout: JSON.stringify({ DBInstances: [
    { DBInstanceIdentifier: "orders", Engine: "postgres", IAMDatabaseAuthenticationEnabled: true,
      Endpoint: { Address: "orders.abcdefghij.ap-south-1.rds.amazonaws.com", Port: 5432 } },
    { DBInstanceIdentifier: "reports", Engine: "mysql", IAMDatabaseAuthenticationEnabled: false,
      MasterUserSecret: { SecretArn: "arn:aws:secretsmanager:ap-south-1:222222222222:secret:rds!db-reports" },
      Endpoint: { Address: "reports.abcdefghij.ap-south-1.rds.amazonaws.com", Port: 3306 } },
    { DBInstanceIdentifier: "ledger-1", DBClusterIdentifier: "ledger", Engine: "aurora-postgresql",
      Endpoint: { Address: "ledger-1.abcdefghij.ap-south-1.rds.amazonaws.com", Port: 5432 } },
  ] }) }],
  ["aws rds describe-db-clusters", { stdout: JSON.stringify({ DBClusters: [
    { DBClusterIdentifier: "ledger", Engine: "aurora-postgresql", Port: 5432, IAMDatabaseAuthenticationEnabled: false,
      Endpoint: "ledger.cluster-abcdefghij.ap-south-1.rds.amazonaws.com" },
  ] }) }],
  ["aws eks list-clusters", { code: 254, stderr: "An error occurred (AccessDeniedException) when calling the ListClusters operation" }],
]);

test("toResourceName: lowercases, cleans and keeps names unique", () => {
  const taken = new Set(["web-01"]);
  assert.equal(w.toResourceName("Batch Worker", taken), "batch-worker");
  assert.equal(w.toResourceName("Batch Worker", taken), "batch-worker-2");
  assert.equal(w.toResourceName("web-01", taken), "web-01-2");
  assert.equal(w.toResourceName("", taken), "resource");
});

test("discover: lists EC2 with SSM status, RDS and Aurora, skips what the role cannot read", async () => {
  const home = cliHome();
  const runner = discoveryRunner();
  const clients = w.loadClientDir(path.join(home, "clients"));
  const { client, account } = w.findAccount(clients, "acme-prod");
  const found = await w.discover({ home, runner, net: fakeNet(), getenv: () => undefined }, client, account);
  assert.deepEqual(found.servers.map((i) => [i.name, i.note, i.added]), [
    ["web-01-2", "", true], ["batch-worker", "", false], ["i-0ddd5555eee666777", "SSM: not managed", false]]);
  assert.deepEqual(found.databases.map((i) => [i.name, i.resource.db_auth, i.added]), [["ledger", "secret", false], ["orders", undefined, true], ["reports", "secret", false]]);
  assert.equal(found.clusters.length, 0);
  assert.match(found.problems.join(), /EKS: An error occurred \(AccessDeniedException\)/);
  for (const c of runner.calls.filter((c) => !c.line.startsWith("aws sts"))) assert.match(c.line, /--output json$/);
  assert.deepEqual(found.databases[2].resource,
    { name: "reports", type: "rds", account: "acme-prod", endpoint: "reports.abcdefghij.ap-south-1.rds.amazonaws.com", port: 3306, engine: "mysql",
      db_auth: "secret", secret_id: "arn:aws:secretsmanager:ap-south-1:222222222222:secret:rds!db-reports" });
});

test("discover: needs a signed-in account", async () => {
  const home = cliHome();
  const runner = fakeRunner([["aws sts", { code: 255, stderr: "Unable to locate credentials" }]]);
  const { code, err } = await cli(["discover", "acme-prod"], home, { runner });
  assert.equal(code, 1);
  assert.match(err, /sign in to acme-prod first/);
});

test("cli discover prints new resources ready to paste, and they validate", async () => {
  const home = cliHome();
  const { code, out, err } = await cli(["discover", "acme-prod"], home, { runner: discoveryRunner() });
  assert.equal(code, 0, err);
  assert.match(out, /Found 3 servers, 3 databases and 0 Kubernetes clusters in acme-prod; 4 not yet in your profile/);
  assert.match(out, /Note: i-0ddd5555eee666777: SSM: not managed/);
  assert.match(err, /skipped EKS/);
  assert.doesNotMatch(out, /i-0abc1234def567890/);
  // ledger has no IAM auth and no managed secret, so it asks to fill one in.
  assert.match(out, /name: "ledger"[\s\S]*?secret_id: "" {2}# fill in/);
  const block = out.slice(out.indexOf("  - name:")).replace('secret_id: ""', 'secret_id: "prod/ledger"');
  const file = path.join(home, "clients", "acme.yaml");
  fs.appendFileSync(file, block);
  const clients = w.loadClientDir(path.join(home, "clients"));
  assert.equal(clients[0].resources.filter((r) => r.name === "batch-worker").length, 1);
});

test("ui: POST /api/discover returns what the account has", async () => {
  const home = cliHome();
  const r = await api2(home, "POST", "/api/discover", { account: "acme-prod" }, discoveryRunner());
  assert.equal(r.status, 200);
  assert.equal(r.body.servers.length, 3);
  const bad = await api2(home, "POST", "/api/discover", { account: "nope" }, discoveryRunner());
  assert.equal(bad.status, 404);
});

// ---------- bastion host ----------

test("bastion: ssm-forward resources default to the account's bastion host", () => {
  const base = MINIMAL.replace('region: eu-west-1', 'region: eu-west-1\n    bastion: i-0fed9876cba543210');
  const c = w.parseClient(base + `resources:
  - name: db
    type: rds
    account: acme-dev
    endpoint: db.example.internal
    port: 5432
    mode: ssm-forward
  - name: db2
    type: rds
    account: acme-dev
    endpoint: db2.example.internal
    port: 5432
    mode: ssm-forward
    via: i-0aaa1111bbb222333
`);
  assert.equal(c.resources[0].via, "i-0fed9876cba543210");
  assert.equal(c.resources[1].via, "i-0aaa1111bbb222333");
  assert.throws(() => w.parseClient(MINIMAL + `resources:
  - name: db
    type: rds
    account: acme-dev
    endpoint: db.example.internal
    port: 5432
    mode: ssm-forward
`), /or set a bastion on the account/);
  assert.throws(() => w.parseClient(MINIMAL.replace('region: eu-west-1', 'region: eu-west-1\n    bastion: not-an-id')), /bastion "not-an-id" is not an EC2/);
});

test("bastion: saved from the UI and written to the client file", async () => {
  const home = tmp();
  const body = JSON.parse(JSON.stringify(NEW_CLIENT));
  body.accounts[0].bastion = "i-0fed9876cba543210";
  const r = await api2(home, "PUT", "/api/client", { client: body });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.match(fs.readFileSync(path.join(home, "clients", "globex.yaml"), "utf8"), /bastion: "i-0fed9876cba543210"/);
});

// ---------- Azure and Google Cloud ----------

const MULTI = path.join(__dirname, "..", "examples", "globex-multicloud.yaml");
function multiHome() {
  const home = tmp();
  fs.mkdirSync(path.join(home, "clients"));
  fs.copyFileSync(MULTI, path.join(home, "clients", "globex.yaml"));
  return home;
}
const AZ_ACCOUNT = JSON.stringify({ id: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", tenantId: "9f8e7d6c-5b4a-3928-1706-f5e4d3c2b1a0", user: { name: "dev@globex.com" } });
const cloudRunner = (extra = []) => fakeRunner([
  ...extra,
  ["az account show", { stdout: AZ_ACCOUNT }],
  ["az version", { stdout: JSON.stringify({ "azure-cli": "2.67.0" }) }],
  ["az extension list", { stdout: JSON.stringify([{ name: "bastion" }, { name: "ssh" }]) }],
  ["gcloud auth print-access-token", { stdout: "ya29.token\n" }],
  ["gcloud config get-value account", { stdout: "dev@globex.com\n" }],
  ["gcloud version", { stdout: JSON.stringify({ "Google Cloud SDK": "502.0.0" }) }],
], ["az", "gcloud", "kubectl", "kubelogin", "gke-gcloud-auth-plugin"]);
const parseMulti = (extra) => w.parseClient(fs.readFileSync(MULTI, "utf8") + (extra || ""));

test("multicloud: Azure and GCP accounts validate without an auth block", () => {
  const c = parseMulti();
  assert.equal(c.accounts.length, 2);
  assert.equal(c.auth, undefined);
  assert.match(w.clientToYaml(c), /cloud: "azure"/);
  assert.doesNotMatch(w.clientToYaml(c), /^auth:/m);
  assert.deepEqual(w.parseClient(w.clientToYaml(c)).resources, c.resources);
});

test("multicloud: wrong types, keys and missing fields are reported", () => {
  const bad = (extra, re) => assert.throws(() => parseMulti(extra), re);
  bad(`  - name: x\n    type: ec2\n    account: globex-gcp-dev\n    instance_id: i-0abc1234def567890\n`, /type ec2 does not belong in gcp account globex-gcp-dev/);
  bad(`  - name: x\n    type: gke\n    account: globex-gcp-dev\n    cluster: c1\n`, /location \(the cluster's region or zone\) is required/);
  bad(`  - name: x\n    type: gcp-vm\n    account: globex-gcp-dev\n    instance: x\n    zone: europe-west2-a\n    mode: ssm-forward\n`, /mode does not apply to gcp-vm/);
  bad(`  - name: x\n    type: azure-vm\n    account: globex-azure-prod\n    resource_id: /subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/x\n`,
    /resource_id is in subscription 11111111-2222-3333-4444-555555555555/);
  assert.throws(() => w.parseClient(fs.readFileSync(MULTI, "utf8").replace(/\r\n/g, "\n").replace("    bastion: bas-globex-hub            # Azure Bastion (Standard or Premium, native client on)\n    bastion_group: rg-network-hub      # its resource group\n", "    region: eu-west-1\n")),
    /region does not apply to azure accounts[\s\S]*app-01\): account globex-azure-prod needs bastion and bastion_group/);
  assert.throws(() => w.parseClient(MINIMAL.replace("auth:\n  method: sts\n", "")), /auth is required/);
});

test("login azure: az login for the client's tenant in an isolated config folder", async () => {
  const home = multiHome();
  const runner = cloudRunner();
  const { code, out } = await cli(["login", "globex-azure-prod"], home, { runner });
  assert.equal(code, 0);
  assert.equal(runner.interactiveCalls[0].line, "az login --tenant globex.onmicrosoft.com --output none");
  assert.equal(runner.interactiveCalls[0].env.AZURE_CONFIG_DIR, path.join(home, "state", "globex", "azure"));
  assert.equal(runner.interactiveCalls[0].env.AZURE_CLIENT_SECRET, null);
  assert.match(runner.calls.find((c) => c.line.startsWith("az account show")).line, /--subscription 0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/);
  assert.match(out, /Signed in to globex-azure-prod as dev@globex.com/);
});

test("login gcp --device-code: gcloud auth login without a browser, isolated config", async () => {
  const home = multiHome();
  const runner = cloudRunner();
  const { code } = await cli(["login", "globex-gcp-dev", "--device-code"], home, { runner });
  assert.equal(code, 0);
  assert.equal(runner.interactiveCalls[0].line, "gcloud auth login --no-launch-browser --brief");
  assert.equal(runner.interactiveCalls[0].env.CLOUDSDK_CONFIG, path.join(home, "state", "globex", "gcloud"));
  assert.equal(runner.interactiveCalls[0].env.CLOUDSDK_CORE_PROJECT, "globex-dev-4821");
});

test("whoami azure: a different tenant or a missing sign-in is reported", async () => {
  const home = multiHome();
  const c = w.loadClientDir(path.join(home, "clients"))[0];
  const acct = c.accounts[0];
  const deps = (runner) => ({ home, runner, net: fakeNet(), getenv: () => undefined });
  const notIn = await w.whoAmI(deps(fakeRunner([["az account show", { code: 1, stderr: "ERROR: Please run 'az login' to setup account." }]], ["az"])), c, acct);
  assert.deepEqual(notIn, { ok: false, reason: "not signed in" });
  const acct2 = { ...acct, tenant: "11111111-2222-3333-4444-555555555555" };
  const other = await w.whoAmI(deps(cloudRunner()), c, acct2);
  assert.match(other.reason, /signed in to tenant 9f8e7d6c/);
});

test("ssh azure-vm: Bastion native client with Entra ID, prod needs a reason", async () => {
  const home = multiHome();
  const runner = cloudRunner();
  const none = await cli(["ssh", "globex-azure-prod", "app-01"], home, { runner });
  assert.equal(none.code, 1);
  assert.equal(runner.interactiveCalls.length, 0);
  const { code } = await cli(["ssh", "globex-azure-prod", "app-01", "--reason", "CHG-7"], home, { runner });
  assert.equal(code, 0);
  assert.equal(runner.interactiveCalls[0].line, "az network bastion ssh --name bas-globex-hub --resource-group rg-network-hub --target-resource-id " +
    "/subscriptions/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/app-01 " +
    "--subscription 0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0 --auth-type AAD");
  const audit = fs.readFileSync(path.join(home, "audit.log"), "utf8");
  assert.match(audit, /"resource":"app-01","action":"ssh","reason":"CHG-7"/);
});

test("ssh gcp-vm: gcloud compute ssh through IAP", async () => {
  const home = multiHome();
  const runner = cloudRunner();
  const { code } = await cli(["ssh", "globex-gcp-dev", "worker-01"], home, { runner });
  assert.equal(code, 0);
  assert.equal(runner.interactiveCalls[0].line, "gcloud compute ssh worker-01 --zone europe-west2-a --project globex-dev-4821 --tunnel-through-iap");
});

test("kube gke: internal-IP kubeconfig, shell keeps the client's gcloud config", async () => {
  const home = multiHome();
  const runner = cloudRunner([["gcloud container clusters get-credentials", {}]]);
  const { code } = await cli(["kube", "globex-gcp-dev", "gke-dev"], home, { runner });
  assert.equal(code, 0);
  const call = runner.calls.find((c) => c.line.startsWith("gcloud container clusters get-credentials"));
  assert.equal(call.line, "gcloud container clusters get-credentials gke-globex-dev --location europe-west2 --project globex-dev-4821 --internal-ip");
  const file = path.join(home, "state", "globex", "kube", "globex-gcp-dev-gke-dev.yaml");
  assert.equal(call.env.KUBECONFIG, file);
  assert.equal(runner.shellCalls[0].env.KUBECONFIG, file);
  assert.equal(runner.shellCalls[0].env.CLOUDSDK_CONFIG, path.join(home, "state", "globex", "gcloud"));
  assert.equal(runner.shellCalls[0].env.USE_GKE_GCLOUD_AUTH_PLUGIN, "True");
});

test("kube aks --print: get-credentials to its own file, then kubelogin", async () => {
  const home = multiHome();
  const runner = cloudRunner([["az aks get-credentials", {}], ["kubelogin convert-kubeconfig", {}]]);
  const { code, out } = await cli(["kube", "globex-azure-prod", "aks-prod", "--reason", "INC-1", "--print"], home, { runner });
  assert.equal(code, 0);
  const file = path.join(home, "state", "globex", "kube", "globex-azure-prod-aks-prod.yaml");
  assert.ok(runner.calls.some((c) => c.line === `az aks get-credentials --resource-group rg-aks --name aks-globex-prod --subscription 0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0 --file ${file} --overwrite-existing --output none`));
  assert.ok(runner.calls.some((c) => c.line === `kubelogin convert-kubeconfig -l azurecli --kubeconfig ${file}`));
  assert.match(out, /AZURE_CONFIG_DIR/);
  assert.equal(runner.shellCalls.length, 0);
});

test("db azure-db with token: Entra ID token copied, never printed", async () => {
  const home = multiHome();
  const runner = cloudRunner([["az account get-access-token", { stdout: "eyJ0eXAiOiJKV1Q.secret\n" }]]);
  let copied = "";
  const { code, out } = await cli(["db", "globex-azure-prod", "orders-pg", "--reason", "INC-2"], home,
    { runner, copyToClipboard: async (t) => { copied = t; return true; } });
  assert.equal(code, 0);
  assert.equal(copied, "eyJ0eXAiOiJKV1Q.secret");
  assert.doesNotMatch(out, /eyJ0eXAi/);
  assert.match(out, /Host: orders-pg.postgres.database.azure.com/);
  assert.match(runner.calls.find((c) => c.line.startsWith("az account get-access-token")).line, /--resource-type oss-rdbms/);
});

test("doctor azure: tools, extensions, Bastion native client, VM state", async () => {
  const home = multiHome();
  const runner = cloudRunner([
    ["az network bastion show", { stdout: JSON.stringify({ sku: { name: "Basic" }, enableTunneling: false, dnsName: "bst-1.bastion.azure.com" }) }],
    ["az vm get-instance-view", { stdout: JSON.stringify({ instanceView: { statuses: [{ code: "PowerState/running", displayStatus: "VM running" }] },
      resources: [{ name: "AADSSHLoginForLinux" }] }) }],
  ]);
  const { code, out } = await cli(["doctor", "globex-azure-prod", "app-01"], home, { runner });
  assert.equal(code, 1);
  assert.match(out, /\[PASS\] Azure CLI: version 2.67.0/);
  assert.match(out, /\[PASS\] az extension bastion/);
  assert.match(out, /\[PASS\] Credentials: signed in as dev@globex.com/);
  assert.match(out, /\[FAIL\] Native client support: SKU Basic, native client off/);
  assert.match(out, /\[PASS\] Power state: VM running/);
  assert.match(out, /\[PASS\] Entra ID SSH sign-in/);
});

test("doctor gcp: private GKE endpoint and a stopped VM", async () => {
  const home = multiHome();
  const runner = cloudRunner([
    ["gcloud container clusters describe", { stdout: JSON.stringify({ status: "RUNNING", currentMasterVersion: "1.31.2", privateClusterConfig: { privateEndpoint: "10.30.0.2" } }) }],
    ["gcloud compute instances describe", { stdout: JSON.stringify({ status: "TERMINATED" }) }],
  ]);
  const net = { async lookup(h) { return h === "10.30.0.2" ? ["10.30.0.2"] : h === "10.20.0.5" ? ["10.20.0.5"] : ["142.250.1.1"]; }, async dial() {} };
  const { out } = await cli(["doctor", "globex-gcp-dev"], home, { runner, net });
  assert.match(out, /\[PASS\] Google Cloud CLI: version 502.0.0/);
  assert.match(out, /\[PASS\] gke-gcloud-auth-plugin/);
  assert.match(out, /\[PASS\] tunnel.cloudproxy.app: public IP/);
  assert.match(out, /\[FAIL\] Status: TERMINATED/);
  assert.match(out, /\[PASS\] Cluster lookup: RUNNING, Kubernetes 1.31.2/);
  assert.match(out, /\[PASS\] 10.30.0.2: private IP 10.30.0.2, port 443 reachable/);
  assert.match(out, /\[PASS\] 10.20.0.5: private IP 10.20.0.5, port 5432 reachable/);
});

test("discover gcp: VMs, private Cloud SQL and GKE, ready to add", async () => {
  const home = multiHome();
  const runner = cloudRunner([
    ["gcloud compute instances list", { stdout: JSON.stringify([
      { name: "worker-01", zone: "https://www.googleapis.com/compute/v1/projects/p/zones/europe-west2-a", status: "RUNNING" },
      { name: "win-01", zone: "projects/p/zones/europe-west2-b", status: "RUNNING", disks: [{ licenses: ["projects/windows-cloud/global/licenses/windows-server-2022-dc"] }] },
    ]) }],
    ["gcloud sql instances list", { stdout: JSON.stringify([
      { name: "billing", databaseVersion: "MYSQL_8_0", ipAddresses: [{ type: "PRIVATE", ipAddress: "10.20.0.9" }] },
      { name: "public-only", databaseVersion: "POSTGRES_15", ipAddresses: [{ type: "PRIMARY", ipAddress: "34.1.1.1" }] },
    ]) }],
    ["gcloud container clusters list", { code: 1, stderr: "ERROR: (gcloud.container.clusters.list) PERMISSION_DENIED" }],
  ]);
  const { code, out, err } = await cli(["discover", "globex-gcp-dev"], home, { runner });
  assert.equal(code, 0, err);
  assert.match(out, /Found 2 servers, 1 databases and 0 Kubernetes clusters in globex-gcp-dev; 2 not yet in your profile/);
  assert.match(err, /skipped Cloud SQL public-only: no private IP/);
  assert.match(err, /skipped GKE: ERROR/);
  assert.match(out, /name: "win-01"\n    type: "gcp-vm"\n    account: "globex-gcp-dev"\n    instance: "win-01"\n    zone: "europe-west2-b"\n    os: "windows"/);
  assert.match(out, /endpoint: "10.20.0.9"\n    port: 3306\n    engine: "mysql"/);
  fs.appendFileSync(path.join(home, "clients", "globex.yaml"), out.slice(out.indexOf("  - name:")));
  assert.equal(w.loadClientDir(path.join(home, "clients"))[0].resources.length, 11);
});

test("ui: Azure and GCP clients save without auth, sign in and connect through the UI", async () => {
  const home = tmp();
  const c = parseMulti();
  const save = await api2(home, "PUT", "/api/client", { client: JSON.parse(JSON.stringify({ client: c.client, accounts: c.accounts, resources: c.resources })) });
  assert.equal(save.status, 200, JSON.stringify(save.body));
  const list = await api2(home, "GET", "/api/clients");
  assert.equal(list.body.clients[0].auth, "");
  await withUI2(home, async (post, launched) => {
    const login = await post("/api/login", { account: "globex-gcp-dev" });
    assert.equal(login.status, 200);
    assert.deepEqual(launched[0].args, ["login", "globex-gcp-dev", "--pause"]);
    const conn = await post("/api/connect", { account: "globex-gcp-dev", resource: "gke-dev" });
    assert.equal(conn.body.action, "kube");
    assert.deepEqual(launched[1].args, ["kube", "globex-gcp-dev", "gke-dev", "--audited", "--pause"]);
  });
});

test("version prints the file's SHA-256 for comparing with release checksums", async () => {
  const { code, out } = await cli(["version"], tmp());
  assert.equal(code, 0);
  const sum = require("node:crypto").createHash("sha256").update(fs.readFileSync(path.join(__dirname, "..", "wayfinder.cjs"))).digest("hex");
  assert.equal(out, `wayfinder ${w.VERSION}\nsha256 ${sum}  wayfinder.cjs\n`);
});

// ---------- terminal and shell choice ----------

const finder = (have, files = []) => { const f = (n) => have[n] || null; f.exists = (p) => files.includes(p); return f; };
const winEnv = (k) => ({ ProgramFiles: "C:\\Program Files", ComSpec: "C:\\Windows\\system32\\cmd.exe", LOCALAPPDATA: "C:\\Users\\dev\\AppData\\Local" })[k];

test("planShell windows: auto prefers PowerShell 7, cmd and Git Bash work, missing ones are reported", () => {
  const all = finder({ pwsh: "C:\\pwsh.exe", powershell: "C:\\ps.exe", git: "D:\\Tools\\Git\\cmd\\git.exe" }, ["D:\\Tools\\Git\\bin\\bash.exe"]);
  assert.equal(w.planShell("win32", "auto", "acme-prod-eks", all, winEnv).file, "C:\\pwsh.exe");
  assert.match(w.planShell("win32", "powershell", "x", all, winEnv).args.join(" "), /function global:prompt/);
  assert.equal(w.planShell("win32", "auto", "x", finder({}), winEnv).file, "C:\\Windows\\system32\\cmd.exe");
  assert.deepEqual(w.planShell("win32", "cmd", "acme-prod-eks", all, winEnv).args, ["/k", "title wayfinder: acme-prod-eks& prompt $E[1;36m[acme-prod-eks]$E[0m $P$G"]);
  const gb = w.planShell("win32", "git-bash", "x", all, winEnv);
  assert.equal(gb.file, "D:\\Tools\\Git\\bin\\bash.exe");
  assert.equal(gb.env.CHERE_INVOKING, "1");
  const gbDefault = w.planShell("win32", "git-bash", "x", finder({}, ["C:\\Program Files\\Git\\bin\\bash.exe"]), winEnv);
  assert.equal(gbDefault.file, "C:\\Program Files\\Git\\bin\\bash.exe");
  assert.throws(() => w.planShell("win32", "git-bash", "x", finder({}), winEnv), /Git Bash was not found/);
  assert.throws(() => w.planShell("win32", "pwsh", "x", finder({}), winEnv), /PowerShell 7/);
  assert.match(w.planShell("win32", "pwsh", "a'b;c", all, winEnv).args[3], /\[abc\]/);
});

test("planShell mac and linux: login shell by default, bash or zsh on request", () => {
  assert.equal(w.planShell("linux", "auto", "x", finder({}), (k) => (k === "SHELL" ? "/usr/bin/fish" : undefined)).file, "/usr/bin/fish");
  assert.deepEqual(w.planShell("darwin", "zsh", "x", finder({ zsh: "/bin/zsh" })), { file: "/bin/zsh", args: ["-i"], env: {} });
  assert.throws(() => w.planShell("linux", "zsh", "x", finder({})), /zsh is not installed/);
});

test("planShell windows: WSL opens bash in the chosen distribution with Wayfinder's startup file", () => {
  const env = (k) => ({ ...{ TEMP: "C:\\Users\\Jo Smith\\AppData\\Local\\Temp" } })[k] || winEnv(k);
  const plan = w.planShell("win32", "wsl", "acme-prod-eks", finder({ wsl: "C:\\Windows\\System32\\wsl.exe" }), env, { wslDistro: "Ubuntu-22.04" });
  assert.equal(plan.file, "C:\\Windows\\System32\\wsl.exe");
  assert.deepEqual(plan.args, ["--distribution", "Ubuntu-22.04", "--cd", "~", "--exec", "bash", "-c", 'exec bash --rcfile "$WAYFINDER_RCFILE" -i']);
  assert.equal(plan.env.WAYFINDER_RCFILE, "C:\\Users\\Jo Smith\\AppData\\Local\\Temp\\wayfinder-wsl.bashrc");
  assert.equal(plan.files[plan.env.WAYFINDER_RCFILE], w.WSL_BASHRC);
  assert.equal(plan.wsl, true);
  // Default distribution: no --distribution flag.
  assert.equal(w.planShell("win32", "wsl", "x", finder({ wsl: "wsl.exe" }), env).args[0], "--cd");
  assert.throws(() => w.planShell("win32", "wsl", "x", finder({}), env), /WSL was not found/);
  assert.throws(() => w.planShell("win32", "wsl", "x", finder({ wsl: "wsl.exe" }), env, { wslDistro: "a b&c" }), /not a WSL distribution/);
  // The startup file sends the cloud tools to the Windows programs and keeps the user's bashrc.
  assert.match(w.WSL_BASHRC, /kubectl\(\) \{ kubectl\.exe "\$@"; \}/);
  assert.match(w.WSL_BASHRC, /\. ~\/\.bashrc/);
  assert.match(w.WSL_BASHRC, /cmd\.exe \/d \/c az "\$@"/);
  assert.doesNotMatch(w.WSL_BASHRC, /\r/);
});

test("wslenvFor shares Wayfinder's variables with WSL, translating paths, and keeps an existing WSLENV", () => {
  assert.equal(w.wslenvFor(["KUBECONFIG", "WAYFINDER_CONTEXT", "CLOUDSDK_CONFIG", "USE_GKE_GCLOUD_AUTH_PLUGIN"]),
    "KUBECONFIG/p:WAYFINDER_CONTEXT:CLOUDSDK_CONFIG/p:USE_GKE_GCLOUD_AUTH_PLUGIN");
  assert.equal(w.wslenvFor(["KUBECONFIG", "WAYFINDER_RCFILE"], "USERPROFILE/p:KUBECONFIG/p"), "USERPROFILE/p:KUBECONFIG/p:WAYFINDER_RCFILE/p");
});

test("WSL distributions: listed from wsl.exe's UTF-16 output, saved per laptop", () => {
  const raw = Buffer.from("\uFEFFUbuntu\r\ndocker-desktop\r\nDebian\r\n\r\n", "utf16le");
  assert.deepEqual(w.parseWslList(raw), ["Ubuntu", "Debian"]);
  assert.deepEqual(w.parseWslList(Buffer.from("Ubuntu-24.04\n")), ["Ubuntu-24.04"]);
  const home = cliHome();
  assert.equal(w.saveSettings(home, { shell: "wsl", wsl_distro: "Ubuntu" }, "win32").wsl_distro, "Ubuntu");
  assert.equal(w.saveSettings(home, { wsl_distro: "default" }, "win32").wsl_distro, "");
  assert.throws(() => w.saveSettings(home, { wsl_distro: "x;calc" }, "win32"), /wsl_distro must be/);
  assert.throws(() => w.saveSettings(home, { shell: "wsl" }, "linux"), /shell must be one of/);
  const view = w.settingsView(home, "win32", finder({ wsl: "wsl.exe" }), () => ["Ubuntu"]);
  assert.deepEqual(view.wslDistros, ["Ubuntu"]);
  assert.equal(view.shell.find((c) => c.value === "wsl").found, true);
  assert.equal(w.settingsView(home, "win32", finder({ wsl: "wsl.exe" }), () => []).shell.find((c) => c.value === "wsl").found, false);
});

test("planTerminal: default console, Windows Terminal, iTerm2 and Linux terminals", () => {
  const args = ["ssh", "acme-prod", "web-01", "--audited", "--pause"];
  const auto = w.planTerminal("win32", "auto", "C:\\node.exe", "C:\\wf\\wayfinder.cjs", args, "C:\\Users\\dev\\.wayfinder", finder({}));
  assert.equal(auto.verbatim, true);
  assert.equal(auto.args[3], '"start "Wayfinder" "C:\\node.exe" "C:\\wf\\wayfinder.cjs" "ssh" "acme-prod" "web-01" "--audited" "--pause""');
  const wt = w.planTerminal("win32", "windows-terminal", "C:\\node.exe", "C:\\wf\\wayfinder.cjs", args, "C:\\Users\\dev\\.wayfinder", finder({ wt: "C:\\wt.exe" }));
  assert.equal(wt.file, "C:\\wt.exe");
  assert.deepEqual(wt.args, ["-w", "new", "new-tab", "--title", "Wayfinder", "--suppressApplicationTitle", "C:\\node.exe", "C:\\wf\\wayfinder.cjs", "--home", "C:\\Users\\dev\\.wayfinder", ...args]);
  assert.throws(() => w.planTerminal("win32", "windows-terminal", "n", "s", args, "h", finder({})), /Windows Terminal \(wt.exe\) was not found/);
  const iterm = w.planTerminal("darwin", "iterm", "/usr/local/bin/node", "/Users/dev/wayfinder.cjs", args, "/Users/dev/.wayfinder", finder({}));
  assert.match(iterm.args.join(" "), /iTerm[\s\S]*write text "WAYFINDER_HOME='\/Users\/dev\/.wayfinder' '\/usr\/local\/bin\/node' '\/Users\/dev\/wayfinder.cjs' ssh acme-prod/);
  assert.match(w.planTerminal("darwin", "auto", "n", "s", args, "h", finder({})).args[1], /application "Terminal"/);
  assert.deepEqual(w.planTerminal("linux", "gnome-terminal", "n", "s", args, "h", finder({ "gnome-terminal": "/usr/bin/gnome-terminal" })).args, ["--title", "Wayfinder", "--", "n", "s", ...args]);
  assert.deepEqual(w.planTerminal("linux", "auto", "n", "s", args, "h", finder({ xterm: "/usr/bin/xterm" })), { file: "/usr/bin/xterm", args: ["-e", "n", "s", ...args], verbatim: false });
  assert.throws(() => w.planTerminal("linux", "auto", "n", "s", args, "h", finder({})), /no terminal program found/);
});

test("settings: saved per laptop, only known choices accepted", async () => {
  const home = cliHome();
  const ENVS = [{ name: "dev" }, { name: "test" }, { name: "uat" }, { name: "staging" }, { name: "prod", prod: true }];
  assert.deepEqual(w.loadSettings(home), { terminal: "auto", shell: "auto", wsl_distro: "", kube_prompt: "short", wt_window: "tabs", wt_reuse: "switch", environments: ENVS, groups: null, doctor_on_start: true });
  assert.deepEqual(w.saveSettings(home, { shell: "git-bash", terminal: "windows-terminal" }, "win32"), { terminal: "windows-terminal", shell: "git-bash", wsl_distro: "", kube_prompt: "short", wt_window: "tabs", wt_reuse: "switch", environments: ENVS, groups: null, doctor_on_start: true });
  assert.equal(w.saveSettings(home, { kube_prompt: "full" }).kube_prompt, "full");
  assert.throws(() => w.saveSettings(home, { kube_prompt: "fancy" }), /kube_prompt must be one of: short, full, off/);
  w.saveSettings(home, { kube_prompt: "short" });
  assert.throws(() => w.saveSettings(home, { shell: "git-bash" }, "linux"), /shell must be one of: auto, bash, zsh/);
  assert.throws(() => w.saveSettings(home, { terminal: "calc.exe" }, "win32"), /terminal must be one of/);
  const view = w.settingsView(home, "win32", finder({ wt: "C:\\wt.exe" }), () => []);
  assert.equal(view.settings.shell, "git-bash");
  assert.deepEqual(view.terminal.map((c) => [c.value, c.found]), [["auto", true], ["windows-terminal", true], ["console", true]]);
  assert.equal(view.shell.find((c) => c.value === "pwsh").found, false);
});

test("settings: environments list is editable and decides production", async () => {
  const home = cliHome();
  const saved = w.saveSettings(home, { environments: [{ name: " QA " }, { name: "dr", prod: true }, { name: "production" }] });
  assert.deepEqual(saved.environments, [{ name: "qa" }, { name: "dr", prod: true }, { name: "production", prod: true }]);
  assert.deepEqual(w.loadSettings(home).environments, saved.environments);
  assert.throws(() => w.saveSettings(home, { environments: [] }), /at least one/);
  assert.throws(() => w.saveSettings(home, { environments: [{ name: "a b" }] }), /lowercase/);
  assert.throws(() => w.saveSettings(home, { environments: [{ name: "qa" }, { name: "QA" }] }), /listed twice/);
  // A broken list in the file falls back to the defaults.
  fs.writeFileSync(path.join(home, "settings.json"), JSON.stringify({ environments: "nope" }));
  assert.equal(w.loadSettings(home).environments.find((e) => e.prod).name, "prod");
});

test("settings: groups list keeps case, rejects repeats, and learns from saved clients", async () => {
  const home = tmp();
  assert.equal(w.loadSettings(home).groups, null);
  assert.deepEqual(w.saveSettings(home, { groups: ["  Web   tier ", "Data"] }).groups, ["Web tier", "Data"]);
  assert.throws(() => w.saveSettings(home, { groups: ["Data", "data"] }), /listed twice/);
  assert.throws(() => w.saveSettings(home, { groups: ["x".repeat(41)] }), /1-40 characters/);
  assert.deepEqual(w.saveSettings(home, { groups: [] }).groups, []);
  // Never saved: the first client saved seeds the list with every group in use.
  const fresh = tmp();
  let r = await api2(fresh, "PUT", "/api/client", { client: { ...NEW_CLIENT, resources: [{ ...NEW_CLIENT.resources[0], group: "Billing" }] } });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(w.loadSettings(fresh).groups, ["Billing"]);
  // A group removed from the list stays out when the client is saved again
  // unchanged, and a new group a client starts using is added.
  w.saveSettings(fresh, { groups: ["Web"] });
  r = await api2(fresh, "PUT", "/api/client", { client: { ...NEW_CLIENT, resources: [{ ...NEW_CLIENT.resources[0], group: "Billing" }] }, original: "globex" });
  assert.deepEqual(w.loadSettings(fresh).groups, ["Web"]);
  r = await api2(fresh, "PUT", "/api/client", { client: { ...NEW_CLIENT, resources: [{ ...NEW_CLIENT.resources[0], group: "Payments" }] }, original: "globex" });
  assert.deepEqual(w.loadSettings(fresh).groups, ["Web", "Payments"]);
  assert.deepEqual(w.groupsInUse([{ resources: [{ group: "b" }, { group: "A" }, { group: "a" }, {}] }]), ["A", "b"]);
});

test("ui: an environment marked production asks for a reason", async () => {
  const home = cliHome();
  w.saveSettings(home, { environments: [{ name: "dev", prod: true }, { name: "prod" }] });
  await withUI2(home, async (post) => {
    const r = await post("/api/connect", { account: "acme-dev", resource: "billing-db" });
    assert.equal(r.status, 400);
    assert.equal(r.body.needsReason, true);
  });
});

test("cli settings shows and sets choices; kube opens the chosen shell, --shell overrides it", async () => {
  const home = cliHome();
  const shown = await cli(["settings"], home);
  assert.equal(shown.code, 0);
  assert.match(shown.out, /terminal: auto\n {2}\* auto/);
  const other = process.platform === "win32" ? "cmd" : "bash";
  const set = await cli(["settings", "shell", other], home);
  assert.equal(set.code, 0, set.err);
  assert.equal(w.loadSettings(home).shell, other);
  assert.equal((await cli(["settings", "shell", "nope"], home)).code, 2);
  const eksRunner = () => fakeRunner([["aws sts", { stdout: CALLER_PROD }], ["aws eks describe-cluster", { stdout: EKS_FULL }]]);
  let r = await cli(["kube", "acme-prod", "eks-main", "--reason", "INC-1"], home, { runner: eksRunner() });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.runner.shellCalls[0].choice, other);
  r = await cli(["kube", "acme-prod", "eks-main", "--reason", "INC-1", "--shell", "auto"], home, { runner: eksRunner() });
  assert.equal(r.runner.shellCalls[0].choice, "auto");
  // The saved WSL distribution goes to the shell; wsl-distro default clears it.
  assert.equal((await cli(["settings", "wsl-distro", "Ubuntu"], home)).code, 0);
  r = await cli(["kube", "acme-prod", "eks-main", "--reason", "INC-1"], home, { runner: eksRunner() });
  assert.equal(r.runner.shellCalls[0].wslDistro, "Ubuntu");
  assert.equal((await cli(["settings", "wsl-distro", "default"], home)).code, 0);
  assert.equal(w.loadSettings(home).wsl_distro, "");
  assert.equal((await cli(["settings", "wsl-distro", "bad name"], home)).code, 2);
  assert.equal((await cli(["kube", "acme-prod", "eks-main", "--shell", "fish"], home)).code, 2);
});

test("ui: settings API, and Connect opens the chosen terminal", async () => {
  const home = cliHome();
  const got = await api2(home, "GET", "/api/settings");
  assert.equal(got.status, 200);
  assert.equal(got.body.settings.terminal, "auto");
  const term = got.body.terminal[got.body.terminal.length - 1].value;
  const put = await api2(home, "PUT", "/api/settings", { terminal: term });
  assert.equal(put.status, 200);
  assert.equal(put.body.settings.terminal, term);
  assert.equal((await api2(home, "PUT", "/api/settings", { terminal: "evil" })).status, 400);
  await withUI2(home, async (post, launched) => {
    const r = await post("/api/connect", { account: "acme-dev", resource: "eks-dev" });
    assert.equal(r.status, 200);
    assert.equal(launched[0].choice, term);
  });
});

test("WSL kube connections open in Windows Terminal with the distribution's profile", () => {
  const settings = { terminal: "auto", shell: "wsl", wsl_distro: "", environments: [] };
  const profiles = [{ name: "Windows PowerShell" }, { name: "Ubuntu-22.04", source: "Windows.Terminal.Wsl" },
    { name: "Ubuntu 24.04 LTS", source: "CanonicalGroupLimited.Ubuntu24.04LTS_79rhkp1fndgsc" }, { name: "My Deb", commandline: "wsl.exe -d Debian" }];
  const wt = { defaultDistro: () => "Ubuntu-22.04", profiles: () => profiles };
  const have = finder({ wt: "C:\\wt.exe" });
  const win = w.windowFor(settings, "kube", "win32", have, wt);
  assert.deepEqual([win.choice, win.options, win.note], ["windows-terminal", { profile: "Ubuntu-22.04" }, 'Windows Terminal, profile "Ubuntu-22.04"']);
  assert.equal(w.windowFor({ ...settings, wsl_distro: "Ubuntu-24.04" }, "kube", "win32", have, wt).options.profile, "Ubuntu 24.04 LTS");
  assert.equal(w.windowFor({ ...settings, wsl_distro: "Debian" }, "kube", "win32", have, wt).options.profile, "My Deb");
  assert.equal(w.windowFor({ ...settings, wsl_distro: "Alpine" }, "kube", "win32", have, wt).options.profile, "");
  assert.equal(w.windowFor({ ...settings, wsl_distro: "Alpine" }, "kube", "win32", have, { ...wt, profiles: () => [] }).options.profile, "Alpine");
  // Other connections, other shells, or no Windows Terminal: the chosen window.
  // auto: Windows Terminal (tabs in one window) when installed, else the console.
  assert.deepEqual(w.windowFor(settings, "ssh", "win32", have, wt), { choice: "windows-terminal", options: { profile: "Windows PowerShell" }, note: "" });
  assert.deepEqual(w.windowFor({ ...settings, shell: "pwsh" }, "kube", "win32", have, wt), { choice: "windows-terminal", options: { profile: "" }, note: "" });
  assert.deepEqual(w.windowFor({ ...settings, shell: "pwsh" }, "kube", "win32", finder({}), wt), { choice: "auto", options: {}, note: "" });
  assert.deepEqual(w.windowFor({ ...settings, shell: "pwsh", terminal: "console" }, "kube", "win32", have, wt), { choice: "console", options: {}, note: "" });
  assert.deepEqual(w.windowFor({ ...settings, terminal: "console" }, "kube", "win32", have, wt), { choice: "console", options: {}, note: "" });
  assert.equal(w.planTerminal("win32", "console", "n", "s", ["kube"], "h", have).file, "cmd.exe");
  const noWt = w.windowFor(settings, "kube", "win32", finder({}), wt);
  assert.equal(noWt.choice, "auto");
  assert.match(noWt.note, /Windows Terminal \(wt.exe\) was not found.*small console font/);
  assert.match(w.windowFor({ ...settings, wsl_distro: "Alpine" }, "kube", "win32", have, wt).note, /default profile \(no Windows Terminal profile found for WSL distribution Alpine\)/);
  const plan = w.planTerminal("win32", "windows-terminal", "C:\\node.exe", "C:\\wf.cjs", ["kube", "a", "b"], "C:\\h", have, { profile: "Ubuntu 24.04 LTS" });
  assert.deepEqual(plan.args.slice(0, 7), ["-w", "new", "new-tab", "--profile", "Ubuntu 24.04 LTS", "--title", "Wayfinder"]);
  assert.equal(w.planTerminal("win32", "windows-terminal", "n", "s", ["kube"], "h", have, { profile: 'x";calc' }).args.includes("--profile"), false);
  assert.equal(JSON.parse(w.stripJsonComments('{ // c\n "u": "http://x/*y*/", /* b */ "l": [1,2,],\n}')).u, "http://x/*y*/");
});

test("Wayfinder inside WSL: windows open as Windows Terminal tabs running wsl.exe, not an X terminal", () => {
  const settings = { terminal: "auto", shell: "auto", wsl_distro: "", environments: [] };
  const wt = { inWsl: () => true, wslDistro: () => "Ubuntu", profiles: () => [{ name: "Ubuntu", source: "Windows.Terminal.Wsl" }], defaultDistro: () => "" };
  const have = finder({ wt: "/mnt/c/Users/ariv/AppData/Local/Microsoft/WindowsApps/wt.exe" });
  const win = w.windowFor(settings, "ssh", "linux", have, wt);
  assert.equal(win.choice, "wsl-wt");
  assert.equal(win.note, 'Windows Terminal, profile "Ubuntu"');
  assert.equal(w.windowFor(settings, "login", "linux", have, wt).choice, "wsl-wt");
  // A Linux terminal picked by name is kept; no wt.exe falls back with a note.
  assert.equal(w.windowFor({ ...settings, terminal: "xterm" }, "kube", "linux", have, wt).choice, "xterm");
  const none = w.windowFor(settings, "kube", "linux", finder({}), wt);
  assert.equal(none.choice, "auto");
  assert.match(none.note, /not found from WSL/);
  assert.throws(() => w.windowFor({ ...settings, terminal: "windows-terminal" }, "kube", "linux", finder({}), wt), /not found from WSL/);
  // Not WSL: unchanged.
  assert.deepEqual(w.windowFor(settings, "kube", "linux", have, { ...wt, inWsl: () => false }), { choice: "auto", options: {}, note: "" });

  const plan = w.planTerminal("linux", "wsl-wt", "/home/ariv/.asdf/installs/nodejs/22/bin/node", "/home/ariv/wf/wayfinder.cjs", ["kube", "acme-dev", "eks-main", "--audited", "--pause"],
    "/home/ariv/.wayfinder", have, { ...win.options, path: "/home/ariv/.asdf/shims:/usr/bin:/mnt/c/Program Files/Amazon", cwd: "/home/ariv/wf", launcher: "/home/ariv/.wayfinder/state/launch-abc.sh" });
  assert.equal(plan.file, "/mnt/c/Users/ariv/AppData/Local/Microsoft/WindowsApps/wt.exe");
  assert.deepEqual(plan.args, ["-w", "new", "new-tab", "--profile", "Ubuntu", "--title", "Wayfinder", "--suppressApplicationTitle", "wsl.exe", "--distribution", "Ubuntu", "--exec", "/bin/sh", "/home/ariv/.wayfinder/state/launch-abc.sh"]);
  const body = plan.files["/home/ariv/.wayfinder/state/launch-abc.sh"];
  assert.match(body, /^#!\/bin\/sh\nrm -f "\$0"\n/);
  assert.match(body, /export PATH='\/home\/ariv\/.asdf\/shims:\/usr\/bin:\/mnt\/c\/Program Files\/Amazon' WAYFINDER_HOME='\/home\/ariv\/.wayfinder'/);
  assert.match(body, /exec '\/home\/ariv\/.asdf\/installs\/nodejs\/22\/bin\/node' '\/home\/ariv\/wf\/wayfinder.cjs' --home '\/home\/ariv\/.wayfinder' 'kube' 'acme-dev' 'eks-main' '--audited' '--pause'\n$/);
  assert.throws(() => w.planTerminal("linux", "wsl-wt", "n", "s", ["kube"], "/h", have, { ...win.options, launcher: "/my home/x.sh" }), /cannot pass on/);
  // Run the generated script with a fake node: it deletes itself and passes the arguments.
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "wf-launch-"));
  const fakeNode = path.join(dir, "node");
  fs.writeFileSync(fakeNode, '#!/bin/sh\necho "$WAYFINDER_HOME|$*"\n', { mode: 0o755 });
  const launcher = path.join(dir, "launch.sh");
  const p2 = w.planTerminal("linux", "wsl-wt", fakeNode, "/wf.cjs", ["ssh", "a", "b"], dir, have, { ...win.options, path: "/usr/bin:/bin", cwd: dir, launcher });
  fs.writeFileSync(launcher, p2.files[launcher], { mode: 0o700 });
  if (process.platform !== "win32") {
    const out = require("node:child_process").execFileSync("/bin/sh", [launcher]).toString();
    assert.equal(out, `${dir}|/wf.cjs --home ${dir} ssh a b\n`);
    assert.equal(fs.existsSync(launcher), false);
  }
});

test("Inside WSL, sign-ins open the Windows browser and Connect tabs keep BROWSER and proxy settings", () => {
  assert.match(w.WSL_BROWSER_SH, /WF_URL="\$1" WSLENV="WF_URL:\$WSLENV" exec powershell\.exe .*'Start-Process \$env:WF_URL'/);
  if (process.platform !== "win32") {
    // Run the script with a fake powershell.exe: the URL arrives whole, & and # included.
    const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "wf-browser-"));
    fs.writeFileSync(path.join(dir, "powershell.exe"), '#!/bin/sh\nprintf "%s" "$WF_URL"\n', { mode: 0o755 });
    fs.writeFileSync(path.join(dir, "b.sh"), w.WSL_BROWSER_SH, { mode: 0o755 });
    const url = "https://x.awsapps.com/start/#/device?user_code=AB-CD&a=1";
    const out = require("node:child_process").execFileSync("/bin/sh", [path.join(dir, "b.sh"), url], { env: { ...process.env, PATH: `${dir}:${process.env.PATH}` } }).toString();
    assert.equal(out, url);
  }
  const have = finder({ wt: "/mnt/c/wt.exe" });
  const plan = w.planTerminal("linux", "wsl-wt", "/n", "/s", ["login", "acme"], "/h", have,
    { wt: "/mnt/c/wt.exe", distro: "Ubuntu", profile: "Ubuntu", launcher: "/h/state/l.sh", keepEnv: { BROWSER: "wslview", HTTPS_PROXY: "http://p:8080", "bad name": "x" } });
  assert.match(plan.files["/h/state/l.sh"], /export PATH='[^']*' WAYFINDER_HOME='\/h' BROWSER='wslview' HTTPS_PROXY='http:\/\/p:8080'\n/);
});

test("each connection's window shows what it is connected to; production is red", () => {
  const acc = { name: "acme-prod", env: "prod" };
  assert.equal(w.windowTitle("kube", { name: "eks-main", cluster: "helios-prod" }, acc, true), "eks-main (PROD)");
  assert.equal(w.windowTitle("kube", { name: "gspp-eks" }, { name: "workload-pdev", env: "pdev" }, false), "gspp-eks (pdev)");
  assert.equal(w.windowTitle("ssh", { name: "web-01", os: "windows" }, { name: "acme-dev", env: "dev" }, false), "RDP web-01 (dev)");
  assert.equal(w.cleanTitle('a"b&c|d;e%f'), "abcdef");
  const have = finder({ wt: "C:\\wt.exe" });
  const wt = w.planTerminal("win32", "windows-terminal", "n", "s", ["kube", "a", "b"], "h", have, { title: "PROD K8s x - a (prod)", prod: true });
  assert.deepEqual(wt.args.slice(3, 9), ["--title", "PROD K8s x - a (prod)", "--suppressApplicationTitle", "--tabColor", "#C42B1C", "n"]);
  const con = w.planTerminal("win32", "auto", "n", "s", ["kube"], "h", have, { title: 'K8s x & "y"' });
  assert.match(con.args[3], /^"start "K8s x y" /);
  assert.deepEqual(w.planTerminal("linux", "xterm", "n", "s", ["kube"], "h", finder({ xterm: "/x" }), { title: "K8s x" }).args.slice(0, 2), ["-T", "K8s x"]);
  // Shell prompts: the cluster in front, white on red for production.
  const ps = w.planShell("win32", "pwsh", "acme-prod-eks", finder({ pwsh: "C:\\pwsh.exe" }), winEnv, { prod: true, title: "PROD K8s eks - acme-prod" });
  assert.match(ps.args[3], /WindowTitle = 'PROD K8s eks - acme-prod'.*Write-Host '\[acme-prod-eks PROD\]' -NoNewline -ForegroundColor White -BackgroundColor DarkRed/);
  assert.match(w.planShell("win32", "cmd", "x", finder({}), winEnv, { prod: true, title: "T" }).args[1], /^title T& prompt \$E\[1;37;41m\[x PROD\]\$E\[0m \$P\$G$/);
  const bash = w.planShell("linux", "auto", "x", finder({}), (k) => ({ SHELL: "/bin/bash", TMPDIR: "/tmp" })[k]);
  assert.equal(bash.file, "/bin/bash");
  assert.equal(bash.args[0], "--rcfile");
  assert.equal(bash.files[bash.args[1]], w.KUBE_BASHRC);
  assert.match(w.WSL_BASHRC, /wf_title=[\s\S]*wf_tag="\$wf_c/);
  assert.doesNotMatch(w.WSL_BASHRC, /\$\{BASH_PROMPT\}/);
  assert.match(w.KUBE_BASHRC, /\. ~\/\.bashrc[\s\S]*wf_tag="\$wf_c\[\$wf_ctx/);
  if (process.platform !== "win32") {
    const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "wf-ps1-"));
    fs.writeFileSync(path.join(dir, ".bashrc"), "PS1='me$ '\n");
    fs.writeFileSync(path.join(dir, "rc"), w.KUBE_BASHRC);
    const ps1 = (extra) => require("node:child_process").execFileSync("bash", ["--rcfile", path.join(dir, "rc"), "-i"], { input: 'printf "%s" "$PS1"\n',
      env: { ...process.env, HOME: dir, WAYFINDER_CONTEXT: "acme-prod-eks", WAYFINDER_PROD: "1", WAYFINDER_TITLE: "eks (PROD) $(id)", ...extra }, stdio: ["pipe", "pipe", "ignore"] }).toString();
    const tag = "\\[\\e[1;37;41m\\][eks PROD]\\[\\e[0m\\] ";
    const title = "\\[\\e]0;eks (PROD) (id)\\a\\]";
    assert.ok(ps1({ WAYFINDER_LABEL: "eks" }).endsWith(tag + "\\W$ " + title));
    assert.ok(ps1({ WAYFINDER_LABEL: "eks", WAYFINDER_PROMPT: "full" }).endsWith(tag + "me$ " + title));
    assert.ok(ps1({ WAYFINDER_LABEL: "eks", WAYFINDER_PROMPT: "off" }).endsWith("me$ " + title));
  }
});

test("Windows Terminal: connections open as tabs in one Wayfinder window unless set to new windows", () => {
  const have = finder({ wt: "C:\\wt.exe" });
  assert.deepEqual(w.planTerminal("win32", "windows-terminal", "n", "s", ["kube"], "h", have, { tabs: true }).args.slice(0, 3), ["-w", "wayfinder", "new-tab"]);
  assert.deepEqual(w.planTerminal("win32", "windows-terminal", "n", "s", ["kube"], "h", have, {}).args.slice(0, 2), ["-w", "new"]);
  assert.deepEqual(w.planTerminal("linux", "wsl-wt", "n", "s", ["kube"], "/h", have, { tabs: true, wt: "/mnt/c/wt.exe", distro: "Ubuntu", launcher: "/h/l.sh" }).args.slice(0, 2), ["-w", "wayfinder"]);
  const home = cliHome();
  assert.equal(w.loadSettings(home).wt_window, "tabs");
  assert.equal(w.saveSettings(home, { wt_window: "new" }).wt_window, "new");
  assert.throws(() => w.saveSettings(home, { wt_window: "x" }), /wt_window must be one of: tabs, new/);
});

// ---------- active sessions and activity ----------

test("sessions: a connect records itself while it runs and removes the record after", async () => {
  const home = cliHome();
  const runner = healthy();
  let during = null;
  const plain = runner.interactive;
  runner.interactive = async function (env, name, args) {
    during = w.listSessions(home);
    return plain.call(this, env, name, args);
  };
  const r = await cli(["ssh", "acme-prod", "web-01", "--reason", "INC-1"], home, { runner });
  assert.equal(r.code, 0, r.err);
  assert.equal(during.length, 1);
  assert.equal(during[0].pid, process.pid);
  assert.equal(during[0].kind, "Shell");
  assert.equal(during[0].client, "acme");
  assert.equal(during[0].account, "acme-prod");
  assert.equal(during[0].resource, "web-01");
  assert.equal(during[0].endable, true);
  assert.deepEqual(w.listSessions(home), []);
});

test("sessions: dead processes are dropped, end kills the process", async () => {
  const home = cliHome();
  const client = { client: "acme" };
  const account = { name: "acme-dev", env: "dev" };
  const a = w.startSession(home, "db", client, account, { name: "billing-db", type: "rds", endpoint: "db.local", port: 5432, mode: "ssm-forward" }, 111);
  const b = w.startSession(home, "kube", client, account, { name: "eks-dev", type: "eks", cluster: "dev" }, 222);
  let list = w.listSessions(home, (pid) => pid === 222);
  assert.deepEqual(list.map((s) => s.id), [b.id]);
  assert.equal(list[0].kind, "Kubernetes");
  assert.equal(fs.existsSync(a.file), false, "dead session's record is removed");
  const killed = [];
  // endSession re-lists with the real check, so use this process's pid.
  const c = w.startSession(home, "db", client, account, { name: "billing-db", type: "rds", endpoint: "db.local", port: 5432 }, process.pid);
  const ended = w.endSession(home, c.id, (pid) => killed.push(pid));
  assert.equal(ended.kind, "Tunnel");
  assert.deepEqual(killed, [process.pid]);
  assert.equal(fs.existsSync(c.file), false);
  assert.throws(() => w.endSession(home, c.id, () => {}), /already ended/);
});

test("ui: sessions and recent audit entries", async () => {
  const home = cliHome();
  const s = w.startSession(home, "ssh", { client: "acme" }, { name: "acme-prod", env: "prod" }, { name: "web-01", type: "ec2" }, process.pid);
  fs.writeFileSync(path.join(home, "audit.log"), [1, 2, 3].map((i) => JSON.stringify({ time: `2026-12-0${i}T00:00:00Z`, action: "ssh", account: "acme-prod", resource: "web-0" + i })).join("\n") + "\n{bad\n");
  let r = await api2(home, "GET", "/api/sessions");
  assert.equal(r.status, 200);
  assert.equal(r.body.sessions[0].resource, "web-01");
  assert.deepEqual(r.body.activity.map((e) => e.resource), ["web-03", "web-02", "web-01"]);
  assert.deepEqual(w.readAudit(home, 2).map((e) => e.resource), ["web-03", "web-02"]);
  // Ending goes through the injected killer in tests.
  const killed = [];
  const handler = w.createUIHandler({ port: 9000, token: TOKEN, home, version: "test",
    deps: { home, runner: healthy(), net: fakeNet(), getenv: () => undefined, launchTerminal: () => {}, killTree: (pid) => killed.push(pid) } });
  const server = http.createServer(handler);
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  try {
    r = await new Promise((resolve, reject) => {
      const body = JSON.stringify({ id: s.id });
      const q = http.request({ host: "127.0.0.1", port: server.address().port, method: "POST", path: "/api/sessions/end",
        headers: { Host: "127.0.0.1:9000", Cookie: `wayfinder_session=${TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } }, (res) => {
        let data = "";
        res.on("data", (c) => { data += c; });
        res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(data) }));
      });
      q.on("error", reject);
      q.end(body);
    });
  } finally { server.close(); }
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(killed, [process.pid]);
  assert.deepEqual(w.listSessions(home), []);
});

test("ssm forward via that is the bastion is saved as 'use the bastion' and follows it", () => {
  const dir = tmp();
  const client = { client: "bast", auth: { method: "sso", sso: { start_url: "https://bast.awsapps.com/start", region: "ap-south-1" } },
    accounts: [{ name: "bast-dev", id: "123456789012", region: "ap-south-1", role: "Dev", env: "dev", bastion: "i-0aaaabbbbcccc1111" }],
    resources: [
      { name: "db1", type: "rds", account: "bast-dev", endpoint: "db1.local", port: 5432, engine: "postgres", db_user: "u", mode: "ssm-forward", via: "i-0aaaabbbbcccc1111" },
      { name: "db2", type: "rds", account: "bast-dev", endpoint: "db2.local", port: 5432, engine: "postgres", db_user: "u", mode: "ssm-forward", via: "i-0ddddeeeeffff2222" },
    ] };
  w.saveClientProfile(dir, client);
  const text = fs.readFileSync(path.join(dir, "bast.yaml"), "utf8");
  assert.doesNotMatch(text, /via: "i-0aaaabbbbcccc1111"/);
  assert.match(text, /via: "i-0ddddeeeeffff2222"/);
  let loaded = w.loadClientFile(path.join(dir, "bast.yaml"));
  assert.equal(loaded.resources[0].via, "i-0aaaabbbbcccc1111");
  // Changing the bastion moves the resources that follow it, not the others.
  w.saveClientProfile(dir, { ...client, accounts: [{ ...client.accounts[0], bastion: "i-0999988887777aaaa" }],
    resources: [{ ...client.resources[0], via: undefined }, client.resources[1]] }, "bast");
  loaded = w.loadClientFile(path.join(dir, "bast.yaml"));
  assert.equal(loaded.resources[0].via, "i-0999988887777aaaa");
  assert.equal(loaded.resources[1].via, "i-0ddddeeeeffff2222");
  // The UI fills Via from the bastion when Connection switches to SSM forward.
  assert.match(w.UI_SCRIPT, /if \(v === "ssm-forward"\) prefillVia\(r, !r\.viaTyped\)/);
});

test("discover saves unsaved changes first and stops if the save fails", () => {
  assert.match(w.UI_SCRIPT, /onclick: \(\) => saveThenDiscover\(a\.name, opts\.only === "accounts"\)/);
  assert.match(w.UI_SCRIPT, /if \(draftChanged\(\)\) \{[\s\S]*?if \(!await saveInPlace\(\)\) return;/);
});

test("resource lists group by Group by default, with a toggle to group by type", () => {
  const groups = new Function("TYPE_LABEL", "state", w.UI_SCRIPT.match(/  function groupKeys\(keys\) \{[\s\S]*?\n  \}/)[0] + "; return groupKeys;");
  const TL = { ec2: "EC2 instances", rds: "RDS databases", eks: "EKS clusters" };
  assert.deepEqual(groups(TL, { groupBy: "group" })(["Web", "", "API", "Web"]), ["API", "Web", ""]);
  assert.deepEqual(groups(TL, { groupBy: "type" })(["eks", "ec2", "rds", "ec2"]), ["ec2", "rds", "eks"]);
  assert.match(w.UI_SCRIPT, /localStorage\.getItem\("wayfinder\.groupBy"\) === "type" \? "type" : "group"/);
  assert.match(w.UI_SCRIPT, /k \|\| "Ungrouped"/);
});

// ---------- restart: an open tab reconnects instead of a new tab ----------

test("ui session key survives restarts and can be renewed", () => {
  const home = tmp();
  const k1 = w.loadUiSessionKey(home);
  assert.match(k1, /^[0-9a-f]{64}$/);
  assert.equal(w.loadUiSessionKey(home), k1);
  if (process.platform !== "win32") assert.equal(fs.statSync(path.join(home, "state", "ui-session.key")).mode & 0o077, 0);
  assert.notEqual(w.loadUiSessionKey(home, true), k1);
});

function get(port, p, headers = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port, method: "GET", path: p, headers: { Host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      let data = "";
      res.on("data", (c) => { data += c; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    r.on("error", reject);
    r.end();
  });
}

async function runUi(home, ping) {
  const port = 39000 + Math.floor(Math.random() * 2000);
  const opened = [];
  let server;
  let out = "";
  const io = { out: (s) => { out += s; }, err: (s) => { out += s; }, getenv: (k) => (k === "WAYFINDER_HOME" ? home : undefined), homedir: () => "/nonexistent",
    runner: healthy(), net: fakeNet(), openBrowser: (u) => opened.push(u), reconnectWaitMs: 300, onServer: (s) => { server = s; } };
  const done = w.main(["ui", "--port", String(port)], io);
  while (!server) await new Promise((r) => setTimeout(r, 10));
  const r = await ping(port);
  await new Promise((ok) => setTimeout(ok, 450));
  server.close();
  await done;
  return { opened, out, r };
}

test("ui restart: an open tab with the old cookie reconnects, so no new tab opens", async () => {
  const home = cliHome();
  const key = w.loadUiSessionKey(home);
  // A tab from before the restart still has the cookie and checks in.
  let run = await runUi(home, (port) => get(port, "/api/ping", { Cookie: `wayfinder_session=${key}`, "X-Wayfinder-Tab": "1" }));
  assert.equal(run.r.status, 200);
  assert.match(JSON.parse(run.r.body).instance, /^[0-9a-f]{16}$/);
  assert.deepEqual(run.opened, []);
  assert.match(run.out, /tab reconnected/);
  // No tab: a new one opens, and its link sets the same session cookie.
  run = await runUi(home, async (port) => get(port, "/?token=nope"));
  assert.equal(run.opened.length, 1);
  // A stale or missing cookie does not count as a tab.
  run = await runUi(home, (port) => get(port, "/api/ping", { Cookie: "wayfinder_session=old", "X-Wayfinder-Tab": "1" }));
  assert.equal(run.r.status, 401);
  assert.equal(run.opened.length, 1);
});

test("ui link sets the persistent session cookie", async () => {
  const handler = w.createUIHandler({ port: 9000, token: TOKEN, session: "s".repeat(64), home: cliHome(), version: "t", instance: "i1",
    deps: { home: tmp(), runner: healthy(), net: fakeNet(), getenv: () => undefined } });
  const server = http.createServer(handler);
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const port = server.address().port;
  const req = (p, headers) => new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port, path: p, headers: { Host: "127.0.0.1:9000", ...headers } }, (res) => {
      let d = ""; res.on("data", (c) => { d += c; }); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: d }));
    });
    r.on("error", reject);
    r.end();
  });
  try {
    const r = await req(`/?token=${TOKEN}`);
    assert.equal(r.status, 303);
    assert.match(r.headers["set-cookie"][0], new RegExp(`wayfinder_session=${"s".repeat(64)}; Path=/; HttpOnly; SameSite=Strict`));
    assert.equal((await req("/api/ping", { Cookie: `wayfinder_session=${TOKEN}` })).status, 401);
    assert.equal(JSON.parse((await req("/api/ping", { Cookie: `wayfinder_session=${"s".repeat(64)}` })).body).instance, "i1");
  } finally { server.close(); }
});

// ---------- SSM status flags ----------

test("reachability: EC2 state and SSM ping for the account's instances, read-only", async () => {
  const c = w.loadClientFile(EXAMPLE);
  const prod = c.accounts.find((a) => a.name === "acme-prod");
  const ids = w.ssmTargets(c, prod);
  assert.ok(ids.includes("i-0abc1234def567890"));
  const runner = fakeRunner([
    ["aws sts", { stdout: CALLER_PROD }],
    ["aws ssm describe-instance-information", { stdout: SSM_ONLINE }],
    ["aws ec2 describe-instances", { stdout: JSON.stringify({ Reservations: [{ Instances: [{ InstanceId: "i-0abc1234def567890", State: { Name: "running" } }] }] }) }],
  ]);
  const r = await w.reachability({ home: tmp(), runner, net: fakeNet(), getenv: () => undefined }, c, prod);
  assert.equal(r.signedIn, true);
  assert.deepEqual(r.instances["i-0abc1234def567890"], { state: "running", ping: "Online", lastPing: "" });
  // Only describe calls: nothing that changes anything.
  for (const call of runner.calls) assert.match(call.line, /^aws (sts get-caller-identity|ssm describe-instance-information|ec2 describe-instances) /);
  // Not signed in: nothing else is called.
  const off = fakeRunner([["aws sts", { code: 255, stderr: "The SSO session has expired" }]]);
  const r2 = await w.reachability({ home: tmp(), runner: off, net: fakeNet(), getenv: () => undefined }, c, prod);
  assert.equal(r2.signedIn, false);
  assert.equal(off.calls.length, 1);
  // The UI shows a flag per server.
  assert.match(w.UI_SCRIPT, /el\("div", \{ class: "name" \}, r\.res\.name, ssmFlag\(r\)/);
});

// ---------- background doctor ----------

test("background doctor: status per resource, not-signed-in accounts marked, no changes made", async () => {
  const home = cliHome();
  const runner = healthy();
  const h = w.makeHealthRunner({ home, deps: { home, runner, net: fakeNet(), getenv: () => undefined } });
  assert.equal(await h.run(), true);
  const r = h.state.results;
  assert.equal(h.state.running, false);
  assert.equal(h.state.done, h.state.total);
  assert.equal(r["acme-prod/web-01"].status, "pass", JSON.stringify(r["acme-prod/web-01"]));
  // The fake sign-in is for the prod account, so dev is "not signed in".
  assert.equal(r["acme-dev/billing-db"].status, "skip");
  assert.match(r["acme-dev/billing-db"].summary, /^Not signed in/);
  for (const call of runner.calls) assert.doesNotMatch(call.line, / (start-session|create|delete|put|update|modify|terminate|stop|reboot)/);
  // The setting turns the startup run off.
  assert.equal(w.saveSettings(home, { doctor_on_start: false }).doctor_on_start, false);
  assert.throws(() => w.saveSettings(home, { doctor_on_start: "no" }), /true or false/);
});

test("background doctor: a failing check is the resource's summary", () => {
  const c = w.loadClientFile(EXAMPLE);
  const a = c.accounts.find((x) => x.name === "acme-prod");
  const out = w.summarizeDoctor({ results: [
    { section: "Sign-in", name: "Credentials", status: "pass" },
    { section: "EC2 web-01", name: "SSM agent", status: "fail", detail: "ConnectionLost", hint: "Start the SSM agent" },
  ] }, c, a);
  assert.deepEqual(out["web-01"], { status: "fail", summary: "SSM agent: ConnectionLost", hint: "Start the SSM agent" });
  assert.equal(Object.values(out).filter((x) => x.status === "pass").length, Object.keys(out).length - 1);
});

test("background doctor: a missing local tool shows as failing even when not signed in", () => {
  const c = w.loadClientFile(EXAMPLE);
  const a = c.accounts.find((x) => x.name === "acme-prod");
  const out = w.summarizeDoctor({ results: [
    { section: "Local tools", name: "Session Manager plugin", status: "fail", detail: "not found", hint: "Install the AWS Session Manager plugin" },
    { section: "Sign-in", name: "Credentials", status: "fail", detail: "not signed in" },
    { section: "EC2 web-01", name: "SSM agent", status: "skip", detail: "needs a working sign-in" },
  ] }, c, a);
  assert.equal(out["web-01"].status, "fail");
  assert.match(out["web-01"].summary, /^Session Manager plugin: not found \(and not signed in\)$/);
  assert.equal(out["web-01"].hint, "Install the AWS Session Manager plugin");
});

test("tools get the AWS CLI and Session Manager plugin folders on PATH when PATH lacks them (Windows)", { skip: process.platform !== "win32" }, () => {
  const plugin = (p) => /SessionManagerPlugin/.test(p);
  const env = w.withKnownToolDirs({ Path: "C:\\Windows\\system32" }, plugin);
  assert.match(env.Path, /^C:\\Windows\\system32;.*SessionManagerPlugin\\bin$/);
  assert.doesNotMatch(env.Path, /AWSCLIV2/);
  // Already on PATH: unchanged. Not installed: unchanged.
  const on = { Path: env.Path };
  assert.equal(w.withKnownToolDirs(on, plugin), on);
  const none = { Path: "C:\\x" };
  assert.equal(w.withKnownToolDirs(none, () => false), none);
});
test("the Azure CLI's az.cmd runs through the Python beside it, with arguments untouched", () => {
  const cmd = path.join("C:", "Program Files", "Microsoft SDKs", "Azure", "CLI2", "wbin", "az.cmd");
  const py = path.normalize(path.join(path.dirname(cmd), "..", "python.exe"));
  const c = w.resolveCommand("az", { win: true, find: () => cmd, exists: (p) => path.normalize(p) === py });
  assert.deepEqual(c, { file: py, pre: ["-IBm", "azure.cli"], env: { AZ_INSTALLER: "MSI" } });
  // No Python beside it: started through cmd.exe as a batch file.
  assert.equal(w.resolveCommand("az", { win: true, find: () => cmd, exists: () => false }).batch, true);
  // Programs and other systems: run as found. Missing: null.
  assert.deepEqual(w.resolveCommand("az", { win: false, find: () => "/usr/bin/az" }), { file: "/usr/bin/az", pre: [], env: {} });
  assert.equal(w.resolveCommand("az", { find: () => null }), null);
});

test("azure bastion-forward: via defaults to the account's jump VM and must be a Linux azure-vm", () => {
  const c = parseMulti();
  assert.equal(w.findResource(c, "globex-azure-prod", "billing-sql").via, "app-01");
  assert.equal(w.findResource(c, "globex-azure-prod", "aks-ops").via, "app-01");
  const bad = (extra, re) => assert.throws(() => parseMulti(extra), re);
  bad("  - name: x\n    type: aks\n    account: globex-azure-prod\n    cluster: c\n    resource_group: rg\n    mode: bastion-forward\n    via: jump-win\n", /Windows VM; the jump VM must run Linux/);
  bad("  - name: x\n    type: aks\n    account: globex-azure-prod\n    cluster: c\n    resource_group: rg\n    mode: bastion-forward\n    via: nope\n", /via "nope" is not a resource/);
  bad("  - name: x\n    type: aks\n    account: globex-azure-prod\n    cluster: c\n    resource_group: rg\n    mode: ssm-forward\n", /mode must be "direct" or "bastion-forward"/);
  bad("  - name: x\n    type: aks\n    account: globex-azure-prod\n    cluster: c\n    resource_group: rg\n    via: app-01\n", /via is only used with mode bastion-forward/);
});

test("db azure-db bastion-forward: token, then a tunnel through Bastion and the jump VM", async () => {
  const home = multiHome();
  const runner = cloudRunner([["az account get-access-token", { stdout: "eyJ0eXAi.secret\n" }]]);
  const { code, out } = await cli(["db", "globex-azure-prod", "billing-sql", "--reason", "INC-3"], home,
    { runner, copyToClipboard: async () => true });
  assert.equal(code, 0);
  assert.match(out, /Host: localhost\n  Port: 11433/);
  assert.match(out, /Trust server certificate/);
  assert.match(runner.calls.find((c) => c.line.startsWith("az account get-access-token")).line, /--resource https:\/\/database.windows.net\//);
  const t = runner.interactiveCalls.at(-1);
  assert.equal(t.line, "az network bastion ssh --name bas-globex-hub --resource-group rg-network-hub " +
    "--target-resource-id /subscriptions/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/app-01 " +
    "--subscription 0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0 --auth-type AAD -- -N -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 " +
    "-L 127.0.0.1:11433:billing-sql.database.windows.net:1433");
  assert.equal(t.env.AZURE_CONFIG_DIR, path.join(home, "state", "globex", "azure"));
});

test("kube aks bastion-forward: kubeconfig points at the tunnel, tunnel closes with the shell", async () => {
  const home = multiHome();
  const file = path.join(home, "state", "globex", "kube", "globex-azure-prod-aks-ops.yaml");
  const runner = cloudRunner([["kubelogin convert-kubeconfig", {}]]);
  const run = runner.run.bind(runner);
  runner.run = async (env, name, args) => {
    if (name === "az" && args[0] === "aks") {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, "clusters:\n- cluster:\n    certificate-authority-data: AAA\n    server: https://aks-ops-1a2b.privatelink.westeurope.azmk8s.io:443\n  name: aks-globex-ops\n");
      runner.calls.push({ line: "az " + args.join(" "), env });
      return { stdout: "", stderr: "", code: 0 };
    }
    return run(env, name, args);
  };
  const { code, out } = await cli(["kube", "globex-azure-prod", "aks-ops", "--reason", "INC-4"], home, { runner, waitForPort: async () => true });
  assert.equal(code, 0, out);
  const kc = fs.readFileSync(file, "utf8");
  assert.match(kc, /server: https:\/\/127\.0\.0\.1:(\d+)\n    tls-server-name: aks-ops-1a2b\.privatelink\.westeurope\.azmk8s\.io\n/);
  const port = /127\.0\.0\.1:(\d+)/.exec(kc)[1];
  const bg = runner.backgroundCalls[0];
  assert.match(bg.line, new RegExp(`^az network bastion ssh .*--auth-type AAD -- .* -L 127\\.0\\.0\\.1:${port}:aks-ops-1a2b\\.privatelink\\.westeurope\\.azmk8s\\.io:443$`));
  assert.equal(bg.stopped, true);
  assert.equal(runner.shellCalls[0].env.KUBECONFIG, file);
  assert.match(out, /the tunnel is closed/);
});

test("doctor azure bastion-forward: checks the jump VM instead of a direct route", async () => {
  const home = multiHome();
  const runner = cloudRunner([
    ["az network bastion show", { stdout: JSON.stringify({ sku: { name: "Standard" }, enableTunneling: true }) }],
    ["az vm get-instance-view", { stdout: JSON.stringify({ instanceView: { statuses: [{ code: "PowerState/running", displayStatus: "VM running" }] },
      resources: [{ name: "AADSSHLoginForLinux" }] }) }],
  ]);
  const { out } = await cli(["doctor", "globex-azure-prod", "billing-sql"], home, { runner });
  assert.match(out, /\[PASS\] Native client support: SKU Standard, native client on/);
  assert.match(out, /\[PASS\] Power state: VM running/);
  assert.match(out, /\[SKIP\] Path to the database: reached through Azure Bastion and jump VM app-01/);
  assert.match(out, /\[PASS\] az extension ssh/);
});

test("login <client>: one az login per Entra tenant", async () => {
  const home = multiHome();
  const f = path.join(home, "clients", "globex.yaml");
  fs.writeFileSync(f, fs.readFileSync(f, "utf8").replace("accounts:\n", "accounts:\n  - name: globex-azure-dev\n    cloud: azure\n    subscription: \"11111111-2222-3333-4444-555555555555\"\n    tenant: globex.onmicrosoft.com\n    env: dev\n"));
  const runner = cloudRunner();
  const { code } = await cli(["login", "globex"], home, { runner });
  assert.equal(code, 0);
  assert.deepEqual(runner.interactiveCalls.map((c) => c.line), ["az login --tenant globex.onmicrosoft.com --output none"]);
});

test("health: a missing kubectl fails only clusters; a jump VM's problem fails its forwards", () => {
  const c = parseMulti();
  const a = c.accounts[0];
  const report = { results: [
    { section: "Local tools", name: "kubectl", status: "fail", detail: "not found" },
    { section: "AZURE-VM app-01", name: "Power state", status: "fail", detail: "VM deallocated" },
  ] };
  const h = w.summarizeDoctor(report, c, a);
  assert.equal(h["orders-pg"].status, "pass");
  assert.equal(h["aks-prod"].status, "fail");
  assert.match(h["billing-sql"].summary, /VM deallocated/);
  assert.equal(h["jump-win"].status, "pass");
});

test("discover azure: a VM Azure returns with its group in capitals is already added", async () => {
  const home = multiHome();
  const runner = cloudRunner([
    ["az vm list", { stdout: JSON.stringify([{ name: "app-01", resourceGroup: "RG-APP",
      id: "/subscriptions/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/resourceGroups/RG-APP/providers/Microsoft.Compute/virtualMachines/app-01",
      storageProfile: { osDisk: { osType: "Linux" } } }]) }],
    ["az aks list", { stdout: "[]" }], ["az postgres", { stdout: "[]" }], ["az mysql", { stdout: "[]" }], ["az sql", { stdout: "[]" }],
  ]);
  const c = w.loadClientDir(path.join(home, "clients"))[0];
  const out = await w.discover({ home, runner }, c, c.accounts[0]);
  assert.equal(out.servers.length, 1);
  assert.equal(out.servers[0].added, true);
  assert.equal(out.servers[0].name, "app-01");
});

test("login azure --device-code: a failed sign-in says the code expired, not to use --device-code", async () => {
  const home = multiHome();
  const runner = cloudRunner();
  runner.interactiveCode = 1;
  const { code, err } = await cli(["login", "globex-azure-prod", "--device-code"], home, { runner });
  assert.equal(code, 1);
  assert.match(err, /code expired \(about 15 minutes\) or was not approved/);
});

test("kube aks bastion-forward: a tunnel that does not open shows what az said", async () => {
  const home = multiHome();
  const file = path.join(home, "state", "globex", "kube", "globex-azure-prod-aks-ops.yaml");
  const runner = cloudRunner([["kubelogin convert-kubeconfig", {}]]);
  const run = runner.run.bind(runner);
  runner.run = async (env, name, args) => {
    if (name === "az" && args[0] === "aks") {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, "clusters:\n- cluster:\n    server: https://aks-ops.privatelink.westeurope.azmk8s.io:443\n  name: c\n");
      return { stdout: "", stderr: "", code: 0 };
    }
    return run(env, name, args);
  };
  const bg = runner.background.bind(runner);
  runner.background = (env, name, args) => ({ ...bg(env, name, args), output: () => "WARNING: x\nKeyError: 'dnsName'\n" });
  const { code, err } = await cli(["kube", "globex-azure-prod", "aks-ops", "--reason", "INC-5"], home, { runner, waitForPort: async () => false });
  assert.equal(code, 1);
  assert.match(err, /The tunnel did not open\. The tunnel tool said:\n  WARNING: x\n  KeyError: 'dnsName'/);
});

// ---------- Oracle Cloud (sign-in only) ----------

function ociHome() {
  const home = multiHome();
  const f = path.join(home, "clients", "globex.yaml");
  fs.writeFileSync(f, fs.readFileSync(f, "utf8").replace("accounts:\n", "accounts:\n  - name: globex-oci-prod\n    cloud: oci\n    tenancy: globexcorp\n    region: us-ashburn-1\n    env: prod\n" +
    "  - name: globex-oci-dev\n    cloud: oci\n    tenancy: globexcorp\n    region: uk-london-1\n    compartment: ocid1.compartment.oc1..aaaaaaaabbbbbbbb\n    env: dev\n"));
  return home;
}
const ociRunner = (validate = { stdout: "Session is valid until 2099-01-01 00:00:00" }) => fakeRunner([
  ["oci session validate", validate],
  ["oci session refresh", { stdout: "Session refreshed" }],
  ["oci --version", { stdout: "3.50.1" }],
  ["az account show", { stdout: AZ_ACCOUNT }],
], ["oci", "az"]);

test("oci: accounts parse; bad region, compartment and resources are reported", () => {
  const home = ociHome();
  const c = w.loadClientDir(path.join(home, "clients"))[0];
  const oci = c.accounts.filter((a) => a.cloud === "oci");
  assert.deepEqual(oci.map((a) => a.name), ["globex-oci-prod", "globex-oci-dev"]);
  const text = fs.readFileSync(path.join(home, "clients", "globex.yaml"), "utf8");
  assert.throws(() => w.parseClient(text.replace("region: us-ashburn-1", "region: ashburn")), /region "ashburn" is not an Oracle Cloud region/);
  assert.throws(() => w.parseClient(text.replace("compartment: ocid1.compartment.oc1..aaaaaaaabbbbbbbb", "compartment: prod")), /compartment must be a compartment OCID/);
  assert.throws(() => w.parseClient(text.replace("    tenancy: globexcorp\n    region: us-ashburn-1\n", "    tenancy: globexcorp\n    region: us-ashburn-1\n    subscription: x\n")), /subscription does not apply to oci accounts/);
  assert.throws(() => w.parseClient(text.replace(/resources:\n/, "resources:\n  - name: vm1\n    type: ec2\n    account: globex-oci-prod\n    instance_id: i-0abc1234def567890\n")), /Oracle Cloud accounts support sign-in and doctor only/);
});

test("login oci: browser session for the tenancy in the client's own OCI config", async () => {
  const home = ociHome();
  const runner = ociRunner();
  const { code, out } = await cli(["login", "globex-oci-prod"], home, { runner });
  assert.equal(code, 0);
  const dir = path.join(home, "state", "globex", "oci");
  assert.equal(runner.interactiveCalls[0].line, `oci session authenticate --region us-ashburn-1 --tenancy-name globexcorp --profile-name wf-globexcorp --config-location ${path.join(dir, "config")} --token-location ${path.join(dir, "sessions")}`);
  assert.equal(runner.interactiveCalls[0].env.OCI_CLI_PROFILE, null);
  const v = runner.calls.find((c) => c.line.startsWith("oci session validate"));
  assert.equal(v.env.OCI_CLI_PROFILE, "wf-globexcorp");
  assert.equal(v.env.OCI_CLI_AUTH, "security_token");
  assert.equal(v.env.OCI_CLI_CONFIG_FILE, path.join(dir, "config"));
  assert.ok(fs.existsSync(path.join(dir, "wf-globexcorp.signed-in")));
  assert.match(out, /Signed in to globex-oci-prod as tenancy globexcorp/);
  const dc = await cli(["login", "globex-oci-prod", "--device-code"], home, { runner: ociRunner() });
  assert.equal(dc.code, 1);
  assert.match(dc.err, /no device code sign-in/);
});

test("whoami oci: refreshes a session near its end, stops after 12 hours", async () => {
  const home = ociHome();
  const c = w.loadClientDir(path.join(home, "clients"))[0];
  const acct = c.accounts.find((a) => a.name === "globex-oci-prod");
  const stamp = path.join(home, "state", "globex", "oci", "wf-globexcorp.signed-in");
  const t0 = Date.parse("2026-12-09T00:00:00");
  fs.mkdirSync(path.dirname(stamp), { recursive: true });
  fs.writeFileSync(stamp, String(t0));
  const at = (ms, validate) => { const runner = ociRunner(validate); return w.whoAmI({ home, runner, now: () => t0 + ms }, c, acct).then((r) => ({ r, runner })); };
  // 50 minutes in, session ends at 01:00: refresh.
  let { r, runner } = await at(50 * 60000, { stdout: "Session is valid until 2026-12-09 01:00:00" });
  assert.equal(r.ok, true);
  assert.ok(runner.calls.some((x) => x.line === "oci session refresh"));
  // 10 minutes in: nothing to do.
  ({ r, runner } = await at(10 * 60000, { stdout: "Session is valid until 2026-12-09 01:00:00" }));
  assert.ok(!runner.calls.some((x) => x.line === "oci session refresh"));
  // Expired.
  ({ r } = await at(3 * 3600000, { code: 1, stderr: "Session has expired" }));
  assert.deepEqual([r.ok, r.reason], [false, "session expired"]);
  // Over 12 hours: sign in again, without calling oci.
  ({ r, runner } = await at(12 * 3600000 + 1));
  assert.equal(r.ok, false);
  assert.match(r.reason, /over 12 hours/);
  assert.equal(runner.calls.length, 0);
});

test("login <client>: one Oracle Cloud sign-in per tenancy", async () => {
  const home = ociHome();
  const runner = ociRunner();
  const { code } = await cli(["login", "globex"], home, { runner });
  assert.equal(code, 0);
  assert.deepEqual(runner.interactiveCalls.map((c) => c.line.split(" ").slice(0, 7).join(" ")),
    ["az login --tenant globex.onmicrosoft.com --output none", "oci session authenticate --region us-ashburn-1 --tenancy-name globexcorp"]);
});

test("doctor oci: CLI, sign-in hosts and session", async () => {
  const home = ociHome();
  const { out } = await cli(["doctor", "globex-oci-prod"], home, { runner: ociRunner() });
  assert.match(out, /\[PASS\] OCI CLI: version 3.50.1/);
  assert.match(out, /login\.us-ashburn-1\.oraclecloud\.com/);
  assert.match(out, /identity\.us-ashburn-1\.oci\.oraclecloud\.com/);
  assert.match(out, /\[PASS\] Credentials: signed in as tenancy globexcorp/);
});

// ---------- Starter export and import ----------

function twoClientHome() {
  const home = cliHome();
  fs.copyFileSync(MULTI, path.join(home, "clients", "globex.yaml"));
  w.saveSettings(home, { environments: [{ name: "dev" }, { name: "qa" }, { name: "prod", prod: true }] });
  return home;
}

test("starter: export holds whole profiles and environments, round-trips into a new home", () => {
  const from = twoClientHome();
  const data = w.exportStarter(from);
  assert.equal(data.kind, w.STARTER_KIND);
  assert.deepEqual(data.clients.map((c) => c.client), ["acme", "globex"]);
  assert.ok(data.clients[0].accounts.length >= 2 && data.clients[0].resources.length >= 1);
  assert.ok(data.environments.some((e) => e.name === "qa"));
  assert.deepEqual(w.exportStarter(from, ["acme"], { environments: false }).clients.map((c) => c.client), ["acme"]);
  assert.equal(w.exportStarter(from, ["acme"], { environments: false }).environments, undefined);
  assert.throws(() => w.exportStarter(from, ["nope"]), /no client named "nope"/);

  const to = tmp();
  const parsed = w.parseStarter(JSON.stringify(data));
  const pv = w.previewStarter(to, parsed);
  assert.deepEqual(pv.clients.map((c) => c.status), ["new", "new"]);
  assert.deepEqual(pv.environments.map((e) => e.name), ["qa"]);
  const out = w.importStarter(to, parsed);
  assert.deepEqual(out.results.map((r) => r.action), ["added", "added"]);
  assert.deepEqual(out.environments, ["qa"]);
  for (const n of ["acme", "globex"]) {
    assert.equal(fs.readFileSync(path.join(to, "clients", n + ".yaml"), "utf8"), w.clientToYaml(w.loadClientFile(path.join(from, "clients", n + ".yaml"))));
  }
  // Imported clients are plain local files: editable like any other.
  const acme = w.loadClientFile(path.join(to, "clients", "acme.yaml"));
  w.saveClientProfile(path.join(to, "clients"), { ...JSON.parse(JSON.stringify(acme)), accounts: acme.accounts.map((a) => ({ ...a, env: "dev" })) }, "acme");
  assert.ok(w.loadClientFile(path.join(to, "clients", "acme.yaml")).accounts.every((a) => a.env === "dev"));
});

test("starter: existing clients are skipped unless replace; clashes and bad clients fail alone", () => {
  const from = twoClientHome();
  const data = w.exportStarter(from, [], { environments: false });
  const to = cliHome(); // already has acme
  let parsed = w.parseStarter(JSON.stringify(data));
  assert.deepEqual(w.previewStarter(to, parsed).clients.map((c) => c.status), ["exists", "new"]);
  let out = w.importStarter(to, parsed);
  assert.deepEqual(out.results.map((r) => r.action), ["skipped", "added"]);
  out = w.importStarter(to, parsed, { only: ["acme"], replace: true });
  assert.deepEqual(out.results.map((r) => r.action), ["replaced", "skipped"]);

  const bad = JSON.parse(JSON.stringify(data));
  bad.clients[1].client = "other";
  bad.clients.push({ version: 1, client: "Bad Name", accounts: [] });
  const fresh = cliHome();
  fs.renameSync(path.join(fresh, "clients", "acme.yaml"), path.join(fresh, "clients", "mine.yaml"));
  fs.writeFileSync(path.join(fresh, "clients", "mine.yaml"), fs.readFileSync(path.join(fresh, "clients", "mine.yaml"), "utf8").replace("client: acme", "client: mine"));
  parsed = w.parseStarter(JSON.stringify(bad));
  const pv = w.previewStarter(fresh, parsed);
  assert.equal(pv.clients[0].status, "clash");
  assert.match(pv.clients[0].error, /already used by your client mine/);
  assert.equal(pv.clients[1].status, "new");
  assert.equal(pv.clients[2].status, "invalid");
  out = w.importStarter(fresh, parsed);
  assert.deepEqual(out.results.map((r) => r.action), ["failed", "added", "failed"]);
});

test("starter: parse accepts a single client file and rejects other files", () => {
  assert.equal(w.parseStarter(fs.readFileSync(EXAMPLE, "utf8")).clients[0].client, "acme");
  assert.throws(() => w.parseStarter(""), /empty/);
  assert.throws(() => w.parseStarter('{"hello": 1}'), /not a Wayfinder starter/);
  assert.throws(() => w.parseStarter(JSON.stringify({ kind: w.STARTER_KIND, version: 2, clients: [{}] })), /version 2/);
  assert.throws(() => w.parseStarter(JSON.stringify({ kind: w.STARTER_KIND, version: 1, clients: [] })), /no clients/);
});

test("starter: CLI export and import", async () => {
  const from = twoClientHome();
  const file = path.join(tmp(), "team.json");
  let r = await cli(["export", "acme", "--out", file], from);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /1 client\(s\): acme/);
  const to = tmp();
  r = await cli(["import", file], to);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /acme: added/);
  r = await cli(["import", file], to);
  assert.match(r.out, /acme: skipped/);
  r = await cli(["import", file, "--replace"], to);
  assert.match(r.out, /acme: replaced/);
  r = await cli(["import", file, "nope"], to);
  assert.equal(r.code, 1);
  assert.match(r.err, /no client named "nope"/);
});

test("starter: UI export, preview and import", async () => {
  const from = twoClientHome();
  const handler = w.createUIHandler({ port: 9000, token: TOKEN, home: from, version: "test", deps: { home: from, runner: healthy(), net: fakeNet(), getenv: () => undefined } });
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const got = await new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port: server.address().port, path: "/api/export?clients=globex&environments=0",
      headers: { Host: "127.0.0.1:9000", Cookie: `wayfinder_session=${TOKEN}` } }, (res) => {
      let d = "";
      res.on("data", (c) => { d += c; });
      res.on("end", () => resolve({ status: res.statusCode, disp: res.headers["content-disposition"], body: d }));
    }).on("error", reject);
  });
  server.close();
  assert.equal(got.status, 200);
  assert.match(got.disp, /attachment; filename="wayfinder-starter-\d{4}-\d\d-\d\d\.json"/);
  const text = got.body;
  const to = cliHome();
  let r = await api2(to, "POST", "/api/import/preview", { text });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.clients[0].client, "globex");
  assert.equal(r.body.clients[0].status, "new");
  r = await api2(to, "POST", "/api/import", { text, only: ["globex"], replace: true });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.results.map((x) => x.action), ["added"]);
  r = await api2(to, "GET", "/api/clients");
  assert.deepEqual(r.body.clients.map((c) => c.client).sort(), ["acme", "globex"]);
  r = await api2(to, "POST", "/api/import/preview", { text: "nonsense" });
  assert.equal(r.status, 400);
});

// ---------- AWS instances by Name tag ----------

const BY_NAME = `
version: 1
client: acme
auth:
  method: sts
accounts:
  - name: acme-dev
    id: "111111111111"
    region: eu-west-1
    bastion_name: jump-host
resources:
  - name: web
    type: ec2
    account: acme-dev
    instance_name: web server 01
  - name: db
    type: rds
    account: acme-dev
    endpoint: db.example.internal
    port: 5432
    mode: ssm-forward
  - name: db2
    type: rds
    account: acme-dev
    endpoint: db2.example.internal
    port: 5432
    mode: ssm-forward
    via_name: other-jump
  - name: k
    type: eks
    account: acme-dev
    cluster: dev-main
    mode: ssm-forward
`;
const ec2Out = (...insts) => JSON.stringify({ Reservations: [{ Instances: insts.map(([id, name, state, ip]) => ({ InstanceId: id, State: { Name: state }, PrivateIpAddress: ip, Tags: [{ Key: "Name", Value: name }] })) }] });
function byNameHome() {
  const home = tmp();
  fs.mkdirSync(path.join(home, "clients"));
  fs.writeFileSync(path.join(home, "clients", "acme.yaml"), BY_NAME);
  return home;
}

test("name tag: bastion_name, instance_name and via_name validate; via follows the bastion's Name tag", () => {
  const c = w.parseClient(BY_NAME);
  assert.equal(c.resources[0].instance_name, "web server 01");
  assert.equal(c.resources[1].via_name, "jump-host");
  assert.equal(c.resources[1].via, undefined);
  assert.equal(c.resources[2].via_name, "other-jump");
  assert.equal(c.resources[3].via_name, "jump-host");
  // Written back, the via that is just the bastion is left out.
  const yaml = w.clientToYaml(c);
  assert.match(yaml, /bastion_name: "jump-host"/);
  assert.match(yaml, /instance_name: "web server 01"/);
  assert.match(yaml, /via_name: "other-jump"/);
  assert.equal((yaml.match(/via_name/g) || []).length, 1);
  assert.deepEqual(w.parseClient(yaml).resources, c.resources);

  const bad = (from, to, msg) => assert.throws(() => w.parseClient(BY_NAME.replace(from, to)), msg);
  bad("bastion_name: jump-host", "bastion_name: jump-host\n    bastion: i-0fed9876cba543210", /bastion \(an instance ID\) or bastion_name \(its Name tag\), not both/);
  bad("bastion_name: jump-host", "bastion_name: 'a,b'", /not a usable Name tag/);
  bad("bastion_name: jump-host", "bastion_name: web*", /not a usable Name tag/);
  bad("instance_name: web server 01", "instance_name: web\n    instance_id: i-0abc1234def567890", /instance_id or instance_name/);
  bad("via_name: other-jump", "via_name: other-jump\n    via: i-0abc1234def567890", /via \(an instance ID\) or via_name/);
  bad("    cluster: dev-main\n    mode: ssm-forward", "    cluster: dev-main\n    via_name: x", /via_name is only used with mode ssm-forward/);
  bad("instance_name: web server 01", "instance_id: web-01", /or set instance_name to find it by its Name tag/);
});

test("name tag: lookup finds one, picks the only running one of several, or refuses", async () => {
  const account = { name: "acme-dev", region: "eu-west-1" };
  const deps = (out, code = 0) => ({ runner: fakeRunner([["aws ec2 describe-instances", { stdout: out, code, stderr: code ? "An error occurred (UnauthorizedOperation)" : "" }]]) });
  let d = deps(ec2Out(["i-0aaa1111bbb222333", "jump-host", "running", "10.0.0.5"]));
  assert.deepEqual(await w.resolveInstance(d, {}, account, { name: "jump-host" }), { id: "i-0aaa1111bbb222333" });
  assert.equal(d.runner.calls[0].line, "aws ec2 describe-instances --filters Name=tag:Name,Values=jump-host Name=instance-state-name,Values=pending,running,stopping,stopped --output json");
  // An ID needs no lookup.
  d = deps("{}");
  assert.deepEqual(await w.resolveInstance(d, {}, account, { id: "i-0abc1234def567890" }), { id: "i-0abc1234def567890" });
  assert.equal(d.runner.calls.length, 0);
  // None.
  let got = await w.resolveInstance(deps("{}"), {}, account, { name: "jump-host" });
  assert.match(got.error, /no EC2 instance in acme-dev \(eu-west-1\) has the Name tag "jump-host"/);
  // Several, one running.
  got = await w.resolveInstance(deps(ec2Out(["i-0aaa1111bbb222333", "jump-host", "stopped"], ["i-0bbb1111bbb222333", "jump-host", "running"])), {}, account, { name: "jump-host" });
  assert.equal(got.id, "i-0bbb1111bbb222333");
  assert.match(got.note, /2 instances .* using i-0bbb1111bbb222333, the only one running/);
  // Several running: refused, with the list.
  got = await w.resolveInstance(deps(ec2Out(["i-0aaa1111bbb222333", "jump-host", "running", "10.0.0.5"], ["i-0bbb1111bbb222333", "jump-host", "running", "10.0.0.6"])), {}, account, { name: "jump-host" });
  assert.equal(got.id, undefined);
  assert.match(got.error, /2 instances .*i-0aaa1111bbb222333 \(running, 10\.0\.0\.5\), i-0bbb1111bbb222333 \(running, 10\.0\.0\.6\)/);
  assert.match(got.hint, /Identify it by instance ID/);
  // No permission.
  got = await w.resolveInstance(deps("", 254), {}, account, { name: "jump-host" });
  assert.match(got.error, /could not look up the Name tag/);
  assert.match(got.hint, /ec2:DescribeInstances/);
});

test("name tag: ssh, db and kube look up the instance before connecting", async () => {
  const home = byNameHome();
  const runner = () => fakeRunner([
    ["aws sts", { stdout: CALLER_DEV }],
    ["aws ec2 describe-instances --filters Name=tag:Name,Values=web server 01", { stdout: ec2Out(["i-0abc1234def567890", "web server 01", "running"]) }],
    ["aws ec2 describe-instances --filters Name=tag:Name,Values=jump-host", { stdout: ec2Out(["i-0fed9876cba543210", "jump-host", "running"]) }],
    ["aws ec2 describe-instances --filters Name=tag:Name,Values=other-jump", { stdout: ec2Out(["i-0aaa1111bbb222333", "other-jump", "running"], ["i-0bbb1111bbb222333", "other-jump", "running"]) }],
    ["aws rds generate-db-auth-token", { stdout: "token\n" }],
    ["aws eks describe-cluster", { stdout: JSON.stringify({ cluster: { endpoint: "https://ABC.gr7.eu-west-1.eks.amazonaws.com", version: "1.31", certificateAuthority: { data: "Q0E=" } } }) }],
  ]);
  let r = await cli(["ssh", "acme-dev", "web"], home, { runner: runner() });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Name tag "web server 01" is i-0abc1234def567890/);
  assert.equal(r.runner.interactiveCalls[0].line, "aws ssm start-session --target i-0abc1234def567890");

  r = await cli(["db", "acme-dev", "db"], home, { runner: runner() });
  assert.equal(r.code, 0, r.err);
  assert.match(r.runner.interactiveCalls[0].line, /^aws ssm start-session --target i-0fed9876cba543210 /);

  // Two running instances share the tag: nothing is opened.
  r = await cli(["db", "acme-dev", "db2"], home, { runner: runner() });
  assert.equal(r.code, 1);
  assert.match(r.err, /2 instances in acme-dev \(eu-west-1\) have the Name tag "other-jump"/);
  assert.equal(r.runner.interactiveCalls.length, 0);

  r = await cli(["kube", "acme-dev", "k"], home, { runner: runner(), waitForPort: async () => true });
  assert.equal(r.code, 0, r.err);
  assert.match(r.runner.backgroundCalls[0].line, /^aws ssm start-session --target i-0fed9876cba543210 /);
});

test("name tag: doctor shows the lookup; reachability keys results by Name tag", async () => {
  const c = w.parseClient(BY_NAME);
  const a = c.accounts[0];
  const runner = fakeRunner([
    ["aws --version", { stdout: "aws-cli/2.22.1" }],
    ["aws sts", { stdout: CALLER_DEV }],
    ["aws ssm describe-instance-information", { stdout: JSON.stringify({ InstanceInformationList: [{ InstanceId: "i-0abc1234def567890", PingStatus: "Online", AgentVersion: "3.3.0" }] }) }],
    ["aws ec2 describe-instances --filters Name=tag:Name,Values=web server 01 ", { stdout: ec2Out(["i-0abc1234def567890", "web server 01", "running"]) }],
    ["aws ec2 describe-instances --filters Name=tag:Name,Values=", { stdout: ec2Out(["i-0abc1234def567890", "web server 01", "running"], ["i-0fed9876cba543210", "jump-host", "running"], ["i-0fed9876cba54321f", "jump-host", "running"]) }],
    ["aws ec2 describe-instances --filters Name=instance-id", { stdout: ec2Out(["i-0abc1234def567890", "web server 01", "running"]) }],
  ]);
  const deps = { home: tmp(), runner, net: fakeNet(), getenv: () => undefined };
  const rep = await w.doctor(deps, c, a, c.resources[0]);
  assert.equal(find(rep, 'Name tag "web server 01"').status, "pass");
  assert.equal(find(rep, "SSM agent on i-0abc1234def567890").status, "pass");

  assert.deepEqual(w.ssmTargets(c, a).sort(), ["name:jump-host", "name:other-jump", "name:web server 01"]);
  const r = await w.reachability(deps, c, a);
  assert.equal(r.instances["name:web server 01"].id, "i-0abc1234def567890");
  assert.equal(r.instances["name:web server 01"].ping, "Online");
  assert.match(r.instances["name:jump-host"].error, /2 instances/);
  assert.match(r.instances["name:other-jump"].error, /no EC2 instance/);
  for (const call of runner.calls) assert.match(call.line, /^aws (--version|sts get-caller-identity|ssm describe-instance-information|ec2 describe-instances) ?/);
});

test("cluster Discover: EKS clusters by part of the name, read-only, describes matches", async () => {
  const c = w.parseClient(BY_NAME);
  const a = c.accounts[0];
  const desc = (name, status, priv, pub) => JSON.stringify({ cluster: { name, status, version: "1.31", resourcesVpcConfig: { endpointPrivateAccess: priv, endpointPublicAccess: pub } } });
  const runner = fakeRunner([
    ["aws sts", { stdout: CALLER_DEV }],
    ["aws eks list-clusters", { stdout: JSON.stringify({ clusters: ["acme-prod-main", "acme-dev-main", "tools"] }) }],
    ["aws eks describe-cluster --name acme-prod-main", { stdout: desc("acme-prod-main", "ACTIVE", true, false) }],
    ["aws eks describe-cluster --name acme-dev-main", { stdout: desc("acme-dev-main", "ACTIVE", true, true) }],
    ["aws eks describe-cluster --name tools", { code: 254, stderr: "AccessDeniedException: not allowed" }],
  ]);
  const deps = { home: tmp(), runner, net: fakeNet(), getenv: () => undefined };
  let r = await w.searchClusters(deps, c, a, "MAIN");
  assert.equal(r.total, 2);
  assert.deepEqual(r.clusters.map((x) => [x.name, x.status, x.private, x.public]), [["acme-dev-main", "ACTIVE", true, true], ["acme-prod-main", "ACTIVE", true, false]]);
  r = await w.searchClusters(deps, c, a, "");
  assert.equal(r.total, 3);
  assert.equal(r.clusters.find((x) => x.name === "tools").private, null);
  assert.match(r.problems.join(), /tools: AccessDeniedException/);
  for (const call of runner.calls) assert.match(call.line, /^aws (sts get-caller-identity|eks list-clusters|eks describe-cluster) /);
  const off = fakeRunner([["aws sts", { code: 255, stderr: "The SSO session has expired" }]]);
  await assert.rejects(w.searchClusters({ ...deps, runner: off }, c, a, "x"), /sign in to acme-dev first/);
  assert.match(w.UI_SCRIPT, /api\("\/api\/clusters"/);
  assert.match(w.UI_SCRIPT, /clusterFields\(r, "acme-prod-main"/);
});

test("cluster Discover: AKS gives resource group, GKE gives location", async () => {
  const home = multiHome();
  const runner = cloudRunner([
    ["az aks list", { stdout: JSON.stringify([
      { name: "aks-prod", resourceGroup: "rg-aks", kubernetesVersion: "1.30.4", powerState: { code: "Running" }, apiServerAccessProfile: { enablePrivateCluster: true } },
      { name: "aks-ops", resourceGroup: "rg-ops", powerState: { code: "Stopped" } }]) }],
    ["gcloud container clusters list", { stdout: JSON.stringify([
      { name: "gke-dev", location: "europe-west2", status: "RUNNING", privateClusterConfig: { privateEndpoint: "10.0.0.2" } }]) }],
  ]);
  const c = w.loadClientDir(path.join(home, "clients"))[0];
  const az = c.accounts.find((x) => x.cloud === "azure");
  const gcp = c.accounts.find((x) => x.cloud === "gcp");
  let r = await w.searchClusters({ home, runner }, c, az, "prod");
  assert.deepEqual(r.clusters.map((x) => [x.name, x.resource_group, x.status, x.private]), [["aks-prod", "rg-aks", "Running", true]]);
  r = await w.searchClusters({ home, runner }, c, az, "");
  assert.equal(r.total, 2);
  r = await w.searchClusters({ home, runner }, c, gcp, "gke");
  assert.deepEqual(r.clusters.map((x) => [x.name, x.location, x.private]), [["gke-dev", "europe-west2", true]]);
  assert.match(runner.calls.find((x) => x.line.startsWith("az aks list")).line, /--subscription /);
  assert.match(runner.calls.find((x) => x.line.startsWith("gcloud container")).line, /--project /);
});

test("name tag: saved from the UI as bastion_name, instance_name and via_name", async () => {
  const home = tmp();
  const body = JSON.parse(JSON.stringify(NEW_CLIENT));
  body.accounts[0].bastion_name = "jump-host";
  body.resources[0].mode = "ssm-forward";
  body.resources.push({ type: "ec2", name: "web", account: "globex-prod", instance_name: "web-01" });
  const r = await api2(home, "PUT", "/api/client", { client: body });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const text = fs.readFileSync(path.join(home, "clients", "globex.yaml"), "utf8");
  assert.match(text, /bastion_name: "jump-host"/);
  assert.match(text, /instance_name: "web-01"/);
  assert.doesNotMatch(text, /via/);
  // The editor offers both ways.
  assert.match(w.UI_SCRIPT, /"By instance ID"\], \["name", "By Name tag"\]/);
  assert.match(w.UI_SCRIPT, /"VM name \+ resource group"/);
});

test("name tag: Discover searches instances by part of a Name tag or ID, read-only", async () => {
  const c = w.parseClient(BY_NAME);
  const a = c.accounts[0];
  const runner = fakeRunner([
    ["aws sts", { stdout: CALLER_DEV }],
    ["aws ec2 describe-instances", { stdout: ec2Out(["i-0aaa1111bbb222333", "jump-host", "stopped", "10.0.0.4"], ["i-0aaa1111bbb222334", "jump-host", "running", "10.0.0.5"], ["i-0bbb1111bbb222333", "web server 01", "running"]) }],
    ["aws ssm describe-instance-information", { stdout: JSON.stringify({ InstanceInformationList: [{ InstanceId: "i-0aaa1111bbb222334", PingStatus: "Online" }] }) }],
  ]);
  const deps = { home: tmp(), runner, net: fakeNet(), getenv: () => undefined };
  let r = await w.searchInstances(deps, c, a, "JUMP");
  assert.equal(r.total, 2);
  assert.deepEqual(r.instances.map((i) => [i.id, i.state, i.sameName, i.ssm]), [
    ["i-0aaa1111bbb222334", "running", 2, "Online"], ["i-0aaa1111bbb222333", "stopped", 2, "not managed"]]);
  r = await w.searchInstances(deps, c, a, "0bbb");
  assert.deepEqual(r.instances.map((i) => i.name), ["web server 01"]);
  r = await w.searchInstances(deps, c, a, "");
  assert.equal(r.total, 3);
  for (const call of runner.calls) assert.match(call.line, /^aws (sts get-caller-identity|ssm describe-instance-information|ec2 describe-instances) /);
  const off = fakeRunner([["aws sts", { code: 255, stderr: "The SSO session has expired" }]]);
  await assert.rejects(w.searchInstances({ ...deps, runner: off }, c, a, "x"), /sign in to acme-dev first/);
  assert.match(w.UI_SCRIPT, /api\("\/api\/instances"/);
});

test("bastion dropdowns list only running, SSM-online instances and default to one named bastion", async () => {
  const c = w.parseClient(BY_NAME);
  const a = c.accounts[0];
  const runner = fakeRunner([
    ["aws sts", { stdout: CALLER_DEV }],
    ["aws ec2 describe-instances", { stdout: ec2Out(["i-0aaa1111bbb222333", "Corp-Bastion", "running", "10.0.0.4"], ["i-0aaa1111bbb222334", "old-bastion", "stopped"], ["i-0bbb1111bbb222333", "web 01", "running"], ["i-0ccc1111bbb222333", "plain", "running"]) }],
    ["aws ssm describe-instance-information", { stdout: JSON.stringify({ InstanceInformationList: [{ InstanceId: "i-0aaa1111bbb222333", PingStatus: "Online" }, { InstanceId: "i-0bbb1111bbb222333", PingStatus: "Online" }, { InstanceId: "i-0aaa1111bbb222334", PingStatus: "ConnectionLost" }] }) }],
  ]);
  const r = await w.listSsmInstances({ home: tmp(), runner, net: fakeNet(), getenv: () => undefined }, c, a);
  assert.deepEqual(r.instances.map((i) => i.name), ["Corp-Bastion", "web 01"]);
  assert.match(w.UI_SCRIPT, /api\("\/api\/ssm-instances"/);
  assert.match(w.UI_SCRIPT, /\/bastion\/i\.test/);
  assert.match(w.UI_SCRIPT, /function bestBastion/);
});

test("Windows Terminal tabs open with the chosen shell's profile, not the default one", () => {
  const profiles = [{ name: "Command Prompt", guid: "{0caa0dad-35be-5f56-a8ff-afceeeaa6101}" },
    { name: "Windows PowerShell", guid: "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}" },
    { name: "PowerShell 7", source: "Windows.Terminal.PowershellCore" }, { name: "Git Bash", commandline: "C:\\Git\\bin\\bash.exe" }];
  const withPwsh = finder({ wt: "C:\\wt.exe", pwsh: "C:\\pwsh.exe" });
  const noPwsh = finder({ wt: "C:\\wt.exe" });
  assert.equal(w.shellProfileName("powershell", profiles, withPwsh), "Windows PowerShell");
  assert.equal(w.shellProfileName("pwsh", profiles, withPwsh), "PowerShell 7");
  assert.equal(w.shellProfileName("cmd", profiles, withPwsh), "Command Prompt");
  assert.equal(w.shellProfileName("git-bash", profiles, withPwsh), "Git Bash");
  assert.equal(w.shellProfileName("auto", profiles, withPwsh), "PowerShell 7");
  assert.equal(w.shellProfileName("auto", profiles, noPwsh), "Windows PowerShell");
  // Settings unreadable: built-in id; readable without a match: default.
  assert.equal(w.shellProfileName("powershell", [], noPwsh), "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}");
  assert.equal(w.shellProfileName("pwsh", [{ name: "Ubuntu" }], noPwsh), "");
  const wt = { defaultDistro: () => "", profiles: () => profiles };
  for (const terminal of ["auto", "windows-terminal"]) {
    const win = w.windowFor({ terminal, shell: "powershell", environments: [] }, "kube", "win32", noPwsh, wt);
    assert.deepEqual([win.choice, win.options.profile], ["windows-terminal", "Windows PowerShell"]);
    const plan = w.planTerminal("win32", win.choice, "n", "s", ["kube"], "h", noPwsh, win.options);
    assert.deepEqual(plan.args.slice(3, 5), ["--profile", "Windows PowerShell"]);
  }
  assert.equal(w.windowFor({ terminal: "console", shell: "powershell", environments: [] }, "kube", "win32", noPwsh, wt).choice, "console");
});

test("Windows Terminal tabs start in the folder Wayfinder was started from", () => {
  const have = finder({ wt: "C:\\wt.exe" });
  const plan = w.planTerminal("win32", "windows-terminal", "n", "s", ["kube"], "h", have, { profile: "Windows PowerShell", cwd: "C:\\1. Arivu\\Git\\wayfinder" });
  assert.deepEqual(plan.args.slice(3, 7), ["--profile", "Windows PowerShell", "--startingDirectory", "C:\\1. Arivu\\Git\\wayfinder"]);
  assert.equal(w.planTerminal("win32", "windows-terminal", "n", "s", ["kube"], "h", have, { cwd: "C:\\a;b" }).args.includes("--startingDirectory"), false);
  assert.equal(w.planTerminal("win32", "windows-terminal", "n", "s", ["kube"], "h", have, {}).args.includes("--startingDirectory"), false);
});

test("tabs: a second Connect to an open resource switches to its tab", async () => {
  const home = cliHome();
  const launched = [];
  const focused = [];
  const handler = w.createUIHandler({ port: 9000, token: TOKEN, home, version: "test",
    deps: { home, runner: healthy(), net: fakeNet(), getenv: () => undefined,
      windowFor: () => ({ choice: "windows-terminal", options: {}, note: "" }),
      launchTerminal: (args, env, choice) => launched.push({ args, choice }), focusTab: (choice, i) => focused.push(i) } });
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const post = (body) => new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port: server.address().port, method: "POST", path: "/api/connect",
      headers: { Host: "127.0.0.1:9000", Cookie: `wayfinder_session=${TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json" } }, (res) => {
      let data = ""; res.on("data", (c) => { data += c; }); res.on("end", () => resolve(JSON.parse(data)));
    });
    r.on("error", reject); r.end(JSON.stringify(body));
  });
  try {
    await post({ account: "acme-dev", resource: "billing-db" });
    await post({ account: "acme-dev", resource: "eks-dev" });
    assert.equal(launched.length, 2);
    assert.match(launched[1].args.at(-1), /^t\d{10,}-[0-9a-f]{4}$/);
    assert.equal(launched[1].args.at(-2), "--tab");
    // Both tabs are still starting (no record yet): the second one is at index 1.
    const r = await post({ account: "acme-dev", resource: "eks-dev" });
    assert.equal(r.switched, true);
    assert.deepEqual(focused, [1]);
    assert.equal(launched.length, 2);
    const r2 = await post({ account: "acme-dev", resource: "billing-db" });
    assert.equal(r2.switched, true);
    assert.deepEqual(focused, [1, 0]);
    // Settings: always a new tab.
    w.saveSettings(home, { wt_reuse: "new-tab" });
    await post({ account: "acme-dev", resource: "eks-dev" });
    assert.equal(launched.length, 3);
    assert.throws(() => w.saveSettings(home, { wt_reuse: "x" }), /wt_reuse/);
  } finally { server.close(); }
});

test("tabs: records of running tabs give the order; dead and failed ones are not switched to", () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "wf-tabs-"));
  const a = w.newTabId(); const b = `t${Number(a.slice(1).split("-")[0]) + 5}-abcd`; const c = `t${Number(a.slice(1).split("-")[0]) + 9}-ef01`;
  const ta = w.startTab(home, a, "kube/x/one", 111); const tb = w.startTab(home, b, "kube/x/two", 222); const tc = w.startTab(home, c, "ssh/x/three", 333);
  tb.update({ failed: true });
  let tabs = w.listTabs(home, (pid) => pid !== 333);
  assert.deepEqual(tabs.map((t) => t.key), ["kube/x/one", "kube/x/two"]);
  assert.equal(w.findTab(tabs, "kube/x/one"), 0);
  assert.equal(w.findTab(tabs, "kube/x/two"), -1);
  assert.equal(w.findTab(tabs, "ssh/x/three"), -1);
  assert.equal(w.startTab(home, "../x", "k"), null);
  assert.equal(w.tabKey(["kube", "acme", "eks", "--audited", "--pause"]), "kube/acme/eks");
  ta.end(); tb.end(); tc.end();
  assert.deepEqual(w.listTabs(home, () => true), []);
});

test("ui launch replaces a previous Wayfinder UI on the port, but never another program", async () => {
  const { spawn } = require("node:child_process");
  const home = cliHome();
  const port = 41000 + Math.floor(Math.random() * 2000);
  const script = path.join(__dirname, "..", "wayfinder.cjs");
  const old = spawn(process.execPath, [script, "ui", "--no-browser", "--port", String(port)], { env: { ...process.env, WAYFINDER_HOME: home }, stdio: "ignore" });
  const exited = new Promise((ok) => old.on("exit", ok));
  try {
    for (let i = 0; i < 100 && !fs.existsSync(path.join(home, "state", "ui.json")); i++) await new Promise((r) => setTimeout(r, 100));
    const before = JSON.parse((await get(port, "/api/identity")).body);
    assert.equal(before.app, "wayfinder");
    assert.equal(before.pid, old.pid);
    let server; let out = "";
    const io = { out: (s) => { out += s; }, err: (s) => { out += s; }, getenv: (k) => (k === "WAYFINDER_HOME" ? home : undefined), homedir: () => "/nonexistent",
      runner: healthy(), net: fakeNet(), reconnectWaitMs: 1, onServer: (s) => { server = s; } };
    const done = w.main(["ui", "--no-browser", "--port", String(port)], io);
    await exited;
    while (!server) await new Promise((r) => setTimeout(r, 10));
    assert.match(out, /already running/);
    assert.equal(JSON.parse((await get(port, "/api/identity")).body).pid, process.pid);
    server.close();
    await done;
  } finally { try { old.kill(); } catch { /* gone */ } }
  // Some other program on the port is left alone.
  const other = http.createServer((q, r) => r.end("hi"));
  await new Promise((ok) => other.listen(port, "127.0.0.1", ok));
  let err = "";
  const code = await w.main(["ui", "--no-browser", "--port", String(port)], { out() {}, err: (s) => { err += s; }, getenv: (k) => (k === "WAYFINDER_HOME" ? home : undefined), homedir: () => "/nonexistent", runner: healthy(), net: fakeNet() });
  other.close();
  assert.equal(code, 1);
  assert.match(err, /not a Wayfinder UI/);
});
