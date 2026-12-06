"use strict";
// Run with: node --test test/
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
  "sso without block": [MINIMAL.replace("method: sts", "method: sso"), "auth.sso is required"],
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
  return {
    calls,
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
async function cli(args, home) {
  let out = "";
  let err = "";
  const io = { out: (s) => { out += s; }, err: (s) => { err += s; }, getenv: (k) => (k === "WAYFINDER_HOME" ? home : undefined),
    homedir: () => "/nonexistent", runner: healthy(), net: fakeNet() };
  const code = await w.main(args, io);
  return { code, out, err };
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
  assert.equal((await cli(["ssh", "acme-prod", "web-01"], cliHome())).code, 2);
  const r = await cli(["--home", tmp(), "list"], cliHome());
  assert.equal(r.code, 1);
  assert.match(r.err, /No client files found/);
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
