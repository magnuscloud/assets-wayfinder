# Wayfinder

Private, keyless access to client cloud resources.

Wayfinder helps engineers on client-provided laptops reach a client's
servers, databases and Kubernetes clusters on AWS, Azure and Google Cloud
over private paths. It does not replace the clouds' own tools. It wraps them:
the AWS CLI and Session Manager plugin, the Azure CLI with Azure Bastion, the
Google Cloud CLI with Identity-Aware Proxy, and kubectl do the real work, and
Wayfinder works out the right account, role and path, then checks each step.

- **One file, nothing to install.** `wayfinder.cjs` runs on Node.js 18 or
  later. No npm packages, no build step, no compiled binary for Windows to
  block. Security teams can read the whole tool in one file.
- No SSH keys, no long-lived credentials, no inbound ports.
- Each client gets its own isolated AWS config, Azure CLI folder and gcloud
  folder. Your own `~/.aws`, `~/.azure` and gcloud settings are never read
  or changed.
- One file per client, owned by the client's platform team, says which
  accounts and resources exist.
- A CLI and a local web UI on `127.0.0.1:9000`.

## Status

| Step | What | State |
|---|---|---|
| 1 | Client file format, `list`, `validate`, `doctor` for AWS | done |
| 1b | `ui`: local web UI on port 9000 with favorites, groups by EC2, RDS, EKS, and doctor | done |
| 2 | `login` (org SSO or pasted STS credentials), `ssh` (SSM shell), `db` (tunnel, IAM token or secret), prod reason, audit log, UI Connect buttons | done |
| 3 | `kube` (isolated kubeconfig, direct or SSM-forward) and the UI's EKS Connect | done |
| 4 | `discover`: list an account's EC2 (with SSM status), RDS, Aurora and EKS, and add them from the UI's client editor | done |
| 5 | Azure (Bastion, AKS, private databases) and Google Cloud (IAP, GKE, Cloud SQL): login, ssh/RDP, db, kube, doctor, discover, UI | done |
| 6 | Packaging: versioned releases with SHA-256 checksums, [offline install guide](docs/INSTALL-OFFLINE.md), [security note](docs/SECURITY.md) | done |

## Quick start (Windows PowerShell)

git pull; node wayfinder.cjs ui

**1. Install the tools** (once). If you already have Node.js 18+ for other
assets, skip that line.

```powershell
winget install --id OpenJS.NodeJS.LTS -e
winget install --id Amazon.AWSCLI -e                # AWS CLI v2
winget install --id Amazon.SessionManagerPlugin -e
winget install --id Kubernetes.kubectl -e           # only if you use EKS, AKS or GKE
winget install --id Microsoft.AzureCLI -e           # only for Azure clients
winget install --id Microsoft.Azure.Kubelogin -e    # only for AKS with Entra ID
winget install --id Google.CloudSDK -e              # only for Google Cloud clients
```

For Azure VMs, add the CLI extensions once: `az extension add --name bastion`
and `az extension add --name ssh`. For GKE: `gcloud components install
gke-gcloud-auth-plugin`. No admin rights or no internet on the laptop? See
[docs/INSTALL-OFFLINE.md](docs/INSTALL-OFFLINE.md).

Close and reopen PowerShell, then check: `node --version`, `aws --version`,
`session-manager-plugin --version`. If winget is blocked, use the MSI
installers from the Node.js and AWS websites.

**2. Get Wayfinder.** Download `wayfinder.cjs` and `SHA256SUMS.txt` from the
latest release on the repository's Releases page and check the file
(`Get-FileHash .\wayfinder.cjs`; the hash must match). Or clone the
repository; nothing else is needed.

```powershell
cd $HOME
git clone https://github.com/magnuscloud/assets-wayfinder.git
cd assets-wayfinder
node wayfinder.cjs version
```

**3. Add your client profile.** The easiest way is in the UI: run
`node wayfinder.cjs ui`, then **Add client** (or **Import file** for a file
from the client's platform team). You can also copy a file in by hand:

```powershell
New-Item -ItemType Directory -Force "$HOME\.wayfinder\clients" | Out-Null
Copy-Item .\examples\acme.yaml "$HOME\.wayfinder\clients\"
node wayfinder.cjs validate "$HOME\.wayfinder\clients\acme.yaml"
```

**4. Run it.**

```powershell
node wayfinder.cjs ui                      # opens http://127.0.0.1:9000
node wayfinder.cjs login acme-prod         # org SSO, or paste STS credentials
node wayfinder.cjs ssh acme-prod web-01    # shell through SSM
node wayfinder.cjs db acme-prod orders-db  # host, port, password to clipboard; tunnel if needed
node wayfinder.cjs kube acme-prod eks-main # shell with kubectl set up for the cluster
node wayfinder.cjs discover acme-prod     # list what the account has, ready to paste
node wayfinder.cjs doctor acme-prod
```

Press Ctrl+C in PowerShell to stop the UI.

## Connecting

- **login**: with `auth.method: sso`, runs `aws sso login` for the client's
  SSO session and opens your browser. With `auth.method: sts`, paste the
  three lines from the client's SSO portal (PowerShell, Command Prompt,
  macOS/Linux or credentials-file format) and press Enter on an empty line.
  Only temporary keys (`ASIA...`) are accepted, and only into Wayfinder's
  per-client credentials file. Wayfinder checks the credentials belong to
  the right account and discards them if not.
- **ssh**: opens an SSM Session Manager shell on an EC2 instance. If you are
  not signed in with SSO, sign-in starts first.
- **db**: shows host, port and user, and copies the password to your
  clipboard (an IAM auth token valid for 15 minutes, or the Secrets Manager
  password). Use `--show-password` to print it instead. In `ssm-forward`
  mode it also opens a port-forward tunnel on a local port (`local_port`,
  or the database port + 10000) and keeps it open until you press Ctrl+C.
- **kube**: writes a separate kubeconfig for the cluster in
  `<home>/state/<client>/kube/` (your `~/.kube/config` is never touched).
  It signs in with `aws eks get-token` using the client's isolated profile,
  so no token is stored. Then it opens a new shell (PowerShell on Windows)
  with `KUBECONFIG` set and the context in the prompt; type `exit` to leave.
  In `ssm-forward` mode it first opens a tunnel to the API server through
  the `via` instance, points the kubeconfig at `https://localhost:<port>`
  with `tls-server-name` set so certificate checks still pass, and closes
  the tunnel when you leave the shell. `--print` only writes the kubeconfig
  and prints the `$env:KUBECONFIG` line.
- **Production accounts** (`env: prod`) ask for a reason or ticket before
  `ssh`, `db` and `kube` (or pass `--reason "INC-123"`). Every connection is written
  to `<home>/audit.log` as one JSON line.

In the UI, select an account to see whether you are signed in, and use
**Sign in** (SSO opens a terminal window; STS shows a paste box). **Connect**
and **Open tunnel** open a new terminal window running `ssh` or `db`, after
asking for a reason on production.

If your laptop reaches AWS through a proxy, set it for the session first:
`$env:HTTPS_PROXY = "http://proxy.example:8080"`.

Set `WAYFINDER_HOME` or pass `--home <dir>` (before the command) to use a
different folder than `$HOME\.wayfinder`.

## Azure and Google Cloud

Accounts in a client profile can be AWS accounts, Azure subscriptions
(`cloud: azure`) or Google Cloud projects (`cloud: gcp`), side by side. See
[examples/globex-multicloud.yaml](examples/globex-multicloud.yaml).

```powershell
node wayfinder.cjs login globex-azure-prod          # az login to the client's Entra tenant
node wayfinder.cjs ssh globex-azure-prod app-01     # shell through Azure Bastion, Entra ID sign-in
node wayfinder.cjs ssh globex-azure-prod jump-win   # Windows VM: Remote Desktop through Bastion
node wayfinder.cjs login globex-gcp-dev --device-code
node wayfinder.cjs ssh globex-gcp-dev worker-01     # gcloud compute ssh through IAP
node wayfinder.cjs kube globex-gcp-dev gke-dev      # private GKE endpoint
node wayfinder.cjs db globex-azure-prod orders-pg   # host and port; Entra ID token to the clipboard
```

- **Sign-in** uses the client's own identity: `az login --tenant` and
  `gcloud auth login`, each in a folder per client under
  `<home>/state/<client>/`. `--device-code` signs in on another device when
  no browser can open on the laptop.
- **Azure VMs** (`azure-vm`, by resource ID) connect through the account's
  Azure Bastion (`bastion` and `bastion_group`; Standard or Premium SKU with
  native client support). Linux VMs use Entra ID SSH sign-in; `os: windows`
  opens Remote Desktop (Windows laptops).
- **Google Cloud VMs** (`gcp-vm`, by name and zone) use IAP TCP forwarding,
  so they need no public IP. `os: windows` opens an IAP tunnel for Remote
  Desktop on `localhost`.
- **Databases** (`azure-db`, `gcp-db`) are reached on their private endpoint.
  With `db_auth: token` the password is an Entra ID or Google sign-in token,
  copied to the clipboard.
- **Kubernetes** (`aks`, `gke`) writes a separate kubeconfig per cluster
  (AKS with kubelogin, GKE with `--internal-ip`) and opens a shell that uses
  it.
- **doctor** checks the tools and extensions, the sign-in and management
  hosts, Bastion native client support, VM state, and private cluster and
  database endpoints. **discover** lists VMs, databases and clusters.

![Azure resources in the UI](docs/ui-azure-resources.png)

## Local UI

```powershell
node wayfinder.cjs ui                  # http://127.0.0.1:9000, opens your browser
node wayfinder.cjs ui --port 9100      # if 9000 is taken
node wayfinder.cjs ui --no-browser     # print the link only
```

![Wayfinder UI with the doctor panel](docs/ui-doctor.png)

![Connecting to a production resource](docs/ui-connect.png)

The UI shows your favorites first, then every resource grouped by EC2, RDS
and EKS, with an account switcher, sign-in status, search, Connect and Open
tunnel buttons, and a Diagnose button that runs doctor and colors the health
dot. Star a resource to pin it; favorites are
saved in `<home>/favorites.json`.

The UI is local and locked down:

- It listens on `127.0.0.1` only, never on the network.
- Each launch prints a one-time link with a random token. The browser swaps
  it for an HttpOnly, SameSite=Strict cookie; nothing works without it.
- Requests must name `127.0.0.1` or `localhost` as the host (blocks DNS
  rebinding), and changes must come from the UI's own origin (blocks
  requests from other tabs).
- A strict Content Security Policy allows only the UI's own script.
- The UI never sees credentials. It calls the same code as the CLI.

## Sample demo

Click **Sample demo** at the bottom of the sidebar (or open the UI link with
`#demo` at the end) to see Wayfinder fully built and in use, without any AWS
access. It loads three sample clients (SSO and STS), eight accounts and 25
EC2, RDS and EKS resources, with an **Overview** page (totals, health, items
that need attention, active sessions and the audit log), favorites, doctor
results, the production reason prompt, and sessions you can open and
disconnect. A purple banner marks everything as sample data; nothing
connects anywhere, and your own client profiles are untouched. Click **Exit
sample demo** to go back.

![Sample demo overview](docs/ui-demo-overview.png)

## Client profiles

Open **Clients** in the UI to add, edit, import or delete client profiles.
Each account has a **Cloud** (AWS account, Azure subscription or Google Cloud
project), and the resource types and fields follow it.
The form covers the sign-in method (org SSO with start URL and region, or
pasted STS credentials), AWS accounts (name, ID, region, role, environment)
and resources (servers, databases and clusters for each cloud; AWS ones with direct or SSM-forward connections). Every
save is validated and written as `<home>/clients/<client>.yaml`, so the same
file works from the CLI and can be shared with teammates.

![Editing a client profile](docs/ui-client-editor.png)

![A client with Azure and Google Cloud accounts](docs/ui-multicloud-editor.png)

**Discover** (next to each account in the editor) checks that you are signed in, then
lists the account's running EC2 instances with their SSM status, RDS
databases and Aurora clusters, and EKS clusters. Tick the ones you want and
they are added to the form, already filled in; anything already in the
profile is shown as added. It only makes read-only calls (`describe-*` and
`list-clusters`), and a service the role cannot read is skipped with a note.
Databases without IAM auth use the RDS-managed master secret when there is
one; otherwise fill in `secret_id`. From the CLI, `discover <account>` prints
the new resources as YAML to paste under `resources:`.

See [examples/acme.yaml](examples/acme.yaml) for a complete, commented file.
Files go in `<home>/clients/` and may be `.yaml` or `.json`.

- `auth.method`: `sso` for the client's org SSO (IAM Identity Center), or
  `sts` for temporary credentials copied from the client's SSO portal.
- `accounts`: name, 12-digit ID (in quotes), region, role (the SSO
  permission set) and env. Accounts with `env: prod` get a red banner and
  will ask for confirmation before connecting.
  `bastion` (optional) is an SSM-managed instance in the account's VPC: any
  `ssm-forward` resource without its own `via` tunnels through it, and the
  UI prefills it when you pick SSM forward.
- `resources`: `ec2` (instance ID), `rds` (endpoint and port) and `eks`
  (cluster name). RDS and EKS use `mode: direct` (default) when the laptop
  routes to the VPC, or `mode: ssm-forward` with `via: <instance-id>` to
  tunnel through an SSM-managed instance in the VPC.

Wayfinder reads plain block YAML (maps, lists, values, comments). Anchors,
`{ }` maps and multi-line strings are rejected with a line number. Unknown
keys are rejected, and every problem is reported at once.

## What doctor checks

Checks follow the connection path, so the first failure is usually the one
to fix.

1. **Local tools**: AWS CLI v2, Session Manager plugin, kubectl (if the
   account has EKS clusters).
2. **Private network path to AWS APIs**: DNS and port 443 for `sts`, `ssm`,
   `ssmmessages`, `ec2messages` and `eks` in the account's region. A public
   IP without a proxy is flagged, because traffic would leave the private
   network. With `HTTPS_PROXY` set, local DNS problems are warnings only.
3. **Sign-in**: SSO hosts, then `sts get-caller-identity` with the account's
   isolated profile. A session for the wrong account is a failure.
4. **Each resource**:
   - EC2: the SSM agent is registered and online.
   - RDS direct: the endpoint resolves to a private IP and the port is open.
   - RDS ssm-forward: the tunnel instance is online.
   - EKS: the cluster is active with private endpoint access on, then the API
     server (direct) or the tunnel instance (ssm-forward).

Doctor exits with code 1 if any check fails.

## Releases and security

Push a tag like `v0.9.0` (matching `VERSION` in `wayfinder.cjs`) and the
release workflow runs the tests and publishes `wayfinder.cjs`, a zip with
the examples and docs, and `SHA256SUMS.txt`. `node wayfinder.cjs version`
prints the running file's checksum. For client security teams:
[docs/SECURITY.md](docs/SECURITY.md).

## Development

```powershell
node --test test/wayfinder.test.cjs
```

`wayfinder.cjs` is organized in numbered sections (YAML reader, client
schema, AWS config isolation, tool runner, doctor, UI server, UI page,
command line). Tests use a fake tool runner and fake network, so they never
call AWS. CI runs on Windows and Linux with Node 18 and 22.
