<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/wayfinder-lockup-white.svg">
    <img src="docs/brand/wayfinder-lockup.svg" alt="Wayfinder" height="56">
  </picture>
</h1>

## Get started

The minimum to set up and run Wayfinder for AWS (servers, databases and EKS).
For Azure, Google Cloud or a laptop without internet, see the
[full quick start](#quick-start-windows-powershell) and
[docs/INSTALL-OFFLINE.md](docs/INSTALL-OFFLINE.md).

**Prerequisites** (install them where Wayfinder runs: tools installed in
Windows don't count inside WSL, and the other way round):

| Tool | Needed for | Check with |
| --- | --- | --- |
| Node.js 18 or later | Running Wayfinder | `node --version` |
| git | Getting and updating Wayfinder | `git --version` |
| AWS CLI **v2** | Sign-in (SSO or STS) and every AWS call | `aws --version` shows `aws-cli/2.` |
| AWS Session Manager plugin | Server shells, RDS and EKS tunnels | `session-manager-plugin` says it installed successfully |
| kubectl | EKS clusters | `kubectl version --client` |

### Windows PowerShell

```powershell
# 1. Install once (accept the admin prompts)
winget install --id OpenJS.NodeJS.LTS -e
winget install --id Git.Git -e
winget install --id Amazon.AWSCLI -e
winget install --id Amazon.SessionManagerPlugin -e
winget install --id Kubernetes.kubectl -e
```

**Close PowerShell and open a new window**, so it sees the new tools. Then
check them:

```powershell
node --version; git --version; aws --version; session-manager-plugin; kubectl version --client
```

If `session-manager-plugin` is not found, install it with AWS's own
installer and open a new PowerShell window again:

```powershell
$f = "$env:TEMP\SessionManagerPluginSetup.exe"
Invoke-WebRequest https://s3.amazonaws.com/session-manager-downloads/plugin/latest/windows/SessionManagerPluginSetup.exe -OutFile $f
Start-Process $f -Wait
```

Wayfinder also looks in its default folder
(`C:\Program Files\Amazon\SessionManagerPlugin\bin`) if it is not on PATH.

```powershell
# 2. Get Wayfinder
cd $HOME
git clone https://github.com/magnuscloud/wayfinder.git
cd wayfinder

# 3. Run it
node wayfinder.cjs ui
```

### WSL (Ubuntu)

```bash
# 1. Install once (x86_64; on ARM use the arm64 / aarch64 downloads)
curl -fsSL https://deb.nodesource.com/setup_lts.x | sudo -E bash -
sudo apt-get install -y nodejs git unzip
curl -fsSL https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip -o /tmp/awscliv2.zip
unzip -qo /tmp/awscliv2.zip -d /tmp && sudo /tmp/aws/install --update
curl -fsSL https://s3.amazonaws.com/session-manager-downloads/plugin/latest/ubuntu_64bit/session-manager-plugin.deb -o /tmp/ssm.deb
sudo dpkg -i /tmp/ssm.deb
curl -fsSLo /tmp/kubectl "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install -m 0755 /tmp/kubectl /usr/local/bin/kubectl

# Check: every line should print a version (Node 18 or later, aws-cli/2.x)
hash -r; node --version; git --version; aws --version; session-manager-plugin; kubectl version --client

# 2. Get Wayfinder (in your Linux home, not under /mnt/c)
cd ~
git clone https://github.com/magnuscloud/wayfinder.git
cd wayfinder

# 3. Run it
node wayfinder.cjs ui
```

In WSL, Connect and Sign in open a Windows Terminal tab, so keep Windows
Terminal installed (it comes with Windows 11).

`ui` opens Wayfinder in your browser (from WSL, your Windows browser). If no
tab opens, use the link it prints. Then go to **Clients**, **Add client** (or
**Import** a starter file from a colleague), and **Sign in**. **Diagnose**
on any resource (or `node wayfinder.cjs doctor <account>`) checks the tools
and every step. Later, update and start with `git pull && node wayfinder.cjs
ui` (PowerShell: `git pull; node wayfinder.cjs ui`). Press Ctrl+C to stop.

Private, keyless access to client cloud resources.

Wayfinder helps engineers on client-provided laptops reach a client's
servers, databases and Kubernetes clusters on **AWS, Azure and Google Cloud**
over private paths. It does not replace the clouds' own tools. It wraps them:
the AWS CLI and Session Manager plugin, the Azure CLI with Azure Bastion, the
Google Cloud CLI with Identity-Aware Proxy, and kubectl do the real work, and
Wayfinder works out the right account, role and path, then checks each step.

- **One file, nothing to install.** `wayfinder.cjs` runs on Node.js 18 or
  later. No npm packages, no build step, no compiled binary for Windows to
  block. Security teams can read the whole tool in one file.
- **No SSH keys, no long-lived credentials, no inbound ports.** Sign-in is
  the client's own SSO, Entra ID or Google identity, or short-lived STS
  credentials.
- **Isolated per client.** Each client gets its own AWS config, Azure CLI
  folder and gcloud folder. Your own `~/.aws`, `~/.azure`, gcloud and
  `~/.kube` settings are never read or changed.
- **A CLI and a local web UI** on `127.0.0.1:9000`, with client profiles
  managed in the UI, discovery, a doctor that checks every step, and a
  sample demo for showing it to others.
- **Guardrails**: production accounts need a reason for every connection,
  and every connection is written to a local audit log.

## Contents

- [Get started](#get-started)
- [Features](#features)
- [Tech stack](#tech-stack)
- [Quick start (Windows PowerShell)](#quick-start-windows-powershell)
- [Desktop shortcut](#desktop-shortcut)
- [Connecting to AWS](#connecting-to-aws)
- [Azure and Google Cloud](#azure-and-google-cloud)
- [Local UI](#local-ui)
- [Terminals and shells](#terminals-and-shells)
- [Sample demo](#sample-demo)
- [Client profiles](#client-profiles)
- [What doctor checks](#what-doctor-checks)
- [Releases, offline install and security](#releases-offline-install-and-security)
- [Repository layout](#repository-layout)
- [Development](#development)

## Features

| Area | What you get | Since |
|---|---|---|
| Client profiles | One YAML (or JSON) file per client: its accounts and resources. `list`, `validate` | 0.2 |
| Doctor | Checks tools, network path, sign-in and each resource, with a fix for every failure | 0.2 |
| Local UI | Favorites, resource groups, account switcher, search, health dots, doctor panel | 0.2 |
| AWS sign-in | AWS SSO (IAM Identity Center) or temporary keys (STS) pasted per account | 0.3 |
| Cloud-neutral sign-in | Client editor groups sign-in by cloud: AWS SSO or STS keys, Microsoft Entra ID (per tenant), Google account | 0.29 |
| Oracle Cloud sign-in | `cloud: oci` accounts: browser sign-in per tenancy (kept up to 12 hours) and doctor | 0.30 |
| AWS servers | `ssh`: SSM Session Manager shell on EC2 | 0.3 |
| AWS databases | `db`: RDS direct or SSM port forward; IAM token or Secrets Manager password to the clipboard | 0.3 |
| Production guardrails | Reason or ticket required on `env: prod`; local `audit.log` | 0.3 |
| Profiles in the UI | Add, edit, import and delete client profiles in **Clients** | 0.4 |
| Sample demo | Built-in sample data for demos to management | 0.5 |
| Kubernetes on AWS | `kube`: isolated kubeconfig for EKS, direct or through an SSM tunnel | 0.6 |
| Discovery | `discover` and the UI's **Discover** button list an account's resources to add | 0.7 |
| Bastion host | Optional bastion per AWS account, prefilled for SSM forward connections | 0.8 |
| Azure | Entra ID sign-in, VMs through Azure Bastion (shell or RDP), AKS, private databases | 0.9 |
| Azure | Windows `az.cmd` support, databases and AKS through Bastion + jump VM (no VPN), one sign-in per Entra tenant | 0.26 |
| Google Cloud | Google sign-in, VMs through IAP (shell or RDP), GKE, Cloud SQL on private IP | 0.9 |
| Packaging | Versioned releases with SHA-256 checksums, offline install guide, security note | 0.9 |
| Terminal choice | Pick the window Connect opens and the shell `kube` opens (PowerShell, cmd, Git Bash, WSL, Windows Terminal, iTerm2, ...) | 0.10, WSL 0.14 |
| One SSO per client | A client's one org SSO serves every account set to SSO, with one Sign in; each AWS account picks SSO or pasted STS | 0.11 |
| Client pages | Client picker in the top bar; **Sign in** next to every client with its sign-in status; click a client's name for a page with its sign-in method, accounts and resources | 0.12 |
| Environments | Edit the environment list (Settings > Environments) and mark which ones are production | 0.13 |
| Accounts and resources pages | Settings > **Cloud accounts** (pick a client) and **Resources** (pick a client and account) edit just those parts of a client; resources grouped by type (0.20) | 0.19 |
| Overview and active sessions | **Overview** page (counts, sign-in by client, active sessions, recent audit log) and **Active sessions** on Favorites, with Disconnect | 0.21 |
| Resource groups | Resource lists (Servers, Databases, Kubernetes, All, client page, Settings > Resources) are grouped by each resource's **Group**, with Ungrouped last; **Group by: Type** switches to type headings | 0.22 |
| SSM status flags | Each server (and SSM forward database or cluster, via its bastion) shows whether its instance is running with the SSM agent online; **Check SSM** refreshes | 0.24 |
| Starter export and import | **Export** on Clients (or `export`) writes one file with chosen client profiles, their accounts and resources, and your environments; others **Import** it (or `import <file>`) and the clients become their own to change | 0.31 |
| Name tag or instance ID | A bastion host, EC2 server or SSM forward via instance can be given by its instance ID or its **Name** tag (looked up when you connect; none, one or several matches handled). Azure VMs can be entered as VM name + resource group instead of the full resource ID | 0.32 |
| Find instances by Name tag | **Discover** next to a Name tag or instance ID field searches the account's EC2 instances by part of the Name tag or ID and fills the field with the one you pick | 0.33 |
| Find clusters by name | **Discover** next to an EKS, AKS or GKE cluster name field lists the account's clusters whose name contains what you typed (any case), with status, version and whether the API server is private; pick one to fill the name (and the resource group for AKS, the location for GKE) | 0.37 |
| Add and remove on each resource page | **Add or remove servers / databases / Kubernetes clusters** on the Servers, Databases and Kubernetes pages opens the resource editor for one client, limited to that page's types (Kubernetes adds only EKS, AKS and GKE clusters); **Discover** there finds only that type. Settings > Resources still edits every type | 0.38 |
| Groups list | Settings > **Groups** keeps the group names; the resource editor picks a resource's Group from a drop-down of them (0.35: no New group option in the editor) | 0.34 |
| Doctor on start | The UI runs doctor for every resource in the background when it starts; status on every list and on Settings > Resources with Problems only, Diagnose, Re-run doctor | 0.25 |

Windows is the main target today; macOS and Linux work for the CLI and UI
and will get more polish later.

## Tech stack

**Wayfinder itself**

| Part | Built with |
|---|---|
| Runtime | Node.js 18 or later (CommonJS script, `wayfinder.cjs`) |
| Dependencies | None. Only Node.js built-in modules: `fs`, `path`, `os`, `http`, `net`, `dns`, `crypto`, `child_process`, `readline` |
| CLI | Plain Node.js argument handling; starts native tools directly (never through a shell) |
| Local web UI | Node.js `http` server on `127.0.0.1`; plain HTML, CSS and browser JavaScript served from the same file. No framework, no bundler, no external assets |
| UI security | Per-launch random token swapped for an HttpOnly, SameSite=Strict cookie; host and origin checks; strict Content Security Policy |
| Client profiles | YAML (a safe built-in subset reader) or JSON |
| Local state | Files under `~/.wayfinder` (profiles, favorites, per-client cloud config, kubeconfigs, `audit.log` as JSON Lines) |
| Tests | Node.js built-in test runner (`node:test`) with a fake tool runner and fake network |
| CI and releases | GitHub Actions: tests on Windows and Linux with Node 18 and 22; release workflow publishes files and `SHA256SUMS.txt` on version tags |

**Cloud tools it drives** (installed separately, only for the clouds you use)

| Cloud | Tools | Access paths |
|---|---|---|
| AWS | AWS CLI v2, Session Manager plugin, kubectl | IAM Identity Center or STS, SSM Session Manager and port forwarding, EKS private endpoints, RDS IAM auth, Secrets Manager |
| Azure | Azure CLI with the `bastion` and `ssh` extensions, kubelogin, kubectl | Entra ID, Azure Bastion native client, AKS private clusters, private endpoints, Entra ID database tokens |
| Google Cloud | Google Cloud CLI, gke-gcloud-auth-plugin, kubectl | Google sign-in, Identity-Aware Proxy TCP forwarding, GKE private endpoints, Cloud SQL private IP and IAM auth |

## Quick start (Windows PowerShell)

Already set up? Update and start the UI:

```powershell
git pull; node wayfinder.cjs ui
```

**1. Install the tools** (once). Skip Node.js if you already have version 18
or later, and skip the clouds you don't use.

```powershell
winget install --id OpenJS.NodeJS.LTS -e
winget install --id Amazon.AWSCLI -e                # AWS CLI v2
winget install --id Amazon.SessionManagerPlugin -e  # AWS shells and tunnels
winget install --id Kubernetes.kubectl -e           # only if you use EKS, AKS or GKE
winget install --id Microsoft.AzureCLI -e           # only for Azure clients
winget install --id Microsoft.Azure.Kubelogin -e    # only for AKS with Entra ID
winget install --id Google.CloudSDK -e              # only for Google Cloud clients
```

For Azure VMs, add the CLI extensions once: `az extension add --name bastion`
and `az extension add --name ssh`. For GKE: `gcloud components install
gke-gcloud-auth-plugin`.

Close and reopen PowerShell, then check with `node --version` and the
`--version` of each cloud tool. No admin rights, winget blocked, or no
internet on the laptop? Follow [docs/INSTALL-OFFLINE.md](docs/INSTALL-OFFLINE.md).

**2. Get Wayfinder.** Download `wayfinder.cjs` and `SHA256SUMS.txt` from the
latest release on the repository's Releases page and check the file
(`Get-FileHash .\wayfinder.cjs`; the hash must match). Or clone the
repository; nothing else is needed.

```powershell
cd $HOME
git clone https://github.com/magnuscloud/wayfinder.git
cd wayfinder
node wayfinder.cjs version
```

**3. Add your client profile.** The easiest way is in the UI: run
`node wayfinder.cjs ui`, then **Clients**, **Add client** (or **Import** for a starter file a
colleague exported, or a client file from the client's platform team). You can also copy a file in by
hand:

```powershell
New-Item -ItemType Directory -Force "$HOME\.wayfinder\clients" | Out-Null
Copy-Item .\examples\acme.yaml "$HOME\.wayfinder\clients\"
node wayfinder.cjs validate "$HOME\.wayfinder\clients\acme.yaml"
```

**4. Run it.**

```powershell
node wayfinder.cjs ui                      # opens http://127.0.0.1:9000
node wayfinder.cjs login acme              # sign in to the client's SSO (all its SSO accounts)
node wayfinder.cjs login acme-prod         # or sign in from one account
node wayfinder.cjs ssh acme-prod web-01    # shell on a server
node wayfinder.cjs db acme-prod orders-db  # host, port, password to clipboard; tunnel if needed
node wayfinder.cjs kube acme-prod eks-main # shell with kubectl set up for the cluster
node wayfinder.cjs discover acme-prod      # list what the account has, ready to add
node wayfinder.cjs doctor acme-prod        # check every step
```

Starting the UI again (for example from the desktop shortcut) while a
previous Wayfinder UI is still running replaces it: the old one is stopped
and a fresh one starts on the same port. It only does this when the process on
the port is Wayfinder started from the same Wayfinder folder; any other
program on the port is left alone and you get the "port in use" message.
Terminals and tunnels the old UI opened keep running and stay under Sessions.
An open browser tab reconnects by itself.

Press Ctrl+C in PowerShell to stop the UI. `node wayfinder.cjs --help` lists
every command and option.

## Desktop shortcut

A **Wayfinder** shortcut on your Windows desktop, with the Wayfinder icon,
that pulls the latest version and starts the UI. Run the block for your setup
once, from the repository folder (no admin needed). Run it again if you move
the repository.

### Windows (PowerShell)

Run this from the repository folder:

```powershell
git pull
$repo = (Get-Location).Path
$ico  = "$repo\docs\brand\wayfinder.ico"
$desk = [Environment]::GetFolderPath("Desktop")   # also finds a OneDrive desktop
$s = (New-Object -ComObject WScript.Shell).CreateShortcut("$desk\Wayfinder.lnk")
$s.TargetPath = "powershell.exe"
$s.Arguments  = "-NoExit -Command `"git pull; node wayfinder.cjs ui`""
$s.WorkingDirectory = $repo
$s.IconLocation = "$ico,0"                         # the ,0 is required
$s.Save()
```

### WSL (Ubuntu)

Node.js and git must be installed inside your WSL distro, with the
repository cloned there. Run this in **bash inside WSL, from the repository
folder**. It takes the repository path and distro name from where you run
it:

```bash
repo="$(pwd)"
distro="$WSL_DISTRO_NAME"
# Windows cannot load an icon from inside WSL, so copy it to your Windows profile
win_dir="$(wslpath "$(cd /mnt/c && cmd.exe /c 'echo %LOCALAPPDATA%' | tr -d '\r')")/Wayfinder"
mkdir -p "$win_dir" && cp docs/brand/wayfinder.ico "$win_dir/"
ico="$(wslpath -w "$win_dir/wayfinder.ico")"
powershell.exe -NoProfile -Command "
\$desk = [Environment]::GetFolderPath('Desktop')
\$s = (New-Object -ComObject WScript.Shell).CreateShortcut(\"\$desk\\Wayfinder (WSL).lnk\")
\$s.TargetPath = 'wsl.exe'
\$s.Arguments = '-d $distro --cd \"$repo\" -- bash -ic \"git pull && node wayfinder.cjs ui; exec bash\"'
\$s.IconLocation = '$ico,0'
\$s.Save()"
```

`bash -ic` starts an interactive shell, so a Node.js installed with asdf, nvm
or similar (set up in `~/.bashrc`) is found.

## Connecting to AWS

- **login**: a client has one org SSO. For an account that signs in with
  SSO, `login` runs `aws sso login` for that client's SSO session and opens
  your browser; the one sign-in covers every SSO account of the client, and
  `login <client>` does the same by client name. For an account that signs
  in with pasted STS credentials, paste the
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
  the `via` instance (or the account's `bastion`), points the kubeconfig at
  `https://localhost:<port>` with `tls-server-name` set so certificate
  checks still pass, and closes the tunnel when you leave the shell.
  `--print` only writes the kubeconfig and prints the `$env:KUBECONFIG` line.
- **Production accounts** (`env: prod`, on any cloud) ask for a reason or
  ticket before `ssh`, `db` and `kube` (or pass `--reason "INC-123"`).
  Every connection is written to `<home>/audit.log` as one JSON line.

If your laptop reaches the clouds through a proxy, set it for the session
first: `$env:HTTPS_PROXY = "http://proxy.example:8080"`.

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
node wayfinder.cjs db globex-azure-prod billing-sql # no VPN: tunnel through Bastion and the jump VM
node wayfinder.cjs kube globex-azure-prod aks-ops   # no VPN: AKS API through Bastion and the jump VM
node wayfinder.cjs login globex                     # every sign-in a client needs: one per Entra tenant
```

- **Sign-in** uses the client's own identity: `az login --tenant` and
  `gcloud auth login`, each in a folder per client under
  `<home>/state/<client>/`. One Azure sign-in covers every subscription in
  the same Entra tenant, so the client page shows one **Entra ID** sign-in
  per tenant. `--device-code` signs in on another device when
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
- **Entra ID database sign-in**: `db_user` is the name of the Entra user or
  group as it was added to the database (for PostgreSQL, the Entra admin's
  name). For a personal Microsoft account that is a guest in its tenant this
  is usually the display name, not the email address.
- **Without VPN** (Azure): an `azure-db` or `aks` resource with
  `mode: bastion-forward` is reached through the Azure Bastion and a Linux
  **jump VM** in the same VNet (an `azure-vm` resource; `via`, or the
  account's `jump_vm`). Wayfinder runs `az network bastion ssh --auth-type AAD`
  with a local port forward, so the jump VM needs Entra ID SSH sign-in
  (AADSSHLoginForLinux and the Virtual Machine User Login role) and must
  resolve the private endpoint. For AKS the kubeconfig points at the local
  port with `tls-server-name`, and leaving the shell closes the tunnel.
- **Kubernetes** (`aks`, `gke`) writes a separate kubeconfig per cluster
  (AKS with kubelogin, GKE with `--internal-ip`) and opens a shell that uses
  it.

![Azure resources in the UI](docs/ui-azure-resources.png)

### Oracle Cloud (sign-in only, for now)

An account can also be an Oracle Cloud tenancy and region (`cloud: oci`).
This version signs in and runs doctor; connecting to OCI servers, databases
and OKE (through the OCI Bastion service) comes later.

```yaml
  - name: globex-oci-prod
    cloud: oci
    tenancy: globexcorp          # the tenancy name you type on the OCI sign-in page
    region: us-ashburn-1
    compartment: ocid1.compartment.oc1..aaaa...   # optional, for later resource support
    env: prod
```

- **Sign-in**: `node wayfinder.cjs login globex-oci-prod` runs
  `oci session authenticate`, which opens the browser. The session lives in
  the client's own OCI config under `<home>/state/<client>/oci/`, one profile
  per tenancy, so it never touches `~/.oci`. OCI session tokens last 1 hour;
  Wayfinder refreshes them for up to **12 hours** after you sign in, then asks
  you to sign in again. OCI has no device code sign-in.
- **Doctor** checks the OCI CLI, the region's sign-in and identity hosts, and
  the session.

## Local UI

```powershell
node wayfinder.cjs ui                  # http://127.0.0.1:9000, opens your browser
node wayfinder.cjs ui --port 9100      # if 9000 is taken
node wayfinder.cjs ui --no-browser     # print the link only (--no-open works too)
node wayfinder.cjs ui --new-session    # sign out every open tab
```

Restarting the UI doesn't open another tab: a Wayfinder tab that is
already open shows "Wayfinder is not running" while it's stopped, and
reloads by itself when you start it again. The UI waits a few seconds for
such a tab and opens a new one only if none reconnects.

![Wayfinder UI with the doctor panel](docs/ui-doctor.png)

![Connecting to a production resource](docs/ui-connect.png)

**Overview** shows counts of clients, accounts and resources, how many
accounts are signed in, sign-in by client with a **Sign in** button,
active sessions and the latest audit log entries.

**Active sessions** lists every shell, database tunnel, Remote Desktop and
Kubernetes connection Wayfinder has open, on Overview and at the top of
Favorites. Each `ssh`, `db` and `kube` command records itself in
`<home>/state/sessions/` while it runs (its process ID, client, account,
resource and start time) and removes the record when it ends, so this works
the same in a console window, a Windows Terminal tab or WSL. Records whose
process has gone are cleaned up. **Disconnect** ends the session and the
tools it started (taskkill on Windows, SIGTERM elsewhere), which closes its
window. A session started on the other side (Windows vs WSL, which keep
separate process lists) is shown but has to be closed in its window.

![Overview](docs/ui-overview.png)

Resource lists are grouped by each resource's **Group** (set in the client
editor or Settings > Resources), A to Z with **Ungrouped** last, each with
a count. **Group by: Type** at the top right switches to EC2 instances, RDS
databases, EKS clusters and so on; the choice is kept in your browser.

![Resources grouped by Group](docs/ui-groups.png)

When the UI starts it runs doctor for every resource in the background
(two accounts at a time; doctor only reads). Each resource's dot then shows
OK, warning or failing, and hovering shows the reason. Accounts that are
not signed in are shown as not signed in, not as failing. On **Settings >
Resources** each resource shows its status, the failing check and its fix
hint, with **Diagnose** for every check; tick **Problems only** to see just
the ones to fix or remove, and use **Re-run doctor** after a fix. Untick
**Run doctor when Wayfinder starts** there (or set `doctor_on_start` to
false in `<home>/settings.json`) to turn the startup run off.

![Doctor status on Settings > Resources](docs/ui-doctor-resources.png)

Each EC2 server shows a small **SSM** flag, and each database or cluster
that connects through an SSM forward shows a **via** flag for its via
(bastion) instance: green when the instance is running and its SSM agent is
online, amber when it is running but the agent is offline or not
registered, red when the instance is stopped, grey when the account isn't
signed in or it couldn't be checked. Hover for details. Flags are checked
when a list opens (kept for a minute) and with **Check SSM**; the checks
only read (`ec2:DescribeInstances`, `ssm:DescribeInstanceInformation`).

![SSM status flags](docs/ui-ssm-flags.png)

The sidebar shows **Overview**, **Favorites**, then **Servers**, **Databases** and
**Kubernetes** across all clouds, **All**, and **Clients**. The top bar has
a client picker (**All clients** or one client, which limits the account
list and every resource view to that client), an account switcher, search, sign-in status with a **Sign in** button, and
**Run doctor**. Each resource row has a health dot, a star to pin it to
favorites (saved in `<home>/favorites.json`), **Diagnose** (runs doctor for
that resource) and a connect button: **Connect**, **Remote Desktop** for
Windows VMs, **Open tunnel** for RDS, or **Get details** for Azure and
Google Cloud databases. Connect opens a new terminal window running the same
command as the CLI, after asking for a reason on production.

Sign in from the top bar (pick the account first), or on the Clients page:
each client has a **Sign in** button and a status (Signed in, 2 of 3, Not
signed in). If the client needs one sign-in (say, only org SSO), the button
starts it; if it needs several (org SSO plus a pasted-STS, Azure or Google
Cloud account), it lists them with their status so you pick one. AWS SSO, Azure and Google
Cloud open a terminal window for the browser sign-in; pasted STS credentials
go in a paste box. The top bar shows "Signed in" once the sign-in finishes.
If you press Connect before signing in, the terminal window signs you in
first (for STS accounts it asks you to paste the credentials there).

The UI is local and locked down:

- It listens on `127.0.0.1` only, never on the network.
- Each launch prints a one-time link with a random token. The browser swaps
  it for an HttpOnly, SameSite=Strict cookie; nothing works without it.
  The cookie holds a browser-session key kept in
  `<home>/state/ui-session.key` (readable only by you), so a tab that is open
  when the UI restarts stays signed in and reloads. The cookie ends when
  the browser closes; `ui --new-session` makes a new key and signs out
  every open tab.
- Requests must name `127.0.0.1` or `localhost` as the host (blocks DNS
  rebinding), and changes must come from the UI's own origin (blocks
  requests from other tabs).
- A strict Content Security Policy allows only the UI's own script.
- The UI never sees credentials. It calls the same code as the CLI.

## Terminals and shells

The CLI runs in any terminal that can run `node`: PowerShell 5.1 or 7,
Command Prompt, Git Bash, Windows Terminal, macOS Terminal or iTerm2, and
Linux terminals. Wayfinder starts the cloud tools directly, never through
your shell.

Two choices are saved per laptop in `<home>/settings.json`. Set them in the
UI under **Settings**, **Terminal**, or from the CLI:

| Setting | What it controls | Windows | macOS | Linux |
|---|---|---|---|---|
| `terminal` | The window the UI's Connect and Sign in buttons open | `auto` (Windows Terminal if installed, else default console window), `windows-terminal`, `console` | `auto` (Terminal), `iterm` | `auto` (Windows Terminal when in WSL), `windows-terminal` (WSL only), `gnome-terminal`, `konsole`, `xterm` |
| `shell` | The shell `kube` opens with `KUBECONFIG` set | `auto` (PowerShell 7, else Windows PowerShell), `pwsh`, `powershell`, `cmd`, `git-bash`, `wsl` | `auto` (your login shell), `zsh`, `bash` | `auto`, `bash`, `zsh` |
| `wsl_distro` | Windows only: the WSL distribution the `wsl` shell opens | empty = your default distribution, or a name from `wsl -l` | | |

```powershell
node wayfinder.cjs settings                         # show the choices; (not found) marks missing programs
node wayfinder.cjs settings terminal windows-terminal
node wayfinder.cjs settings shell git-bash
node wayfinder.cjs settings shell wsl
node wayfinder.cjs settings wsl-distro Ubuntu-22.04   # or: default
node wayfinder.cjs kube acme-prod eks-main --shell cmd   # just this once
```

`auto` keeps the original behaviour. Notes:

- **One window, many tabs** (0.18): when Connect and Sign in use Windows
  Terminal (on Windows, or with Wayfinder running in WSL), each one opens
  as a new tab in a single Windows Terminal window named `wayfinder`
  (`wt.exe -w wayfinder new-tab ...`); the first one creates it. Set
  `wt_window` to `new` (Settings, Terminal, or
  `node wayfinder.cjs settings wt-window new`) to get a new window each
  time. The plain console window cannot hold tabs.
- **Tabs by default on Windows** (0.36): `auto` on Windows now uses
  Windows Terminal when it is installed, so every Connect (Kubernetes,
  SSH, database) and Sign in opens as a tab in the one `wayfinder` window
  instead of a new console window each time. Without Windows Terminal it
  falls back to the default console window. Choose `console` to keep a
  separate console window for each connection.
- **Tab matches your shell** (0.38.1): Windows Terminal tabs open with the
  profile of the shell chosen in Settings, Terminal (Windows PowerShell,
  PowerShell 7, Command Prompt or Git Bash; `auto` = PowerShell 7 if
  installed, else Windows PowerShell), not Windows Terminal's default
  profile, so the tab's name, icon and colours match that shell.
  From 0.38.2 the tab starts in the folder you started Wayfinder from,
  not the profile's starting folder.
- **Already open? Switch to it** (0.40): when Connect is for something that
  is already running in a tab of the `wayfinder` window (a cluster, shell
  or tunnel), Wayfinder switches to that tab instead of opening another one
  (`wt.exe -w wayfinder focus-tab -t <n>`). Windows Terminal can only focus
  a tab by its position, so this is best effort: it counts the tabs
  Wayfinder opened, in order. Tabs you drag to another place, or open
  yourself in that window, can make it land on a neighbouring tab. A tab
  whose command failed is not switched to. Set `wt_reuse` to `new-tab`
  (Settings, Terminal, "When it is already open", or
  `node wayfinder.cjs settings wt-reuse new-tab`) to always open a new tab.
  Console windows, macOS and Linux terminals cannot be switched to, so
  they always open a new window.
- **Bastion and via dropdowns** (0.39): in the client editor, the account's
  bastion host and an SSM forward resource's via instance are dropdowns of
  the account's running, SSM-online instances (once the client is saved and
  you are signed in). An empty field defaults to the best instance whose
  name contains "bastion" (any case): an exact or whole-word match, then
  names with the environment or account name, then the shortest; with no
  match it stays empty. The default is saved by Name tag, looked up at
  connect time, so a replacement instance with the same Name keeps working. A saved
  choice is never replaced. If the list cannot be fetched you get the old
  text box, and Discover still works.
- **Which window is which** (0.16, shorter in 0.17): every Connect window
  or tab is titled with the resource name first and its environment, such
  as `gspp-eks (pdev)`, `SSH web-01 (dev)` or `DB orders (dev)`, and
  `(PROD)` for production. In Windows Terminal the title is fixed (programs
  in the tab cannot change it) and production tabs are red.
  Kubernetes shells show the cluster in the prompt, white on red for
  production and cyan otherwise. `kube_prompt` picks the style:
  `short` (default) is `[gspp-eks] wayfinder$` (the cluster and the
  current folder's name), `full` puts `[gspp-eks]` in front of your own
  prompt, and `off` leaves your prompt alone (the title still says it).
  Set it under Settings, Terminal, or with
  `node wayfinder.cjs settings kube-prompt short|full|off`. Works in bash
  (your `~/.bashrc` is loaded first), WSL, PowerShell and Command Prompt;
  Git Bash and zsh get the window title only.

- **Git Bash** is offered as the shell, not as the window: interactive cloud
  sessions can misbehave in Git Bash's own window (mintty). Pick Git Bash
  as the shell and Windows Terminal as the window instead.
- **WSL as the shell** (Windows, 0.14): `kube` opens bash in your WSL
  distribution (`wsl.exe --distribution <name>`), in your Linux home folder,
  with `KUBECONFIG` and the client's Azure/Google Cloud folders passed in
  through `WSLENV` (paths translated to `/mnt/c/...`). Your `~/.bashrc` is
  loaded first. Then `kubectl`, `helm`, `k9s`, `kubelogin` and `aws` run the
  Windows `.exe` programs through WSL interop, and `az` and `gcloud` run
  through `cmd.exe`. That is on purpose: the kubeconfig signs in with the
  Windows AWS/Azure/Google tools and this client's isolated config, and an
  `ssm-forward` cluster's tunnel listens on Windows' `127.0.0.1`, which
  Linux programs in WSL 2 cannot reach unless mirrored networking is on.
  Limits:
  - Use `command kubectl` to run a Linux kubectl installed in WSL. It reads
    the same kubeconfig but cannot start its Windows sign-in program, so it
    usually will not work against Wayfinder clusters.
  - Needs bash in the distribution and Windows interop turned on (both
    default). Docker Desktop's internal distributions are not offered.
  - The UI opens WSL Kubernetes connections in Windows Terminal with the
    distribution's own profile, so they get the same font and colours as
    your usual WSL terminal (0.14.1). Wayfinder finds the profile in Windows
    Terminal's settings; your default distribution comes from the registry.
    Without Windows Terminal they open in the plain console window, which
    uses the small legacy console font. `node wayfinder.cjs settings`, the
    Settings page and the Connect message say which window and profile are
    used (0.14.2). After updating `wayfinder.cjs`, restart
    `node wayfinder.cjs ui`: a running UI keeps the old code.
  - Only the Kubernetes shell uses WSL. Other connections and Sign in still
    open the window chosen in `terminal`, because Session Manager, Remote
    Desktop and database tunnels are Windows programs.
- **Wayfinder inside WSL**: you can also run Wayfinder itself in WSL
  (`node wayfinder.cjs ui` there). It then works as on Linux, with WSL's own
  cloud tools and sign-ins, and the UI still opens in your Windows browser.
  From 0.15, Connect and Sign in then open a **Windows Terminal** tab running
  `wsl.exe` in the same distribution, with that distribution's Windows
  Terminal profile (so your usual font and colours), instead of an X
  terminal window through WSLg with its small bitmap font. This is what
  `terminal: auto` (or `windows-terminal`) does in WSL; pick `xterm`,
  `gnome-terminal` or `konsole` to get a Linux window instead. Wayfinder
  passes your PATH and Wayfinder folder to the new tab through a one-use
  script under `<home>/state/` that deletes itself. It needs Windows interop
  with the Windows PATH appended (the WSL defaults) so `wt.exe` can be found;
  without it a Linux terminal opens and the Connect message says why.
  WSL usually has no Linux browser, so for sign-ins (`aws sso login`,
  `az login`, `gcloud auth login`) and for opening the UI, Wayfinder sets
  `BROWSER` to open your **Windows** default browser (0.15.1): your own
  `BROWSER` if set, else `wslview` if installed, else a small script that
  runs `powershell.exe Start-Process`. If no browser opens, the sign-in
  window still shows the URL and code to open yourself.

![Terminal settings](docs/ui-terminal-settings.png)

## Sample demo

Click **Sample demo** at the bottom of the sidebar (or open the UI link with
`#demo` at the end) to see Wayfinder fully built and in use, without any
cloud access. It loads four sample clients (AWS with SSO and STS, plus one
with Azure and Google Cloud), ten accounts and 33 servers, databases and
clusters, with an **Overview** page (totals, health, items that need
attention, active sessions and the audit log), favorites, doctor results,
the production reason prompt, and sessions you can open and disconnect. A
purple banner marks everything as sample data; nothing connects anywhere,
and your own client profiles are untouched. Click **Exit sample demo** to
go back.

![Sample demo overview](docs/ui-demo-overview.png)

## Client profiles

Open **Clients** in the UI to see every client with its clouds, account
and resource counts, environments, sign-in method and sign-in status, and
a **Sign in** button. Click a client's name (or **Details**) to open its
page:

- **Sign-in**: the default AWS sign-in, the org SSO start URL and region,
  which accounts use SSO and which use pasted STS, Azure and Google Cloud
  accounts, the profile file, and one row per separate sign-in with its
  status and **Sign in** button.
- **Accounts**: each account with its cloud, ID, region or tenant,
  environment, sign-in method and role, bastion, sign-in status, and
  **Sign in**, **Diagnose** and **Discover**.
- **Resources**: each resource with its type, account, how it connects
  (SSM Session Manager, direct, SSM forward via the bastion, Azure Bastion,
  IAP, private endpoint), its target, and the favorite star, **Diagnose**
  and connect buttons.

**Edit client** and **Delete** are on the same page; saving an edit
returns to it.

![Clients list](docs/ui-clients.png)

![Client page](docs/ui-client-detail.png)

![Client picker in the top bar](docs/ui-client-picker.png)

### Cloud accounts and Resources pages

Under **Settings** there are two more pages that edit one part of a client
at a time, saved to the same client file as the client editor:

- **Cloud accounts**: pick a client to see only its accounts. Add, edit or
  remove accounts (and the client's SSO settings when accounts use SSO).
  Removing an account that has resources asks first and removes them too.
  **Discover** saves any unsaved changes first (if they don't validate, it
  shows why and doesn't run), then jumps to the Resources page with what it
  found. In the client editor, Discover also saves first.
- **Resources**: pick a client, then an account (or all of the client's
  accounts), to see only those resources, grouped by type (EC2 instances,
  RDS databases, EKS clusters, Azure VMs, ...) with a count for each. Add,
  edit or remove them; a new resource starts in the picked account. The
  client page and the client editor group resources by type the same way.

Both follow the client picked in the top bar, show **Unsaved changes**
until you **Save changes** (or **Undo changes**), and ask before switching
client with unsaved changes.

![Cloud accounts page](docs/ui-settings-accounts.png)

![Resources page](docs/ui-settings-resources.png)

### Share a starter setup (export and import)

To give other engineers a ready-made setup, open **Clients** and click
**Export**. Tick the clients to include (and whether to include your
environment list), then **Download**. You get one file,
`wayfinder-starter-<date>.json`, with each client's full profile: sign-in
settings, every account and every resource. Share it however you like.

Engineers click **Import** on their Clients page and choose the file.
Wayfinder shows each client in it (new, or replaces one they already have,
or why it can't be imported, such as an account name another of their
clients already uses). They tick what they want and **Import selected**.
Imported clients are ordinary local files from then on: nothing stays linked
to the starter file, so each engineer edits, renames or deletes them freely.
Existing clients are only replaced when ticked; environments are only added,
never changed.

The file holds no keys, passwords, tokens or sign-ins (those never live in
client profiles), so engineers sign in after importing. It does list account
IDs and resource names, so share it only within your team.

From the command line:

```powershell
node wayfinder.cjs export                       # all clients -> wayfinder-starter-<date>.json
node wayfinder.cjs export acme --out acme-starter.json --no-environments
node wayfinder.cjs import .\wayfinder-starter-2026-12-09.json            # adds new clients, skips ones you have
node wayfinder.cjs import .\wayfinder-starter-2026-12-09.json acme --replace
```

Import also accepts a single client file (YAML or JSON).

![Export starter file](docs/ui-export.png)

![Import starter file](docs/ui-import.png)

### Environments

**Settings > Environments** holds the environments you can pick for an
account (default: dev, test, uat, staging, prod). Add, rename, reorder or
remove them, and tick **Production** on any that are production: connecting
to their accounts asks for a reason or ticket, which goes in the audit log,
and they show in red. `prod` and `production` are always production.
Removing an environment leaves accounts that use it unchanged. The list is
saved in `<home>/settings.json` as `environments`, so the CLI uses it too.

![Environments settings](docs/ui-environments.png)

### Groups

**Settings > Groups** holds the group names you can pick for a resource,
such as Web tier or Data. When you add or edit a resource, **Group** is a
drop-down of these names (plus **No group**); new groups are added here
only, not in the editor. Until you
first save the list, it shows the groups your resources already use.
Removing a group leaves resources that use it unchanged (the editor shows
it as "not in list"). Saved in `<home>/settings.json` as `groups`; imported
clients add their groups too.

![Groups settings](docs/ui-group-list.png)

From the list you can also add, edit, import or delete client profiles.
Every save is validated and written as `<home>/clients/<client>.yaml`, so
the same file works from the CLI and can be shared with teammates.

- **Client and sign-in**: the client name and, if it has AWS accounts, the
  default AWS sign-in and the client's one org SSO (start URL and region),
  shown when any account uses SSO. Azure and Google Cloud need nothing here.
- **Cloud accounts**: each has a **Cloud**: AWS account (ID, region,
  **Sign-in**: the client's org SSO or pasted STS, role, optional bastion
  instance), Azure subscription (subscription ID, tenant,
  optional Azure Bastion and its resource group) or Google Cloud project
  (project ID). Each has an environment; `prod` asks for a reason before
  connecting.
- **Resources**: pick the account first; the types and fields follow its
  cloud.

![Editing a client profile](docs/ui-client-editor.png)

![A client with Azure and Google Cloud accounts](docs/ui-multicloud-editor.png)

**Discover** (next to each account in the editor) checks that you are signed
in, then lists what the account has: EC2 instances with their SSM status,
RDS databases and Aurora clusters, and EKS clusters on AWS; VMs, PostgreSQL,
MySQL and SQL databases, and AKS clusters on Azure; VMs, Cloud SQL instances
with a private IP, and GKE clusters on Google Cloud. Tick the ones you want
and they are added to the form, already filled in; anything already in the
profile is shown as added. It only makes read-only list and describe calls,
and anything the role cannot read is skipped with a note. RDS databases
without IAM auth use the RDS-managed master secret when there is one;
otherwise fill in `secret_id`. From the CLI, `discover <account>` prints the
new resources as YAML to paste under `resources:`.

### File format

See [examples/acme.yaml](examples/acme.yaml) (AWS) and
[examples/globex-multicloud.yaml](examples/globex-multicloud.yaml) (Azure
and Google Cloud) for complete, commented files. Files go in
`<home>/clients/` and may be `.yaml` or `.json`.

- `auth.method` (needed only with AWS accounts): the default sign-in for AWS
  accounts: `sso` for the client's org SSO (IAM Identity Center), or `sts`
  for temporary credentials copied from the client's SSO portal.
- `auth.sso`: the client's one org SSO, `start_url` and `region`. There is
  only one per client, and every AWS account that signs in with SSO uses it.
  Required when any account uses SSO; leave it out otherwise.
- `accounts`, by `cloud` (default `aws`):
  - `aws`: `id` (12 digits, in quotes), `region`, `role` (the SSO permission
    set), optional `signin` (`sso` or `sts`) when the account differs from
    `auth.method`, optional `bastion`: an SSM-managed instance in the VPC that any
    `ssm-forward` resource without its own `via` tunnels through. Give it by
    instance ID (`bastion: i-0abc...`) or by its Name tag
    (`bastion_name: jump-host`), not both.
  - `azure`: `subscription`, `tenant` (ID or domain), optional `bastion` and
    `bastion_group` (needed for Azure VMs and `bastion-forward`), optional
    `jump_vm`: the `azure-vm` resource that `bastion-forward` resources
    without their own `via` tunnel through.
  - `gcp`: `project`.
  - All: `name` and `env`. Accounts with `env: prod` get a red banner and
    ask for a reason before connecting.
- `resources`, by type:

| Cloud | Type | Fields |
|---|---|---|
| AWS | `ec2` | `instance_id`, or `instance_name` (the Name tag) |
| AWS | `rds` | `endpoint`, `port`, `engine`, `db_user`, `db_auth` (`iam` or `secret` with `secret_id`), `mode`, `via` or `via_name`, `local_port` |
| AWS | `eks` | `cluster`, `mode`, `via` or `via_name`, optional `endpoint` |
| Azure | `azure-vm` | `resource_id`, optional `os: windows` |
| Azure | `azure-db` | `endpoint`, `port`, `engine`, `db_user`, `db_auth` (`token` or `password`), `mode`, `via`, `local_port` |
| Azure | `aks` | `cluster`, `resource_group`, `mode`, `via`, `local_port` |
| Google Cloud | `gcp-vm` | `instance`, `zone`, optional `os: windows` |
| Google Cloud | `gcp-db` | `endpoint`, `port`, `engine`, `db_user`, `db_auth` (`token` or `password`) |
| Google Cloud | `gke` | `cluster`, `location` |

  Every resource has `name`, `type`, `account` and an optional `group`. AWS
  `rds` and `eks` use `mode: direct` (default) when the laptop routes to the
  VPC, or `mode: ssm-forward` to tunnel through an SSM-managed instance.
  Azure `azure-db` and `aks` use `mode: direct` (default) or
  `mode: bastion-forward` with `via` naming a Linux `azure-vm` jump VM.

  **Name tag or instance ID (AWS).** `instance_name`, `via_name` and
  `bastion_name` name an instance by its `Name` tag instead of its ID. In the
  editor each of these fields has a **By instance ID / By Name tag** choice.
  Wayfinder looks the tag up (`ec2 describe-instances`, so the role needs
  `ec2:DescribeInstances`) each time you connect, run doctor or check SSM:
  - no live instance has the tag: nothing opens, and the error names the tag
    and the account's region;
  - one instance has it: that instance is used;
  - several have it and exactly one is running: the running one is used,
    with a note (doctor shows a warning);
  - several are running: nothing opens, and the error lists their IDs and
    private IPs. Use the instance ID instead, or ask the client for unique
    Name tags.

  **Discover** next to each of these fields lists the account's live EC2
  instances whose Name tag or ID contains what you typed (any case), with
  state, private IP, SSM status and a warning when several instances share a
  Name tag. Pick one to fill the field: its Name tag when the field is by
  Name tag, else its ID. The account must be saved and signed in. (The
  account row's **Discover resources** button still finds servers,
  databases and clusters to add.)

  Cluster name fields (EKS, AKS, GKE) have the same **Discover** button: it
  lists the account's clusters whose name contains what you typed, with
  status, Kubernetes version and a note when the API server is public. Pick
  one to fill the cluster name, plus the resource group (AKS) or location
  (GKE), and the resource's Name if it is still empty. Read-only calls: `aws
  eks list-clusters` and `describe-cluster` (first 25 matches), `az aks
  list`, `gcloud container clusters list`.

  The match used when connecting is exact and case-sensitive; commas, quotes, backslashes and the
  `*` `?` wildcards are not accepted. Managed (`mi-`) instances have no EC2
  Name tag, so give those by ID. For Azure VMs the editor also takes the VM
  name and resource group and builds `resource_id` from the account's
  subscription. Google Cloud VMs are already named by instance name and zone.

Wayfinder reads plain block YAML (maps, lists, values, comments). Anchors,
`{ }` maps and multi-line strings are rejected with a line number. Unknown
keys are rejected, and every problem is reported at once.

## What doctor checks

Checks follow the connection path, so the first failure is usually the one
to fix. Doctor exits with code 1 if any check fails; `--json` prints the
report as JSON.

**AWS**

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

**Azure and Google Cloud**

1. **Local tools**: Azure CLI and its `bastion` and `ssh` extensions,
   kubelogin; or Google Cloud CLI and gke-gcloud-auth-plugin; kubectl when
   needed.
2. **Sign-in and management hosts**: `login.microsoftonline.com` and
   `management.azure.com`, or Google's sign-in, Compute, IAP tunnel,
   GKE and Cloud SQL hosts.
3. **Sign-in**: the session works, for the right tenant on Azure.
4. **Azure Bastion**: Standard or Premium SKU with native client support,
   and its host is reachable.
5. **Each resource**: VM running (and Entra ID SSH sign-in on Azure Linux
   VMs), AKS or GKE cluster running with a reachable private endpoint,
   database private endpoint reachable. For `bastion-forward` resources the
   jump VM is checked instead of a route from the laptop.

## Releases, offline install and security

- **Releases**: push a tag like `v0.9.0` (matching `VERSION` in
  `wayfinder.cjs`). The release workflow runs the tests and publishes
  `wayfinder.cjs`, a zip with the examples and docs, and `SHA256SUMS.txt`.
  `node wayfinder.cjs version` prints the running file's checksum to
  compare.
- **Offline or locked-down laptops**: [docs/INSTALL-OFFLINE.md](docs/INSTALL-OFFLINE.md)
  (no admin rights needed for Node.js or Wayfinder).
- **For client security teams**: [docs/SECURITY.md](docs/SECURITY.md), a
  one-page note on what Wayfinder does and stores, the permissions to grant
  and the network hosts to allow.

## Repository layout

```
wayfinder.cjs                 the whole tool: CLI, cloud providers, doctor, UI
examples/acme.yaml            sample AWS client profile
examples/globex-multicloud.yaml   sample Azure and Google Cloud client profile
docs/INSTALL-OFFLINE.md       install guide for locked-down Windows laptops
docs/SECURITY.md              security note for client security teams
docs/*.png                    screenshots used in this README
docs/brand/                   logo, wordmark, icons and brand usage note
test/wayfinder.test.cjs       tests (node:test)
.github/workflows/ci.yml      tests on Windows and Linux, Node 18 and 22
.github/workflows/release.yml release on v* tags
```

## Development

```powershell
node --test test/wayfinder.test.cjs
node wayfinder.cjs validate examples/acme.yaml examples/globex-multicloud.yaml
```

`wayfinder.cjs` is organized in numbered sections: 1 YAML reader, 2 client
schema and validation, 3 per-client AWS config, 4 tool runner and network
checks, 5 AWS doctor, 5b sign-in and connections (AWS), 5c Azure and Google
Cloud, 6 UI server, 7 UI page, 8 command line. Tests use a fake tool runner
and a fake network, so they never call a cloud. CI runs on Windows and Linux
with Node 18 and 22. Keep it dependency-free: Node.js built-ins only.
