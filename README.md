# Wayfinder

Private, keyless access to client cloud resources.

Wayfinder helps engineers on client-provided laptops reach a client's EC2
instances, RDS databases and EKS clusters over the client's private network.
It does not replace the cloud's own tools. It wraps them: the AWS CLI, the
Session Manager plugin and kubectl do the real work, and Wayfinder works out
the right account, role and path, then checks each step.

- No SSH keys, no long-lived credentials, no inbound ports.
- Each client gets its own isolated AWS config. Your own `~/.aws/config` and
  `~/.aws/credentials` are never read or changed.
- One file per client, owned by the client's platform team, says which
  accounts and resources exist.
- Windows first. macOS and Linux builds come from the same code.

## Status

| Step | What | State |
|---|---|---|
| 1 | Client file format, `list`, `validate`, `doctor` for AWS | done |
| 1b | `wayfinder ui`: local web UI on port 9000 with favorites, groups by EC2, RDS, EKS, and doctor | done (Connect buttons arrive with step 2) |
| 2 | `login` (org SSO or pasted STS credentials), `ssh` (SSM shell), `db` (port-forward, IAM DB token) | next |
| 3 | `kube` (isolated kubeconfig, direct or SSM-forward) | planned |
| 4 | UI: Connect buttons, active tunnels, prod confirmation | planned |
| 5 | Signed release builds, offline installer, security note | planned |
| 6 | Discovery from tags, Azure (Bastion) and GCP (IAP) providers | later |

## Quick start (Windows PowerShell)

**1. Install the tools** (once). In PowerShell:

```powershell
winget install --id Git.Git -e
winget install --id GoLang.Go -e                    # Go 1.24 or later
winget install --id Amazon.AWSCLI -e                # AWS CLI v2
winget install --id Amazon.SessionManagerPlugin -e
winget install --id Kubernetes.kubectl -e           # only if you use EKS
```

Close and reopen PowerShell so the new tools are on PATH, then check:
`go version`, `aws --version`, `session-manager-plugin --version`.
If winget is blocked on your laptop, use the MSI installers from the Go and
AWS websites instead.

**2. Build Wayfinder.**

```powershell
cd $HOME
git clone https://github.com/magnuscloud/assets-wayfinder.git
cd assets-wayfinder
go build -o wayfinder.exe ./cmd/wayfinder
.\wayfinder.exe version
```

**3. Add your client file.** Use the file from the client's platform team,
or start from the example and edit the account IDs, roles and resources:

```powershell
New-Item -ItemType Directory -Force "$HOME\.wayfinder\clients" | Out-Null
Copy-Item .\examples\acme.yaml "$HOME\.wayfinder\clients\"
.\wayfinder.exe validate "$HOME\.wayfinder\clients\acme.yaml"
```

**4. Run it.**

```powershell
.\wayfinder.exe list
.\wayfinder.exe doctor acme-prod
.\wayfinder.exe doctor acme-prod orders-db
.\wayfinder.exe ui                       # opens http://127.0.0.1:9000
```

Press Ctrl+C in PowerShell to stop the UI. To run `wayfinder` from any
folder, copy `wayfinder.exe` to a folder on your PATH.

**Signing in before `wayfinder login` exists.** Doctor writes an isolated
AWS config for each client. Until `wayfinder login` ships in step 2, you can
sign in with SSO using that file:

```powershell
$env:AWS_CONFIG_FILE = "$HOME\.wayfinder\state\acme\aws\config"
aws sso login --sso-session wayfinder-acme
Remove-Item Env:AWS_CONFIG_FILE
```

If your laptop reaches AWS through a proxy, set it for the session first:
`$env:HTTPS_PROXY = "http://proxy.example:8080"`.

Set `WAYFINDER_HOME` or pass `--home <dir>` to use a different folder than
`$HOME\.wayfinder`.

## Local UI

```
wayfinder ui                 # opens http://127.0.0.1:9000 in your browser
wayfinder ui --port 9100     # if 9000 is taken
wayfinder ui --no-browser    # print the link only
```

![Wayfinder UI with the doctor panel](docs/ui-doctor.png)

The UI shows your favorites first, then every resource grouped by EC2, RDS
and EKS, with an account switcher, search, and a Diagnose button that runs
doctor and colors the health dot. Star a resource to pin it; favorites are
saved in `<home>/favorites.json`.

The UI is local and locked down:

- It listens on `127.0.0.1` only, never on the network.
- Each launch prints a one-time link with a random token. The browser swaps
  it for an HttpOnly, SameSite=Strict cookie; nothing works without it.
- Requests must name `127.0.0.1` or `localhost` as the host (blocks DNS
  rebinding), and changes must come from the UI's own origin (blocks
  requests from other tabs).
- A strict Content Security Policy allows only the UI's own scripts.
- The UI never sees credentials. It calls the same code as the CLI.

## Client files

See [examples/acme.yaml](examples/acme.yaml) for a complete, commented file.
The main parts are:

- `auth.method`: `sso` for the client's org SSO (IAM Identity Center), or
  `sts` for temporary credentials copied from the client's SSO portal.
- `accounts`: name, 12-digit ID, region, role (the SSO permission set) and
  env. Accounts with `env: prod` will ask for confirmation before connecting.
- `resources`: `ec2` (instance ID), `rds` (endpoint and port) and `eks`
  (cluster name). RDS and EKS use `mode: direct` (default) when the laptop
  routes to the VPC, or `mode: ssm-forward` with `via: <instance-id>` to
  tunnel through an SSM-managed instance in the VPC.

Unknown keys are rejected, and every problem is reported at once. Platform
teams can check a file with `wayfinder validate acme.yaml`.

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

## Layout

```
cmd/wayfinder           entry point
internal/cli            commands
internal/config         client file schema, loading and validation
internal/awsenv         per-client AWS CLI config and environment
internal/provider       cloud-neutral provider interface
internal/provider/aws   AWS provider (doctor today)
internal/execx          runs native tools; a fake for tests
internal/check          doctor results, text and JSON output
internal/ui             local web UI server, favorites, embedded static files
```

## Development

```
go vet ./...
go test ./...
GOOS=windows GOARCH=amd64 go build -o dist/wayfinder.exe ./cmd/wayfinder
```

Tests use a fake command runner and fake network, so they never call AWS.
CI runs on Windows and Linux.
