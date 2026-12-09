# Installing Wayfinder on a locked-down Windows laptop

This guide is for client-provided laptops that block unknown programs, have
no admin rights, or have little or no internet access. Wayfinder itself is a
single text file, `wayfinder.cjs`, run by Node.js. It never needs admin
rights, an installer or a compiled program. The cloud tools it drives
(AWS CLI, Azure CLI, Google Cloud CLI, kubectl) are the vendors' own
programs, and most client security teams already allow them.

Do the downloads on a machine with internet access, check them, and carry
them over on whatever your client allows (approved share, managed file
transfer, USB if permitted).

## 1. What to download

Only the first two are always needed. Get the rest only for the clouds and
resource types you use.

| Needed for | File | Where | Admin rights |
|---|---|---|---|
| Always | Node.js 18 or later, **Windows Binary (.zip)**, x64 | nodejs.org, Downloads, "Windows Binary (.zip)" | No (the .msi needs admin; the .zip does not) |
| Always | `wayfinder.cjs` and `SHA256SUMS.txt` (or `wayfinder-<version>.zip`) | The repository's Releases page | No |
| AWS | AWS CLI v2, `AWSCLIV2.msi` | docs.aws.amazon.com, "Install the AWS CLI" | Yes |
| AWS shells and tunnels | Session Manager plugin, `SessionManagerPluginSetup.exe` | docs.aws.amazon.com, "Install the Session Manager plugin" | Yes |
| Azure | Azure CLI, **ZIP package** (or the MSI) | learn.microsoft.com, "Install the Azure CLI on Windows", ZIP package tab | No for the ZIP |
| Azure VMs | `bastion` and `ssh` extension wheels (`.whl`) | `src/index.json` in the Azure/azure-cli-extensions GitHub repository lists each version's `downloadUrl` | No |
| Azure AKS (Entra ID clusters) | `kubelogin-win-amd64.zip` | github.com/Azure/kubelogin, Releases | No |
| Google Cloud | Google Cloud CLI, **bundled Python .zip** for Windows x86_64 | cloud.google.com/sdk/docs/install, "Windows", versioned archives | No |
| GKE | `gke-gcloud-auth-plugin` | Installed with `gcloud components install` (see step 5) | No |
| EKS, AKS, GKE | `kubectl.exe` | kubernetes.io, "Install kubectl on Windows", direct download | No |

## 2. Check the files before you copy them

Releases include `SHA256SUMS.txt`. In PowerShell, in the download folder:

```powershell
Get-FileHash .\wayfinder.cjs -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

The two hashes must match. After copying to the laptop you can check again
at any time; Wayfinder prints its own checksum:

```powershell
node wayfinder.cjs version
```

Vendors publish hashes or signatures for their tools too; use them the same
way, or ask your client's desktop team for their approved builds.

## 3. Put Node.js and Wayfinder in your user folder (no admin)

```powershell
# Unpack the Node.js zip into your user folder
Expand-Archive .\node-v22.*-win-x64.zip -DestinationPath "$env:LOCALAPPDATA\Programs"
Rename-Item "$env:LOCALAPPDATA\Programs\node-v22*-win-x64" node

# Add it to your PATH for your account only (takes effect in new windows)
$p = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", "$p;$env:LOCALAPPDATA\Programs\node", "User")

# Wayfinder: any folder you own
New-Item -ItemType Directory -Force "$HOME\wayfinder" | Out-Null
Copy-Item .\wayfinder.cjs "$HOME\wayfinder\"
```

Open a new PowerShell window, then:

```powershell
cd $HOME\wayfinder
node wayfinder.cjs version
node wayfinder.cjs ui
```

PowerShell's execution policy does not apply: `wayfinder.cjs` is a Node.js
script, not a PowerShell script. If the laptop's application control blocks
`node.exe`, ask the desktop team to allow the signed Node.js binary; nothing
else from Wayfinder needs an exception.

### Optional: a desktop shortcut with the Wayfinder icon

`wayfinder.ico` is in the zip under `docs\brand\`. This makes a "Wayfinder"
shortcut on your desktop that starts the UI (no admin needed):

```powershell
Copy-Item .\docs\brand\wayfinder.ico "$HOME\wayfinder\"
$desk = [Environment]::GetFolderPath("Desktop")   # also finds a OneDrive desktop
$s = (New-Object -ComObject WScript.Shell).CreateShortcut("$desk\Wayfinder.lnk")
$s.TargetPath = "$env:LOCALAPPDATA\Programs\node\node.exe"
$s.Arguments = "wayfinder.cjs ui"
$s.WorkingDirectory = "$HOME\wayfinder"
$s.IconLocation = "$HOME\wayfinder\wayfinder.ico,0"   # the ,0 is required
$s.Save()
```

## 4. Cloud tools without admin rights

Put single-file tools (`kubectl.exe`, `kubelogin.exe`) in one folder you own,
such as `%LOCALAPPDATA%\Programs\bin`, and add it to your user PATH the same
way as Node.js above.

- **AWS CLI and Session Manager plugin** need an installer with admin
  rights. Ask the desktop team to install them, or for their packaged
  versions. Wayfinder also finds them in their default install folders if
  they are not on PATH.
- **Azure CLI ZIP**: unpack to `%LOCALAPPDATA%\Programs\azure-cli` and add
  its `bin` folder to your user PATH.
- **Google Cloud CLI zip**: unpack to `%LOCALAPPDATA%\Programs` and run
  `google-cloud-sdk\install.bat`, answering no to usage reporting. It adds
  itself to your user PATH.

## 5. Extensions and plugins offline

**Azure CLI extensions** (needed for Azure VMs): copy the two `.whl` files
over, then:

```powershell
az extension add --source C:\path\to\bastion-<version>-py3-none-any.whl --yes
az extension add --source C:\path\to\ssh-<version>-py3-none-any.whl --yes
```

Wayfinder keeps each client's Azure sign-in in its own folder but uses the
extensions installed in your normal place (`%USERPROFILE%\.azure\cliextensions`).
Set `AZURE_EXTENSION_DIR` if your client keeps them elsewhere.

**gke-gcloud-auth-plugin**: run `gcloud components install
gke-gcloud-auth-plugin` on a network that allows Google's component
download, or copy `gke-gcloud-auth-plugin.exe` from an approved
installation into `google-cloud-sdk\bin`.

## 6. Proxy and network

If the laptop reaches the internet only through a proxy, set it for the
session before starting Wayfinder:

```powershell
$env:HTTPS_PROXY = "http://proxy.example:8080"
node wayfinder.cjs ui
```

The hosts each cloud needs are listed in [SECURITY.md](SECURITY.md).
`node wayfinder.cjs doctor <account>` checks each of them and says which one
is blocked.

## 7. Check everything

```powershell
node wayfinder.cjs doctor <account>
```

Doctor checks the tools, the network path, your sign-in and each resource,
and gives a fix for anything that fails.

## Updating and removing

- **Update**: replace `wayfinder.cjs` with the new release and check its
  hash. Your client profiles and favorites are kept.
- **Remove**: delete `wayfinder.cjs` and the `.wayfinder` folder in your
  user folder (client profiles, per-client sign-in folders, kubeconfigs,
  audit log). Wayfinder changes nothing else on the laptop.
