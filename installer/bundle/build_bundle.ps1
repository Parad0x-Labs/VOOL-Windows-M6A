<#
Assembles a self-contained VOOL bundle staging directory: a relocatable embedded Python with
the lean runtime deps (no heavy ML training stack -- that is training-only), the VOOL source,
the bundled Ollama binary, the launcher, and optionally the local model. Feed the resulting
$Stage directory to Inno Setup (vool.iss) to produce VOOL-Setup.exe.

Layout produced:
  <Stage>\python\        embedded Python + Lib\site-packages (lean deps)
  <Stage>\app\           VOOL source (apps, core, adapters, config)
  <Stage>\ollama\        ollama.exe + lib\ollama\ runner support files
  <Stage>\broker\        the Windows broker, self-contained (windows\broker\publish.ps1)
  <Stage>\broker\confine\  the job launcher VoolConfine, self-contained, in its own pinned folder
  <Stage>\config\        confine-pin.json, the launcher folder's pin (installed as {app}\config)
  <Stage>\models\        Ollama model store (populated only with -IncludeModel)
  <Stage>\VOOL.cmd      launcher

Usage:
  pwsh installer\bundle\build_bundle.ps1 -Stage G:\vool-build\bundle
  pwsh installer\bundle\build_bundle.ps1 -Stage G:\vool-build\bundle -IncludeModel   # multi-GB offline bundle
#>
param(
  [string]$Stage = "G:\vool-build\bundle",
  [string]$PythonVersion = "3.12.7",
  [string]$OllamaExe = "G:\Ollama\ollama.exe",
  # qwen3.5:4b, Mac 0.8's base tier and last-resort default (core.install_recommendations.
  # LAST_RESORT_LOCAL_MODEL): the model a CPU-only PC gets from 11 GB (core.hardware_tier TIERS).
  # qwen2.5:7b fails the local-model certification (result_continuation, missing_tool_calls).
  [string]$Model = "qwen3.5:4b",
  [switch]$IncludeModel,
  # The dotnet that publishes the broker (SDK 10.0.402), and an optional local package folder.
  [string]$Dotnet = "dotnet",
  [string]$BrokerPackages = ""
)
$ErrorActionPreference = "Stop"
# `Resolve-Path`.Path can be provider-qualified when the checkout is reached through a WSL UNC
# path (for example, a PowerShell provider prefix before a UNC path). Embedded Python and the
# Windows file APIs need the provider path itself, so normalize through Convert-Path.
$RepoRoot = Convert-Path (Join-Path $PSScriptRoot "..\..")
Write-Host "Repo:  $RepoRoot"
Write-Host "Stage: $Stage"

# --- 1. embedded Python -------------------------------------------------------------------
$pyDir = Join-Path $Stage "python"
if (Test-Path $pyDir) { Remove-Item $pyDir -Recurse -Force }
New-Item -ItemType Directory -Force $pyDir | Out-Null
$embedZip = Join-Path $Stage "python-embed.zip"
$embedUrl = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip"
Write-Host "Downloading embeddable Python $PythonVersion ..."
Invoke-WebRequest -Uri $embedUrl -OutFile $embedZip -UseBasicParsing
Expand-Archive -Path $embedZip -DestinationPath $pyDir -Force
Remove-Item $embedZip -Force
# enable site-packages so pip-installed deps resolve
$pth = (Get-ChildItem "$pyDir\python*._pth" | Select-Object -First 1).FullName
$lines = Get-Content $pth | ForEach-Object { if ($_ -match '^\s*#\s*import site\s*$') { 'import site' } else { $_ } }
if ($lines -notcontains 'Lib\site-packages') { $lines += 'Lib\site-packages' }
if ($lines -notcontains '..\app') { $lines += '..\app' }
Set-Content -Path $pth -Value $lines -Encoding ascii

# --- 2. lean runtime deps (no heavy ML training stack) ------------------------------------
$env:PIP_CACHE_DIR = Join-Path $Stage "..\pip-cache"
$py = Join-Path $pyDir "python.exe"
Write-Host "Bootstrapping pip + lean deps ..."
# One pinned pip wheel, checked by sha256, installed from itself with no index. The pip
# bootstrap script this fetched before was unpinned and served the newest pip: pip 26.3 (2 Nov 2026) refuses to
# run that way on the embeddable Python, and every fresh build failed. Change all three together.
$PipVersion = "26.2"
$PipWheelUrl = "https://files.pythonhosted.org/packages/62/36/a3aed958d60531cb442b7ab4596cda7b3621cfb916f8ae1d6769795c7dc1/pip-26.2-py3-none-any.whl"
$PipWheelSha256 = "931c303696af6fa3417112103b1cad26890e5a07eccb5b99783700e33f2b8aad"
$pipWheel = Join-Path $Stage "pip-$PipVersion-py3-none-any.whl"
Invoke-WebRequest -Uri $PipWheelUrl -OutFile $pipWheel -UseBasicParsing
$pipWheelActual = (Get-FileHash -Algorithm SHA256 -LiteralPath $pipWheel).Hash.ToLowerInvariant()
if ($pipWheelActual -ne $PipWheelSha256) {
    Remove-Item -LiteralPath $pipWheel -Force -ErrorAction SilentlyContinue
    throw "Embedded Python pip wheel sha256 mismatch: expected $PipWheelSha256, got $pipWheelActual."
}
# pip runs from inside the wheel (a zip on sys.path) to install that same wheel. The code has no
# double quotes, so Windows PowerShell 5.1 passes it to python.exe unchanged.
& $py -c "import sys; sys.path.insert(0, sys.argv[1]); from pip._internal.cli.main import main; sys.exit(main(['install', '--no-index', '--no-warn-script-location', '-q', sys.argv[1]]))" $pipWheel
if ($LASTEXITCODE -ne 0) { throw "Embedded Python pip bootstrap failed." }
# setuptools+wheel must be present before dependency installation so pywebview's build backend
# is available in the embedded Python. pywebview+pythonnet drive the native WebView2 app window
# (vool_window.py). Still no heavy ML training stack. The rest is the macOS bundle's lean set
# (build_macos_app.sh; tests/test_windows_bundle_runtime_parity.py keeps the two in step):
# zstandard is imported by the served command surface at startup, so without it the API refuses
# to serve; reportlab + markdown-it-py render PDFs; the eth/x402/web3 packages are the wallet's
# EVM signing and the x402 SDK; tzdata is the zone database zoneinfo reads on Windows. Since Mac 0.8.0
# the macOS bundle ships the project's base dependencies plus the companion, evm, x402, desktop, keys and
# browser extras (ops/macos_locked_requirements.py EXTRAS), so this list also names idna, dulwich, xxhash,
# fido2 + hidapi (a security key for the wallet) and playwright (the browser window), as macOS ships them.
# Every package below is pinned by version and sha256 to the one uv.lock pins, the set CI tests
# (requirements-windows-build.txt, requirements-windows-runtime.txt). The wheelhouse is downloaded with
# --require-hashes, and the install reads only the wheelhouse (--no-index), so it can take no other
# version: two builds of one commit ship the same packages. Unpinned, each build took that day's newest
# release, and an installer run over an older install left the old <name>-<version>.dist-info behind.
# setuptools and wheel come first: proxy-tools (pywebview's) is an sdist, built with no build isolation.
$BuildRequirements = Join-Path $PSScriptRoot "requirements-windows-build.txt"
& $py -m pip install --no-warn-script-location -q --require-hashes --only-binary=:all: --no-deps `
    -r $BuildRequirements
if ($LASTEXITCODE -ne 0) { throw "Embedded Python setuptools/wheel bootstrap failed." }
$RuntimeRequirements = Join-Path $PSScriptRoot "requirements-windows-runtime.txt"
$Wheelhouse = Join-Path $Stage "wheelhouse"
if (Test-Path $Wheelhouse) { Remove-Item $Wheelhouse -Recurse -Force }
& $py -m pip download -q --require-hashes --no-deps --no-build-isolation -d $Wheelhouse -r $RuntimeRequirements
if ($LASTEXITCODE -ne 0) { throw "Embedded Python runtime wheelhouse download failed (a pin or a sha256 does not match)." }
& $py -m pip install --no-build-isolation --no-warn-script-location -q --no-index --find-links=$Wheelhouse `
    pydantic "cryptography>=50.0.0" "anyio>=4.14.2" requests pynacl keyring psutil pyyaml "starlette>=1.3.1,<2.0" "uvicorn>=0.30,<1.0" solders `
    pywebview pythonnet "pypdf==7.1.1" "xlrd==2.0.2" "reportlab==5.1.0" "markdown-it-py==4.3.0" `
    zstandard tzdata `
    "eth-abi>=6.0" "eth-utils>=6.0" "eth-account>=0.13" `
    "x402[evm]==2.28.0" "web3==8.0.0" `
    idna dulwich xxhash "fido2==2.2.1" "hidapi==0.15.0" "playwright>=1.52,<2.0"
if ($LASTEXITCODE -ne 0) { throw "Embedded Python runtime dependency installation failed." }
Remove-Item -LiteralPath $Wheelhouse -Recurse -Force -ErrorAction SilentlyContinue
# pytest, so `workspace.run_tests` can run pytest in a marked folder: the sandbox runs `pytest` and
# `python -m pytest` as this interpreter, and without it every run failed with "No module named
# pytest". Each wheel is pinned by version and sha256 and installed with no dependency resolution
# (tests/test_windows_bundle_ships_pytest.py keeps the file in step with pyproject and uv.lock).
$PytestRequirements = Join-Path $PSScriptRoot "requirements-windows-pytest.txt"
& $py -m pip install --no-warn-script-location -q --require-hashes --no-deps --only-binary=:all: `
    -r $PytestRequirements
if ($LASTEXITCODE -ne 0) { throw "Embedded Python pytest installation failed." }
& $py -m pytest --version
if ($LASTEXITCODE -ne 0) { throw "Embedded Python pytest does not start." }
# dulwich, the Skill Codex signer's git steps where VOOL runs no git program (owner decision D18). One
# pure-Python wheel, pinned by version and sha256 to the one uv.lock pins, with no dependency resolution:
# its one runtime dependency, urllib3, comes with requests in the lean install above.
$SignerRequirements = Join-Path $PSScriptRoot "requirements-windows-signer.txt"
& $py -m pip install --no-warn-script-location -q --require-hashes --no-deps --only-binary=:all: `
    -r $SignerRequirements
if ($LASTEXITCODE -ne 0) { throw "Embedded Python dulwich installation failed." }
# The confined-job mkdir shim (sandbox\windows_job_mkdir.py; tests\test_windows_confined_job_mkdir_0o700.py).
# CPython >= 3.12.4 makes a 0o700 folder owner-only on Windows, so a confined job lost every right on
# the folders tmp_path, tmpdir and tempfile.mkdtemp made. The .pth imports it at every start; it acts
# only when the job runner sets VOOL_WINDOWS_CONFINED_JOB=1 for a confined job AND the process token is
# an AppContainer's, and then makes 0o700 a plain mkdir. It must sit in site-packages: a confined job can
# read the interpreter's folder, not app. This build is not an AppContainer, so both checks below expect
# it OFF: without the variable, and with it (the token check fails closed). On is proven on hardware.
$sitePackages = Join-Path $pyDir "Lib\site-packages"
Copy-Item -LiteralPath (Join-Path $RepoRoot "sandbox\windows_job_mkdir.py") -Destination (Join-Path $sitePackages "vool_windows_job_mkdir.py") -Force
Set-Content -Path (Join-Path $sitePackages "vool_windows_job_mkdir.pth") -Value "import vool_windows_job_mkdir" -Encoding ascii
Remove-Item Env:VOOL_WINDOWS_CONFINED_JOB -ErrorAction SilentlyContinue
& $py -c "import os, sys; sys.exit(0 if 'vool_windows_job_mkdir' in sys.modules and not getattr(os.mkdir, '_vool_confined_job_mkdir', False) else 1)"
if ($LASTEXITCODE -ne 0) { throw "The confined-job mkdir shim is not loaded, or is on without VOOL_WINDOWS_CONFINED_JOB." }
$env:VOOL_WINDOWS_CONFINED_JOB = "1"
& $py -c "import os, sys, vool_windows_job_mkdir as m; sys.exit(0 if m._token_is_appcontainer() is False and not getattr(os.mkdir, '_vool_confined_job_mkdir', False) else 1)"
$shimOffUnconfined = $LASTEXITCODE
Remove-Item Env:VOOL_WINDOWS_CONFINED_JOB
if ($shimOffUnconfined -ne 0) { throw "The confined-job mkdir shim turned on outside an AppContainer with VOOL_WINDOWS_CONFINED_JOB=1." }
& $py -m pip check
if ($LASTEXITCODE -ne 0) { throw "Embedded Python dependency check failed." }
Remove-Item -LiteralPath $pipWheel -Force -ErrorAction SilentlyContinue

# --- 3. VOOL source ----------------------------------------------------------------------
$appDir = Join-Path $Stage "app"
if (Test-Path $appDir) { Remove-Item $appDir -Recurse -Force }
New-Item -ItemType Directory -Force $appDir | Out-Null
# All top-level runtime packages the server imports (verified by running the staged bundle),
# plus config data. Excludes tests and dev-only trees to keep the bundle lean. `skills` and
# `plugins` are runtime CONTENT (the native skill library and the bundled first-party packs,
# e.g. vool-database) resolved from the app root at run time -- a bundle without them ships a
# runtime with an empty library and catalog. `channels` was deleted from the tree (e7b1bd31)
# and is removed here with them added, mirroring build_macos_app.sh's SRC_PACKAGES.
# `vendor\nebula-media` is the Media Studio worker (MIT, see its LICENSE): found beside the code.
foreach ($d in @("apps", "core", "adapters", "storage", "network", "relay", "retrieval", "sandbox", "tools", "ops", "installer", "config", "skills", "plugins", "vendor\nebula-media")) {
  $src = Join-Path $RepoRoot $d
  if (-not (Test-Path $src)) { throw "staging list names a package absent from the repo: $d" }
  $dest = Join-Path $appDir $d
  New-Item -ItemType Directory -Force (Split-Path -Parent $dest) | Out-Null
  Copy-Item $src $dest -Recurse -Force
}
# Canonical project grounding reads only this small allowlist (core/canonical_project_knowledge.py
# _ALLOWLIST; tests/test_bundle_tooling.py keeps the two lists identical). Ship the same sources in
# the installed bundle so a release build has the grounding that a source checkout has. The old
# list named AGENT_HANDOVER.md (gitignored, never in a clean checkout, and never read at runtime)
# and docs\PROOF_PATH.md (absent since the 0.6.0 public tree), so no clean build could succeed.
foreach ($relativePath in @("README.md", "docs\SYSTEM_SPINE.md", "docs\STATUS.md", "docs\RUNTIME_ARCHITECTURE_CONTRACT.md")) {
  $src = Join-Path $RepoRoot $relativePath
  if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
    throw "Canonical grounding source missing: $relativePath"
  }
  $dest = Join-Path $appDir $relativePath
  New-Item -ItemType Directory -Force (Split-Path -Parent $dest) | Out-Null
  Copy-Item -LiteralPath $src -Destination $dest -Force
}
# drop bytecode caches to keep the bundle clean
Get-ChildItem $appDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
# The install marker (sandbox/windows_confinement_pin.py install_marker): inside {app}\app, so only an
# installed app folder -- never a checkout cloned as "app" -- uses the broker, launcher and pin in its
# parent folder. The installer and every update payload are built from this stage, so both carry it.
Set-Content -LiteralPath (Join-Path $appDir ".vool-install") -Value "VOOL installed app folder" -Encoding ascii -NoNewline

# A bundle has no .git directory at runtime. Stamp the exact source revision into the staged app
# so /healthz, /api/runtime/version, and the chat footer can distinguish this installer from an
# older build. The shared helper must read the commit from the checkout itself. If Windows Git
# cannot inspect the source checkout (for example, a WSL UNC worktree), build from a clean native
# checkout instead of accepting caller-supplied provenance.
$buildSourcePath = Join-Path $appDir "config\build-source.json"
Push-Location $RepoRoot
try {
  & $py (Join-Path $RepoRoot "installer\stamp_build_source.py") --root $RepoRoot --out $buildSourcePath
  if ($LASTEXITCODE -ne 0) { throw "Failed to stamp bundle source provenance." }
}
finally {
  Pop-Location
}
$buildSource = Get-Content -Raw $buildSourcePath | ConvertFrom-Json
if ([string]$buildSource.source_kind -ne "git" -or [string]$buildSource.commit_full -notmatch '^[0-9a-f]{40}$') {
  throw "Bundle source provenance is not an exact Git commit. Build from a native Git checkout."
}
if ([bool]$buildSource.dirty_state) {
  throw "Bundle source checkout is dirty. Commit or remove local changes before building."
}
$appVersion = (& $py -c "import sys; sys.path.insert(0, r'$appDir'); from core.app_version import VOOL_VERSION; print(VOOL_VERSION)").Trim()
if (-not $appVersion) { throw "Failed to resolve the staged VOOL version." }

# --- 4. Ollama + launcher -----------------------------------------------------------------
New-Item -ItemType Directory -Force (Join-Path $Stage "ollama") | Out-Null
Copy-Item $OllamaExe (Join-Path $Stage "ollama\ollama.exe") -Force
$ollamaInstallRoot = Split-Path -Parent $OllamaExe
$ollamaSupportSource = Join-Path $ollamaInstallRoot "lib\ollama"
$ollamaRunner = Join-Path $ollamaSupportSource "llama-server.exe"
if (-not (Test-Path -LiteralPath $ollamaSupportSource -PathType Container)) {
  throw "Ollama runtime support directory not found: $ollamaSupportSource. Use a complete official Ollama installation."
}
if (-not (Test-Path -LiteralPath $ollamaRunner -PathType Leaf)) {
  throw "Ollama runner missing from the installation: $ollamaRunner. Install or repair Ollama before building the bundle."
}
Copy-Item $ollamaSupportSource (Join-Path $Stage "ollama\lib\ollama") -Recurse -Force

# --- 4b. Windows broker ------------------------------------------------------------------
# Self-contained, so the installed app needs no .NET. The API starts {app}\broker\VoolBroker.exe
# with VOOL (core\windows_broker\process.py); nothing is routed through it yet.
$brokerDir = Join-Path $Stage "broker"
if (Test-Path $brokerDir) { Remove-Item $brokerDir -Recurse -Force }
# The same publish ships the job launcher in broker\confine and writes its pin (every file there with
# its SHA-256) to config\confine-pin.json; sandbox\windows_confinement_pin.py refuses the launcher
# unless the folder holds exactly those files. A stale pin is removed first, so a failed publish
# can never leave an old pin describing new files.
$confinePin = Join-Path $Stage "config\confine-pin.json"
if (Test-Path -LiteralPath $confinePin) { Remove-Item -LiteralPath $confinePin -Force }
& (Join-Path $RepoRoot "windows\broker\publish.ps1") -Output $brokerDir -Dotnet $Dotnet -Source $BrokerPackages -PinPath $confinePin
if (-not (Test-Path -LiteralPath (Join-Path $brokerDir "VoolBroker.exe") -PathType Leaf)) {
  throw "Broker publish produced no VoolBroker.exe in $brokerDir"
}
if (-not (Test-Path -LiteralPath (Join-Path $brokerDir "confine\VoolConfine.exe") -PathType Leaf)) {
  throw "Broker publish produced no confine\VoolConfine.exe in $brokerDir"
}
if (-not (Test-Path -LiteralPath $confinePin -PathType Leaf)) {
  throw "Broker publish wrote no VoolConfine pin at $confinePin"
}
# The staged copy must pass the same check the installed app runs, so a bad pin fails the build.
& $py -I -c "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); from sandbox.windows_confinement_pin import verified_launcher; sys.exit(0 if verified_launcher(Path(sys.argv[1])) == Path(sys.argv[2]) else 1)" $appDir (Join-Path $brokerDir "confine\VoolConfine.exe")
if ($LASTEXITCODE -ne 0) { throw "The staged VoolConfine folder does not match its pin $confinePin" }
New-Item -ItemType Directory -Force (Join-Path $Stage "models") | Out-Null
Copy-Item (Join-Path $PSScriptRoot "vool-launch.cmd") (Join-Path $Stage "VOOL.cmd") -Force
Copy-Item (Join-Path $PSScriptRoot "vool.vbs") (Join-Path $Stage "vool.vbs") -Force
Copy-Item (Join-Path $PSScriptRoot "vool-open.ps1") (Join-Path $Stage "vool-open.ps1") -Force
Copy-Item (Join-Path $PSScriptRoot "vool_window.py") (Join-Path $Stage "vool_window.py") -Force
Copy-Item (Join-Path $PSScriptRoot "bundle_supervisor.py") (Join-Path $Stage "bundle_supervisor.py") -Force
Copy-Item (Join-Path $PSScriptRoot "vool_protocol_handler.py") (Join-Path $Stage "vool_protocol_handler.py") -Force

# The bundle manifest is the single model-selection source for the launcher, runtime, model
# store, and doctor. It is deliberately written before an optional model pull so a failed pull
# cannot change the model the installed bundle claims to ship.
$manifest = [ordered]@{
  schema = "vool.bundle_manifest.v1"
  app_version = $appVersion
  source_commit = [string]$buildSource.commit_full
  source_dirty_state = [bool]$buildSource.dirty_state
  selected_model = $Model
  model_store = "%LOCALAPPDATA%\VOOL\models"
  api_url = "http://127.0.0.1:11435"
  ollama_url = "http://127.0.0.1:11434"
  generated_at = (Get-Date).ToUniversalTime().ToString("o")
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $Stage "bundle_manifest.json") -Encoding utf8

# --- 5. optional model embed (offline bundle) ---------------------------------------------
if ($IncludeModel) {
  Write-Host "Embedding model $Model into the bundle (offline mode) ..."
  $env:OLLAMA_MODELS = Join-Path $Stage "models"
  & $OllamaExe pull $Model
}

$sz = (Get-ChildItem $Stage -Recurse -File | Measure-Object Length -Sum).Sum
Write-Host ("Bundle staged at {0} -- {1:N0} MB" -f $Stage, ($sz/1MB))
