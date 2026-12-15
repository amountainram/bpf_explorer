# cargo make ci-smoke on Windows (run by CI and locally): .ci/bash/smoke.sh's
# checks. The binary as users run it, offline, with an empty cache of its own:
# it parses, prints data on stdout only, reports usage errors on stderr with
# exit 2, prints its completion scripts, completes from the cache without
# GitHub, and needs only System32 DLLs and the release C runtime.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Open-Group([string] $Name) {
    if ($env:GITHUB_ACTIONS) { "::group::$Name" } else { "==> $Name" }
}
function Close-Group { if ($env:GITHUB_ACTIONS) { '::endgroup::' } }
function Fail([string] $Message) {
    [Console]::Error.WriteLine("error: $Message")
    exit 1
}

Open-Group 'build'
cargo build --locked --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Close-Group

$bin = Resolve-Path 'target/release/bpf_explorer.exe'
$out = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory -Path $out | Out-Null
# the cache: dirs::cache_dir() is LOCALAPPDATA on Windows
$env:LOCALAPPDATA = $out
foreach ($name in 'BPF_EXPLORER_REF', 'BPF_EXPLORER_ARCH', 'BPF_EXPLORER_LOG', 'GITHUB_TOKEN', 'GH_TOKEN') {
    Remove-Item "env:$name" -ErrorAction SilentlyContinue
}
$stdout = Join-Path $out 'stdout'
$stderr = Join-Path $out 'stderr'

# Expect <code> <empty|data> <args...>: runs the binary, checks its exit code
# and stdout, and that a failure says `error:` on stderr. PowerShell's names
# ignore case: a parameter named like $stdout would hide the script's path
function Expect([int] $Code, [string] $Want, [string[]] $Arguments) {
    $quoted = $Arguments | ForEach-Object { if ($_ -eq '') { '""' } else { $_ } }
    $process = Start-Process -FilePath $bin -ArgumentList $quoted -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $what = $Arguments -join ' '
    if ($process.ExitCode -ne $Code) {
        Get-Content $stderr | Write-Host
        Fail "${what}: exit $($process.ExitCode), expected $Code"
    }
    $size = (Get-Item $stdout).Length
    if ($Want -eq 'empty' -and $size -ne 0) { Fail "${what}: stdout is not empty" }
    if ($Want -eq 'data' -and $size -eq 0) { Fail "${what}: nothing on stdout" }
    if ($Code -ne 0 -and -not (Select-String -Path $stderr -Pattern '^error:' -Quiet)) {
        Fail "${what}: no error: on stderr"
    }
}
function Has([string] $Pattern, [string] $Why) {
    if (-not (Select-String -Path $stdout -Pattern $Pattern -Quiet)) { Fail $Why }
}

try {
    Open-Group 'commands'
    Expect 0 data @('--help')
    Expect 0 data @('--version')
    $version = (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).packages |
        Where-Object name -eq 'bpf_explorer' | ForEach-Object version
    Has "^bpf_explorer $([regex]::Escape($version))$" "--version is not Cargo.toml's $version"
    Expect 0 data @('doc', 'ls')
    Expect 0 data @('doc', 'ls', '-o', 'json')
    Has '"name": "lsm"' 'doc ls -o json: no lsm type'
    Has '"name": "struct_ops"' 'doc ls -o json: no struct_ops type'
    Expect 0 data @('-q', 'doc', 'ls', 'lsm', '-o', 'markdown')
    Close-Group

    Open-Group 'usage errors'
    Expect 2 empty @('doc', 'lsm')
    Expect 2 empty @('-o', 'svg', 'doc', 'ls')
    Expect 2 empty @('doc', 'ls', '-d')
    Expect 2 empty @('doc', 'struct_ops')
    Expect 2 empty @('doc', 'ls', '--type', 'fn')
    Expect 2 empty @('drift', 'lsm')
    Expect 2 empty @('drift', 'nope', 'file_open')
    Expect 2 empty @('completions', 'script', 'fish')
    Close-Group

    Open-Group 'completion'
    Expect 0 data @('completions', 'script', 'bash')
    Has 'complete .*bpf_explorer' 'bash script: no complete line'
    Expect 0 data @('completions', 'script', 'zsh')
    Has '^#compdef bpf_explorer' 'zsh script: no #compdef'
    Expect 0 data @('completions', 'complete', '--index', '2', '--', 'bpf_explorer', 'doc', '')
    Has '^avail' 'doc <TAB>: no avail'
    # nothing cached: a message, no GitHub
    Expect 0 data @('completions', 'complete', '--index', '3', '--', 'bpf_explorer', 'doc', 'lsm', '')
    Has '^#no LSM hooks cached' 'doc lsm <TAB>: no message'
    Expect 0 data @('completions', 'complete', '--index', '3', '--', 'bpf_explorer', 'doc', 'prog', '')
    Has '^#no program types cached' 'doc prog <TAB>: no message'
    Close-Group

    Open-Group 'linkage'
    $vswhere = "${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe"
    $dumpbin = & $vswhere -latest -products '*' -find 'VC/Tools/MSVC/**/bin/Hostx64/x64/dumpbin.exe' |
        Select-Object -First 1
    if (-not $dumpbin) { Fail 'dumpbin not found' }
    $dlls = & $dumpbin -nologo -dependents $bin |
        ForEach-Object { if ($_ -match '^ {4}(\S+\.dll)$') { $Matches[1] } }
    if (-not $dlls) { Fail 'no DLL found by dumpbin' }
    $dlls | Write-Host
    $unexpected = $dlls | Where-Object {
        $lower = $_.ToLowerInvariant()
        # the debug C runtime (/MDd, LNK4098), or not one of Windows' own
        ($lower -match '^(vcruntime.*d|ucrtbased|msvcp.*d)\.dll$') -or
        (-not ($lower -like 'api-ms-win-*') -and -not (Test-Path "$env:SystemRoot/System32/$_"))
    }
    if ($unexpected) { Fail "needs non-system or debug DLLs: $($unexpected -join ' ')" }
    "${bin}: linkage ok"
    Close-Group
} finally {
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
}
