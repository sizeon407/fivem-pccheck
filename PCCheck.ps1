<#
  ReigN FiveM PC Check
  ---------------------------------------------------------------------------
  Read-only forensic PC check for FiveM servers. Runs locally, sends NOTHING
  over the network, collects no personal files, browser data, screenshots,
  serials or hardware IDs. User folder names are masked in the report.

  What it looks for:
    - running cheats / externals / injectors / debuggers / macro tools
    - "stream-proof" overlays (windows hidden from OBS/Discord capture)
    - overlay hijacking through legit apps (NVIDIA, Medal, OBS, Discord, Steam...)
    - unsigned DLLs injected into FiveM or into overlay/recording apps
    - traces of tools that were executed, unloaded and deleted before the check
      (BAM, Prefetch, NTFS USN journal, Recycle Bin, event logs, Defender)
    - anti-forensics: cleared logs, recreated USN journal, cleared Prefetch,
      disabled Prefetch/SysMain, Defender exclusions, test-signing mode
    - kernel drivers (vulnerable/cheat drivers), DMA hardware hints

  Output: an HTML report on the Desktop (the only file left behind).
  After the check the script deletes itself (and the launcher, if used).

  Run (admin):  powershell -NoProfile -ExecutionPolicy Bypass -File .\PCCheck.ps1
  Or via Win+R (Ctrl+Shift+Enter for admin), hosted copy:
     powershell -NoP -EP Bypass -C "& ([scriptblock]::Create((irm https://YOUR-HOST/PCCheck.ps1)))"
#>
[CmdletBinding()]
param(
    [int]$LookbackDays = 7,
    [string]$ReportDir = '',
    [string]$Launcher = '',
    [switch]$AcceptConsent,
    [switch]$NoSelfDelete,
    [switch]$SkipUsn,
    [switch]$NoOpen,
    [switch]$NoGameMemory,
    [switch]$DevNoAdmin,
    [switch]$NoUpload,
    [int[]]$DevHandleTarget = @(),
    [string]$HashList = '',
    [string]$Key = '',
    [string]$DevFiveMApp = ''
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ScriptVersion = '2.0.0'
$ScriptPath = $PSCommandPath
# Fingerprint of the code that actually ran: staff compares it with the official file
# (Get-FileHash PCCheck.ps1) so a modified copy of the tool is caught.
$ScriptHash = 'necunoscut'
try {
    # Hash of the TEXT (no BOM, LF line endings): same value whether it ran from a file or via irm
    $selfText = if ($ScriptPath) { [IO.File]::ReadAllText($ScriptPath) } else { [string]$MyInvocation.MyCommand.Definition }
    if ($selfText) { $ScriptHash = -join ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($selfText.TrimStart([char]0xFEFF).Replace("`r`n", "`n"))) | ForEach-Object { $_.ToString('X2') }) }
} catch { }

# Started from memory (irm + scriptblock): there, $script: scope is the GLOBAL scope, so state
# shared between sections would be lost. Run the identical text from a temp file instead (same
# fingerprint); the file is deleted afterwards.
if (-not $ScriptPath -and $selfText) {
    $tmpRun = Join-Path $env:TEMP ('pcc_run_{0}.ps1' -f [guid]::NewGuid().ToString('N').Substring(0, 8))
    [IO.File]::WriteAllText($tmpRun, $selfText, (New-Object System.Text.UTF8Encoding $false))
    # Pasted into an open PowerShell window (no -EP Bypass): the default policy would refuse the
    # temp file. Allow it for THIS window only and restore the previous value afterwards.
    $prevEp = $null
    try {
        $prevEp = Get-ExecutionPolicy -Scope Process
        if ((Get-ExecutionPolicy) -notin @('Bypass', 'Unrestricted')) { Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop }
    } catch { }
    try { & $tmpRun @PSBoundParameters }
    finally {
        Start-Sleep -Milliseconds 200; Remove-Item -LiteralPath $tmpRun -Force -ErrorAction SilentlyContinue
        if ($null -ne $prevEp) { try { Set-ExecutionPolicy -Scope Process -ExecutionPolicy $prevEp -Force -ErrorAction Stop } catch { } }
    }
    return
}

# ============================================================================
#  CONFIG - signature lists (keep these updated; matches are evidence for the
#  staff member, not an automatic verdict)
# ============================================================================

# High-confidence cheat / menu names (FiveM + GTA)
$CheatKeywords = @(
    'eulen', 'redengine', 'red-engine', 'red_engine', 'skript.gg', 'skriptgg', 'hammafia',
    'lynxmenu', 'lynx-menu', 'tzproject', 'tz-project', 'desudo', 'absolutemenu',
    'brutan', 'dopamine-menu', 'ozark', 'cherax', '2take1', 'kiddion', 'yimmenu',
    'phantom-x', 'fivemcheat', 'fivem-cheat', 'fivem_cheat', 'fivemhack', 'fivem-hack',
    'aimbot', 'triggerbot', 'wallhack', 'esp-hack', 'hwid-spoof', 'hwidspoof', 'hwid_spoof',
    'lua-executor', 'luaexecutor', 'lua_executor', 'modmenu', 'mod-menu', 'mod_menu',
    'cheatloader', 'cheat-loader', 'machomenu', 'macho-menu', 'susano',
    'bypassx', 'robrunaio', 'pcileech', 'memprocfs', 'leechcore', 'dma-cheat', 'dmacheat', 'kmbox', 'makcu'
)
# Tools commonly used to load / hide cheats (medium: legit uses exist)
$ToolKeywords = @(
    'cheatengine', 'cheat engine', 'cheat-engine', 'processhacker', 'process hacker',
    'systeminformer', 'x64dbg', 'x32dbg', 'ollydbg', 'ida64', 'extremeinjector',
    'extreme injector', 'xenos64', 'xenos.exe', 'kdmapper', 'kdu.exe', 'drvmap',
    'ghinjector', 'gh injector', 'ksdumper', 'reclass', 'dnspy', 'scylla', 'injector',
    'spoofer', 'loader.exe', 'executor'
)
# Trace cleaners
$CleanerKeywords = @('ccleaner', 'bleachbit', 'privazer', 'wisecleaner', 'wise disk cleaner',
    'eraser.exe', 'shellbagsview', 'lastactivityview', 'usbdeview', 'prefetchview',
    'everything-clean', 'trace cleaner', 'tracecleaner', 'cleanmgr+')
# Macro tools (no-recoil / rapid-fire scripts)
$MacroKeywords = @('autohotkey', 'ahk2exe', 'autoit3', 'tinytask', 'pulover', 'macro recorder')

# Known cheat / vulnerable drivers used for kernel cheats
$DriverHigh = @('iqvw64e.sys', 'dbk64.sys', 'dbk32.sys', 'capcom.sys', 'kdmapper', 'drvmap')
$DriverMedium = @('gdrv.sys', 'rtcore64.sys', 'mhyprot2.sys', 'mhyprot.sys', 'asrdrv10.sys',
    'asrdrv101.sys', 'winring0x64.sys', 'eneio64.sys', 'ntiolib_x64.sys', 'atillk64.sys',
    'physmem.sys', 'amifldrv64.sys', 'bs_def64.sys', 'winio64.sys', 'kprocesshacker.sys',
    'systeminformer.sys', 'procexp152.sys')
# PE section names of commercial packers/protectors (VMProtect, Themida, Enigma, UPX...)
$PackerSections = '(?i)^(\.vmp\d|\.themida|\.winlice|\.enigma\d|UPX\d|\.MPRESS\d|\.aspack|\.adata|\.nsp\d|\.petite|\.boom|\.obsidium|\.sforce|\.taz|\.arch|\.packed)$'
# Signers of hardware / monitoring software that ship (sometimes vulnerable) kernel drivers
$HwVendorRx = '(?i)CPUID|Corsair|NZXT|ASUSTeK|Micro-Star|GIGA-BYTE|Gigabyte|ASRock|Razer|Logitech|SteelSeries|NVIDIA|Advanced Micro Devices|Intel Corporation|Noctua|Lian Li|Thermaltake|EVGA'
# Drivers that legit games / tools install and remove by themselves (anti-cheats, GPU installers):
# installed-then-gone is their normal behaviour. A name alone proves nothing (a mapper can call its
# service "BEDaisy"), so each one is accepted ONLY with the vendor's own file name in the vendor's
# own install folder. Anything else keeps its normal severity.
$LegitTempDrivers = @(
    @{ Svc = '^BEDaisy$'; Img = '\\(Common Files\\BattlEye|[^\\]+\\BattlEye)\\BEDaisy\.sys$' }
    @{ Svc = '^EasyAntiCheat(_EOSSys|_EOS|_Sys)?$'; Img = '\\(Program Files( \(x86\))?\\EasyAntiCheat(_EOS)?|[^\\]+\\EasyAntiCheat)\\EasyAntiCheat(_EOS)?(Sys)?\.sys$' }
    @{ Svc = '^vgk$'; Img = '\\Program Files\\Riot Vanguard\\vgk\.sys$' }
    @{ Svc = '^FACEIT$'; Img = '\\FACEIT AC\\FACEIT\.sys$' }
    @{ Svc = '^(AmdTools64|AMD Special Tools Driver)$'; Img = '^(\\SystemRoot|[a-z]:\\Windows)\\System32\\drivers\\AmdTools64\.sys$' }
    @{ Svc = '^cpuz\d+$'; Img = '\\cpuz\d+_x64\.sys$' }
    @{ Svc = '^cpuz\d+$'; Img = '\\ProgramData\\CPUID Software\\sdk\\[A-Za-z0-9]+$' }
    @{ Svc = '^HWiNFO_?\d*$'; Img = '\\Temp\\HWiNFO[A-Za-z0-9_]*\.sys$' }
)
# Chip makers whose RGB / sensor drivers ship inside a board vendor's program (ENE in MSI Mystic
# Light, Nuvoton / ITE in ASUS and Gigabyte tools): legit only inside an installed hardware program.
$HwComponentRx = '(?i)ENE TECHNOLOGY|Nuvoton|ITE Tech|Winbond|Realtek'
# Hardware monitors (CPU-Z / HWMonitor and every app using the CPUID SDK, HWiNFO) load their driver
# from ProgramData or Temp under a random or versioned name. Accepted only when the file is still there,
# validly signed by the vendor (or attestation-signed by Microsoft with the vendor in the file's
# version info) and sits exactly where that tool puts it. Anything else keeps its severity.
$HwMonitorPathRx = '(?i)\\ProgramData\\CPUID Software\\sdk\\[A-Za-z0-9]+$|\\Temp\\HWiNFO[A-Za-z0-9_]*\.sys$'
function Get-HwMonitorDriver([string]$Path) {
    if ($Path -notmatch $HwMonitorPathRx) { return $null }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $sg = Get-Signer $Path
    if ($sg.Status -ne 'Valid') { return $null }
    $co = ''
    try { $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path); $co = ("$($vi.CompanyName) $($vi.ProductName)").Trim() } catch { }
    $vend = '(?i)CPUID|REALiX|Martin Malik|HWiNFO'
    if ($sg.Signer -match $vend -or ($sg.Signer -match '(?i)^Microsoft Windows Hardware Compatibility Publisher$' -and $co -match $vend)) {
        return ("Semnat valid de {0}{1}. CPU-Z, HWMonitor, HWiNFO si programele care folosesc SDK-ul CPUID (iCUE, NZXT CAM, utilitare de placa de baza) isi pun driverul aici, cu nume aleatoriu sau cu versiunea in nume." -f $sg.Signer, $(if ($co) { " ($co)" } else { '' }))
    }
    $null
}
function Test-LegitTempDriver([string]$Svc, [string]$Img) {
    foreach ($ld in $LegitTempDrivers) { if ($Svc -match "(?i)$($ld.Svc)" -and $Img -match "(?i)$($ld.Img)") { return $true } }
    $false
}
# Installed programs (Uninstall keys + Store apps): who really owns a folder in Program Files
$InstalledCache = $null
function Get-InstalledPrograms {
    if ($null -ne $script:InstalledCache) { return $script:InstalledCache }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { $list.Add([pscustomobject]@{ Name = [string]$_.DisplayName; Publisher = [string]$_.Publisher; Location = ([string]$_.InstallLocation).Trim('"').TrimEnd('\') }) }
    }
    try { Get-AppxPackage -ErrorAction Stop | ForEach-Object { $list.Add([pscustomobject]@{ Name = [string]$_.Name; Publisher = [string]$_.Publisher; Location = '' }) } } catch { }
    $script:InstalledCache = $list
    $list
}

# Signers treated as trusted overlay / recording vendors
$TrustedSigners = @('Microsoft', 'NVIDIA', 'Advanced Micro Devices', 'AMD ', 'Intel',
    'Discord', 'Medal', 'Ferox Games', 'Valve', 'Overwolf', 'OBS', 'Open Broadcaster', 'Logitech',
    'Razer', 'SteelSeries', 'Rockstar', 'Cfx.re', 'CitizenFX', 'Epic Games', 'Google',
    'Mozilla', 'Spotify', 'Corsair', 'ASUSTeK', 'Elgato', 'Corel', 'Streamlabs',
    # antivirus / anti-cheat vendors: they legitimately hold handles to every process
    'AVAST', 'AVG', 'Gen Digital', 'Kaspersky', 'ESET', 'Bitdefender', 'Malwarebytes', 'NortonLifeLock',
    'Symantec', 'McAfee', 'Sophos', 'Trend Micro', 'Avira', 'F-Secure', 'WithSecure', 'Emsisoft',
    'G DATA', 'Webroot', 'Panda Security', 'BattlEye', 'Epic Games', 'Riot Games', 'FACEIT', 'Bitsum')

# Processes that legitimately own capture / overlay windows
$OverlayHosts = @('NVIDIA Overlay', 'NVIDIA Share', 'nvsphelper64', 'NVIDIA app', 'Medal',
    'MedalEncoder', 'obs64', 'obs32', 'Discord', 'DiscordPTB', 'DiscordCanary', 'steam',
    'gameoverlayui', 'gameoverlayui64', 'Overwolf', 'OverwolfBrowser', 'GameBar',
    'XboxGameBarWidgets', 'RadeonSoftware', 'AMDRSServ', 'Streamlabs OBS',
    'RTSS', 'EncoderServer64', 'Lightstream')

# Signed interpreters/hosts that can run any unsigned payload: never "trusted" as overlay owners
$ScriptHosts = @('powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'rundll32.exe', 'regsvr32.exe',
    'mshta.exe', 'wscript.exe', 'cscript.exe', 'python.exe', 'pythonw.exe', 'py.exe', 'java.exe',
    'javaw.exe', 'node.exe', 'dllhost.exe', 'cmd.exe', 'autohotkey.exe', 'autohotkey64.exe', 'autoit3.exe')

# Extensions that matter for deletion / execution traces
$ExecExt = @('.exe', '.dll', '.sys', '.asi', '.ahk', '.lua', '.bat', '.cmd', '.ps1', '.vbs', '.pf')

# ============================================================================
#  NATIVE HELPERS (user32 / ntdll / kernel32) - read-only calls only
# ============================================================================
if (-not ('ReignPcCheck.Native' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace ReignPcCheck {
  public class WinInfo {
    public long Handle; public uint Pid; public string Title; public string ClassName;
    public long Style; public long ExStyle; public uint Affinity; public bool Cloaked;
    public int Left; public int Top; public int Right; public int Bottom;
  }
  public class UsnJournalInfo {
    public bool Ok; public int Error; public ulong JournalId; public long FirstUsn;
    public long NextUsn; public ulong MaxSize;
  }
  public class UsnEntry { public string Name; public long TimeStamp; public uint Reason; public ulong FileRef; public ulong ParentRef; }
  public class PrefetchInfo {
    public string ExeName; public int Version; public string Error;
    public List<long> RunTimes = new List<long>();
    public List<string> Files = new List<string>();
  }

  public static class Native {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder sb, int max);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] static extern IntPtr GetWindowLongPtr64(IntPtr h, int idx);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] static extern int GetWindowLong32(IntPtr h, int idx);
    [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint aff);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int attr, out int val, int size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint QueryDosDeviceW(string dev, StringBuilder target, int max);
    [DllImport("ntdll.dll")] static extern uint RtlGetCompressionWorkSpaceSize(ushort fmt, out uint ws, out uint fws);
    [DllImport("ntdll.dll")] static extern uint RtlDecompressBufferEx(ushort fmt, byte[] ub, int ubSize, byte[] cb, int cbSize, out int finalSize, byte[] ws);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr ov);
    [StructLayout(LayoutKind.Explicit, Size = 24)] struct FILE_ID_DESCRIPTOR { [FieldOffset(0)] public uint Size; [FieldOffset(4)] public int Type; [FieldOffset(8)] public long FileId; }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern SafeFileHandle OpenFileById(SafeFileHandle hint, ref FILE_ID_DESCRIPTOR id, uint access, uint share, IntPtr sa, uint flags);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder buf, uint size, uint flags);
    static Dictionary<string, string> refCache = new Dictionary<string, string>();

    // Folder path from an NTFS file reference (read-only open). The sequence number inside the
    // reference makes a reused MFT slot fail instead of returning a wrong folder.
    public static string ResolveFileRef(string letter, ulong fref) {
      string key = letter + "|" + fref.ToString();
      string cached;
      if (refCache.TryGetValue(key, out cached)) return cached;
      string res = null;
      try {
        using (SafeFileHandle root = CreateFileW(letter + ":\\", 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
          if (!root.IsInvalid) {
            FILE_ID_DESCRIPTOR d = new FILE_ID_DESCRIPTOR(); d.Size = 24; d.Type = 0; d.FileId = (long)fref;
            using (SafeFileHandle h = OpenFileById(root, ref d, 0x80, 7, IntPtr.Zero, 0x02000000)) {
              if (!h.IsInvalid) {
                StringBuilder sb = new StringBuilder(1024);
                uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
                if (n > 0 && n < sb.Capacity) {
                  string p = sb.ToString();
                  if (p.StartsWith("\\\\?\\") && !p.StartsWith("\\\\?\\UNC\\")) res = p.Substring(4);
                }
              }
            }
          }
        }
      } catch { res = null; }
      refCache[key] = res;
      return res;
    }

    public static List<WinInfo> GetTopWindows() {
      List<WinInfo> list = new List<WinInfo>();
      EnumWindowsProc cb = delegate(IntPtr h, IntPtr l) {
        if (!IsWindowVisible(h)) return true;
        WinInfo w = new WinInfo();
        w.Handle = h.ToInt64();
        uint pid; GetWindowThreadProcessId(h, out pid); w.Pid = pid;
        StringBuilder sb = new StringBuilder(256); GetWindowTextW(h, sb, sb.Capacity); w.Title = sb.ToString();
        StringBuilder cn = new StringBuilder(256); GetClassNameW(h, cn, cn.Capacity); w.ClassName = cn.ToString();
        if (IntPtr.Size == 8) {
          w.Style = GetWindowLongPtr64(h, -16).ToInt64() & 0xFFFFFFFFL;
          w.ExStyle = GetWindowLongPtr64(h, -20).ToInt64() & 0xFFFFFFFFL;
        } else {
          w.Style = GetWindowLong32(h, -16) & 0xFFFFFFFFL;
          w.ExStyle = GetWindowLong32(h, -20) & 0xFFFFFFFFL;
        }
        uint aff; if (GetWindowDisplayAffinity(h, out aff)) w.Affinity = aff;
        int cloaked; if (DwmGetWindowAttribute(h, 14, out cloaked, 4) == 0) w.Cloaked = cloaked != 0;
        RECT r; if (GetWindowRect(h, out r)) { w.Left = r.Left; w.Top = r.Top; w.Right = r.Right; w.Bottom = r.Bottom; }
        list.Add(w);
        return true;
      };
      EnumWindows(cb, IntPtr.Zero);
      GC.KeepAlive(cb);
      return list;
    }

    public static string GetDevicePath(string drive) {
      StringBuilder sb = new StringBuilder(1024);
      if (QueryDosDeviceW(drive, sb, sb.Capacity) == 0) return null;
      return sb.ToString();
    }

    static byte[] Decompress(byte[] data) {
      if (data.Length < 8) return null;
      if (data[0] == 0x4D && data[1] == 0x41 && data[2] == 0x4D) {
        int size = BitConverter.ToInt32(data, 4);
        if (size <= 0 || size > 64 * 1024 * 1024) return null;
        uint ws, fws;
        if (RtlGetCompressionWorkSpaceSize(4, out ws, out fws) != 0) return null;
        byte[] work = new byte[ws];
        byte[] outb = new byte[size];
        byte[] comp = new byte[data.Length - 8];
        Buffer.BlockCopy(data, 8, comp, 0, comp.Length);
        int fin;
        if (RtlDecompressBufferEx(4, outb, size, comp, comp.Length, out fin, work) != 0) return null;
        return outb;
      }
      return data;
    }

    public static PrefetchInfo ParsePrefetch(string path) {
      PrefetchInfo p = new PrefetchInfo();
      try {
        byte[] d = Decompress(File.ReadAllBytes(path));
        if (d == null || d.Length < 0x100) { p.Error = "decompress"; return p; }
        p.Version = BitConverter.ToInt32(d, 0);
        if (BitConverter.ToInt32(d, 4) != 0x41434353) { p.Error = "signature"; return p; }
        p.ExeName = Encoding.Unicode.GetString(d, 0x10, 60).Split('\0')[0];
        int fnOff = BitConverter.ToInt32(d, 0x64);
        int fnSize = BitConverter.ToInt32(d, 0x68);
        if (fnOff > 0 && fnSize > 0 && (long)fnOff + fnSize <= d.Length) {
          string all = Encoding.Unicode.GetString(d, fnOff, fnSize);
          foreach (string s in all.Split('\0')) if (s.Length > 0) p.Files.Add(s);
        }
        int count = p.Version >= 26 ? 8 : 1;
        int off = p.Version == 17 ? 0x78 : 0x80;
        for (int i = 0; i < count; i++) {
          if (off + i * 8 + 8 > d.Length) break;
          long ft = BitConverter.ToInt64(d, off + i * 8);
          if (ft > 0) p.RunTimes.Add(ft);
        }
      } catch (Exception e) { p.Error = e.Message; }
      return p;
    }

    // ---------------- process handles (external cheats keep a handle to the game) ----------------
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int retLen);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcHandle, IntPtr tgtProc, out IntPtr tgtHandle, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern int GetProcessId(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll")] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI64 mbi, IntPtr len);
    [DllImport("ntdll.dll")] static extern void RtlGetUnloadEventTraceEx(out IntPtr size, out IntPtr count, out IntPtr trace);
    [DllImport("psapi.dll", CharSet = CharSet.Unicode)] static extern uint GetMappedFileNameW(IntPtr h, IntPtr addr, StringBuilder name, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr CreateToolhelp32Snapshot(uint flags, int pid);
    [DllImport("kernel32.dll")] static extern bool Thread32First(IntPtr snap, ref THREADENTRY32 te);
    [DllImport("kernel32.dll")] static extern bool Thread32Next(IntPtr snap, ref THREADENTRY32 te);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr h, int cls, out IntPtr info, int len, IntPtr ret);

    [StructLayout(LayoutKind.Sequential)]
    struct THREADENTRY32 { public uint dwSize, cntUsage, th32ThreadID, th32OwnerProcessID; public int tpBasePri, tpDeltaPri, dwFlags; }

    [StructLayout(LayoutKind.Sequential)]
    public struct MBI64 {
      public ulong BaseAddress; public ulong AllocationBase; public uint AllocationProtect; public uint A1;
      public ulong RegionSize; public uint State; public uint Protect; public uint Type; public uint A2;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder sb, ref int size);

    // Works with PROCESS_QUERY_LIMITED_INFORMATION, so also for protected processes (antivirus, anti-cheat)
    public static string GetProcessPath(int pid) {
      IntPtr h = OpenProcess(0x1000, false, pid);
      if (h == IntPtr.Zero) return null;
      try {
        StringBuilder sb = new StringBuilder(1024); int size = sb.Capacity;
        return QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString() : null;
      } finally { CloseHandle(h); }
    }

    static byte[] QueryHandleTable() {
      int len = 1 << 22;
      for (int i = 0; i < 8; i++) {
        IntPtr buf = Marshal.AllocHGlobal(len);
        try {
          int ret;
          int st = NtQuerySystemInformation(64, buf, len, out ret);
          if (st == unchecked((int)0xC0000004)) { len = Math.Max(len * 2, ret + 65536); continue; }
          if (st != 0) return null;
          byte[] data = new byte[len];
          Marshal.Copy(buf, data, 0, len);
          return data;
        } finally { Marshal.FreeHGlobal(buf); }
      }
      return null;
    }

    // Returns "ownerPid|targetPid|grantedAccess" for every process handle (in another process) to one of the targets.
    public static List<string> FindHandlesTo(int[] targets) {
      List<string> hits = new List<string>();
      int self = System.Diagnostics.Process.GetCurrentProcess().Id;
      Dictionary<long, int> own = new Dictionary<long, int>();
      List<IntPtr> opened = new List<IntPtr>();
      foreach (int t in targets) {
        IntPtr h = OpenProcess(0x1000, false, t);
        if (h != IntPtr.Zero) { own[h.ToInt64()] = t; opened.Add(h); }
      }
      Dictionary<int, IntPtr> ownerHandles = new Dictionary<int, IntPtr>();
      try {
        if (own.Count == 0) return hits;
        byte[] d = QueryHandleTable();
        if (d == null) return hits;
        long n = BitConverter.ToInt64(d, 0);
        const int es = 40; const int baseOff = 16;
        Dictionary<ulong, int> objToPid = new Dictionary<ulong, int>();
        int procType = -1;
        for (long i = 0; i < n; i++) {
          long o = baseOff + i * es; if (o + es > d.Length) break;
          if ((int)BitConverter.ToUInt64(d, (int)o + 8) != self) continue;
          long hv = BitConverter.ToInt64(d, (int)o + 16);
          if (own.ContainsKey(hv)) {
            objToPid[BitConverter.ToUInt64(d, (int)o)] = own[hv];
            procType = BitConverter.ToUInt16(d, (int)o + 30);
          }
        }
        if (procType < 0) return hits;
        bool haveObj = objToPid.Count > 0 && !objToPid.ContainsKey(0UL);
        HashSet<int> targetSet = new HashSet<int>(targets);
        IntPtr me = GetCurrentProcess();
        for (long i = 0; i < n; i++) {
          int o = (int)(baseOff + i * es); if (o + es > d.Length) break;
          int owner = (int)BitConverter.ToUInt64(d, o + 8);
          if (owner == self || owner == 0 || owner == 4) continue;
          if (BitConverter.ToUInt16(d, o + 30) != procType) continue;
          uint access = BitConverter.ToUInt32(d, o + 24);
          if (haveObj) {
            int tp;
            if (objToPid.TryGetValue(BitConverter.ToUInt64(d, o), out tp) && tp != owner)
              hits.Add(owner + "|" + tp + "|" + access);
          } else {
            if ((access & 0x3A) == 0 && (access & 0x1F0000) != 0x1F0000) continue;  // only memory/thread rights
            IntPtr oh;
            if (!ownerHandles.TryGetValue(owner, out oh)) { oh = OpenProcess(0x40, false, owner); ownerHandles[owner] = oh; }
            if (oh == IntPtr.Zero) continue;
            IntPtr dup;
            if (DuplicateHandle(oh, new IntPtr(BitConverter.ToInt64(d, o + 16)), me, out dup, 0x1000, false, 0)) {
              int tp = GetProcessId(dup); CloseHandle(dup);
              if (targetSet.Contains(tp) && tp != owner) hits.Add(owner + "|" + tp + "|" + access);
            }
          }
        }
      } finally {
        foreach (IntPtr h in opened) CloseHandle(h);
        foreach (IntPtr h in ownerHandles.Values) if (h != IntPtr.Zero) CloseHandle(h);
      }
      return hits;
    }

    // ---------------- string scan of a process' private memory (PcaSvc, DPS, Dnscache) ----------------
    // Only regex matches are returned; no other memory content leaves this function.
    public static List<string> ScanStrings(int pid, string pattern, string[] needles, int minLen, int maxMatches, long maxBytes) {
      Regex rx = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
      List<string> res = new List<string>();
      HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      IntPtr h = OpenProcess(0x0410, false, pid);
      if (h == IntPtr.Zero) return null;
      try {
        ulong addr = 0; long total = 0;
        byte[] buf = new byte[1 << 20];
        int mbiSize = Marshal.SizeOf(typeof(MBI64));
        while (total < maxBytes && res.Count < maxMatches) {
          MBI64 m;
          if (VirtualQueryEx(h, new IntPtr((long)addr), out m, new IntPtr(mbiSize)) == IntPtr.Zero) break;
          ulong next = m.BaseAddress + m.RegionSize;
          if (next <= addr) break;
          bool ok = m.State == 0x1000 && m.Type == 0x20000 && (m.Protect & 0x100) == 0 && (m.Protect & 0xEE) != 0;
          if (ok) {
            for (ulong off = 0; off < m.RegionSize && res.Count < maxMatches; off += (ulong)buf.Length) {
              ulong want = Math.Min((ulong)buf.Length, m.RegionSize - off);
              IntPtr read;
              if (!ReadProcessMemory(h, new IntPtr((long)(m.BaseAddress + off)), buf, new IntPtr((long)want), out read)) continue;
              int r = (int)read.ToInt64(); total += r;
              Extract(buf, r, minLen, rx, needles, res, seen, maxMatches);
            }
          }
          addr = next;
        }
      } finally { CloseHandle(h); }
      return res;
    }

    static void Check(string s, Regex rx, string[] needles, List<string> res, HashSet<string> seen, int max) {
      bool any = false;
      foreach (string nd in needles) { if (s.IndexOf(nd, StringComparison.OrdinalIgnoreCase) >= 0) { any = true; break; } }
      if (!any) return;
      foreach (Match mt in rx.Matches(s)) { if (res.Count >= max) return; if (seen.Add(mt.Value)) res.Add(mt.Value); }
    }

    static void Extract(byte[] b, int len, int minLen, Regex rx, string[] needles, List<string> res, HashSet<string> seen, int max) {
      // ASCII runs
      int start = -1;
      for (int i = 0; i <= len; i++) {
        bool pr = i < len && b[i] >= 0x20 && b[i] < 0x7F;
        if (pr) { if (start < 0) start = i; }
        else if (start >= 0) { if (i - start >= minLen) Check(Encoding.ASCII.GetString(b, start, i - start), rx, needles, res, seen, max); start = -1; }
      }
      // UTF-16LE runs (2-byte aligned)
      start = -1;
      for (int i = 0; i + 1 <= len; i += 2) {
        bool pr = i + 1 < len && b[i + 1] == 0 && b[i] >= 0x20 && b[i] < 0x7F;
        if (pr) { if (start < 0) start = i; }
        else if (start >= 0) { if ((i - start) / 2 >= minLen) Check(Encoding.Unicode.GetString(b, start, i - start), rx, needles, res, seen, max); start = -1; }
      }
    }

    // ---------------- ntdll unload trace: last DLLs unloaded from a process ----------------
    static bool ReadBytes(IntPtr h, long addr, byte[] buf) {
      IntPtr r; return ReadProcessMemory(h, new IntPtr(addr), buf, new IntPtr(buf.Length), out r) && r.ToInt64() == buf.Length;
    }

    public static List<string> GetUnloadedModules(int pid) {
      List<string> list = new List<string>();
      IntPtr ps, pc, pt;
      RtlGetUnloadEventTraceEx(out ps, out pc, out pt);
      IntPtr h = OpenProcess(0x0410, false, pid);
      if (h == IntPtr.Zero) return null;
      try {
        byte[] b4 = new byte[4]; byte[] b8 = new byte[8];
        if (!ReadBytes(h, ps.ToInt64(), b4)) return list; uint size = BitConverter.ToUInt32(b4, 0);
        if (!ReadBytes(h, pc.ToInt64(), b4)) return list; uint count = BitConverter.ToUInt32(b4, 0);
        if (!ReadBytes(h, pt.ToInt64(), b8)) return list; long arr = BitConverter.ToInt64(b8, 0);
        if (size < 92 || size > 1024 || count == 0 || count > 1024 || arr == 0) return list;
        byte[] e = new byte[size];
        for (uint i = 0; i < count; i++) {
          if (!ReadBytes(h, arr + (long)i * size, e)) continue;
          if (BitConverter.ToUInt64(e, 0) == 0) continue;
          string name = Encoding.Unicode.GetString(e, 28, 64).Split('\0')[0];
          uint seq = BitConverter.ToUInt32(e, 16);
          uint ts = BitConverter.ToUInt32(e, 20);
          if (name.Length > 0) list.Add(name + "|" + seq + "|" + ts);
        }
      } finally { CloseHandle(h); }
      return list;
    }

    // ---------------- injected-code regions (metadata only, NO content read) ----------------
    // Walks a process' address space and reports only the SHAPE of its memory: how many
    // committed executable regions are private (not backed by any file on disk) and how many
    // are writable+executable (RWX), plus threads whose start address sits in such memory.
    // That is the fingerprint of manual-mapped / injected code. VirtualQueryEx and
    // GetMappedFileName return region addresses, sizes and the backing file name - never the
    // bytes inside. Nothing from the scanned process' memory is read or returned.
    // Result (one string): "privExec|privExecKb|rwx|biggestKb|injThreads|totThreads|sampleAddrs"
    public static string ScanInjected(int pid) {
      IntPtr h = OpenProcess(0x0400, false, pid);   // PROCESS_QUERY_INFORMATION only
      if (h == IntPtr.Zero) return null;
      int privExec = 0, rwx = 0, injThreads = 0, totThreads = 0;
      long privExecKb = 0, biggestKb = 0;
      List<string> sample = new List<string>();
      HashSet<ulong> execAnon = new HashSet<ulong>();   // start addresses of unbacked exec regions
      try {
        int mbiSize = Marshal.SizeOf(typeof(MBI64));
        StringBuilder fn = new StringBuilder(260);
        ulong addr = 0;
        for (int guard = 0; guard < 200000; guard++) {
          MBI64 m;
          if (VirtualQueryEx(h, new IntPtr((long)addr), out m, new IntPtr(mbiSize)) == IntPtr.Zero) break;
          ulong next = m.BaseAddress + m.RegionSize; if (next <= addr) break;
          bool committed = m.State == 0x1000;
          bool exec = (m.Protect & 0xF0) != 0 && (m.Protect & 0x100) == 0;   // any execute, not guard
          if (committed && exec) {
            fn.Length = 0;
            bool backed = GetMappedFileNameW(h, new IntPtr((long)m.BaseAddress), fn, 260) != 0;
            bool isRwx = (m.Protect & 0x40) != 0 || (m.Protect & 0x80) != 0;  // *_READWRITE / *_WRITECOPY
            // private (not file-backed) executable, or a mapping with no file name = manual-mapped code
            if (m.Type == 0x20000 || !backed) {
              privExec++; long kb = (long)(m.RegionSize / 1024); privExecKb += kb; if (kb > biggestKb) biggestKb = kb;
              execAnon.Add(m.BaseAddress);
              if (sample.Count < 4) sample.Add("0x" + m.BaseAddress.ToString("X") + (isRwx ? "(RWX)" : "") + " " + kb + "KB");
            }
            if (isRwx) rwx++;
          }
          addr = next;
        }
        // threads whose entry point is inside one of those unbacked executable regions = injected thread
        IntPtr snap = CreateToolhelp32Snapshot(0x4, 0);
        if (snap != IntPtr.Zero && snap != new IntPtr(-1)) {
          try {
            THREADENTRY32 te = new THREADENTRY32(); te.dwSize = (uint)Marshal.SizeOf(typeof(THREADENTRY32));
            bool ok = Thread32First(snap, ref te);
            while (ok) {
              if (te.th32OwnerProcessID == (uint)pid) {
                totThreads++;
                IntPtr th = OpenThread(0x0040, false, (int)te.th32ThreadID);   // THREAD_QUERY_INFORMATION
                if (th != IntPtr.Zero) {
                  try {
                    IntPtr start;
                    if (NtQueryInformationThread(th, 9, out start, IntPtr.Size, IntPtr.Zero) == 0 && start != IntPtr.Zero) {
                      MBI64 ms;
                      if (VirtualQueryEx(h, start, out ms, new IntPtr(mbiSize)) != IntPtr.Zero && ms.State == 0x1000 && (ms.Protect & 0xF0) != 0) {
                        fn.Length = 0;
                        bool backed = GetMappedFileNameW(h, new IntPtr((long)ms.BaseAddress), fn, 260) != 0;
                        if (ms.Type == 0x20000 || !backed) injThreads++;
                      }
                    }
                  } finally { CloseHandle(th); }
                }
              }
              ok = Thread32Next(snap, ref te);
            }
          } finally { CloseHandle(snap); }
        }
      } catch { return null; } finally { CloseHandle(h); }
      return privExec + "|" + privExecKb + "|" + rwx + "|" + biggestKb + "|" + injThreads + "|" + totThreads + "|" + string.Join(", ", sample.ToArray());
    }

    // ---------------- minidump module list (FiveM crash dumps) ----------------
    public static List<string> MinidumpModules(string path) {
      List<string> mods = new List<string>();
      using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
      using (BinaryReader br = new BinaryReader(fs)) {
        if (fs.Length < 32 || br.ReadUInt32() != 0x504D444D) return mods;
        br.ReadUInt32();
        uint ns = br.ReadUInt32(); uint dirRva = br.ReadUInt32();
        for (uint i = 0; i < ns && i < 256; i++) {
          fs.Position = dirRva + i * 12;
          uint type = br.ReadUInt32(); br.ReadUInt32(); uint rva = br.ReadUInt32();
          if (type != 4) continue;
          fs.Position = rva; uint cnt = br.ReadUInt32();
          for (uint j = 0; j < cnt && j < 4096; j++) {
            fs.Position = rva + 4 + j * 108 + 20;
            uint nameRva = br.ReadUInt32();
            if (nameRva + 4 > fs.Length) continue;
            fs.Position = nameRva; uint nlen = br.ReadUInt32();
            if (nlen == 0 || nlen > 2048 || nameRva + 4 + nlen > fs.Length) continue;
            mods.Add(Encoding.Unicode.GetString(br.ReadBytes((int)nlen)));
          }
        }
      }
      return mods;
    }

    // ---------------- ShimCache (AppCompatCache, Win10/11 "10ts" entries) ----------------
    public static List<string> ParseShimCache(byte[] d) {
      List<string> res = new List<string>();
      if (d == null || d.Length < 0x40) return res;
      int pos = BitConverter.ToInt32(d, 0);
      if (pos < 0x30 || pos > 0x100) pos = 0x34;
      while (pos + 14 <= d.Length) {
        if (d[pos] != 0x31 || d[pos + 1] != 0x30 || d[pos + 2] != 0x74 || d[pos + 3] != 0x73) break;
        int entryLen = BitConverter.ToInt32(d, pos + 8);
        int pl = BitConverter.ToUInt16(d, pos + 12);
        if (entryLen <= 0 || pos + 14 + pl + 8 > d.Length) break;
        string p = Encoding.Unicode.GetString(d, pos + 14, pl);
        long ft = BitConverter.ToInt64(d, pos + 14 + pl);
        res.Add(p + "|" + ft);
        pos += 12 + entryLen;
      }
      return res;
    }

    static SafeFileHandle OpenVolume(string letter) {
      return CreateFileW("\\\\.\\" + letter + ":", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    }

    public static UsnJournalInfo QueryJournal(string letter) {
      UsnJournalInfo info = new UsnJournalInfo();
      using (SafeFileHandle h = OpenVolume(letter)) {
        if (h.IsInvalid) { info.Error = Marshal.GetLastWin32Error(); return info; }
        byte[] outb = new byte[80]; int ret;
        if (!DeviceIoControl(h, 0x000900f4, null, 0, outb, outb.Length, out ret, IntPtr.Zero)) {
          info.Error = Marshal.GetLastWin32Error(); return info;
        }
        info.Ok = true;
        info.JournalId = BitConverter.ToUInt64(outb, 0);
        info.FirstUsn = BitConverter.ToInt64(outb, 8);
        info.NextUsn = BitConverter.ToInt64(outb, 16);
        info.MaxSize = BitConverter.ToUInt64(outb, 40);
      }
      return info;
    }

    // Reads delete records (USN_REASON_FILE_DELETE) for the given extensions, newer than minFileTime.
    public static List<UsnEntry> ReadDeletes(string letter, long minFileTime, string[] exts, int maxResults) {
      List<UsnEntry> result = new List<UsnEntry>();
      UsnJournalInfo info = QueryJournal(letter);
      if (!info.Ok) return result;
      HashSet<string> seen = new HashSet<string>();
      using (SafeFileHandle h = OpenVolume(letter)) {
        if (h.IsInvalid) return result;
        byte[] inb = new byte[40];
        byte[] outb = new byte[128 * 1024];
        long start = info.FirstUsn;
        int guard = 0;
        while (guard++ < 200000) {
          Array.Clear(inb, 0, inb.Length);
          BitConverter.GetBytes(start).CopyTo(inb, 0);
          BitConverter.GetBytes((uint)0x00000200).CopyTo(inb, 8);
          BitConverter.GetBytes(info.JournalId).CopyTo(inb, 32);
          int ret;
          if (!DeviceIoControl(h, 0x000900bb, inb, inb.Length, outb, outb.Length, out ret, IntPtr.Zero)) break;
          if (ret <= 8) break;
          long next = BitConverter.ToInt64(outb, 0);
          int pos = 8;
          while (pos + 60 <= ret) {
            int recLen = BitConverter.ToInt32(outb, pos);
            if (recLen <= 0 || pos + recLen > ret) break;
            ushort major = BitConverter.ToUInt16(outb, pos + 4);
            long ts; uint reason; ushort nlen, noff; ulong fref, pref;
            if (major == 2) {
              fref = BitConverter.ToUInt64(outb, pos + 8);
              pref = BitConverter.ToUInt64(outb, pos + 16);
              ts = BitConverter.ToInt64(outb, pos + 32);
              reason = BitConverter.ToUInt32(outb, pos + 40);
              nlen = BitConverter.ToUInt16(outb, pos + 56);
              noff = BitConverter.ToUInt16(outb, pos + 58);
            } else if (major == 3) {
              fref = BitConverter.ToUInt64(outb, pos + 8);
              pref = BitConverter.ToUInt64(outb, pos + 24);
              ts = BitConverter.ToInt64(outb, pos + 48);
              reason = BitConverter.ToUInt32(outb, pos + 56);
              nlen = BitConverter.ToUInt16(outb, pos + 72);
              noff = BitConverter.ToUInt16(outb, pos + 74);
            } else { pos += recLen; continue; }
            if (ts >= minFileTime && (reason & 0x200) != 0 && noff + nlen <= recLen) {
              string name = Encoding.Unicode.GetString(outb, pos + noff, nlen);
              string lower = name.ToLowerInvariant();
              bool match = false;
              foreach (string e in exts) { if (lower.EndsWith(e)) { match = true; break; } }
              if (match) {
                string key = fref.ToString() + "|" + lower;
                if (seen.Add(key)) {
                  UsnEntry en = new UsnEntry();
                  en.Name = name; en.TimeStamp = ts; en.Reason = reason; en.FileRef = fref; en.ParentRef = pref;
                  result.Add(en);
                  if (result.Count >= maxResults) return result;
                }
              }
            }
            pos += recLen;
          }
          if (next <= start) break;
          start = next;
        }
      }
      return result;
    }

    // ---------------- Registry key last-write time (Amcache first-seen) ----------------
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryInfoKeyW(Microsoft.Win32.SafeHandles.SafeRegistryHandle h, IntPtr cls, IntPtr clsLen, IntPtr res,
      IntPtr subKeys, IntPtr maxSub, IntPtr maxCls, IntPtr values, IntPtr maxValName, IntPtr maxValLen, IntPtr secDesc, out long lastWrite);
    public static long KeyLastWrite(Microsoft.Win32.RegistryKey k) {
      long ft;
      if (RegQueryInfoKeyW(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft) != 0) return 0;
      return ft;
    }

    // ---------------- Console QuickEdit ----------------
    // A click in the console window starts a QuickEdit selection, which FREEZES the script until a
    // key is pressed. Switched off while the check runs, restored at the end.
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int n);
    [DllImport("kernel32.dll")] static extern bool GetConsoleMode(IntPtr h, out uint mode);
    [DllImport("kernel32.dll")] static extern bool SetConsoleMode(IntPtr h, uint mode);
    public static long DisableQuickEdit() {
      IntPtr h = GetStdHandle(-10); uint m;
      if (!GetConsoleMode(h, out m)) return -1;
      SetConsoleMode(h, (m & ~0x40u) | 0x80u);   // clear ENABLE_QUICK_EDIT_MODE, set ENABLE_EXTENDED_FLAGS
      return m;
    }
    public static void RestoreConsoleMode(long mode) {
      if (mode < 0) return;
      SetConsoleMode(GetStdHandle(-10), (uint)mode);
    }

    // ---------------- Fast Authenticode check (no network) ----------------
    // Get-AuthenticodeSignature checks revocation online; on a PC with slow / blocked internet
    // every signed DLL can wait ~15 s. This verifies the embedded signature locally only.
    [StructLayout(LayoutKind.Sequential)]
    struct WtFileInfo { public uint cbStruct; public IntPtr pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
    [StructLayout(LayoutKind.Sequential)]
    struct WtData {
      public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice;
      public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction;
      public IntPtr hWVTStateData; public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
    }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, IntPtr data);

    // Returns "<hresult>|<signer subject>"; 0 = valid embedded signature
    public static string FastSig(string path) {
      IntPtr pPath = Marshal.StringToHGlobalUni(path);
      IntPtr pFile = IntPtr.Zero, pData = IntPtr.Zero;
      try {
        WtFileInfo fi = new WtFileInfo();
        fi.cbStruct = (uint)Marshal.SizeOf(typeof(WtFileInfo)); fi.pcwszFilePath = pPath;
        pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WtFileInfo)));
        Marshal.StructureToPtr(fi, pFile, false);
        WtData d = new WtData();
        d.cbStruct = (uint)Marshal.SizeOf(typeof(WtData));
        d.dwUIChoice = 2;          // WTD_UI_NONE
        d.fdwRevocationChecks = 0; // WTD_REVOKE_NONE
        d.dwUnionChoice = 1;       // WTD_CHOICE_FILE
        d.pFile = pFile;
        d.dwProvFlags = 0x10 | 0x1000; // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
        pData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WtData)));
        Marshal.StructureToPtr(d, pData, false);
        int hr = WinVerifyTrust(new IntPtr(-1), new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"), pData);
        string subj = "";
        if (hr == 0) {
          try { subj = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path).Subject; } catch { }
        }
        return hr.ToString() + "|" + subj;
      } catch { return "-1|"; }
      finally {
        Marshal.FreeHGlobal(pPath);
        if (pFile != IntPtr.Zero) Marshal.FreeHGlobal(pFile);
        if (pData != IntPtr.Zero) Marshal.FreeHGlobal(pData);
      }
    }

    // ---------------- PE section names (packer / protector detection) ----------------
    public static string PeSections(string path) {
      try {
        byte[] b = new byte[4096];
        int n;
        using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { n = fs.Read(b, 0, b.Length); }
        if (n < 0x40 || b[0] != 0x4D || b[1] != 0x5A) return null;
        int pe = BitConverter.ToInt32(b, 0x3C);
        if (pe <= 0 || pe + 24 > n || b[pe] != 0x50 || b[pe + 1] != 0x45) return null;
        int count = BitConverter.ToUInt16(b, pe + 6);
        int optSize = BitConverter.ToUInt16(b, pe + 20);
        int sec = pe + 24 + optSize;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count && i < 64 && sec + 40 * (i + 1) <= n; i++) {
          string name = Encoding.ASCII.GetString(b, sec + 40 * i, 8).TrimEnd('\0');
          if (sb.Length > 0) sb.Append(',');
          sb.Append(name);
        }
        return sb.ToString();
      } catch { return null; }
    }
  }

  // ---------------- Offline hive (Amcache) loaded privately, read-only ----------------
  public static class Hive {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegLoadAppKeyW(string file, out IntPtr h, int sam, int options, int reserved);
    public static int LastError = 0;
    public static Microsoft.Win32.RegistryKey Load(string file) {
      IntPtr h;
      LastError = RegLoadAppKeyW(file, out h, 0x20019 /* KEY_READ */, 1 /* REG_PROCESS_APPKEY */, 0);
      if (LastError != 0) return null;
      return Microsoft.Win32.RegistryKey.FromHandle(new Microsoft.Win32.SafeHandles.SafeRegistryHandle(h, true));
    }
  }

  // ---------------- Minimal read-only SQLite reader (Win11 26xxx Amcache .db files) ----------------
  // Walks every table-leaf page and returns the text/integer fields of each record, joined by \u001f.
  public static class Sqlite {
    static long Varint(byte[] b, ref int p) {
      long v = 0;
      for (int i = 0; i < 9; i++) {
        byte c = b[p++];
        if (i == 8) { v = (v << 8) | (long)c; break; }
        v = (v << 7) | ((long)c & 0x7fL);
        if ((c & 0x80) == 0) break;
      }
      return v;
    }
    public static List<string> Records(string path) {
      List<string> res = new List<string>();
      byte[] d = File.ReadAllBytes(path);
      if (d.Length < 100 || Encoding.ASCII.GetString(d, 0, 15) != "SQLite format 3") return res;
      int ps = (d[16] << 8) | d[17]; if (ps == 1) ps = 65536;
      int usable = ps - d[20];
      for (long pg = 0; pg * ps < d.Length; pg++) {
        int bo = (int)(pg * ps), ho = pg == 0 ? bo + 100 : bo;
        if (ho + 8 > d.Length || d[ho] != 0x0D) continue;
        int n = (d[ho + 3] << 8) | d[ho + 4];
        for (int i = 0; i < n; i++) {
          try {
            int p = bo + ((d[ho + 8 + 2 * i] << 8) | d[ho + 9 + 2 * i]);
            long plen = Varint(d, ref p); Varint(d, ref p);
            int maxLocal = usable - 35, local;
            if (plen <= maxLocal) local = (int)plen;
            else { int minLocal = ((usable - 12) * 32 / 255) - 23; int k = minLocal + (int)((plen - minLocal) % (usable - 4)); local = k <= maxLocal ? k : minLocal; }
            int end = Math.Min(p + local, Math.Min(bo + ps, d.Length));
            int q = p; long hs = Varint(d, ref q); int hend = p + (int)hs;
            List<long> types = new List<long>();
            while (q < hend) types.Add(Varint(d, ref q));
            int v = hend; StringBuilder sb = new StringBuilder();
            foreach (long t in types) {
              int len;
              if (t >= 12) len = (int)((t - (t % 2 == 1 ? 13 : 12)) / 2);
              else if (t >= 1 && t <= 4) len = (int)t; else if (t == 5) len = 6; else if (t == 6 || t == 7) len = 8; else len = 0;
              if (v + len > end) break;
              if (sb.Length > 0) sb.Append('\u001f');
              if (t >= 13 && t % 2 == 1) sb.Append(Encoding.UTF8.GetString(d, v, len));
              else if (t >= 1 && t <= 6) { long iv = 0; for (int j = 0; j < len; j++) iv = (iv << 8) | (long)d[v + j]; if (len < 8 && (d[v] & 0x80) != 0) iv -= (1L << (8 * len)); sb.Append('#').Append(iv); }
              v += len;
            }
            if (sb.Length > 0) res.Add(sb.ToString());
          } catch { }
        }
      }
      return res;
    }
  }

  // ---------------- SRUM (System Resource Usage Monitor) via ESENT ----------------
  // Reads a recovered COPY of SRUDB.dat read-only: which programs ran (App Resource Usage)
  // and how much network traffic they made, for ~30 days. Returns "path|lastFileTime|sent|recv".
  public static class Srum {
    [StructLayout(LayoutKind.Sequential)]
    struct JET_COLUMNDEF { public int cbStruct; public uint columnid; public uint coltyp; public ushort wCountry; public ushort langid; public ushort cp; public ushort wCollate; public uint cbMax; public uint grbit; }
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetCreateInstanceW(out IntPtr inst, string name);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetSetSystemParameterW(ref IntPtr inst, IntPtr sesid, int paramid, IntPtr lParam, string sz);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetGetDatabaseFileInfoW(string file, out int value, int cb, int infoLevel);
    [DllImport("esent.dll")] static extern int JetInit(ref IntPtr inst);
    [DllImport("esent.dll")] static extern int JetTerm(IntPtr inst);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetBeginSessionW(IntPtr inst, out IntPtr sesid, string user, string pwd);
    [DllImport("esent.dll")] static extern int JetEndSession(IntPtr sesid, int grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetAttachDatabaseW(IntPtr sesid, string file, int grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetDetachDatabaseW(IntPtr sesid, string file);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetOpenDatabaseW(IntPtr sesid, string file, string connect, out uint dbid, int grbit);
    [DllImport("esent.dll")] static extern int JetCloseDatabase(IntPtr sesid, uint dbid, int grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetOpenTableW(IntPtr sesid, uint dbid, string table, IntPtr p, int cb, int grbit, out IntPtr tableid);
    [DllImport("esent.dll")] static extern int JetCloseTable(IntPtr sesid, IntPtr tableid);
    [DllImport("esent.dll", CharSet = CharSet.Unicode)] static extern int JetGetTableColumnInfoW(IntPtr sesid, IntPtr tableid, string col, ref JET_COLUMNDEF def, int cb, int level);
    [DllImport("esent.dll")] static extern int JetMove(IntPtr sesid, IntPtr tableid, int row, int grbit);
    [DllImport("esent.dll")] static extern int JetRetrieveColumn(IntPtr sesid, IntPtr tableid, uint col, byte[] data, int cb, out int actual, int grbit, IntPtr info);

    const string AppTable = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
    const string NetTable = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
    public static string LastError = "";

    static uint Col(IntPtr s, IntPtr t, string name) {
      JET_COLUMNDEF d = new JET_COLUMNDEF(); d.cbStruct = Marshal.SizeOf(typeof(JET_COLUMNDEF));
      return JetGetTableColumnInfoW(s, t, name, ref d, d.cbStruct, 0) == 0 ? d.columnid : 0;
    }
    static long Num(IntPtr s, IntPtr t, uint c, byte[] buf) {
      int got;
      if (c == 0 || JetRetrieveColumn(s, t, c, buf, 8, out got, 0, IntPtr.Zero) < 0) return 0;
      if (got == 1) return buf[0];
      if (got == 2) return BitConverter.ToInt16(buf, 0);
      if (got == 4) return BitConverter.ToInt32(buf, 0);
      if (got == 8) return BitConverter.ToInt64(buf, 0);
      return 0;
    }
    static long Ts(IntPtr s, IntPtr t, uint c, byte[] buf) {
      int got;
      if (c == 0 || JetRetrieveColumn(s, t, c, buf, 8, out got, 0, IntPtr.Zero) < 0 || got != 8) return 0;
      double ole = BitConverter.ToDouble(buf, 0);
      if (ole < 1 || ole > 2958465) return 0;
      return DateTime.SpecifyKind(DateTime.FromOADate(ole), DateTimeKind.Utc).ToFileTimeUtc();
    }

    public static List<string> Read(string dbPath, string workDir) {
      List<string> res = new List<string>();
      IntPtr inst = IntPtr.Zero, ses = IntPtr.Zero, none = IntPtr.Zero;
      uint db = 0;
      try {
        int page;
        if (JetGetDatabaseFileInfoW(dbPath, out page, 4, 17) == 0 && page > 0) JetSetSystemParameterW(ref none, IntPtr.Zero, 64, (IntPtr)page, null);
        int r = JetCreateInstanceW(out inst, "pccheck" + DateTime.Now.Ticks);
        if (r < 0) { LastError = "create " + r; return res; }
        string wd = workDir.EndsWith("\\") ? workDir : workDir + "\\";
        JetSetSystemParameterW(ref inst, IntPtr.Zero, 0, IntPtr.Zero, wd);   // system path
        JetSetSystemParameterW(ref inst, IntPtr.Zero, 1, IntPtr.Zero, wd);   // temp path
        JetSetSystemParameterW(ref inst, IntPtr.Zero, 2, IntPtr.Zero, wd);   // log path
        JetSetSystemParameterW(ref inst, IntPtr.Zero, 34, IntPtr.Zero, "Off"); // recovery off
        JetSetSystemParameterW(ref inst, IntPtr.Zero, 45, IntPtr.Zero, null);  // no index checking
        r = JetInit(ref inst); if (r < 0) { LastError = "init " + r; return res; }
        r = JetBeginSessionW(inst, out ses, "", ""); if (r < 0) { LastError = "session " + r; return res; }
        r = JetAttachDatabaseW(ses, dbPath, 1); if (r < 0) { LastError = "attach " + r; return res; }
        r = JetOpenDatabaseW(ses, dbPath, null, out db, 1); if (r < 0) { LastError = "open " + r; return res; }

        byte[] buf = new byte[4096]; int got;
        // AppId -> path
        Dictionary<int, string> ids = new Dictionary<int, string>();
        IntPtr t;
        if (JetOpenTableW(ses, db, "SruDbIdMapTable", IntPtr.Zero, 0, 1, out t) == 0) {
          uint cType = Col(ses, t, "IdType"), cIdx = Col(ses, t, "IdIndex"), cBlob = Col(ses, t, "IdBlob");
          for (int m = JetMove(ses, t, int.MinValue, 0); m >= 0; m = JetMove(ses, t, 1, 0)) {
            if (Num(ses, t, cType, buf) != 0) continue;
            int idx = (int)Num(ses, t, cIdx, buf);
            if (JetRetrieveColumn(ses, t, cBlob, buf, buf.Length, out got, 0, IntPtr.Zero) < 0 || got < 2) continue;
            ids[idx] = Encoding.Unicode.GetString(buf, 0, Math.Min(got, buf.Length) & ~1).TrimEnd('\0');
          }
          JetCloseTable(ses, t);
        } else { LastError = "no id map"; return res; }

        Dictionary<int, long[]> agg = new Dictionary<int, long[]>();   // last, sent, recv
        foreach (string table in new string[] { AppTable, NetTable }) {
          if (JetOpenTableW(ses, db, table, IntPtr.Zero, 0, 1, out t) != 0) continue;
          bool net = table == NetTable;
          uint cApp = Col(ses, t, "AppId"), cTs = Col(ses, t, "TimeStamp"), cS = net ? Col(ses, t, "BytesSent") : 0, cR = net ? Col(ses, t, "BytesRecvd") : 0;
          for (int m = JetMove(ses, t, int.MinValue, 0); m >= 0; m = JetMove(ses, t, 1, 0)) {
            int app = (int)Num(ses, t, cApp, buf);
            long ts = Ts(ses, t, cTs, buf);
            long[] a;
            if (!agg.TryGetValue(app, out a)) { a = new long[3]; agg[app] = a; }
            if (ts > a[0]) a[0] = ts;
            if (net) { a[1] += Num(ses, t, cS, buf); a[2] += Num(ses, t, cR, buf); }
          }
          JetCloseTable(ses, t);
        }
        foreach (KeyValuePair<int, long[]> kv in agg) {
          string p;
          if (!ids.TryGetValue(kv.Key, out p) || string.IsNullOrEmpty(p)) continue;
          res.Add(p + "|" + kv.Value[0] + "|" + kv.Value[1] + "|" + kv.Value[2]);
        }
      } catch (Exception ex) { LastError = ex.Message; }
      finally {
        if (db != 0) JetCloseDatabase(ses, db, 0);
        if (ses != IntPtr.Zero) { JetDetachDatabaseW(ses, null); JetEndSession(ses, 0); }
        if (inst != IntPtr.Zero) JetTerm(inst);
      }
      return res;
    }
  }
}
'@
}

# ============================================================================
#  CORE HELPERS
# ============================================================================
$Findings = New-Object System.Collections.Generic.List[object]
$Notes = New-Object System.Collections.Generic.List[string]
$SectionLog = New-Object System.Collections.Generic.List[object]
$CheckStart = Get-Date
$Since = $CheckStart.AddDays(-$LookbackDays)
$SinceFt = $Since.ToFileTime()
$CheckId = -join ((1..8) | ForEach-Object { '{0:X}' -f (Get-Random -Maximum 16) })
$SigCache = @{}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Masks user profile names, machine name and user name from any text that goes into the report.
function Hide-Personal([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $t = $Text -replace '(?i)(\\Users\\)[^\\]+', '$1<user>'
    if ($env:USERNAME -and $env:USERNAME.Length -ge 3) { $t = $t -replace [regex]::Escape($env:USERNAME), '<user>' }
    if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 3) { $t = $t -replace [regex]::Escape($env:COMPUTERNAME), '<pc>' }
    $t
}

function Add-Finding {
    param(
        [ValidateSet('HIGH', 'MEDIUM', 'LOW', 'INFO')][string]$Severity,
        [string]$Category, [string]$Title, [string]$Detail = '', [string]$Evidence = '', [object]$When = $null
    )
    $whenText = ''
    if ($When -is [datetime]) { $whenText = $When.ToString('yyyy-MM-dd HH:mm:ss') }
    $Findings.Add([pscustomobject]@{
            Severity = $Severity; Category = $Category; Title = (Hide-Personal $Title)
            Detail = (Hide-Personal $Detail); Evidence = (Hide-Personal $Evidence); When = $whenText
        })
}

# ---- Behavioural confidence: weak signals on ONE live process, fused into a verdict ----
# A custom cheat with no known hash still behaves like one: unsigned, in a user folder, holding a
# handle to the game, running code with no file behind it. Any single sign may be innocent; several
# on the SAME process are not. Sections call Add-Signal; a late section fuses them per PID.
$ProcSignals = @{}
function Add-Signal([int]$ProcId, [int]$Weight, [string]$Label) {
    if ($ProcId -le 4 -or $Weight -le 0 -or -not $Label) { return }
    if (-not $script:ProcSignals.ContainsKey($ProcId)) { $script:ProcSignals[$ProcId] = New-Object System.Collections.Generic.List[object] }
    $script:ProcSignals[$ProcId].Add([pscustomobject]@{ W = $Weight; Label = $Label })
}

function Get-Signer([string]$Path) {
    if ([string]::IsNullOrEmpty($Path)) { return [pscustomobject]@{ Status = 'NoPath'; Signer = '' } }
    $key = $Path.ToLowerInvariant()
    if ($SigCache.ContainsKey($key)) { return $SigCache[$key] }
    $res = [pscustomobject]@{ Status = 'Missing'; Signer = '' }
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        # Local check first (no revocation / network). 0 = valid, 0x80096010 = file modified after signing.
        $fs = [ReignPcCheck.Native]::FastSig($Path).Split([char]'|', 2)
        $hr = [int]$fs[0]
        if ($hr -eq 0) {
            $res = [pscustomobject]@{ Status = 'Valid'; Signer = ($fs[1] -replace '^CN="?([^",]+)"?.*$', '$1') }
            $SigCache[$key] = $res; return $res
        }
        if ($hr -eq -2146869232) {
            $res = [pscustomobject]@{ Status = 'HashMismatch'; Signer = '' }
            $SigCache[$key] = $res; return $res
        }
        # No embedded signature (catalog-signed or unsigned) or a chain the local check could not
        # build: the full check, which is fast for unsigned / catalog files.
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $signer = ''
            if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^CN="?([^",]+)"?.*$', '$1') }
            $res = [pscustomobject]@{ Status = [string]$s.Status; Signer = $signer }
        } catch { $res = [pscustomobject]@{ Status = 'Error'; Signer = '' } }
    }
    $SigCache[$key] = $res
    $res
}

function Test-TrustedSigner($Sig) {
    if ($Sig.Status -ne 'Valid') { return $false }
    foreach ($t in $TrustedSigners) { if ($Sig.Signer -like "*$t*") { return $true } }
    $false
}

function New-KeywordRegex([string[]]$Words) {
    '(?i)(' + (($Words | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
}
$RxCheat = New-KeywordRegex $CheatKeywords
# "loader.exe" only as a word of its own (BypassX-Loader.exe yes, StoreUploader.exe no)
$RxTool = (New-KeywordRegex $ToolKeywords).Replace('loader\.exe', '(?<![a-z0-9.])loader\.exe')
$RxMsOwned = '(?i)\\Program Files\\WindowsApps\\Microsoft\.|\\Microsoft Office\\|\\Program Files( \(x86\))?\\Microsoft[^\\]*\\|^[a-z]:\\Windows\\'
$RxCleaner = New-KeywordRegex $CleanerKeywords
$RxMacro = New-KeywordRegex $MacroKeywords

# Returns @{ Severity; Kind; Word } for the strongest keyword match, or $null
function Find-Keyword([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    if ($Text -match $RxCheat) { return @{ Severity = 'HIGH'; Kind = 'cheat'; Word = $Matches[1] } }
    if ($Text -match $RxTool -and $Text -notmatch $RxMsOwned) { return @{ Severity = 'MEDIUM'; Kind = 'tool'; Word = $Matches[1] } }
    if ($Text -match $RxCleaner) { return @{ Severity = 'MEDIUM'; Kind = 'cleaner'; Word = $Matches[1] } }
    if ($Text -match $RxMacro) { return @{ Severity = 'MEDIUM'; Kind = 'macro'; Word = $Matches[1] } }
    $null
}

# ---- Origin check: a file named like a well-known program must be signed by its vendor ----
# Cheat loaders are often renamed to AnyDesk.exe, Discord.exe, nvcontainer.exe ... A real copy
# carries its vendor's signature; for deleted files the Amcache metadata (company/product) is used.
$AmcacheMeta = @{}   # lower-case path -> Amcache text (name, original name, publisher, product)
$FreshReinstall = $false   # set true when Windows was (re)installed inside the lookback window
$InstallDate = $null
# True when Windows recorded a real publisher/product for this exact file in Amcache. Unsigned cheat
# loaders almost never carry one, so this separates a genuine (if unsigned-at-scan) installer from a loader.
function Test-RegisteredPublisher([string]$p) {
    if (-not $p) { return $false }
    $am = $script:AmcacheMeta[$p.ToLowerInvariant()]
    if (-not $am) { return $false }
    return [bool](($am -replace '(?i)\S+\.(exe|dll)', '').Trim())
}
$KnownApps = @(
    @{ Rx = '^anydesk$'; App = 'AnyDesk'; Vendor = 'AnyDesk Software|philandro' }
    @{ Rx = '^teamviewer(_service|_desktop)?$'; App = 'TeamViewer'; Vendor = 'TeamViewer (GmbH|Germany)' }
    @{ Rx = '^discord(ptb|canary)?$'; App = 'Discord'; Vendor = 'Discord Inc' }
    @{ Rx = '^(chrome|googleupdate)$'; App = 'Google Chrome'; Vendor = 'Google' }
    @{ Rx = '^msedge$'; App = 'Microsoft Edge'; Vendor = 'Microsoft' }
    @{ Rx = '^(steam|steamwebhelper|steamservice)$'; App = 'Steam'; Vendor = 'Valve' }
    @{ Rx = '^(nvcontainer|nvdisplay\.container|nvidia (app|share|overlay)|nvsphelper64)$'; App = 'NVIDIA'; Vendor = 'NVIDIA' }
    @{ Rx = '^medal$'; App = 'Medal'; Vendor = 'Medal' }
    @{ Rx = '^spotify$'; App = 'Spotify'; Vendor = 'Spotify' }
    @{ Rx = '^epicgameslauncher$'; App = 'Epic Games'; Vendor = 'Epic Games' }
    @{ Rx = '^firefox$'; App = 'Firefox'; Vendor = 'Mozilla' }
    @{ Rx = '^brave$'; App = 'Brave'; Vendor = 'Brave' }
    @{ Rx = '^zoom$'; App = 'Zoom'; Vendor = 'Zoom' }
    @{ Rx = '^vlc$'; App = 'VLC'; Vendor = 'VideoLAN' }
    @{ Rx = '^winrar$'; App = 'WinRAR'; Vendor = 'win\.rar|RARLAB' }
    @{ Rx = '^(svchost|csrss|lsass|explorer|dwm|conhost|smss|wininit|winlogon|services|rundll32|taskhostw|runtimebroker|spoolsv|notepad|cmd)$'; App = 'Windows'; Vendor = 'Microsoft' }
)
function Test-Impersonation([string]$Path, [string]$FilePath = '') {
    if ([string]::IsNullOrEmpty($Path) -or $Path -notmatch '(?i)\.exe$') { return $null }
    if (-not $FilePath) { $FilePath = $Path }
    $leaf = Split-Path $Path -Leaf
    # "AnyDesk (1).exe", "AnyDesk_v8.0.exe", "anydesk-setup.exe" -> "anydesk"
    $norm = ($leaf.ToLowerInvariant() -replace '\.exe$', '' -replace '\s*\(\d+\)$', '' -replace '[ _-]*v?\d[\d.]*$', '').Trim()
    $app = $null
    foreach ($a in $KnownApps) { if ($norm -match $a.Rx) { $app = $a; break } }
    if (-not $app) { return $null }
    if ($app.App -eq 'Windows' -and $Path -match '(?i)^[a-z]:\\windows\\') { return $null }
    if (Test-Path -LiteralPath $FilePath -PathType Leaf) {
        $sig = Get-Signer $FilePath
        if ($sig.Status -eq 'Valid' -and $sig.Signer -match "(?i)$($app.Vendor)") { return $null }
        $vi = $null; try { $vi = (Get-Item -LiteralPath $FilePath).VersionInfo } catch { }
        # unsigned but the version info names the vendor (portable / test builds, e.g. Chrome for Testing): weaker
        $metaOk = $sig.Status -ne 'HashMismatch' -and "$($vi.CompanyName) $($vi.ProductName)" -match "(?i)$($app.Vendor)"
        # Official builds Google ships UNSIGNED (Chrome for Testing / Chromium used by Puppeteer,
        # Playwright, app thumbnailers): accept only with the full browser next to it (a renamed
        # loader does not come with chrome.dll + chrome_elf.dll + resources.pak)
        if ($metaOk -and "$($vi.ProductName)" -match '(?i)^(Google Chrome for Testing|Chromium)$') {
            $d = Split-Path $FilePath -Parent
            $dll = Join-Path $d 'chrome.dll'
            if ((Test-Path -LiteralPath $dll) -and (Test-Path -LiteralPath (Join-Path $d 'chrome_elf.dll')) -and (Test-Path -LiteralPath (Join-Path $d 'resources.pak'))) {
                # and chrome.exe itself must be that build: same version as chrome.dll, real
                # OriginalFilename, not packed (a loader dropped into a genuine folder fails here)
                $dv = $null; try { $dv = (Get-Item -LiteralPath $dll).VersionInfo } catch { }
                $secs = [ReignPcCheck.Native]::PeSections($FilePath)
                $packed = $secs -and @($secs.Split(',') | Where-Object { $_ -match $PackerSections }).Count -gt 0
                if ($dv -and $vi.FileVersion -and $vi.FileVersion -eq $dv.FileVersion -and $vi.OriginalFilename -ieq 'chrome.exe' -and -not $packed) { return $null }
            }
        }
        return @{ App = $app.App; Basis = 'semnatura'; MetaOk = $metaOk; Got = "semnatura: $($sig.Status) $($sig.Signer); metadate: $($vi.CompanyName) / $($vi.ProductName) / $($vi.OriginalFilename)".Trim() }
    }
    $meta = $AmcacheMeta[$Path.ToLowerInvariant()]
    if ($meta) {
        # file names (Name / OriginalFileName) are not proof of origin: only the publisher text counts
        $pub = ($meta -replace '(?i)\S+\.(exe|dll)', '').Trim()
        if ($pub -match "(?i)$($app.Vendor)") { return $null }
        if (-not $pub) { $meta += ' (fara editor/producator)' }
        return @{ App = $app.App; Basis = 'Amcache'; Got = "metadate Amcache: $meta" }
    }
    @{ App = $app.App; Basis = 'none'; Got = '' }
}
function Test-UserWritablePath([string]$Path) {
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    if ($Path -match '(?i)^[a-z]:\\(windows|program files|program files \(x86\))\\') { return $false }
    if ($Path -match '(?i)\\Users\\|\\Temp\\|\\ProgramData\\|\\\$Recycle\.Bin\\') { return $true }
    if ($Path -match '(?i)^[a-z]:\\[^\\]+$') { return $true }   # file directly on a drive root
    if ($Path -match '(?i)^[d-z]:\\') { return $true }          # other drives (non-system)
    $false
}

# True when a "missing" executable was only moved by an app update (Discord app-1.0.x,
# Roblox version-xxx, TikTok 1.41 -> 1.42...): the same file name exists under the app's own folder.
$UpdateCache = @{}
function Test-AppUpdated([string]$Path) {
    $leaf = Split-Path $Path -Leaf
    $dir = Split-Path $Path -Parent
    while ($dir -and -not (Test-Path -LiteralPath $dir)) { $dir = Split-Path $dir -Parent }
    if (-not $dir) { return $false }
    $broad = '(?i)^[a-z]:\\?$|\\Users\\[^\\]+$|\\AppData$|\\AppData\\(Local|Roaming|LocalLow)$|\\Temp$|\\Downloads$|\\Desktop$|\\Documents$|^[a-z]:\\ProgramData$|^[a-z]:\\Users$'
    if ($dir -match $broad) { return $false }
    $key = "$dir|$leaf".ToLowerInvariant()
    if (-not $UpdateCache.ContainsKey($key)) {
        $hit = Get-ChildItem -LiteralPath $dir -Filter $leaf -Recurse -Depth 8 -File -Force -ErrorAction SilentlyContinue | Select-Object -First 1
        $UpdateCache[$key] = [bool]$hit
    }
    $UpdateCache[$key]
}

# Severity for an executable that ran and no longer exists (no signature match)
# A vulnerable-but-legit driver (MSI NTIOLib, WinRing0...) is normal when it is the one its own
# hardware program installed: signed by a hardware vendor and loaded from that program's folder.
function Get-VulnDriverVerdict([string]$Path) {
    $p = (($Path -replace '^\\\?\?\\', '') -replace '(?i)^\\SystemRoot', $env:SystemRoot) -replace '(?i)^system32', "$env:SystemRoot\System32"
    $r = [pscustomobject]@{ Legit = $false; Signer = ''; Folder = ''; Why = '' }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $r.Why = 'Fisierul nu mai exista.'; return $r }
    $sg = Get-Signer $p
    $r.Signer = $sg.Signer
    $inProgram = $p -match '(?i)^[a-z]:\\Program Files( \(x86\))?\\([^\\]+)'
    if ($inProgram) { $r.Folder = $Matches[2] }
    # The signature only proves the FILE is MSI's/CPUID's; a cheat can bring the same signed file
    # (BYOVD). So it also has to belong to a program of that vendor that is really installed:
    # an Uninstall entry whose InstallLocation contains the driver, or (Store apps such as MSI
    # Center, no InstallLocation) an installed program of that vendor whose name matches the folder.
    $owner = $null
    $isComponent = $sg.Signer -match $HwComponentRx
    if ($sg.Status -eq 'Valid' -and ($sg.Signer -match $HwVendorRx -or $isComponent) -and $inProgram) {
        # a chip maker's driver (ENE...) belongs to whichever board vendor's program installed it
        $vendRx = if ($isComponent) { $HwVendorRx + '|\bMSI\b|\bASUS\b' } else {
            $vend = ([regex]::Match($sg.Signer, $HwVendorRx)).Value
            '(?i)' + [regex]::Escape($vend) + $(if ($vend -match '(?i)Micro-Star') { '|\bMSI\b' } elseif ($vend -match '(?i)ASUSTeK') { '|\bASUS\b' } elseif ($vend -match '(?i)GIGA-BYTE') { '|Gigabyte' } else { '' })
        }
        foreach ($ip in (Get-InstalledPrograms)) {
            if (-not ("$($ip.Publisher) $($ip.Name)" -match $vendRx)) { continue }
            if ($isComponent -and -not $ip.Location) { continue }   # chip-maker drivers: only by real install folder
            if ($ip.Location -and $p.StartsWith($ip.Location + '\', [StringComparison]::OrdinalIgnoreCase)) { $owner = $ip.Name; break }
            if (-not $ip.Location) {
                # Store app: its short name ("MSICenter") must appear in the driver path ("MSI\MSI Center\Lib")
                $short = (($ip.Name -split '\.')[-1]) -replace '[^A-Za-z0-9]', ''
                if ($short.Length -ge 4 -and ($p -replace '[^A-Za-z0-9\\]', '') -match ('(?i)\\' + [regex]::Escape($short) + '\\')) { $owner = $ip.Name; break }
            }
        }
    }
    if ($owner) { $r.Legit = $true; $r.Folder = "$($r.Folder), program instalat: $owner" }
    elseif ($sg.Status -ne 'Valid') { $r.Why = "Semnatura: $($sg.Status)." }
    elseif (-not $inProgram) { $r.Why = "Semnat de $($sg.Signer), dar NU e in folderul unui program instalat." }
    elseif ($sg.Signer -notmatch $HwVendorRx -and -not $isComponent) { $r.Why = "Semnat de $($sg.Signer) (nu e producator de hardware)." }
    else { $r.Why = "Semnat de $($sg.Signer), dar niciun program $($sg.Signer) instalat nu detine folderul $($r.Folder): driver adus separat (metoda BYOVD a cheat-urilor kernel)." }
    $r
}

function Get-DeletedSeverity([string]$Path) {
    if ($Path -match '(?i)\\Users\\[^\\]+\\(Downloads|Desktop|Documents|OneDrive[^\\]*)\\' -or $Path -match '(?i)^[a-z]:\\[^\\]+$') { return 'MEDIUM' }
    'LOW'
}

# ---------------------------------------------------------------------------
#  Execution-trace correlation: every source (BAM, Prefetch, PCA, UserAssist,
#  MuiCache, ShimCache, service memory...) adds here; one finding per program
#  is emitted at the end with all the sources that saw it.
# ---------------------------------------------------------------------------
$ExecTraces = @{}
$UsnDeleted = @{}   # lower-case file name -> deletion time (from the NTFS journal)
$UsnDeletedPath = @{}   # lower-case file name -> full path of the deleted file (folder resolved from the journal)
$UsnDelList = New-Object System.Collections.Generic.List[object]   # every deletion: Name, Path, When (bursts = self-destruct clean-up)
$ShellLaunched = New-Object System.Collections.Generic.List[object]   # files touched by cmd / PowerShell / script hosts (their Prefetch file list)

# FiveM play sessions (Start/End/Source), from CitizenFX logs + the running game.
# Every timed execution is placed against them: before / during / after playing.
$FiveMSessions = New-Object System.Collections.Generic.List[object]
$FiveMGameStarts = New-Object System.Collections.Generic.List[datetime]   # GTAProcess starts (Prefetch)
$FiveMLogStarts = @()
# Programs that legitimately run and then delete themselves, and developer tool folders
$InstallerNames = '(?i)(setup|install|updat|uninst|redist|runtime|vc_?redist|app_package|dotnet|driver|bootstrap|squirrel|isbew|setupdrv)'
$DevToolPaths = '(?i)\\(node_modules|\.cargo|\.rustup|go\\bin|\.bun|\.deno|\.npm|pnpm|\.turbo|scoop\\apps|ffmpeg[^\\]*|puppeteer|ms-playwright|chrome-win64|chrome-headless-shell-win64)\\'

function Get-SessionRelation($Times) {
    if ($FiveMSessions.Count -eq 0 -or -not $Times) { return $null }
    $before = $null
    foreach ($tm in $Times) {
        foreach ($s in $FiveMSessions) {
            if ($tm -ge $s.Start -and $tm -le $s.End) {
                return [pscustomobject]@{ Kind = 'during'; Session = $s; When = $tm
                    Text = ('rulat IN TIMPUL sesiunii FiveM {0:yyyy-MM-dd HH:mm}-{1:HH:mm} (la {2:N0} min dupa pornirea jocului)' -f $s.Start, $s.End, ($tm - $s.Start).TotalMinutes) }
            }
            $d = ($s.Start - $tm).TotalMinutes
            if ($d -gt 0 -and $d -le 15 -and -not $before) {
                $before = [pscustomobject]@{ Kind = 'before'; Session = $s; When = $tm
                    Text = ('rulat cu {0:N0} min INAINTE de pornirea FiveM ({1:yyyy-MM-dd HH:mm}) - tiparul unui injector/loader' -f [Math]::Max(1, $d), $s.Start) }
            }
        }
    }
    $before
}

# Game starts (Prefetch) that no CitizenFX session covers, while an older log still exists
# (so log rotation cannot explain the gap). Pure: unit-testable.
function Get-MissingSessionLog($GameStarts, $LogStarts, $Sessions, [datetime]$Since) {
    $oldestLog = ($LogStarts | Measure-Object -Minimum).Minimum
    foreach ($gs in ($GameStarts | Where-Object { $_ -ge $Since } | Sort-Object -Unique)) {
        if (-not $oldestLog -or $gs -lt $oldestLog) { continue }
        $covered = $false
        foreach ($s in $Sessions) { if ($gs -ge $s.Start.AddMinutes(-2) -and $gs -le $s.End.AddMinutes(2)) { $covered = $true; break } }
        if (-not $covered) { $gs }
    }
}
# Is the path part of FiveM / GTA itself (never "suspicious because it ran during the game")?
function Test-GamePath([string]$Path) {
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    foreach ($a in $FiveMApps) { if ($Path.StartsWith($a, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    if ($GtaDir -and $Path.StartsWith($GtaDir, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $false
}

function Add-ExecTrace([string]$Path, [string]$Source, $When = $null) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $p = (Convert-DevicePath $Path.Trim().Trim('"')) -replace '^\\\\\?\\', ''
    if ($p -notmatch '(?i)\.(exe|dll|sys|bat|cmd|ps1|ahk|vbs|scr|com)$') { return }
    $hasPath = $p -match '^[A-Za-z]:\\'
    # a volume that is not attached any more (stick, external disk): no drive letter to convert to
    $offVol = if (-not $hasPath -and $p -match '(?i)^\\(VOLUME\{[^}]+\}|Device\\HarddiskVolume\d+)\\') { $Matches[1] } else { '' }
    $name = if ($p.Contains('\')) { Split-Path $p -Leaf } else { $p }
    $key = if ($hasPath) { $p.ToLowerInvariant() } else { 'name:' + $name.ToLowerInvariant() }
    if (-not $ExecTraces.ContainsKey($key)) {
        $ExecTraces[$key] = [pscustomobject]@{ Path = $(if ($hasPath) { $p } else { '' }); Name = $name; Sources = (New-Object System.Collections.Generic.HashSet[string]); Last = $null; Times = (New-Object System.Collections.Generic.List[datetime]); Sha1 = ''; FirstSeen = $null; NetSent = [long]0; NetRecv = [long]0; OffVolume = ''; OffPath = '' }
    }
    $t = $ExecTraces[$key]
    if ($offVol) { $t.OffVolume = $offVol; $t.OffPath = $p }
    [void]$t.Sources.Add($Source)
    if ($When -is [datetime]) { if (-not $t.Times.Contains($When)) { $t.Times.Add($When) }; if ($null -eq $t.Last -or $When -gt $t.Last) { $t.Last = $When } }
    $script:LastTrace = $t
}

# Is a (max 32-char, from the unload trace) DLL name present in Windows or in one of the app roots?
$DllIndex = @{}
# Hook DLLs that legit overlays / recorders inject into games (and unload again)
$KnownHookDlls = '(?i)^(gameoverlayrenderer(64)?|discord_hook|discordhook|discord_overlay|medal-?hook|rtsshooks|nvspcap|nvcamera|nvgpucomp|graphics-hook|ow-graphics-hook|ow-overlay|obs-|amdhook|amdlvr|gamebar|reshade|sshook|razer|steelseries|uplay_overlay|igo64|eoverlay|epicoverlay|eos(sdk|ovh)).*\.dll$'
function Test-KnownDllName([string]$Name, [string[]]$Roots) {
    $n = $Name.ToLowerInvariant()
    foreach ($sys in "$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64") {
        if (Test-Path -LiteralPath (Join-Path $sys $Name)) { return $true }
        # subfolders such as System32\wbem, \downlevel, \DriverStore (indexed once)
        $k = $sys.ToLowerInvariant()
        if (-not $DllIndex.ContainsKey($k)) {
            $set = New-Object System.Collections.Generic.HashSet[string]
            Get-ChildItem -LiteralPath $sys -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                Get-ChildItem -LiteralPath $_.FullName -Filter '*.dll' -Recurse -Depth 4 -File -ErrorAction SilentlyContinue | ForEach-Object { [void]$set.Add($_.Name.ToLowerInvariant()) }
            }
            $DllIndex[$k] = $set
        }
        if ($DllIndex[$k].Contains($n)) { return $true }
    }
    if ($n -match $KnownHookDlls) { return $true }
    foreach ($r in $Roots) {
        if (-not $r -or -not (Test-Path -LiteralPath $r)) { continue }
        $k = $r.ToLowerInvariant()
        if (-not $DllIndex.ContainsKey($k)) {
            $set = New-Object System.Collections.Generic.HashSet[string]
            Get-ChildItem -LiteralPath $r -Recurse -Depth 8 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(dll|asi|drv|ocx|node)$' } | ForEach-Object { [void]$set.Add($_.Name.ToLowerInvariant()) }
            $DllIndex[$k] = $set
        }
        if ($DllIndex[$k].Contains($n)) { return $true }
        # names in the unload trace are cut at 31 chars
        if ($n.Length -ge 31) { foreach ($x in $DllIndex[$k]) { if ($x.StartsWith($n)) { return $true } } }
    }
    $false
}

# Decides whether trace-keeping services were restarted after boot (pure: unit-testable).
# Starts: hashtable service name -> process start time.
function Get-RestartedService([datetime]$Boot, [hashtable]$Starts) {
    $list = @($Starts.Keys | Where-Object { $Starts[$_] -gt $Boot.AddMinutes(15) } | ForEach-Object { [pscustomobject]@{ Name = $_; Started = $Starts[$_] } } | Sort-Object Started)
    $sev = $null
    if ($list.Count -gt 0) { $sev = if ($list.Count -ge 2 -or @($list | Where-Object { $_.Name -in 'PcaSvc', 'DPS', 'EventLog' }).Count -gt 0) { 'HIGH' } else { 'MEDIUM' } }
    [pscustomobject]@{ List = $list; Severity = $sev }
}
function Write-Step([string]$Text) { Write-Host ("  > " + $Text) -ForegroundColor Cyan }

function Invoke-Section([string]$Name, [scriptblock]$Body) {
    Write-Step $Name
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ok = $true
    try { & $Body } catch { $ok = $false; $Notes.Add("Sectiunea '$Name' a esuat: $($_.Exception.Message)") }
    $sw.Stop()
    $SectionLog.Add([pscustomobject]@{ name = $Name; seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1); ok = $ok })
    Write-Host ("    ok ({0:N1}s)" -f $sw.Elapsed.TotalSeconds) -ForegroundColor DarkGray
}

# Drive-letter maps for converting \Device\HarddiskVolumeN and \VOLUME{..-serial} paths
$FixedDrives = @()
$RecycleItems = New-Object System.Collections.Generic.List[object]
$DeviceMap = @{}
$SerialMap = @{}
try {
    $FixedDrives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)
    foreach ($d in $FixedDrives) {
        $dev = [ReignPcCheck.Native]::GetDevicePath($d.DeviceID)
        if ($dev) { $DeviceMap[$dev.ToLowerInvariant()] = $d.DeviceID }
        if ($d.VolumeSerialNumber) { $SerialMap[$d.VolumeSerialNumber.ToLowerInvariant()] = $d.DeviceID }
    }
} catch { }

$GtaDir = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Rockstar Games\Grand Theft Auto V' -Name InstallFolder -ErrorAction SilentlyContinue).InstallFolder
if ($GtaDir) { $GtaDir = $GtaDir.TrimEnd('\') }

function Convert-DevicePath([string]$Path) {
    if ($Path -match '(?i)^(\\Device\\HarddiskVolume\d+)(\\.*)$') {
        $k = $Matches[1].ToLowerInvariant()
        if ($DeviceMap.ContainsKey($k)) { return $DeviceMap[$k] + $Matches[2] }
    }
    if ($Path -match '(?i)^\\VOLUME\{[0-9a-f]+-([0-9a-f]{8})\}(\\.*)$') {
        $k = $Matches[1].ToLowerInvariant()
        if ($SerialMap.ContainsKey($k)) { return $SerialMap[$k] + $Matches[2] }
    }
    $Path
}

# ============================================================================
#  SESSION KEY (from staff): signed with the staff private key, valid a few minutes.
#  Without a valid key the check does not start, so it cannot be run (or rehearsed against)
#  outside a staff-led check, and an old or pre-made report cannot be passed off as this one.
# ============================================================================
$StaffPublicKey = 'RUNTMSAAAACM+qagmXyJ77Co9YnHLjwMkEP5bTlXOTg0WdN4RIEHcPb6J/p0eBHJb27awX12DnwOZymaorUHC1BKjLs8BwqE'
# Keys made on the staff web page (promoter.onyxrp.ro/pccheck) are signed with a separate site key
$SitePublicKey = 'RUNTMSAAAADRpEW7vk3wQn+gfrP+QB98x38A6MyvNnnkjAjMifjeE+EuLUYnVte/4Mymvy1jXikE5Y2jeyRpSAT8Ck9jcm2J'
# Keys cancelled by staff before they expire (8-hex key ID, as printed by New-SessionKey.ps1)
$RevokedKeyIds = @('E2E5F03E')
$SessionKeyId = $null; $SessionKeyExpires = $null; $SessionDiscord = ''
function Test-SessionKey([string]$Token) {
    if ([string]::IsNullOrWhiteSpace($Token)) { return 'lipsa' }
    try {
        $b64 = $Token.Trim().Replace('-', '+').Replace('_', '/')
        while ($b64.Length % 4) { $b64 += '=' }
        $raw = [Convert]::FromBase64String($b64)
        # 72 bytes = ID(4) + expiry(4) + signature(64); longer = + name length(1) + Discord name, all signed
        $plen = 8
        if ($raw.Length -ne 72) {
            if ($raw.Length -lt 75 -or $raw.Length -ne 73 + [int]$raw[8]) { return 'format gresit' }
            $plen = 9 + [int]$raw[8]
        }
        $payload = [byte[]]$raw[0..($plen - 1)]; $sig = [byte[]]$raw[$plen..($raw.Length - 1)]
        Add-Type -AssemblyName System.Core
        $signedOk = $false
        foreach ($blob in @($StaffPublicKey, $SitePublicKey)) {
            if (-not $blob) { continue }
            $pk = [System.Security.Cryptography.CngKey]::Import([Convert]::FromBase64String($blob), [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
            $ec = New-Object System.Security.Cryptography.ECDsaCng($pk)
            $ec.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
            if ($ec.VerifyData($payload, $sig)) { $signedOk = $true; break }
        }
        if (-not $signedOk) { return 'semnatura invalida (cheie falsa sau modificata)' }
        $kid = -join ($payload[0..3] | ForEach-Object { $_.ToString('X2') })
        if ($RevokedKeyIds -contains $kid) { return "anulata de staff (ID $kid)" }
        $eb = [byte[]]$payload[4..7]; [Array]::Reverse($eb)
        $exp = [DateTimeOffset]::FromUnixTimeSeconds([BitConverter]::ToUInt32($eb, 0)).LocalDateTime
        $now = Get-Date
        if ($exp -lt $now.AddMinutes(-2)) { return ('expirata la {0:HH:mm}' -f $exp) }
        if ($exp -gt $now.AddMinutes(62)) { return 'valabilitate prea lunga (ceasul PC-ului e gresit?)' }
        $script:SessionKeyId = -join ($payload[0..3] | ForEach-Object { $_.ToString('X2') })
        $script:SessionKeyExpires = $exp
        if ($plen -gt 8) {
            $dn = [Text.Encoding]::ASCII.GetString($payload, 9, $plen - 9)
            if ($dn -notmatch '^[a-z0-9._]{2,32}$') { return 'format gresit' }
            $script:SessionDiscord = $dn
        }
        return 'ok'
    } catch { return 'format gresit' }
}
$keyState = Test-SessionKey $Key
if ($keyState -ne 'ok') {
    Write-Host ''
    Write-Host "  PC Check NU porneste: cheia de la staff este $keyState." -ForegroundColor Red
    Write-Host '  Cere membrului staff o comanda noua (cheia e valabila doar cateva minute).' -ForegroundColor Yellow
    Write-Host ''
    if (-not $AcceptConsent) { Start-Sleep -Seconds 15 }
    return
}
$CheckId = $SessionKeyId
# ============================================================================
#  ELEVATION + CONSENT
# ============================================================================
if (-not (Test-IsAdmin) -and -not $DevNoAdmin) {
    if ($ScriptPath) {
        Write-Host 'PC Check are nevoie de drepturi de Administrator. Se cere elevare (UAC)...' -ForegroundColor Yellow
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$ScriptPath`"", '-LookbackDays', $LookbackDays)
        if ($ReportDir) { $argList += @('-ReportDir', "`"$ReportDir`"") }
        if ($Launcher) { $argList += @('-Launcher', "`"$Launcher`"") }
        if ($AcceptConsent) { $argList += '-AcceptConsent' }
        if ($NoSelfDelete) { $argList += '-NoSelfDelete' }
        if ($SkipUsn) { $argList += '-SkipUsn' }
        if ($NoGameMemory) { $argList += '-NoGameMemory' }
        if ($NoUpload) { $argList += '-NoUpload' }
        if ($HashList) { $argList += @('-HashList', "`"$HashList`"") }
        if ($Key) { $argList += @('-Key', $Key) }
        try { Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argList -Wait } catch {
            Write-Host 'Elevarea a fost refuzata. PC Check nu poate rula fara Administrator.' -ForegroundColor Red
        }
    } else {
        Write-Host 'Ruleaza ca Administrator: Win+R -> comanda -> Ctrl+Shift+Enter.' -ForegroundColor Red
    }
    return
}

$ConsoleMode = [ReignPcCheck.Native]::DisableQuickEdit()
Clear-Host
Write-Host ''
Write-Host '  =====================================================' -ForegroundColor DarkCyan
Write-Host "   FiveM PC CHECK  v$ScriptVersion   |   ID verificare: $CheckId$(if ($SessionDiscord) { "   |   Discord: $SessionDiscord" })" -ForegroundColor White
Write-Host '  =====================================================' -ForegroundColor DarkCyan
Write-Host ''
Write-Host '  Ce verifica (DOAR citire, nimic nu este modificat):' -ForegroundColor Gray
Write-Host '   - procese, ferestre/overlay-uri si DLL-uri injectate in FiveM / OBS / NVIDIA / Medal / Discord'
Write-Host '   - urme de programe rulate si sterse (BAM, Prefetch, Amcache, SRUM, Jump Lists, jurnal NTFS, Recycle Bin)'
Write-Host '   - amprenta SHA1/SHA256 a executabilelor rulate (comparata cu o lista de cheat-uri, daca staff-ul o da)'
Write-Host '   - stergere de loguri, excluderi Defender, drivere suspecte, test-signing'
Write-Host '   - programe care au acces la memoria FiveM (cheat-uri externe)'
Write-Host '   - urme in memoria serviciilor Windows (PcaSvc, DPS, DNS): se extrag DOAR nume de'
Write-Host '     programe (.exe/.dll) si domenii care se potrivesc cu liste de cheat-uri'
Write-Host ''
Write-Host '  Ce NU colecteaza:' -ForegroundColor Gray
Write-Host '   - fisiere personale, poze, documente, istoric browser, parole, conturi'
Write-Host '   - screenshot-uri, IP, serial-uri hardware / HWID; numele userului si al PC-ului sunt mascate'
Write-Host '   - documente deschise: din Jump Lists se extrag DOAR cai de executabile si arhive cu nume de cheat'
Write-Host ''
Write-Host '  Ce se trimite:' -ForegroundColor Gray
Write-Host '   - raportul de mai sus (fara datele personale de mai sus) este trimis AUTOMAT staff-ului'
Write-Host '     serverului, la pornire un semnal "verificare pornita" si la final raportul.'
Write-Host '     O copie ramane si pe Desktop-ul tau.'
Write-Host ''
if (-not $AcceptConsent) {
    # Tolerant answer (spaces, punctuation, "Da", "ok"); asks again instead of cancelling on a typo
    $accepted = $false
    for ($try = 1; $try -le 3 -and -not $accepted; $try++) {
        $answer = [string](Read-Host '  Scrie DA si apasa Enter pentru a accepta verificarea (NU pentru a renunta)')
        $a = ($answer -replace '[^A-Za-z]', '').ToLowerInvariant()
        if ($a -in 'da', 'd', 'yes', 'y', 'ok', 'accept', 'accepta', 'accept') { $accepted = $true }
        elseif ($a -in 'nu', 'n', 'no') { break }
        else { Write-Host "  Raspuns neinteles: '$answer'. Scrie DA (sau NU)." -ForegroundColor Yellow }
    }
    if (-not $accepted) { Write-Host '  Verificare anulata: consimtamantul nu a fost dat.' -ForegroundColor Yellow; Start-Sleep -Seconds 10; return }
}
Write-Host ''

# Automatic delivery to staff (relay on the staff server: accepts only this signed session key,
# once; forwards to the owner on Discord). Failure never stops the check: the report stays local.
$RelayUrl = 'https://promoter.onyxrp.ro/pccheck'
function Send-ToStaff([string]$What, [byte[]]$Body, [string]$Type, [int]$Timeout) {
    if ($NoUpload -or -not $Key) { return 'oprit' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    try {
        $null = Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$RelayUrl/$What" -Headers @{ 'X-PCC-Key' = $Key.Trim() } -Body $Body -ContentType $Type -TimeoutSec $Timeout -ErrorAction Stop
        return 'ok'
    } catch {
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        if ($code -eq 409) { return 'deja' }
        if ($code -eq 410) { return 'anulata' }
        return "esuat$(if ($code) { " (cod $code)" } else { ' (fara conexiune)' })"
    }
}
$startSent = Send-ToStaff 'start' ([Text.Encoding]::ASCII.GetBytes('{}')) 'application/json' 10
if ($startSent -eq 'anulata') {
    Write-Host "  Cheia $CheckId a fost anulata de staff. Cere o cheie noua." -ForegroundColor Red
    [ReignPcCheck.Native]::RestoreConsoleMode($ConsoleMode)
    if (-not $AcceptConsent) { Start-Sleep -Seconds 10 }
    return
}
if ($startSent -eq 'ok') { Write-Host '  Staff-ul a fost anuntat ca verificarea a pornit.' -ForegroundColor DarkGray }
elseif ($startSent -ne 'oprit') { Write-Host "  Anuntul catre staff nu a putut fi trimis: $startSent. Verificarea continua." -ForegroundColor DarkYellow }
Write-Host ''

# Optional list of known cheat hashes (SHA1 or SHA256, one per line, "hash name"),
# from a local file or an https URL given by the staff. Only DOWNLOADED, nothing is sent.
$KnownHashes = @{}
$LegitHashes = @{}     # sha1 -> name: files staff checked and marked legit on the staff page
$HashStats = @{ legit = 0 }   # hashtable: counted from inside sections (child scopes)
# default: the official list next to the official script
if (-not $HashList) { $HashList = 'https://raw.githubusercontent.com/sizeon407/fivem-pccheck/main/hashes.txt' }
if ($HashList) {
    try {
        $raw = if ($HashList -match '^https://') { (Invoke-WebRequest -Uri $HashList -UseBasicParsing -TimeoutSec 20).Content } else { [IO.File]::ReadAllText($HashList) }
        foreach ($line in ($raw -split "`r?`n")) {
            if ($line -match '^\s*([0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b\s*(.*)$') { $KnownHashes[$Matches[1].ToLowerInvariant()] = $Matches[2].Trim() }
        }
        Add-Finding INFO 'Sistem' 'Lista de hash-uri incarcata' "$($KnownHashes.Count) hash-uri de cheat-uri cunoscute."
    } catch { $Notes.Add("Lista de hash-uri nu a putut fi incarcata: $($_.Exception.Message)") }
}
# Staff verdicts from the staff page (same session key as the upload; only downloaded here):
# a SHA1 marked cheat is caught under any file name, a SHA1 marked legit stops being reported
# as "unsigned program" context.
if ($Key -and -not $NoUpload) {
    try {
        $vr = Invoke-WebRequest -UseBasicParsing -Uri "$RelayUrl/hashes" -Headers @{ 'X-PCC-Key' = $Key.Trim() } -TimeoutSec 15 -ErrorAction Stop
        $nc = 0; $nl = 0
        foreach ($line in ([string]$vr.Content -split "`r?`n")) {
            if ($line -match '^([0-9a-f]{40}) (cheat|legit) ?(.*)$') {
                if ($Matches[2] -eq 'cheat') { $KnownHashes[$Matches[1]] = "marcat cheat de staff ($($Matches[3].Trim()))"; $nc++ }
                else { $LegitHashes[$Matches[1]] = $Matches[3].Trim(); $nl++ }
            }
        }
        Add-Finding INFO 'Sistem' 'Verdicte staff pentru hash-uri' "$nc fisiere marcate cheat si $nl marcate legit pe pagina staff (comparate dupa SHA1, oricum s-ar numi fisierul)."
    } catch { $Notes.Add('Verdictele staff pentru hash-uri nu au putut fi descarcate de pe serverul staff.') }
}
$HashCache = @{}
function Get-FileHashes([string]$Path) {
    $k = $Path.ToLowerInvariant()
    if ($HashCache.ContainsKey($k)) { return $HashCache[$k] }
    $r = $null
    try {
        $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($fi.Length -le 100MB) { $r = @{ sha1 = (Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash.ToLowerInvariant(); sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() } }
    } catch { }
    $HashCache[$k] = $r
    $r
}
# A file staff already checked and marked legit (by content, so a renamed cheat cannot pass as it)
function Test-LegitHash([string]$Path, [string]$Sha1 = '') {
    if ($LegitHashes.Count -eq 0) { return $false }
    if ($Sha1 -and $LegitHashes.ContainsKey($Sha1.ToLowerInvariant())) { return $true }
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) { $hs = Get-FileHashes $Path; if ($hs -and $LegitHashes.ContainsKey($hs.sha1)) { return $true } }
    $false
}

# ============================================================================
#  1. SYSTEM INTEGRITY / ANTI-FORENSICS
# ============================================================================
$BootTime = $null
$PrefetchCount = 0
$FiveMApps = @()
# SeDebugPrivilege (admin only): needed to read service memory and the system handle table
if (Test-IsAdmin) { try { [System.Diagnostics.Process]::EnterDebugMode() } catch { } }
if (-not (Test-IsAdmin)) {
    Add-Finding MEDIUM 'Sistem' 'Verificare rulata FARA Administrator' 'Prefetch, USN, Security log si o parte din procese nu pot fi citite: rezultatul este INCOMPLET si nu poate fi folosit ca PC check valid.'
}
Invoke-Section 'Integritate sistem (boot, Defender, Prefetch, test-signing)' {
    $os = Get-CimInstance Win32_OperatingSystem
    $script:BootTime = $os.LastBootUpTime
    $up = (Get-Date) - $os.LastBootUpTime
    Add-Finding INFO 'Sistem' 'Informatii sistem' ("{0} build {1}; pornit de {2:N1} ore; instalat {3:yyyy-MM-dd}" -f $os.Caption, $os.BuildNumber, $up.TotalHours, $os.InstallDate)
    if ($up.TotalMinutes -lt 30) {
        Add-Finding MEDIUM 'Anti-forensic' 'PC repornit chiar inainte de verificare' ("Uptime {0:N0} minute. Un restart sterge urmele din memorie ale cheat-urilor." -f $up.TotalMinutes) '' $os.LastBootUpTime
    }
    if (((Get-Date) - $os.InstallDate).TotalDays -lt $LookbackDays) {
        $script:FreshReinstall = $true
        $script:InstallDate = $os.InstallDate
        Add-Finding MEDIUM 'Anti-forensic' 'Windows reinstalat recent' ('Instalarea Windows este mai noua decat perioada verificata ({0:yyyy-MM-dd HH:mm}); urmele vechi nu mai exista. Acesta e un singur fapt: jurnalul USN nou, Prefetch-ul si logurile care incep recent sunt consecinta lui, nu semne separate. De intrebat jucatorul de ce a reinstalat chiar inainte de check.' -f $os.InstallDate) '' $os.InstallDate
    }

    $opts = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions -ErrorAction SilentlyContinue).SystemStartOptions
    if ($opts -match 'TESTSIGNING') { Add-Finding HIGH 'Kernel' 'Test-signing activ' 'Permite incarcarea de drivere nesemnate (folosit de cheat-uri kernel).' $opts }
    if ($opts -match 'DISABLE_INTEGRITY_CHECKS') { Add-Finding HIGH 'Kernel' 'Integrity checks dezactivate' 'nointegritychecks activ in boot.' $opts }
    if ($opts -match '(^|\s)DEBUG') { Add-Finding MEDIUM 'Kernel' 'Kernel debug activ' 'Boot cu debugger kernel activ.' $opts }

    try {
        $sb = Confirm-SecureBootUEFI -ErrorAction Stop
        if (-not $sb) { Add-Finding LOW 'Kernel' 'Secure Boot dezactivat' 'Nu e dovada, dar faciliteaza drivere/bootkit-uri de cheat.' }
    } catch { }

    try {
        $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
        $hvci = $dg.SecurityServicesRunning -contains 2
        Add-Finding INFO 'Kernel' 'Memory Integrity (HVCI)' ("HVCI ruleaza: {0}" -f $hvci)
    } catch { }

    $pf = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -Name EnablePrefetcher -ErrorAction SilentlyContinue).EnablePrefetcher
    if ($null -ne $pf -and $pf -eq 0) { Add-Finding HIGH 'Anti-forensic' 'Prefetch dezactivat' 'EnablePrefetcher=0: Windows nu mai inregistreaza programele rulate.' }
    $sysmain = Get-Service -Name SysMain -ErrorAction SilentlyContinue
    if ($sysmain -and $sysmain.Status -ne 'Running') { Add-Finding MEDIUM 'Anti-forensic' 'Serviciul SysMain oprit' ("Status: {0}, StartType: {1}. Prefetch nu se mai actualizeaza." -f $sysmain.Status, $sysmain.StartType) }
    $bam = Get-Service -Name bam -ErrorAction SilentlyContinue
    if ($bam -and $bam.StartType -eq 'Disabled') { Add-Finding HIGH 'Anti-forensic' 'Serviciul BAM dezactivat' 'BAM inregistreaza executia programelor; dezactivarea lui ascunde urme.' }

    $eventLog = Get-Service -Name EventLog -ErrorAction SilentlyContinue
    if ($eventLog -and $eventLog.Status -ne 'Running') { Add-Finding HIGH 'Anti-forensic' 'Event Log oprit' 'Serviciul Windows Event Log nu ruleaza.' }

    # Microsoft vulnerable driver blocklist switched off by hand: the usual first step before
    # mapping a kernel cheat with a signed-but-vulnerable driver (kdmapper + iqvw64e etc.)
    $vdb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name VulnerableDriverBlocklistEnable -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
    if ($null -ne $vdb -and $vdb -eq 0) { Add-Finding LOW 'Kernel' 'Blocklist-ul de drivere vulnerabile este dezactivat' 'VulnerableDriverBlocklistEnable=0: Windows permite drivere semnate dar vulnerabile, folosite pentru incarcarea cheat-urilor kernel. Il opresc si unii utilizatori legitimi (drivere vechi RGB / fan control): context, nu dovada. Devine relevant impreuna cu un driver vulnerabil incarcat (sectiunea Kernel).' 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config' }

    # Kernel cheats (kdmapper-based) need Memory Integrity / VBS / the hypervisor OFF, and keep them
    # off with a policy + a boot-time script, so the user cannot turn them back on.
    $dgPol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
    $forcedOff = @()
    if ($dgPol) { foreach ($n in 'EnableVirtualizationBasedSecurity', 'HypervisorEnforcedCodeIntegrity') { if ($null -ne $dgPol.$n -and [int]$dgPol.$n -eq 0) { $forcedOff += "$n=0" } } }
    $hvOff = @(foreach ($s in 'HvHost', 'vmcompute') { $st = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$s" -Name Start -ErrorAction SilentlyContinue).Start; if ($st -eq 4) { "$s=Disabled" } })
    if ($forcedOff.Count -gt 0) {
        $sev = if ($hvOff.Count -gt 0 -or ($null -ne $vdb -and $vdb -eq 0)) { 'HIGH' } else { 'MEDIUM' }
        Add-Finding $sev 'Kernel' 'Memory Integrity / VBS fortate OPRITE prin politica' 'O politica de grup blocheaza Memory Integrity (HVCI) si VBS, astfel ca nu pot fi pornite din Windows Security. Pe un PC personal nu o pune nimeni legitim; este pasul prin care cheat-urile kernel (kdmapper) se asigura ca pot incarca drivere. Impreuna cu serviciile hypervisor dezactivate este semnatura unui "security reset" de cheat.' ("HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard " + (($forcedOff + $hvOff) -join ', '))
    } elseif ($hvOff.Count -ge 2) {
        Add-Finding LOW 'Kernel' 'Servicii hypervisor dezactivate' 'HvHost si vmcompute sunt dezactivate manual (implicit sunt Manual). Context: unele ghiduri de "optimizare FPS" o fac, dar si cheat-urile kernel.' ($hvOff -join ', ')
    }
    # Scripts/tasks that re-apply such a reset at every boot (any name)
    $rxReset = '(?i)(DeviceGuard.{0,80}(EnableVirtualizationBasedSecurity|HypervisorEnforcedCodeIntegrity)|VulnerableDriverBlocklistEnable.{0,40}/d\s+0|hypervisorlaunchtype\s+off|vsmlaunchtype\s+off)'
    $resetHits = New-Object System.Collections.Generic.List[string]
    $scanRoots = @($env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA, $env:TEMP, (Join-Path $env:SystemRoot 'System32\Tasks')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    foreach ($root in $scanRoots) {
        $depth = if ($root -match '(?i)\\Tasks$') { 4 } else { 2 }
        Get-ChildItem -LiteralPath $root -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue | Where-Object { ($_.Extension -match '(?i)^\.(cmd|bat|ps1|vbs|reg)$' -or $root -match '(?i)\\Tasks$') -and $_.Length -lt 262144 -and $_.Name -notmatch '(?i)^(pcc_run_[0-9a-f]+|PCCheck)\.ps1$' -and $_.FullName -ne $ScriptPath } | ForEach-Object {
            $txt = $null; try { $txt = [IO.File]::ReadAllText($_.FullName) } catch { }
            if ($txt -and $txt -match $rxReset) { [void]$resetHits.Add(('{0} (modificat {1:yyyy-MM-dd HH:mm})' -f $_.FullName, $_.LastWriteTime)) }
        }
    }
    if ($resetHits.Count -gt 0) { Add-Finding HIGH 'Kernel' 'Script care opreste protectiile kernel la fiecare pornire' 'Un script/task opreste Memory Integrity, VBS, hypervisor-ul sau blocklist-ul de drivere vulnerabile: pregatire pentru cheat-uri kernel. Programele legitime nu fac asa ceva.' ($resetHits -join ' || ') }

    # Hooks that Windows applies at every start of the game: IFEO Debugger / VerifierDlls on the
    # FiveM/GTA executables, AppInit_DLLs (a DLL loaded into every GUI program)
    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    Get-ChildItem $ifeo -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '(?i)^(fivem|gta5|gtavlauncher|playgtav|citizen)' } | ForEach-Object {
        $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
        foreach ($n in 'Debugger', 'VerifierDlls') {
            if ($p -and "$($p.$n)".Trim()) { Add-Finding HIGH 'FiveM' "Hook IFEO pe $($_.PSChildName) ($n)" "Windows ruleaza/incarca '$($p.$n)' la fiecare pornire a jocului: metoda de injectare fara proces vizibil." "$ifeo\$($_.PSChildName) $n=$($p.$n)" }
        }
    }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        $dlls = "$($p.AppInit_DLLs)".Trim()
        if ($p -and $p.LoadAppInit_DLLs -eq 1 -and $dlls) {
            $sev = if ((Find-Keyword $dlls) -or (Test-UserWritablePath $dlls)) { 'HIGH' } else { 'MEDIUM' }
            Add-Finding $sev 'Kernel' 'AppInit_DLLs activ' 'Un DLL se incarca automat in fiecare program cu fereastra, inclusiv FiveM (metoda veche de injectare; rar si la programe legitime vechi).' "$k AppInit_DLLs=$dlls"
        }
    }

    # Inspection tools made unusable (PowerShell, CMD, Task Manager, Regedit): an explicit Deny on
    # the file, an IFEO Debugger, a DisallowRun entry or a policy switch. A "self-destruct" does
    # this so the PC check cannot be started again. A normal PC has none of these.
    $sysDir = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Join-Path $env:SystemRoot 'Sysnative' } else { Join-Path $env:SystemRoot 'System32' }
    $toolFiles = @(
        (Join-Path $sysDir 'WindowsPowerShell\v1.0\powershell.exe'), (Join-Path $sysDir 'WindowsPowerShell\v1.0\powershell_ise.exe'),
        (Join-Path $sysDir 'cmd.exe'), (Join-Path $sysDir 'Taskmgr.exe'), (Join-Path $env:SystemRoot 'regedit.exe'),
        (Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'), (Join-Path $env:SystemRoot 'SysWOW64\cmd.exe')
    )
    foreach ($tf in $toolFiles) {
        if (-not (Test-Path -LiteralPath $tf -PathType Leaf)) { continue }
        $shown = $tf -replace '(?i)\\Sysnative\\', '\System32\'
        try {
            $acl = Get-Acl -LiteralPath $tf -ErrorAction Stop
            $deny = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Deny' })
            if ($deny.Count -gt 0) {
                Add-Finding HIGH 'Anti-forensic' "Instrument de verificare blocat: $(Split-Path $shown -Leaf) (permisiuni Deny)" 'Cineva a pus o interdictie (Deny) pe acest program al Windows, ca sa nu mai poata fi pornit. Windows nu face asta niciodata singur; este metoda folosita de "self-destruct"-uri ca sa impiedice PC check-ul.' ("$shown | " + (($deny | ForEach-Object { '{0}: Deny {1}' -f $_.IdentityReference, $_.FileSystemRights }) -join '; '))
            }
        } catch [System.UnauthorizedAccessException] {
            Add-Finding HIGH 'Anti-forensic' "Instrument de verificare blocat: $(Split-Path $shown -Leaf) (permisiuni ilizibile)" 'Nici Administratorul nu poate citi permisiunile acestui program Windows: au fost modificate ca sa-l blocheze.' $shown
        } catch { }
    }
    $toolNames = 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'cmd.exe', 'taskmgr.exe', 'regedit.exe', 'wt.exe', 'windowsterminal.exe', 'conhost.exe', 'mmc.exe', 'eventvwr.exe'
    foreach ($ik in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        foreach ($tn in $toolNames) {
            $p = Get-ItemProperty -LiteralPath (Join-Path $ik $tn) -ErrorAction SilentlyContinue
            if ($p -and "$($p.Debugger)".Trim()) { Add-Finding HIGH 'Anti-forensic' "Instrument de verificare deturnat: $tn (IFEO Debugger)" "La pornirea $tn Windows ruleaza in schimb '$($p.Debugger)': programul nu mai poate fi folosit pentru verificare." "$ik\$tn Debugger=$($p.Debugger)" }
        }
    }
    foreach ($root in 'HKCU:', 'HKLM:') {
        $exp = Get-ItemProperty -LiteralPath "$root\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" -ErrorAction SilentlyContinue
        if ($exp -and $exp.DisallowRun -eq 1) {
            $dl = Get-ItemProperty -LiteralPath "$root\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun" -ErrorAction SilentlyContinue
            $vals = @(); if ($dl) { $vals = @($dl.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { "$($_.Value)" }) }
            $hit = @($vals | Where-Object { $toolNames -contains $_.ToLowerInvariant() })
            if ($hit.Count -gt 0) { Add-Finding HIGH 'Anti-forensic' 'Instrumente de verificare interzise prin politica (DisallowRun)' 'Explorer refuza sa porneasca aceste programe Windows: setare pusa ca sa impiedice verificarea.' "$root DisallowRun: $($hit -join ', ')" }
        }
        foreach ($pk in @(@("$root\Software\Policies\Microsoft\Windows\System", 'DisableCMD', 'CMD'), @("$root\Software\Microsoft\Windows\CurrentVersion\Policies\System", 'DisableTaskMgr', 'Task Manager'), @("$root\Software\Microsoft\Windows\CurrentVersion\Policies\System", 'DisableRegistryTools', 'Regedit'))) {
            $v = (Get-ItemProperty -LiteralPath $pk[0] -Name $pk[1] -ErrorAction SilentlyContinue).($pk[1])
            if ($v -and [int]$v -ge 1) { Add-Finding HIGH 'Anti-forensic' "$($pk[2]) dezactivat prin politica ($($pk[1]))" 'Setare care blocheaza un instrument de verificare; pe un PC personal nu o pune nimeni legitim.' "$($pk[0]) $($pk[1])=$v" }
        }
    }
    Get-ChildItem 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        $ip = (Get-ItemProperty -LiteralPath $_.PSPath -Name ItemData -ErrorAction SilentlyContinue).ItemData
        if ($ip -and "$ip" -match '(?i)(powershell|pwsh|cmd\.exe|taskmgr|regedit)' -and $_.PSPath -match '\\0\\Paths\\') { Add-Finding HIGH 'Anti-forensic' 'Instrument de verificare blocat prin Software Restriction Policies' 'O regula SRP interzice pornirea unui instrument Windows folosit la verificare.' "$ip" }
    }

    # Trace-keeping services restarted after boot: restarting PcaSvc / DPS / Dnscache / SysMain
    # empties exactly the memory this check reads (a known "clean before screenshare" trick).
    $restarted = @()
    $svcProcs = @{}
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'PcaSvc', 'DPS', 'Dnscache', 'SysMain', 'DiagTrack', 'EventLog' -and $_.ProcessId -gt 0 } | ForEach-Object { $svcProcs[$_.Name] = [int]$_.ProcessId }
    $starts = @{}
    foreach ($name in $svcProcs.Keys) {
        $pr = Get-CimInstance Win32_Process -Filter "ProcessId=$($svcProcs[$name])" -ErrorAction SilentlyContinue
        if ($pr -and $pr.CreationDate) { $starts[$name] = $pr.CreationDate }
    }
    $rs = Get-RestartedService $os.LastBootUpTime $starts
    $restarted = $rs.List
    if ($restarted.Count -gt 0) {
        $sev = $rs.Severity
        $last = ($restarted | Sort-Object Started -Descending | Select-Object -First 1).Started
        Add-Finding $sev 'Anti-forensic' "Servicii de urmarire repornite dupa boot: $(($restarted | ForEach-Object Name) -join ', ')" ("Procesul serviciului a pornit dupa boot-ul PC-ului (boot {0:yyyy-MM-dd HH:mm}). Repornirea sterge urmele din memoria serviciului (programe rulate, domenii DNS); este o metoda cunoscuta de curatare inainte de screenshare. Un update Windows poate reporni rar un serviciu." -f $os.LastBootUpTime) (($restarted | ForEach-Object { '{0} pornit la {1:yyyy-MM-dd HH:mm:ss}' -f $_.Name, $_.Started }) -join ' | ') $last
    }

    # Defender
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if (-not $mp.RealTimeProtectionEnabled) { Add-Finding MEDIUM 'Defender' 'Protectie in timp real oprita' 'Windows Defender Real-Time Protection este dezactivat (poate exista alt antivirus).' }
        $pref = Get-MpPreference -ErrorAction Stop
        foreach ($p in @($pref.ExclusionPath)) {
            if ($p -and $p -notmatch '^N/A') {
                $pt = "$p".Trim().TrimEnd('\')
                if ($pt -match '^[A-Za-z]:$' -or $pt -match '^%?(SystemDrive|USERPROFILE|ProgramData|windir|SystemRoot)%?$' -or $pt -ieq $env:USERPROFILE.TrimEnd('\') -or $pt -ieq $env:SystemRoot.TrimEnd('\')) {
                    Add-Finding HIGH 'Defender' 'Excludere Defender pe tot discul / profilul' 'Defender nu mai scaneaza nimic din aceasta locatie (tot discul, profilul sau Windows). Niciun program legit nu cere asa ceva; e folosit ca un cheat sa nu fie sters sau detectat.' $p
                } else {
                    $sev = 'MEDIUM'; if (Find-Keyword $p) { $sev = 'HIGH' }
                    Add-Finding $sev 'Defender' 'Excludere Defender (folder)' 'Cheat-urile cer des excluderi ca sa nu fie sterse.' $p
                }
            }
        }
        foreach ($p in @($pref.ExclusionProcess)) { if ($p -and $p -notmatch '^N/A') { Add-Finding MEDIUM 'Defender' 'Excludere Defender (proces)' '' $p } }
        foreach ($p in @($pref.ExclusionExtension)) {
            if ($p -and $p -notmatch '^N/A') {
                if ("$p".Trim().TrimStart('*').TrimStart('.') -match '^(?i)(dll|exe|sys|asi|scr|bat|cmd|ps1|ahk|lua)$') {
                    Add-Finding HIGH 'Defender' 'Excludere Defender pe tip de executabil' "Defender nu mai scaneaza NICIUN fisier .$("$p".Trim().TrimStart('*').TrimStart('.')) de pe PC: un cheat (DLL/loader) nu mai poate fi detectat nicaieri." $p
                } else { Add-Finding MEDIUM 'Defender' 'Excludere Defender (extensie)' '' $p }
            }
        }
        $det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Since })
        foreach ($d in $det) {
            $threat = Get-MpThreat -ThreatID $d.ThreatID -ErrorAction SilentlyContinue
            $resAll = @(@($d.Resources) + @($threat.Resources) | Where-Object { $_ } | ForEach-Object { "$_" -replace '^(?i)(file|process|regkey|containerfile|cmdline):_', '' -replace '(?i)(-Key\s+)\S+', '$1<cheie>' } | Select-Object -Unique)
            # Defender's ML sometimes flags the PC check's OWN launch command (powershell -EP Bypass +
            # irm/scriptblock) as Trojan:Win32/Commando etc. and kills it: then Win+R shows "Windows
            # cannot access the specified device, path, or file". That is not a cheat trace.
            if (@($resAll | Where-Object { $_ -match '(?i)fivem-pccheck|PCCheck\.ps1|pcc_run_' }).Count -gt 0 -and @($resAll | Where-Object { $_ -notmatch '(?i)fivem-pccheck|PCCheck\.ps1|pcc_run_|powershell\.exe$' }).Count -eq 0) {
                Add-Finding INFO 'Defender' ("Defender a blocat comanda PC check-ului ({0})" -f $threat.ThreatName) 'Fals pozitiv: Defender a oprit chiar comanda de pornire a acestei verificari (eroarea "Windows cannot access the specified device, path, or file" la Win+R). Nu este o urma de cheat; nu se ia in calcul.' (($resAll | Select-Object -First 1) -join '') $d.InitialDetectionTime
                continue
            }
            $res = ($resAll | Select-Object -First 3) -join '; '
            if ($d.ProcessName -and $d.ProcessName -notmatch '^(?i)unknown$') { $res = ("$res; proces: $($d.ProcessName)").TrimStart('; ') }
            $act = switch ([int]$d.ThreatStatusID) { 1 { 'doar detectat' } 2 { 'curatat' } 3 { 'pus in carantina' } 4 { 'sters' } 5 { 'PERMIS de utilizator' } 6 { 'blocat' } 102 { 'carantina ESUATA' } 103 { 'stergere ESUATA' } 104 { 'permitere esuata' } 105 { 'abandonat' } 107 { 'blocare ESUATA' } default { "status $($d.ThreatStatusID)" } }
            $res = ("$res | actiune: $act").TrimStart(' |')
            $sev = 'MEDIUM'; if ((Find-Keyword "$($threat.ThreatName) $res") -or $threat.ThreatName -match '(?i)HackTool|GameHack|Cheat') { $sev = 'HIGH' }
            # A malicious DRIVER dropped in a user folder = kernel cheat payload (mapped with kdmapper)
            if (@($resAll | Where-Object { $_ -match '(?i)\.sys$' -and (Test-UserWritablePath $_) }).Count -gt 0) { $sev = 'HIGH' }
            Add-Finding $sev 'Defender' ("Detectie Defender: {0}" -f $threat.ThreatName) 'Defender a detectat un fisier in perioada verificata.' $res $d.InitialDetectionTime
        }
    } catch { $Notes.Add('Windows Defender indisponibil (alt antivirus sau serviciu oprit).') }
}

# ============================================================================
#  2. EVENT LOGS (cleared logs, driver installs, Defender tampering)
# ============================================================================
Invoke-Section 'Event logs (loguri sterse, drivere instalate, Defender)' {
    $queries = @(
        @{ Log = 'System'; Id = 104; Sev = 'HIGH'; Title = 'Log de evenimente sters (System 104)' },
        @{ Log = 'Security'; Id = 1102; Sev = 'HIGH'; Title = 'Log Security sters (1102)' }
    )
    foreach ($q in $queries) {
        try {
            # Only the Eventlog provider means "log cleared"; other drivers reuse ID 104
            $ev = Get-WinEvent -FilterHashtable @{ LogName = $q.Log; Id = $q.Id; StartTime = $Since; ProviderName = 'Microsoft-Windows-Eventlog' } -ErrorAction Stop
            foreach ($e in $ev) {
                $channel = $q.Log
                if ($q.Id -eq 104 -and $e.Properties.Count -ge 3) { $channel = [string]$e.Properties[2].Value }
                Add-Finding $q.Sev 'Anti-forensic' "$($q.Title): $channel" 'Cineva a golit un jurnal Windows in perioada verificata.' "Log golit: $channel" $e.TimeCreated
            }
        } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { $Notes.Add("Nu s-a putut citi $($q.Log)/$($q.Id): $($_.Exception.Message)") } }
    }

    # Oldest remaining events: a log that starts very recently was probably cleared
    foreach ($log in 'System', 'Application', 'Security') {
        try {
            $first = Get-WinEvent -LogName $log -MaxEvents 1 -Oldest -ErrorAction Stop
            if ($first -and $BootTime -and $first.TimeCreated -gt $Since -and $first.TimeCreated -gt $BootTime.AddMinutes(5)) {
                if ($script:FreshReinstall) {
                    Add-Finding INFO 'Anti-forensic' "Logul $log incepe de la reinstalare" 'Cel mai vechi eveniment e de dupa instalarea Windows: normal pe un sistem reinstalat recent (vezi "Windows reinstalat recent").' '' $first.TimeCreated
                } else {
                    Add-Finding MEDIUM 'Anti-forensic' "Logul $log incepe foarte recent" 'Cel mai vechi eveniment este mai nou decat pornirea PC-ului: log golit sau limitat artificial.' '' $first.TimeCreated
                }
            }
        } catch { }
    }

    # Service / driver installations (kdmapper & co register a temporary service)
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Since } -ErrorAction Stop
        foreach ($e in $ev) {
            $svc = [string]$e.Properties[0].Value; $img = [string]$e.Properties[1].Value
            $lowImg = $img.ToLowerInvariant()
            $hit = $null
            foreach ($d in $DriverHigh) { if ($lowImg.Contains($d)) { $hit = 'HIGH' } }
            if (-not $hit) { foreach ($d in $DriverMedium) { if ($lowImg.Contains($d)) { $hit = 'MEDIUM' } } }
            $kw = Find-Keyword "$svc $img"
            if ($kw) { $hit = $kw.Severity }
            $isDriver = $lowImg -match '\.sys'
            $cleanImg = $img -replace '^\\\?\?\\', ''
            $legitTemp = Test-LegitTempDriver $svc $cleanImg
            if (-not $hit -and $isDriver -and (Test-UserWritablePath $cleanImg)) {
                $hm = Get-HwMonitorDriver $cleanImg
                if ($hm) { Add-Finding LOW 'Kernel' "Driver de monitorizare hardware instalat: $svc" "$hm De verificat ce program il foloseste." $img $e.TimeCreated; continue }
                # CPU-Z / HWiNFO remove their own driver when closed: gone + their exact name and place = normal
                if (-not ($legitTemp -and -not (Test-Path -LiteralPath $cleanImg))) { $hit = 'HIGH' }
            }
            if ($hit -eq 'MEDIUM' -and -not $kw) {
                $vs = Get-VulnDriverVerdict $cleanImg
                if ($vs.Legit) {
                    Add-Finding LOW 'Kernel' "Driver vulnerabil al unui program hardware instalat: $svc" "Semnat valid de $($vs.Signer), din folderul programului ($($vs.Folder)): programul il reinstaleaza la pornire. Cheat-urile kernel pot abuza acelasi driver, de aceea apare ca context." $img $e.TimeCreated
                    continue
                }
            }
            if ($hit) {
                Add-Finding $hit 'Kernel' "Serviciu/driver instalat: $svc" 'Instalare de driver/serviciu suspect in perioada verificata (metoda tipica de incarcare a cheat-urilor kernel).' $img $e.TimeCreated
            } elseif ($isDriver) {
                $exists = Test-Path -LiteralPath (($cleanImg -replace '(?i)^\\SystemRoot', $env:SystemRoot) -replace '(?i)^system32', "$env:SystemRoot\System32")
                if (-not $exists -and $legitTemp) {
                    Add-Finding INFO 'Kernel' "Driver de anticheat/utilitar instalat temporar: $svc" 'Anti-cheat-urile (BattlEye, EasyAntiCheat, Vanguard...) si installerele de drivere isi instaleaza si apoi scot singure driverul: comportament normal.' $img $e.TimeCreated
                } elseif (-not $exists) {
                    Add-Finding MEDIUM 'Kernel' "Driver instalat apoi sters: $svc" 'Driverul a fost instalat in perioada verificata, dar fisierul nu mai exista.' $img $e.TimeCreated
                } else {
                    Add-Finding INFO 'Kernel' "Driver instalat recent: $svc" '' $img $e.TimeCreated
                }
            }
        }
    } catch { }

    # Defender: RTP disabled (5001) and configuration changes with exclusions (5007)
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001, 5007; StartTime = $Since } -ErrorAction Stop
        foreach ($e in $ev) {
            if ($e.Id -eq 5001) { Add-Finding MEDIUM 'Defender' 'Protectie Defender oprita (5001)' 'Real-time protection a fost dezactivata.' '' $e.TimeCreated }
            elseif ($e.Message -match '(?i)\\Exclusions\\[^\s]+') { Add-Finding MEDIUM 'Defender' 'Excludere Defender adaugata/modificata (5007)' '' $Matches[0] $e.TimeCreated }
        }
    } catch { }

    # PowerShell history: only lines that match anti-forensic commands are reported
    $hist = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $hist) {
        $rx = '(?i)usn\s+deletejournal|wevtutil\s+(cl|clear-log)|Clear-EventLog|Remove-EventLog|\\Prefetch|bam\\State|Add-MpPreference.*Exclusion|Set-MpPreference.*(Exclusion|DisableRealtime)|EnablePrefetcher|sdelete|cipher\s+/w'
        $lines = Select-String -LiteralPath $hist -Pattern $rx -ErrorAction SilentlyContinue | Select-Object -Last 20
        foreach ($l in $lines) { Add-Finding HIGH 'Anti-forensic' 'Comanda de stergere urme in istoric PowerShell' 'Doar liniile care se potrivesc cu comenzi anti-forensice sunt raportate.' $l.Line }
    }
}

# ============================================================================
#  3. PROCESSES
# ============================================================================
$ProcById = @{}
$MemSuspectPids = @{}   # pid -> short reason; the only processes the memory scan opens (besides game handles)
Invoke-Section 'Procese active (cheat-uri, tool-uri, programe redenumite)' {
    $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
            $ep = [string]$_.ExecutablePath
            if (-not $ep -and $_.ProcessId -gt 4) { $ep = [string][ReignPcCheck.Native]::GetProcessPath([int]$_.ProcessId) }
            if ($ep.StartsWith('\\?\')) { $ep = $ep.Substring(4) }
            [pscustomobject]@{ Name = [string]$_.Name; ProcessId = [int]$_.ProcessId; ExecutablePath = $ep; Started = $_.CreationDate; ParentId = [int]$_.ParentProcessId }
        })
    foreach ($p in $procs) { $script:ProcById[$p.ProcessId] = $p }
    $sysNames = @('svchost.exe', 'csrss.exe', 'lsass.exe', 'explorer.exe', 'dwm.exe', 'conhost.exe', 'smss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'rundll32.exe', 'taskhostw.exe', 'runtimebroker.exe', 'spoolsv.exe')
    foreach ($p in $procs) {
        $path = $p.ExecutablePath
        $name = $p.Name
        $meta = ''
        if ($path -and (Test-Path -LiteralPath $path)) {
            try {
                $vi = (Get-Item -LiteralPath $path).VersionInfo
                $meta = "$($vi.OriginalFilename) $($vi.ProductName) $($vi.FileDescription) $($vi.InternalName)"
            } catch { }
        }
        $kw = Find-Keyword "$name $path"
        $kwMeta = $null; if (-not $kw -and "$path" -notmatch $RxMsOwned) { $kwMeta = Find-Keyword $meta }
        if ($kw) {
            Add-Finding $kw.Severity 'Proces' "Proces activ: $name" "Potrivire '$($kw.Word)' ($($kw.Kind))." $path
            $MemSuspectPids[$p.ProcessId] = "nume de cheat ('$($kw.Word)')"
            Add-Signal $p.ProcessId 5 "nume/potrivire de cheat ('$($kw.Word)')"
        } elseif ($kwMeta) {
            Add-Finding 'HIGH' 'Proces' "Program redenumit: $name" "Metadatele fisierului indica '$($kwMeta.Word)' ($($kwMeta.Kind)) dar procesul are alt nume." "$path | $meta"
            $MemSuspectPids[$p.ProcessId] = 'program redenumit (metadate de cheat)'
            Add-Signal $p.ProcessId 5 "redenumit (metadate de cheat: '$($kwMeta.Word)')"
        }
        if ($path -and $path -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $path)) {
            Add-Finding HIGH 'Proces' "Proces care ruleaza dintr-un fisier STERS: $name" 'Executabilul a fost sters de pe disc in timp ce programul ruleaza (tehnica de ascundere a loaderelor).' $path
            $MemSuspectPids[$p.ProcessId] = 'ruleaza dintr-un fisier sters'
            Add-Signal $p.ProcessId 4 'ruleaza dintr-un fisier sters de pe disc'
        }
        $imp = Test-Impersonation $path
        if ($imp -and $imp.Basis -eq 'semnatura' -and $imp.App -ne 'Windows') {
            Add-Finding $(if ($imp.MetaOk) { 'MEDIUM' } else { 'HIGH' }) 'Proces' "Program deghizat activ: $name nu este $($imp.App)" "Procesul poarta numele lui $($imp.App), dar fisierul NU este semnat de producatorul lui ($($imp.Got)). Loaderele de cheat-uri sunt redenumite asa ca sa para programe legitime." $path
            $MemSuspectPids[$p.ProcessId] = "deghizat in $($imp.App)"
            Add-Signal $p.ProcessId 3 "deghizat in $($imp.App)"
        }
        if ($sysNames -contains $name.ToLowerInvariant() -and $path -and $path -notmatch '(?i)^[a-z]:\\windows\\') {
            Add-Finding HIGH 'Proces' "Proces care imita un proces Windows: $name" 'Ruleaza din afara folderului Windows.' $path
            $MemSuspectPids[$p.ProcessId] = 'imita un proces Windows'
            Add-Signal $p.ProcessId 4 'imita un proces Windows din afara folderului Windows'
        }
        if (-not $kw -and -not $kwMeta -and $path -and (Test-UserWritablePath $path)) {
            $sig = Get-Signer $path
            if ($sig.Status -ne 'Valid' -and (Test-LegitHash $path)) { $HashStats.legit++ }
            elseif ($sig.Status -ne 'Valid') {
                Add-Finding LOW 'Proces' "Proces nesemnat din folder de user: $name" "Semnatura: $($sig.Status). De verificat manual." $path
                $MemSuspectPids[$p.ProcessId] = 'nesemnat, din folder de user'
                Add-Signal $p.ProcessId 2 'nesemnat, ruleaza din folder de user'
            }
        }
    }
}

# ============================================================================
#  4. WINDOWS / OVERLAYS (stream-proof + hijacked legit overlays)
# ============================================================================
$FiveMPids = @()
Invoke-Section 'Ferestre si overlay-uri (stream-proof, hijack NVIDIA/Medal/OBS/Discord)' {
    $wins = [ReignPcCheck.Native]::GetTopWindows()
    $script:FiveMPids = @($ProcById.Values | Where-Object { $_.Name -match '(?i)^FiveM_.*GTAProcess\.exe$|^GTA5\.exe$|^FiveM_.*\.exe$' } | ForEach-Object { [int]$_.ProcessId })
    $gameWin = $wins | Where-Object { $FiveMPids -contains [int]$_.Pid -and -not $_.Cloaked } |
        Sort-Object { ($_.Right - $_.Left) * ($_.Bottom - $_.Top) } -Descending | Select-Object -First 1
    if (-not $gameWin) { $Notes.Add('FiveM nu ruleaza: verificarea overlay-urilor peste joc este limitata. Pentru rezultat complet porneste FiveM (intra pe server) si ruleaza din nou.') }

    $WS_EX_TOPMOST = 0x8; $WS_EX_TRANSPARENT = 0x20; $WS_EX_LAYERED = 0x80000; $WS_EX_NOACTIVATE = 0x8000000
    foreach ($w in $wins) {
        if ($w.Cloaked) { continue }
        $pid0 = [int]$w.Pid
        if ($FiveMPids -contains $pid0) { continue }
        $proc = $ProcById[$pid0]
        $pname = if ($proc) { $proc.Name } else { "PID $pid0" }
        $ppath = if ($proc) { $proc.ExecutablePath } else { '' }
        $title = $w.Title; if ($title.Length -gt 60) { $title = $title.Substring(0, 60) + '...' }
        $exHex = '0x{0:X}' -f [long]$w.ExStyle
        $ev = "proces=$pname | clasa=$($w.ClassName) | titlu=$title | exstyle=$exHex | cale=$ppath"

        # (a) windows excluded from screen capture: invisible in OBS / Discord / screenshots
        $isScriptHost = $ScriptHosts -contains $pname.ToLowerInvariant()
        if ($w.Affinity -ne 0) {
            $sig = Get-Signer $ppath
            $sev = if ((Test-TrustedSigner $sig) -and -not $isScriptHost) { 'MEDIUM' } else { 'HIGH' }
            $mode = if ($w.Affinity -eq 0x11) { 'WDA_EXCLUDEFROMCAPTURE' } else { 'WDA_MONITOR' }
            Add-Finding $sev 'Overlay' "Fereastra ascunsa de capturi (stream-proof): $pname" "$mode - fereastra apare pe monitor dar NU in OBS/Discord/screenshot. Semnatura: $($sig.Status) $($sig.Signer)" $ev
        }

        $ex = [long]$w.ExStyle
        $isOverlay = (($ex -band $WS_EX_TOPMOST) -ne 0) -and (($ex -band $WS_EX_LAYERED) -ne 0) -and (($ex -band $WS_EX_TRANSPARENT) -ne 0)
        if (-not $isOverlay) { continue }
        $covers = $false
        if ($gameWin) {
            $ix = [Math]::Max(0, [Math]::Min($w.Right, $gameWin.Right) - [Math]::Max($w.Left, $gameWin.Left))
            $iy = [Math]::Max(0, [Math]::Min($w.Bottom, $gameWin.Bottom) - [Math]::Max($w.Top, $gameWin.Top))
            $gArea = [double](($gameWin.Right - $gameWin.Left) * ($gameWin.Bottom - $gameWin.Top))
            if ($gArea -gt 0) { $covers = (($ix * $iy) / $gArea) -ge 0.5 }
        }
        $sig = Get-Signer $ppath
        $isHost = $false
        foreach ($h in $OverlayHosts) { if ($pname -like "$h*") { $isHost = $true } }
        if ($isScriptHost -or -not (Test-TrustedSigner $sig)) {
            $sev = if ($covers -or $isScriptHost) { 'HIGH' } else { 'MEDIUM' }
            Add-Finding $sev 'Overlay' "Overlay transparent click-through de la program nesemnat/necunoscut: $pname" ("Fereastra topmost+layered+transparent (tipic ESP/meniu extern). Acopera FiveM: {0}. Semnatura: {1} {2}" -f $covers, $sig.Status, $sig.Signer) $ev
        } elseif ($covers -and $isHost) {
            Add-Finding LOW 'Overlay' "Overlay legit peste joc: $pname" 'Overlay-ul unei aplicatii semnate acopera FiveM. Normal daca userul foloseste overlay-ul; daca nu, cere-i sa inchida aplicatia si verifica daca dispare ceva de pe ecran (hijack).' $ev
        } elseif ($covers) {
            Add-Finding MEDIUM 'Overlay' "Overlay peste joc de la aplicatie semnata (nu e overlay cunoscut): $pname" 'Verificare manuala recomandata.' $ev
        }
    }
}

# ============================================================================
#  4b. HANDLES TO THE GAME - an external cheat must open FiveM with memory rights
# ============================================================================
Invoke-Section 'Programe cu acces la memoria FiveM (cheat-uri externe)' {
    $targets = @($FiveMPids) + @($DevHandleTarget)
    $targets = @($targets | Where-Object { $_ } | Select-Object -Unique)
    if ($targets.Count -eq 0) { $Notes.Add('FiveM nu ruleaza: nu se pot verifica programele externe care citesc memoria jocului.'); return }
    $hits = [ReignPcCheck.Native]::FindHandlesTo([int[]]$targets)
    $seen = @{}
    $trustedOwners = New-Object System.Collections.Generic.HashSet[string]
    foreach ($h in $hits) {
        $parts = $h.Split('|'); $owner = [int]$parts[0]; $acc = [uint32]$parts[2]
        if ($targets -contains $owner) { continue }
        $op = $ProcById[$owner]
        $oname = if ($op) { $op.Name } else { "PID $owner" }
        $opath = if ($op -and $op.ExecutablePath) { $op.ExecutablePath } else { [string][ReignPcCheck.Native]::GetProcessPath($owner) }
        # FiveM's own launcher / helper processes
        if ($oname -match '(?i)^FiveM' -and $opath -match '(?i)\\FiveM\.app\\|\\FiveM\\') { continue }
        # core Windows processes, only when they really live in the Windows folder
        if ($oname -in 'csrss.exe', 'lsass.exe', 'svchost.exe', 'wininit.exe', 'services.exe', 'smss.exe', 'WmiPrvSE.exe', 'audiodg.exe' -and $opath -match '(?i)^[a-z]:\\windows\\') { continue }
        $memRights = (($acc -band 0x3A) -ne 0) -or (($acc -band 0x1F0FFF) -eq 0x1F0FFF)
        if (-not $memRights) { continue }
        if ($seen.ContainsKey($owner)) { continue }; $seen[$owner] = 1
        $rights = @()
        if ($acc -band 0x10) { $rights += 'CITIRE memorie' }
        if ($acc -band 0x20) { $rights += 'SCRIERE memorie' }
        if ($acc -band 0x08) { $rights += 'VM_OPERATION' }
        if ($acc -band 0x02) { $rights += 'CREATE_THREAD (injectie)' }
        $sig = Get-Signer $opath
        $isScript = $oname -and ($ScriptHosts -contains $oname.ToLowerInvariant())
        if ((Test-TrustedSigner $sig) -and -not $isScript) { [void]$trustedOwners.Add("$oname ($($sig.Signer))"); continue }
        $sev = if (-not $opath -or $sig.Status -ne 'Valid' -or $isScript -or ($acc -band 0x20) -or (Find-Keyword "$oname $opath")) { 'HIGH' } else { 'MEDIUM' }
        Add-Finding $sev 'Extern' "Program cu acces la memoria FiveM: $oname (PID $owner)" ("Tine un handle deschis catre joc cu drepturi: {0}. Asa functioneaza un cheat extern (ESP/aimbot citit direct din memorie). Semnatura: {1} {2}" -f ($rights -join ', '), $sig.Status, $sig.Signer) ("{0} | access=0x{1:X}" -f $opath, $acc)
        $MemSuspectPids[$owner] = "tine handle catre memoria jocului ($oname)"
        $wrGame = ($acc -band 0x28) -ne 0   # VM_WRITE / CREATE_THREAD
        Add-Signal $owner $(if ($wrGame) { 5 } else { 4 }) ("tine handle catre memoria jocului ({0})" -f ($rights -join ', '))
    }
    if ($trustedOwners.Count -gt 0) {
        Add-Finding INFO 'Extern' 'Aplicatii semnate cu handle catre FiveM' 'Normal pentru antivirus, Discord, Steam, NVIDIA, overlay-uri.' (($trustedOwners | Sort-Object) -join "`n")
    }
}

# ============================================================================
#  5. MODULES injected into FiveM and into legit overlay / recording apps
# ============================================================================
Invoke-Section 'DLL-uri injectate (FiveM, NVIDIA, Medal, OBS, Discord, Steam)' {
    $targets = @()
    foreach ($p in $ProcById.Values) {
        $n = $p.Name -replace '\.exe$', ''
        $isHost = $false
        foreach ($h in $OverlayHosts) { if ($n -like "$h*") { $isHost = $true } }
        if ($FiveMPids -contains [int]$p.ProcessId) { $targets += [pscustomobject]@{ P = $p; Kind = 'FiveM' } }
        elseif ($isHost) { $targets += [pscustomobject]@{ P = $p; Kind = 'Overlay' } }
    }
    $gtaDir = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Rockstar Games\Grand Theft Auto V' -Name InstallFolder -ErrorAction SilentlyContinue).InstallFolder
    foreach ($t in $targets) {
        $p = $t.P
        $exe = $p.ExecutablePath
        if (-not $exe) { continue }
        $roots = @((Split-Path $exe -Parent))
        if ($exe -match '(?i)^(.*\\FiveM\.app)\\') { $roots += $Matches[1] }
        if ($exe -match '(?i)^(.*\\(NVIDIA Corporation|Medal|obs-studio|Discord[^\\]*|Steam|Overwolf))\\') { $roots += $Matches[1] }
        if ($t.Kind -eq 'FiveM' -and $gtaDir) { $roots += $gtaDir.TrimEnd('\') }
        if ($t.Kind -eq 'FiveM' -and $NoGameMemory) { continue }

        # ntdll keeps the last unloaded DLLs of every process: catches a cheat injected and then
        # unloaded (ejected) before the check, even if its file was deleted.
        $ul = [ReignPcCheck.Native]::GetUnloadedModules([int]$p.ProcessId)
        foreach ($u in @($ul)) {
            if (-not $u) { continue }
            $un = $u.Split('|')[0]
            $kw = Find-Keyword $un
            if ($kw) {
                Add-Finding HIGH 'Unload' "DLL suspect incarcat si DESCARCAT din $($p.Name): $un" "Potrivire '$($kw.Word)'. Urma ramasa in lista de unload a procesului." $un
            } elseif ($t.Kind -eq 'FiveM' -and -not (Test-KnownDllName $un $roots)) {
                Add-Finding HIGH 'Unload' "DLL necunoscut incarcat si descarcat din $($p.Name): $un" 'DLL-ul nu exista in Windows si nici in folderul aplicatiei: a fost injectat, apoi scos (unload) si probabil sters inainte de verificare.' $un
            }
        }

        try { $mods = (Get-Process -Id $p.ProcessId -ErrorAction Stop).Modules } catch {
            $Notes.Add("Nu s-au putut citi modulele pentru $($p.Name) (proces protejat).")
            continue
        }
        Write-Host ("      {0} ({1} module)" -f $p.Name, @($mods).Count) -ForegroundColor DarkGray
        foreach ($m in $mods) {
            $f = $m.FileName
            if (-not $f) { continue }
            if ($f -match '(?i)^[a-z]:\\windows\\') { continue }
            $inRoot = $false
            foreach ($r in $roots) { if ($f.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) { $inRoot = $true } }
            $kw = Find-Keyword $f
            # signature only where it changes the verdict (outside the app's own folder)
            $sig = if ($kw -or $inRoot) { $null } else { Get-Signer $f }
            if ($kw) {
                Add-Finding HIGH 'Injectie' "DLL suspect in $($p.Name): $($m.ModuleName)" "Potrivire '$($kw.Word)'." $f
                Add-Signal ([int]$p.ProcessId) 5 "DLL de cheat incarcat: $($m.ModuleName) ('$($kw.Word)')"
            } elseif (-not $inRoot -and $sig.Status -ne 'Valid') {
                $why = if ($t.Kind -eq 'FiveM') { 'DLL nesemnat incarcat in procesul jocului din afara folderului FiveM/GTA.' } else { 'DLL nesemnat incarcat intr-o aplicatie legit de overlay/inregistrare: metoda tipica de hijack al overlay-ului (desenare ESP prin NVIDIA/Medal/OBS/Discord).' }
                Add-Finding HIGH 'Injectie' "DLL nesemnat in $($p.Name): $($m.ModuleName)" $why "$f | semnatura: $($sig.Status)"
                Add-Signal ([int]$p.ProcessId) 4 "DLL nesemnat injectat: $($m.ModuleName)"
            } elseif (-not $inRoot -and -not (Test-TrustedSigner $sig) -and $t.Kind -eq 'FiveM') {
                Add-Finding LOW 'Injectie' "DLL semnat de terti in FiveM: $($m.ModuleName)" "Semnat de: $($sig.Signer). De obicei overlay-uri (RTSS, etc.)." $f
            }
        }
    }
}

# ============================================================================
#  5b. INJECTED CODE IN MEMORY (metadata only, never a dump, never the game)
#  A fileless / manual-mapped cheat has no DLL on disk: it lives as anonymous
#  executable memory inside another process. This reads only the SHAPE of memory
#  (how many executable regions have no file behind them, how many are RWX, and
#  threads that start inside such memory) - never the bytes. Almost every normal
#  app (browsers, Discord, Spotify, .NET) has some RWX/JIT memory, so this runs
#  ONLY on processes already flagged suspicious for another reason, as corroboration.
#  The FiveM/GTA process itself is never opened here (anti-cheat ban risk).
# ============================================================================
Invoke-Section 'Cod injectat in memorie (doar procese deja suspecte, fara dump)' {
    $scanned = 0
    $exclude = @{}; foreach ($g in $FiveMPids) { $exclude[[int]$g] = 1 }; $exclude[$PID] = 1
    foreach ($pid0 in @($MemSuspectPids.Keys)) {
        if ($exclude.ContainsKey([int]$pid0)) { continue }
        $pp = $ProcById[[int]$pid0]
        $pname = if ($pp) { $pp.Name } else { "PID $pid0" }
        $reason = $MemSuspectPids[$pid0]
        $r = $null; try { $r = [ReignPcCheck.Native]::ScanInjected([int]$pid0) } catch { }
        if (-not $r) { $Notes.Add("Memoria procesului $pname nu a putut fi citita (proces protejat sau inchis)."); continue }
        $scanned++
        $f = $r.Split('|')
        $privExec = [int]$f[0]; $privKb = [int]$f[1]; $rwx = [int]$f[2]; $bigKb = [int]$f[3]; $injThr = [int]$f[4]; $totThr = [int]$f[5]; $smp = $f[6]
        if ($privExec -eq 0 -and $rwx -eq 0 -and $injThr -eq 0) { continue }
        $ppath = if ($pp) { $pp.ExecutablePath } else { '' }
        $holdsGame = $reason -match 'handle catre memoria jocului'
        # injected thread in unbacked memory is the strongest signal; a handle to the game + injected code is a near-certain external cheat
        $sev = if ($injThr -gt 0 -or $holdsGame) { 'HIGH' } else { 'MEDIUM' }
        $what = @()
        if ($injThr -gt 0) { $what += "$injThr thread-uri pornite din memorie fara fisier (cod injectat care ruleaza acum)" }
        if ($privExec -gt 0) { $what += "$privExec regiuni executabile fara fisier pe disc ($privKb KB, cea mai mare $bigKb KB)" }
        if ($rwx -gt 0) { $what += "$rwx regiuni scriabile+executabile (RWX)" }
        Add-Finding $sev 'Injectie' "Cod in memorie fara fisier in $pname" ("Procesul e deja suspect ($reason), iar in memoria lui exista cod care nu vine din niciun fisier de pe disc: {0}. Asa arata un cheat manual-mapat (fara DLL pe disc). Nu s-a citit continutul memoriei, doar structura ei." -f ($what -join '; ')) ("$ppath | $totThr thread-uri total; exemple regiuni: $smp")
        if ($injThr -gt 0) { Add-Signal ([int]$pid0) 4 "$injThr thread-uri pornite din memorie fara fisier" }
        elseif ($privExec -gt 0 -or $rwx -gt 0) { Add-Signal ([int]$pid0) 1 'regiuni executabile anonime / RWX in memorie' }
    }
    Add-Finding INFO 'Injectie' 'Cod injectat in memorie analizat' ("Scanate {0} procese deja suspecte (regiuni executabile fara fisier, RWX, thread-uri injectate - doar structura, fara continut). Jocul nu este scanat aici, ca sa nu existe risc de ban." -f $scanned)
}

# ============================================================================
#  5c. BEHAVIOURAL SCORE - fuse the weak signals gathered on each live process.
#  Catches a custom cheat that matches no hash/keyword but still behaves like one:
#  several independent signs on the SAME process add up to a verdict.
# ============================================================================
Invoke-Section 'Scor comportamental per proces (semnale cumulate)' {
    $rows = @()
    foreach ($pid0 in @($ProcSignals.Keys)) {
        $sigs = $ProcSignals[$pid0]
        if ($sigs.Count -lt 2) { continue }   # a single sign is already its own finding; fuse only combinations
        $total = 0; foreach ($s in $sigs) { $total += [int]$s.W }
        if ($total -lt 4) { continue }
        $pp = $ProcById[[int]$pid0]
        $rows += [pscustomobject]@{
            Pid = [int]$pid0
            Name = $(if ($pp) { $pp.Name } else { "PID $pid0" })
            Path = $(if ($pp) { [string]$pp.ExecutablePath } else { '' })
            Total = $total
            Labels = (($sigs | ForEach-Object { "+$($_.W) $($_.Label)" }) -join '; ')
        }
    }
    foreach ($r in @($rows | Sort-Object Total -Descending)) {
        $sev = if ($r.Total -ge 6) { 'HIGH' } else { 'MEDIUM' }
        Add-Finding $sev 'Scor' "Profil de risc: $($r.Name) (scor $($r.Total))" ("Mai multe semne de cheat pe ACELASI proces, chiar daca niciunul singur nu e dovada: $($r.Labels). Cu cat scorul e mai mare, cu atat e mai probabil un cheat - inclusiv unul custom, fara semnatura cunoscuta.") ("$($r.Path) | PID $($r.Pid) | scor $($r.Total)")
    }
    Add-Finding INFO 'Scor' 'Scor comportamental calculat' ("{0} procese active au adunat cel putin doua semne. Scorul fuzioneaza semnalele slabe (nesemnat, folder de user, handle pe joc, DLL injectat, cod anonim in memorie) ca sa prinda si cheat-urile custom." -f $rows.Count)
}

# ============================================================================
#  6. FiveM / GTA install (plugins, proxy DLLs, mods)
# ============================================================================
Invoke-Section 'Instalare FiveM (plugins, DLL proxy, mods)' {
    $candidates = @((Join-Path $env:LOCALAPPDATA 'FiveM\FiveM.app'))
    if ($DevFiveMApp) { $candidates += $DevFiveMApp }   # test fixture only
    foreach ($d in $FixedDrives) { $candidates += (Join-Path $d.DeviceID 'FiveM\FiveM.app') }
    foreach ($p in $ProcById.Values) { if ($p.ExecutablePath -match '(?i)^(.*\\FiveM\.app)\\') { $candidates += $Matches[1] } }
    $apps = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
    if (-not $apps) { $Notes.Add('Folderul FiveM.app nu a fost gasit.') }
    $script:FiveMApps = $apps
    # CitizenFX logs: only lines that name a known cheat are reported (no server names, no chat)
    foreach ($app in $apps) {
        $logDir = Join-Path $app 'logs'
        if (-not (Test-Path -LiteralPath $logDir)) { continue }
        $logs = Get-ChildItem -LiteralPath $logDir -Filter '*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since }
        $hitLines = @($logs | Select-String -Pattern $RxCheat -ErrorAction SilentlyContinue | Select-Object -First 10)
        foreach ($l in $hitLines) {
            $line = $l.Line.Trim(); if ($line.Length -gt 200) { $line = $line.Substring(0, 200) + '...' }
            Add-Finding MEDIUM 'FiveM' "Nume de cheat in logurile FiveM ($($l.Filename))" 'Linie din CitizenFX log care contine un nume de cheat (de verificat contextul).' $line
        }
    }
    $proxyNames = @('dinput8.dll', 'dxgi.dll', 'd3d11.dll', 'd3d9.dll', 'version.dll', 'winmm.dll', 'xinput1_3.dll', 'xinput1_4.dll', 'dsound.dll', 'winhttp.dll', 'opengl32.dll')
    foreach ($app in $apps) {
        $plugins = Join-Path $app 'plugins'
        if (Test-Path -LiteralPath $plugins) {
            Get-ChildItem -LiteralPath $plugins -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(dll|asi|lua)$' } | ForEach-Object {
                $vi = $_.VersionInfo
                if ($_.Extension -eq '.dll' -and "$($vi.ProductName) $($vi.FileDescription)" -match '(?i)ReShade') {
                    $sg = Get-Signer $_.FullName
                    Add-Finding MEDIUM 'FiveM' "ReShade activ in FiveM: $($_.Name)" ("DLL-ul se prezinta ca ReShade ($($vi.ProductName) $($vi.ProductVersion); semnatura: $($sg.Status) $($sg.Signer)). Se incarca in joc: de verificat daca serverul permite ReShade si ca e ReShade original (un cheat poate copia numele).") $_.FullName $_.LastWriteTime
                } elseif ($_.Name -match '(?i)^NVE[^\\]*\.asi$' -and @(Get-ChildItem -LiteralPath (Join-Path $app 'mods') -Filter '*NVE*.rpf' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1).Count -gt 0) {
                    Add-Finding MEDIUM 'FiveM' "Mod grafic NaturalVision Evolved: $($_.Name)" 'ASI-ul modului NVE, insotit de fisierele NVE din mods. Mod grafic cunoscut; se incarca in joc, deci de verificat daca serverul il permite (un cheat poate copia numele, dar ar lipsi fisierele NVE).' $_.FullName $_.LastWriteTime
                } else {
                    Add-Finding HIGH 'FiveM' "Fisier in FiveM.app\plugins: $($_.Name)" 'Folderul plugins incarca DLL/ASI in joc (ReShade e singurul uz legit frecvent).' $_.FullName $_.LastWriteTime
                }
            }
        }
        $mods = Join-Path $app 'mods'
        if (Test-Path -LiteralPath $mods) {
            $mf = @(Get-ChildItem -LiteralPath $mods -Recurse -File -ErrorAction SilentlyContinue)
            if ($mf.Count -gt 0) { Add-Finding MEDIUM 'FiveM' "Folder mods contine $($mf.Count) fisiere" 'Mod-uri client (pot fi vizuale, dar si avantaje: no-fog, texturi transparente).' (($mf | Select-Object -First 15 | ForEach-Object Name) -join ', ') }
        }
        foreach ($pn in $proxyNames) {
            $f = Join-Path $app $pn
            if (Test-Path -LiteralPath $f) {
                $sig = Get-Signer $f
                if ($sig.Status -ne 'Valid' -or $sig.Signer -notmatch 'Microsoft') { Add-Finding HIGH 'FiveM' "DLL proxy in FiveM.app: $pn" "DLL cu nume de sistem langa FiveM (metoda de injectie). Semnatura: $($sig.Status) $($sig.Signer)" $f (Get-Item -LiteralPath $f).LastWriteTime }
            }
        }
        Get-ChildItem -LiteralPath $app -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(asi|lua)$' -or (Find-Keyword $_.Name) } | ForEach-Object {
            Add-Finding HIGH 'FiveM' "Fisier suspect in FiveM.app: $($_.Name)" '' $_.FullName $_.LastWriteTime
        }
    }
    $gtaDir = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Rockstar Games\Grand Theft Auto V' -Name InstallFolder -ErrorAction SilentlyContinue).InstallFolder
    if ($gtaDir -and (Test-Path -LiteralPath $gtaDir)) {
        Get-ChildItem -LiteralPath $gtaDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.asi' -or $_.Name -match '(?i)^(dinput8|ScriptHookV|ScriptHookVDotNet\d?)\.dll$' -or (Find-Keyword $_.Name) } | ForEach-Object {
            Add-Finding INFO 'GTA' "Mod single-player in folderul GTA: $($_.Name)" 'FiveM nu incarca de obicei aceste fisiere; context pentru staff.' $_.FullName $_.LastWriteTime
        }
    }
}

# ============================================================================
#  6a. FiveM SESSIONS + GAME INTEGRITY
#      When was the game played, what started while it ran, and which game
#      files were changed (especially while playing).
# ============================================================================
Invoke-Section 'Sesiuni FiveM, procese pornite in timpul jocului, integritatea fisierelor jocului' {
    # GTA folder: registry (Rockstar launcher) or FiveM's own CitizenFX.ini (Steam / Epic installs)
    if (-not $script:GtaDir) {
        foreach ($app in $FiveMApps) {
            $ini = Join-Path $app 'CitizenFX.ini'
            if (Test-Path -LiteralPath $ini) {
                $line = (Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue) -match '^IVPath=' | Select-Object -First 1
                if ($line) { $p = ($line -replace '^IVPath=', '').Trim().TrimEnd('\'); if (Test-Path -LiteralPath $p) { $script:GtaDir = $p } }
            }
        }
    }

    # ---- sessions from CitizenFX logs: file name = start (UTC), last write = end ----
    $logStarts = @()
    foreach ($app in $FiveMApps) {
        Get-ChildItem -LiteralPath (Join-Path $app 'logs') -Filter 'CitizenFX_log_*.log' -File -ErrorAction SilentlyContinue | ForEach-Object {
            $start = $_.CreationTime
            if ($_.Name -match 'CitizenFX_log_(\d{4}-\d{2}-\d{2}T\d{6})') {
                try { $start = [datetime]::ParseExact($Matches[1], 'yyyy-MM-ddTHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal').ToLocalTime() } catch { }
            }
            $logStarts += $start
            if ($_.LastWriteTime -ge $Since) { $FiveMSessions.Add([pscustomobject]@{ Start = $start; End = $_.LastWriteTime; Source = 'CitizenFX log' }) }
        }
    }
    # ---- the session running right now ----
    $live = @($ProcById.Values | Where-Object { $_.Name -match '(?i)^FiveM(_.*)?\.exe$' -and $_.Started } | Sort-Object Started | Select-Object -First 1)
    if ($live) {
        $ls = $live[0].Started
        $cur = $FiveMSessions | Where-Object { [Math]::Abs(($_.Start - $ls).TotalMinutes) -le 3 } | Select-Object -First 1
        if ($cur) { $cur.End = Get-Date; $cur.Source = 'CitizenFX log + proces activ' }
        else { $FiveMSessions.Add([pscustomobject]@{ Start = $ls; End = (Get-Date); Source = 'proces activ' }) }
    }
    $script:FiveMLogStarts = $logStarts
    $played = ($FiveMSessions | ForEach-Object { ($_.End - $_.Start).TotalHours } | Measure-Object -Sum).Sum
    Add-Finding INFO 'FiveM' 'Sesiuni FiveM reconstituite' ("{0} sesiuni in ultimele {1} zile ({2:N1} ore de joc). Executiile sunt plasate fata de ele: inainte / in timpul / dupa joc." -f $FiveMSessions.Count, $LookbackDays, $played) (($FiveMSessions | Sort-Object Start -Descending | Select-Object -First 12 | ForEach-Object { '{0:yyyy-MM-dd HH:mm} - {1:HH:mm} ({2})' -f $_.Start, $_.End, $_.Source }) -join "`n")

    # ---- programs running NOW that started during the current session (or just before it) ----
    $curSession = $FiveMSessions | Where-Object { $_.Source -match 'proces activ' } | Select-Object -First 1
    if ($curSession) {
        # own process chain (PC Check, its console host and launcher) is excluded
        $self = New-Object System.Collections.Generic.HashSet[int]
        $cp = $PID; for ($i = 0; $i -lt 6 -and $cp -gt 4; $i++) { [void]$self.Add($cp); $pp = $ProcById[$cp]; if (-not $pp) { break }; $cp = $pp.ParentId }
        foreach ($p in $ProcById.Values) {
            if (-not $p.Started -or $self.Contains($p.ProcessId) -or $p.ParentId -eq $PID) { continue }   # PC Check itself and its own helpers
            $path = $p.ExecutablePath
            if (-not $path -or -not (Test-UserWritablePath $path) -or (Test-GamePath $path)) { continue }
            $mins = ($p.Started - $curSession.Start).TotalMinutes
            if ($mins -lt -15) { continue }
            $sig = Get-Signer $path
            if ($sig.Status -eq 'Valid') { continue }
            $rel = if ($mins -ge 0) { 'pornit la {0:N0} min DUPA FiveM' -f $mins } else { 'pornit cu {0:N0} min INAINTE de FiveM' -f (-$mins) }
            $kw = Find-Keyword "$path"
            $sev = if ($kw -and $kw.Severity -eq 'HIGH') { 'HIGH' } else { 'MEDIUM' }
            Add-Finding $sev 'Proces' "Program nesemnat activ in sesiunea FiveM curenta: $($p.Name)" "Ruleaza acum, $rel, dintr-o locatie a userului, fara semnatura de incredere ($($sig.Status) $($sig.Signer)). Un cheat extern/loader porneste de obicei imediat inainte sau dupa joc." "$path | PID $($p.ProcessId) | pornit $('{0:yyyy-MM-dd HH:mm:ss}' -f $p.Started)" $p.Started
        }
    }

    # ---- renamed / extra folders in FiveM.app that contain code ----
    $known = 'bin', 'citizen', 'crashes', 'data', 'logs', 'plugins', 'mods', 'cache', 'nui-storage'
    foreach ($app in $FiveMApps) {
        Get-ChildItem -LiteralPath $app -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $known -notcontains $_.Name.ToLowerInvariant() } | ForEach-Object {
            $files = @(Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force -ErrorAction SilentlyContinue)
            $code = @($files | Where-Object { $_.Extension -match '(?i)^\.(dll|asi|lua|exe)$' })
            $rpf = @($files | Where-Object { $_.Extension -eq '.rpf' })
            $isReshade = ($files | Where-Object { $_.Extension -match '(?i)^\.fxh?$' }).Count -gt 5 -and -not ($code | Where-Object { $_.Name -notmatch '(?i)^(dxgi|d3d11|d3d9|opengl32|reshade\d*)\.dll$' })
            $last = ($files | Measure-Object LastWriteTime -Maximum).Maximum
            if ($code.Count -gt 0 -and -not $isReshade) {
                Add-Finding MEDIUM 'FiveM' "Folder redenumit/extra cu cod in FiveM.app: $($_.Name)" "Contine $($code.Count) fisiere executabile/DLL/ASI/Lua. Redenumirea folderului plugins/mods inainte de check si inapoi dupa este o metoda de ascundere; FiveM incarca doar 'plugins' si 'mods'." (($code | Select-Object -First 10 | ForEach-Object Name) -join ', ') $last
            } elseif ($isReshade) {
                Add-Finding LOW 'FiveM' "ReShade dezactivat prin redenumire: $($_.Name)" 'Folder cu shadere ReShade (.fx) si dxgi.dll, scos din plugins (nu este incarcat). De verificat daca serverul permite ReShade; daca folderul revine in plugins, se incarca in joc.' (($code | ForEach-Object Name) -join ', ') $last
            } elseif ($rpf.Count -gt 0) {
                Add-Finding LOW 'FiveM' "Mod-uri dezactivate prin redenumire: $($_.Name)" "$($rpf.Count) arhive .rpf scoase din 'mods' (nu sunt incarcate acum)." (($rpf | Select-Object -First 10 | ForEach-Object Name) -join ', ') $last
            }
        }
    }

    # ---- game files changed recently; changes WHILE playing are the strongest signal ----
    # Updates change many files at once (clusters are ignored); a lone changed file is not an update.
    $roots = @()
    # FiveM.app: only the game's own code (root files, bin, citizen); plugins/mods/renamed folders are reported above
    foreach ($app in $FiveMApps) { $roots += [pscustomobject]@{ Dir = $app; Label = 'FiveM.app'; Include = ('(?i)^' + [regex]::Escape($app) + '\\((bin|citizen)\\.*|[^\\]+)$'); Skip = '(?i)\\(CitizenFX|desktop)\.ini$|\\thumbs\.db$|\.(log|dmp|png|jpg)$' } }
    if ($GtaDir) { $roots += [pscustomobject]@{ Dir = $GtaDir; Label = 'GTA V'; Include = '.'; Skip = '(?i)\\(Installers|Redistributables|_CommonRedist|ReadMe)(\\|$)|\.(log|txt)$' } }
    foreach ($r in $roots) {
        $changed = @(Get-ChildItem -LiteralPath $r.Dir -Recurse -Depth 4 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since -and $_.FullName -match $r.Include -and $_.FullName -notmatch $r.Skip })
        if ($changed.Count -eq 0) { continue }
        $buckets = $changed | Group-Object { $_.LastWriteTime.ToString('yyyyMMddHH') + [string][int]($_.LastWriteTime.Minute / 10) }
        $single = @($buckets | Where-Object { $_.Count -lt 15 } | ForEach-Object { $_.Group })
        $updates = @($buckets | Where-Object { $_.Count -ge 15 })
        if ($updates.Count -gt 0) { Add-Finding INFO 'FiveM' "Update-uri $($r.Label) detectate" ("{0} grupuri de fisiere modificate simultan (update al jocului / launcher-ului), ignorate." -f $updates.Count) }
        foreach ($fi in $single) {
            $isCode = $fi.Extension -match '(?i)^\.(dll|asi|exe|lua|rpf|ytd|meta|dat|ini|xml)$'
            if (-not $isCode) { continue }
            $rel = Get-SessionRelation @($fi.LastWriteTime)
            $created = $fi.CreationTime -ge $Since
            $what = if ($created) { 'adaugat' } else { 'modificat' }
            $sev = if ($rel -and $rel.Kind -eq 'during' -and $fi.Extension -match '(?i)^\.(dll|asi|exe|lua)$') { 'HIGH' } elseif ($rel -and $rel.Kind -eq 'during') { 'MEDIUM' } elseif ($fi.Extension -match '(?i)^\.(dll|asi|exe|lua)$') { 'MEDIUM' } else { 'LOW' }
            $sig = if ($fi.Extension -match '(?i)^\.(dll|exe|asi)$') { Get-Signer $fi.FullName } else { $null }
            $sigTxt = if ($sig) { " Semnatura: $($sig.Status) $($sig.Signer)." } else { '' }
            if ($sig -and (Test-TrustedSigner $sig) -and $sev -ne 'HIGH') { $sev = 'LOW' }
            $relTxt = if ($rel) { " Fisier $what $($rel.Text -replace '^rulat ', '')." } else { '' }
            Add-Finding $sev $(if ($r.Label -eq 'GTA V') { 'GTA' } else { 'FiveM' }) "Fisier $what in $($r.Label): $($fi.Name)" ("Fisier al jocului {0} in perioada verificata, separat de update-uri.{1}{2}" -f $what, $relTxt, $sigTxt) $fi.FullName $fi.LastWriteTime
        }
    }
}

# ============================================================================
#  6b. CRASH DUMPS + WINDOWS ERROR REPORTING - modules present when the game crashed
#      (cheats crash the game often; the dump keeps the DLL name after deletion)
# ============================================================================
function Get-ForeignModuleSeverity([string]$Path) {
    if ([string]::IsNullOrEmpty($Path)) { return $null }
    $p = $Path -replace '^\\\\\?\\', ''
    if ($p -match '(?i)\\(WINDOWS|PROGRAM FILES|PROGRAM FILES \(X86\)|FIVEM\.APP)\\') { return $null }
    if ($GtaDir -and $p.StartsWith($GtaDir, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    $leaf = Split-Path $p -Leaf
    if ($leaf -match $KnownHookDlls) { return $null }
    if (Find-Keyword $p) { return 'HIGH' }
    if ($p -notmatch '(?i)\.(dll|asi)$') { return $null }
    if (Test-Path -LiteralPath $p) {
        if (Test-TrustedSigner (Get-Signer $p)) { return $null }
        return 'MEDIUM'
    }
    'HIGH'   # foreign DLL that no longer exists on disk
}

Invoke-Section 'Crash-uri FiveM si rapoarte WER (DLL-uri prezente la crash)' {
    $cutoff = $CheckStart.AddDays( - [Math]::Max($LookbackDays, 30))
    foreach ($app in $FiveMApps) {
        $cd = Join-Path $app 'crashes'
        if (-not (Test-Path -LiteralPath $cd)) { continue }
        $dumps = Get-ChildItem -LiteralPath $cd -Filter '*.dmp' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cutoff } | Sort-Object LastWriteTime -Descending | Select-Object -First 25
        foreach ($dmp in $dumps) {
            try { $mods = [ReignPcCheck.Native]::MinidumpModules($dmp.FullName) } catch { continue }
            foreach ($m in $mods) {
                $sev = Get-ForeignModuleSeverity $m
                if ($sev) {
                    $state = if (Test-Path -LiteralPath $m) { 'exista' } else { 'STERS' }
                    Add-Finding $sev 'Crash' "DLL strain in crash dump FiveM: $(Split-Path $m -Leaf)" "Era incarcat in joc la crash ($($dmp.Name)); fisierul $state." $m $dmp.LastWriteTime
                }
            }
        }
    }
    $werDirs = @("$env:ProgramData\Microsoft\Windows\WER\ReportArchive", "$env:ProgramData\Microsoft\Windows\WER\ReportQueue",
        "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportArchive", "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportQueue")
    foreach ($wd in $werDirs) {
        if (-not (Test-Path -LiteralPath $wd)) { continue }
        $reports = Get-ChildItem -LiteralPath $wd -Filter 'Report.wer' -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cutoff }
        foreach ($r in $reports) {
            try { $txt = [IO.File]::ReadAllText($r.FullName) } catch { continue }
            $appPath = if ($txt -match '(?m)^AppPath=(.+)$') { $Matches[1].Trim() } else { '' }
            if (-not $appPath) { continue }
            Add-ExecTrace $appPath 'WER' $r.LastWriteTime
            if ($appPath -match '(?i)\\FiveM|GTA5\.exe$|GTAProcess') {
                foreach ($mm in [regex]::Matches($txt, '(?m)^LoadedModule\[\d+\]=(.+)$')) {
                    $m = $mm.Groups[1].Value.Trim()
                    $sev = Get-ForeignModuleSeverity $m
                    if ($sev) { Add-Finding $sev 'Crash' "DLL strain in raport de crash FiveM (WER): $(Split-Path $m -Leaf)" 'Windows Error Reporting a salvat lista de module de la crash-ul jocului.' $m $r.LastWriteTime }
                }
            }
        }
    }
}

# ============================================================================
#  7. EXECUTION HISTORY - BAM (runs + deleted executables)
# ============================================================================
Invoke-Section 'Istoric executie BAM (programe rulate si sterse)' {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    if (-not (Test-Path $root)) { $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings' }
    if (-not (Test-Path $root)) { $Notes.Add('BAM indisponibil pe acest sistem.'); return }
    $count = 0
    try { $sidKeys = @(Get-ChildItem $root -ErrorAction Stop) } catch {
        $Notes.Add('BAM nu poate fi citit (necesita Administrator).'); return
    }
    foreach ($sidKey in $sidKeys) {
        $props = Get-ItemProperty -LiteralPath $sidKey.PSPath -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -notmatch '^\\Device\\') { continue }
            $bytes = $prop.Value -as [byte[]]
            if (-not $bytes -or $bytes.Length -lt 8) { continue }
            $ft = [BitConverter]::ToInt64($bytes, 0)
            if ($ft -lt $SinceFt) { continue }
            $when = [DateTime]::FromFileTime($ft)
            $path = Convert-DevicePath $prop.Name
            $count++
            Add-ExecTrace $path 'BAM' $when
        }
    }
    Add-Finding INFO 'Executie' 'BAM analizat' "$count executii in ultimele $LookbackDays zile."
}

# ============================================================================
#  8. PREFETCH (runs, loaded files, deleted executables, cleared prefetch)
# ============================================================================
Invoke-Section 'Prefetch (executii, fisiere incarcate, prefetch golit)' {
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    try { $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.pf' -File -ErrorAction Stop) } catch {
        $Notes.Add('Prefetch nu poate fi citit (necesita Administrator).'); return
    }
    $script:PrefetchCount = $files.Count
    if ($files.Count -eq 0) { Add-Finding HIGH 'Anti-forensic' 'Folderul Prefetch este gol' 'Prefetch a fost sters sau dezactivat.'; return }
    $oldest = ($files | Sort-Object LastWriteTime | Select-Object -First 1).LastWriteTime
    if ($files.Count -lt 40) { Add-Finding MEDIUM 'Anti-forensic' "Prefetch foarte mic ($($files.Count) fisiere)" 'Un sistem folosit normal are sute de intrari. Posibil golit.' '' $oldest }
    if ($BootTime -and ((Get-Date) - $oldest).TotalDays -lt 1 -and ((Get-Date) - $BootTime).TotalDays -lt 30) {
        if ($script:FreshReinstall) {
            Add-Finding INFO 'Anti-forensic' 'Prefetch incepe de la reinstalare' 'Cea mai veche intrare e de dupa instalarea Windows: normal pe un sistem reinstalat recent (vezi "Windows reinstalat recent").' '' $oldest
        } else {
            Add-Finding MEDIUM 'Anti-forensic' 'Prefetch incepe de azi' 'Cea mai veche intrare are sub 24h: probabil golit recent.' '' $oldest
        }
    }
    $parsed = 0
    foreach ($f in $files) {
        if ($f.LastWriteTime -lt $Since) { continue }
        $pi = [ReignPcCheck.Native]::ParsePrefetch($f.FullName)
        if ($pi.Error) { continue }
        $parsed++
        $last = $f.LastWriteTime
        if ($pi.RunTimes.Count -gt 0) { $last = [DateTime]::FromFileTime(($pi.RunTimes | Measure-Object -Maximum).Maximum) }
        # ExeName in the .pf header is truncated to 29 chars, so fall back to a prefix match
        $exePath = $pi.Files | Where-Object { $_ -match ('\\' + [regex]::Escape($pi.ExeName) + '$') } | Select-Object -First 1
        if (-not $exePath) {
            $exePath = $pi.Files | Where-Object { $_ -match '(?i)\.exe$' -and (Split-Path $_ -Leaf).StartsWith($pi.ExeName, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
        }
        $realPath = if ($exePath) { Convert-DevicePath $exePath } else { $pi.ExeName }
        Add-ExecTrace $realPath 'Prefetch' $last
        # every one of the last 8 run times: needed to place runs against FiveM sessions
        foreach ($rt in $pi.RunTimes) { if ($rt -gt 0) { Add-ExecTrace $realPath 'Prefetch' ([DateTime]::FromFileTime($rt)) } }
        # cmd / PowerShell / script hosts: their .pf file list keeps the scripts and programs they
        # touched, also when the program was started from a console (no Explorer trace at all)
        if ($pi.ExeName -match '(?i)^(CMD|POWERSHELL|PWSH|CONHOST|WSCRIPT|CSCRIPT|MSHTA|OPENCONSOLE|WINDOWSTERMINAL)\.EXE$') {
            foreach ($lf in $pi.Files) {
                if ($lf -notmatch '(?i)\.(exe|bat|cmd|ps1|vbs|js|ahk|dll|sys)$') { continue }
                $lp = Convert-DevicePath $lf
                if ($lp -match '^[A-Za-z]:\\' -and -not (Test-UserWritablePath $lp)) { continue }
                $ShellLaunched.Add([pscustomobject]@{ Host = $pi.ExeName.ToLowerInvariant(); Path = $lp; Last = $last; Runs = @($pi.RunTimes | Where-Object { $_ -gt 0 } | ForEach-Object { [DateTime]::FromFileTime($_) }) })
            }
        }
        if ($pi.ExeName -match '(?i)^FIVEM_.*GTAPROCESS\.EXE$') { foreach ($rt in $pi.RunTimes) { if ($rt -gt 0) { $FiveMGameStarts.Add([DateTime]::FromFileTime($rt)) } } }
        # Files loaded by ANY process: a cheat DLL/driver name shows up here even after deletion
        foreach ($lf in $pi.Files) {
            if ($lf -match '(?i)\.(dll|sys|asi|lua|ahk)$') {
                $k2 = Find-Keyword (Split-Path $lf -Leaf)
                if ($k2) { Add-Finding $k2.Severity 'Executie' "$($pi.ExeName) a incarcat un fisier suspect" "Potrivire '$($k2.Word)' ($($k2.Kind)), conform Prefetch." (Convert-DevicePath $lf) $last }
            }
        }
        # FiveM / GTA process that loaded DLLs from outside the game, Windows and Program Files
        if ($pi.ExeName -match '(?i)^FIVEM_|^GTA5\.EXE') {
            foreach ($lf in $pi.Files) {
                if ($lf -notmatch '(?i)\.(dll|asi)$') { continue }
                $lp = Convert-DevicePath $lf
                if ($lp -match '(?i)\\(WINDOWS|PROGRAM FILES|PROGRAM FILES \(X86\)|PROGRAMDATA\\NVIDIA|FIVEM\.APP|GRAND THEFT AUTO V|GTAV|STEAMAPPS|EPIC GAMES|ROCKSTAR GAMES)\\') { continue }
                if ($GtaDir -and $lp.StartsWith($GtaDir, [StringComparison]::OrdinalIgnoreCase)) { continue }
                # FiveM's built-in CEF/Chromium browser (FiveM_ChromeBrowser) unpacks the Widevine DRM
                # module and other Chromium components into a CHROMIUM_CHROME_UNPACKER temp folder.
                # This is normal browser behavior, not an injected cheat DLL.
                if ($lp -match '(?i)\\CHROMIUM_CHROME_UNPACKER') { continue }
                $exists = Test-Path -LiteralPath $lp
                if ($exists -and (Test-TrustedSigner (Get-Signer $lp))) { continue }   # Discord/Medal/RTSS hooks etc.
                $sev = if ($lp -match '(?i)\\USERS\\[^\\]+\\(DOWNLOADS|DESKTOP|DOCUMENTS|APPDATA\\LOCAL\\TEMP)\\' -or -not $exists) { 'HIGH' } else { 'MEDIUM' }
                $state = if ($exists) { 'exista' } else { 'STERS' }
                Add-Finding $sev 'Injectie' "FiveM a incarcat un DLL din afara jocului: $(Split-Path $lp -Leaf)" "Prefetch-ul procesului de joc ($($pi.ExeName)) contine DLL-ul; fisierul $state." $lp $last
            }
        }
    }
    Add-Finding INFO 'Executie' 'Prefetch analizat' "$($files.Count) fisiere .pf, $parsed din ultimele $LookbackDays zile analizate."
}

# ============================================================================
#  8b. MORE EXECUTION ARTIFACTS (each one survives deleting the file)
# ============================================================================
function Convert-Rot13([string]$s) {
    $sb = New-Object System.Text.StringBuilder $s.Length
    foreach ($c in $s.ToCharArray()) {
        if ($c -cmatch '[a-m]' -or $c -cmatch '[A-M]') { [void]$sb.Append([char]([int]$c + 13)) }
        elseif ($c -cmatch '[n-z]' -or $c -cmatch '[N-Z]') { [void]$sb.Append([char]([int]$c - 13)) }
        else { [void]$sb.Append($c) }
    }
    $sb.ToString()
}

Invoke-Section 'Alte urme de executie (PCA, UserAssist, MuiCache, AppCompat, ShimCache)' {
    # PCA - Program Compatibility Assistant (Windows 11 22H2+): programs started from Explorer, UTC time
    $pcaDir = Join-Path $env:SystemRoot 'appcompat\pca'
    foreach ($pf in 'PcaAppLaunchDic.txt', 'PcaGeneralDb0.txt', 'PcaGeneralDb1.txt') {
        $fp = Join-Path $pcaDir $pf
        if (-not (Test-Path -LiteralPath $fp)) { continue }
        try { $bytes = [IO.File]::ReadAllBytes($fp) } catch { $Notes.Add("PCA $pf nu poate fi citit."); continue }
        $isUtf16 = $bytes.Length -gt 3 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or $bytes[1] -eq 0 -or $bytes[3] -eq 0)
        $text = if ($isUtf16) { [Text.Encoding]::Unicode.GetString($bytes) } else { [Text.Encoding]::Default.GetString($bytes) }
        foreach ($line in ($text -split "`r?`n")) {
            $path = $null
            if ($line -match '(?i)([a-z]:\\[^|]+?\.exe)') { $path = $Matches[1] }
            elseif ($line -match '(?i)(%[a-z0-9_()]+%\\[^|]+?\.exe)') { $path = [Environment]::ExpandEnvironmentVariables($Matches[1]) }
            if (-not $path) { continue }
            $when = $null
            if ($line -match '(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') {
                try { $when = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal) } catch { }
            }
            if ($when -and $when -lt $Since) { continue }
            Add-ExecTrace $path 'PCA' $when
        }
    }

    # UserAssist - GUI programs launched by the user (ROT13 names, last run time)
    $kf = @{
        '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $env:SystemRoot
        '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = "$env:SystemRoot\System32"
        '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}' = "$env:SystemRoot\SysWOW64"
        '{6D809377-6AF0-444B-8957-A3773F02200E}' = $env:ProgramFiles
        '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}
        '{374DE290-123F-4565-9164-39C4925E467B}' = (Join-Path $env:USERPROFILE 'Downloads')
        '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}' = (Join-Path $env:USERPROFILE 'Desktop')
    }
    $skip = 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider'
    Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist' -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty -LiteralPath (Join-Path $_.PSPath 'Count') -ErrorAction SilentlyContinue
        if (-not $props) { return }
        foreach ($pr in $props.PSObject.Properties) {
            if ($skip -contains $pr.Name) { continue }
            $name = Convert-Rot13 $pr.Name
            foreach ($g in $kf.Keys) { if ($name.StartsWith($g, [StringComparison]::OrdinalIgnoreCase)) { $name = $kf[$g] + $name.Substring($g.Length) } }
            $b = $pr.Value -as [byte[]]
            if (-not $b -or $b.Length -lt 68) { continue }
            $ft = [BitConverter]::ToInt64($b, 60)
            if ($ft -le 0) { continue }
            $when = [DateTime]::FromFileTime($ft)
            if ($when -lt $Since) { continue }
            Add-ExecTrace $name 'UserAssist' $when
        }
    }

    # MuiCache + Compatibility Assistant Store: paths of executed programs (no reliable time)
    $mui = Get-ItemProperty -LiteralPath 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache' -ErrorAction SilentlyContinue
    if ($mui) { foreach ($pr in $mui.PSObject.Properties) { if ($pr.Name -match '(?i)^([a-z]:\\.+?\.exe)\.(FriendlyAppName|ApplicationCompany)$') { Add-ExecTrace $Matches[1] 'MuiCache' } } }
    $cas = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store' -ErrorAction SilentlyContinue
    if ($cas) { foreach ($pr in $cas.PSObject.Properties) { if ($skip -notcontains $pr.Name) { Add-ExecTrace $pr.Name 'AppCompatStore' } } }

    # ShimCache (AppCompatCache): executables Windows has seen, even long after deletion
    try {
        $raw = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' -ErrorAction Stop).AppCompatCache
        foreach ($e in [ReignPcCheck.Native]::ParseShimCache($raw)) { Add-ExecTrace ($e.Substring(0, $e.LastIndexOf('|'))) 'ShimCache' }
    } catch { $Notes.Add('ShimCache nu poate fi citit.') }
}

# ============================================================================
#  8c. MEMORY OF WINDOWS SERVICES - the smallest traces
#      PcaSvc / SysMain / DiagTrack keep paths of programs that ran, DPS keeps
#      "!!name.exe!date!" entries, Dnscache keeps resolved domains. They stay in
#      memory until reboot, even if the file, Prefetch and logs were deleted.
#      Only regex matches (.exe/.dll/.sys paths, cheat/licensing domains) are kept.
# ============================================================================
Invoke-Section 'Memoria serviciilor Windows (PcaSvc, DPS, SysMain, DNS) - doar nume' {
    if (-not (Test-IsAdmin)) { $Notes.Add('Memoria serviciilor nu poate fi citita fara Administrator.'); return }
    $svc = @{}
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'PcaSvc', 'DPS', 'Dnscache', 'SysMain', 'DiagTrack' -and $_.ProcessId -gt 0 } | ForEach-Object { $svc[$_.Name] = [int]$_.ProcessId }
    $pathRx = '(?:[a-z]:|\\device\\harddiskvolume\d+)\\[^\x00-\x1f"<>|*?:]{1,250}?\.(?:exe|dll|sys)\b'
    $doneP = @{}
    foreach ($name in 'PcaSvc', 'SysMain', 'DiagTrack') {
        $sp = $svc[$name]
        if (-not $sp) { $Notes.Add("Serviciul $name nu ruleaza (urmele din memoria lui lipsesc)."); continue }
        if ($doneP.ContainsKey($sp)) { continue }; $doneP[$sp] = 1
        $m = [ReignPcCheck.Native]::ScanStrings($sp, $pathRx, [string[]]@('.exe', '.dll', '.sys'), 8, 30000, 768MB)
        if ($null -eq $m) { $Notes.Add("Memoria serviciului $name nu poate fi citita."); continue }
        foreach ($s in $m) { Add-ExecTrace $s "$name(memorie)" }
    }
    if ($svc['DPS']) {
        $m = [ReignPcCheck.Native]::ScanStrings($svc['DPS'], '!!([^!\x00]{1,200}?\.exe)!\d{4}/\d{2}/\d{2}:\d{2}:\d{2}:\d{2}!', [string[]]@('!!'), 8, 10000, 512MB)
        if ($null -eq $m) { $Notes.Add('Memoria serviciului DPS nu poate fi citita.') }
        foreach ($s in @($m)) { if ($s -match '^!!(.+?\.exe)!') { Add-ExecTrace $Matches[1] 'DPS(memorie)' } }
    } else { $Notes.Add('Serviciul DPS nu ruleaza.') }

    # DNS: domains of cheat shops / loader licensing servers, from the cache and Dnscache memory
    $authWords = @('keyauth', 'auth.gg', 'authgg', 'cryptolens', 'licensegate')
    $domWords = @($authWords) + @($CheatKeywords | Where-Object { $_ -notmatch '[ _]' -and $_.Length -ge 5 })
    $names = New-Object System.Collections.Generic.HashSet[string]
    try { Get-DnsClientCache -ErrorAction Stop | ForEach-Object { [void]$names.Add([string]$_.Entry) } } catch { }
    if ($svc['Dnscache']) {
        $m = [ReignPcCheck.Native]::ScanStrings($svc['Dnscache'], '\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,12}\b', [string[]]$domWords, 6, 2000, 256MB)
        foreach ($s in @($m)) { [void]$names.Add($s) }
    }
    $reportedDom = @{}
    foreach ($dn in $names) {
        if (-not $dn) { continue }
        $d = $dn.ToLowerInvariant().TrimEnd('.')
        if ($reportedDom.ContainsKey($d)) { continue }
        $w = $domWords | Where-Object { $d.Contains($_) } | Select-Object -First 1
        if (-not $w) { continue }
        $reportedDom[$d] = 1
        $sev = if ($authWords -contains $w) { 'MEDIUM' } else { 'HIGH' }
        $why = if ($sev -eq 'MEDIUM') { 'Serviciu de licentiere folosit de foarte multe loadere de cheat (si de unele aplicatii legit).' } else { 'Domeniu cu nume de cheat accesat de pe acest PC de la ultimul restart.' }
        Add-Finding $sev 'Retea' "Domeniu suspect in cache-ul DNS: $d" $why $d
    }
}

# ============================================================================
#  9. NTFS USN JOURNAL (deleted executables, recreated journal)
# ============================================================================
if (-not $SkipUsn) {
    Invoke-Section 'Jurnal NTFS USN (executabile sterse, jurnal recreat)' {
        $ntfs = @($FixedDrives | Where-Object { $_.FileSystem -eq 'NTFS' })
        foreach ($d in $ntfs) {
            $letter = $d.DeviceID.TrimEnd(':')
            $info = [ReignPcCheck.Native]::QueryJournal($letter)
            if (-not $info.Ok) {
                if ($info.Error -eq 1179) {
                    # The system drive always has a journal; data drives often never had one
                    if ($d.DeviceID -eq $env:SystemDrive) { Add-Finding HIGH 'Anti-forensic' "Jurnal USN inexistent pe $($d.DeviceID)" 'Jurnalul NTFS al partitiei de sistem lipseste: a fost sters (fsutil usn deletejournal).' }
                    else { Add-Finding INFO 'Anti-forensic' "Fara jurnal USN pe $($d.DeviceID)" 'Partitie de date fara jurnal NTFS (frecvent normal). Stergerile de pe aceasta partitie nu pot fi verificate.' }
                }
                elseif ($info.Error -eq 5) { $Notes.Add("USN $($d.DeviceID): acces refuzat (necesita Administrator).") }
                else { $Notes.Add("USN $($d.DeviceID): eroare $($info.Error)") }
                continue
            }
            try {
                $created = [DateTime]::FromFileTime([long]$info.JournalId)
                if ($created -gt $Since -and $created -lt (Get-Date).AddMinutes(5)) {
                    $sev = if ($BootTime -and $created -gt $BootTime.AddMinutes(10)) { 'HIGH' } else { 'MEDIUM' }
                    $usnWhy = 'Jurnalul de modificari NTFS a fost creat in perioada verificata: de obicei inseamna ca a fost sters manual pentru a ascunde stergerea fisierelor.'
                    # On a freshly reinstalled system the journal is naturally new, and the driver/update
                    # churn right after setup can recreate it: ambiguous, so cap the alarm at MEDIUM.
                    if ($script:FreshReinstall) {
                        if ($sev -eq 'HIGH') { $sev = 'MEDIUM' }
                        $usnWhy += ' Windows a fost reinstalat recent (vezi "Windows reinstalat recent"), ceea ce poate explica si acest jurnal nou.'
                    }
                    Add-Finding $sev 'Anti-forensic' "Jurnal USN recreat recent pe $($d.DeviceID)" $usnWhy '' $created
                }
            } catch { }
            $del = [ReignPcCheck.Native]::ReadDeletes($letter, $SinceFt, [string[]]$ExecExt, 20000)
            $other = New-Object System.Collections.Generic.List[string]
            $pfList = New-Object System.Collections.Generic.List[string]
            foreach ($e in $del) {
                $when = [DateTime]::FromFileTime($e.TimeStamp)
                $lk = $e.Name.ToLowerInvariant()
                $full = $e.Name
                if ($e.Name -match '(?i)\.(exe|dll|sys|asi|ahk|lua|scr)$' -and $e.ParentRef) {
                    $dir = [ReignPcCheck.Native]::ResolveFileRef($letter, $e.ParentRef)
                    if ($dir) { $full = Join-Path $dir $e.Name }
                }
                if (-not $UsnDeleted.ContainsKey($lk) -or $UsnDeleted[$lk] -lt $when) { $UsnDeleted[$lk] = $when; if ($full -ne $e.Name) { $UsnDeletedPath[$lk] = $full } }
                if ($UsnDelList.Count -lt 20000) { $UsnDelList.Add([pscustomobject]@{ Name = $e.Name; Path = $full; When = $when }) }
                $kw = Find-Keyword $e.Name
                if ($kw) {
                    Add-Finding $kw.Severity 'Stergere' "Fisier sters: $($e.Name)" "Potrivire '$($kw.Word)' ($($kw.Kind)) pe $($d.DeviceID)." $full $when
                } elseif ($e.Name -match '(?i)\.pf$' -and $e.Name -notmatch '^(?i)(Layout|ReadyBoot)') {
                    $pfList.Add(('{0:yyyy-MM-dd HH:mm}  {1}' -f $when, $e.Name))
                } elseif ($e.Name -match '(?i)\.(exe|sys|asi|ahk|lua)$') {
                    $other.Add(('{0:yyyy-MM-dd HH:mm}  {1}' -f $when, $full))
                }
            }
            if ($pfList.Count -gt 0) {
                # Windows itself prunes Prefetch only when it is near its ~1024 entry limit
                $prefetchFull = $PrefetchCount -ge 900
                $sev = if ($prefetchFull) { 'INFO' } elseif ($pfList.Count -ge 10) { 'HIGH' } else { 'MEDIUM' }
                $why = if ($prefetchFull) { 'Prefetch este aproape plin, Windows sterge singur intrarile vechi (normal).' } else { 'Prefetch nu este plin, deci Windows nu avea motiv sa stearga .pf: cineva a sters manual urme de executie.' }
                Add-Finding $sev 'Anti-forensic' "Fisiere Prefetch sterse pe $($d.DeviceID): $($pfList.Count)" $why (($pfList | Select-Object -Last 40) -join "`n")
            }
            if ($other.Count -gt 0) {
                $uniq = @($other | Select-Object -Unique)
                Add-Finding INFO 'Stergere' "Executabile sterse pe $($d.DeviceID): $($uniq.Count)" 'Lista pentru verificare manuala (include installere si update-uri legitime).' (($uniq | Select-Object -Last 60) -join "`n")
            }
        }
    }
}

# ============================================================================
#  10. RECYCLE BIN (executables deleted to the bin)
# ============================================================================
Invoke-Section 'Recycle Bin (executabile/cheat-uri sterse)' {
    foreach ($d in $FixedDrives) {
        $rb = Join-Path $d.DeviceID '$Recycle.Bin'
        if (-not (Test-Path -LiteralPath $rb)) { continue }
        $iFiles = Get-ChildItem -LiteralPath $rb -Recurse -Force -File -Filter '$I*' -ErrorAction SilentlyContinue
        foreach ($i in $iFiles) {
            try {
                $b = [IO.File]::ReadAllBytes($i.FullName)
                if ($b.Length -lt 28) { continue }
                $ver = [BitConverter]::ToInt64($b, 0)
                $delTime = [DateTime]::FromFileTime([BitConverter]::ToInt64($b, 16))
                if ($ver -eq 2) { $len = [BitConverter]::ToInt32($b, 24); $name = [Text.Encoding]::Unicode.GetString($b, 28, [Math]::Min($len * 2, $b.Length - 28)).TrimEnd([char]0) }
                else { $name = [Text.Encoding]::Unicode.GetString($b, 24, [Math]::Min(520, $b.Length - 24)).Split([char]0)[0] }
                if ($delTime -lt $Since) { continue }
                $rFile = Join-Path $i.DirectoryName ('$R' + $i.Name.Substring(2))
                $RecycleItems.Add([pscustomobject]@{ Name = $name; RFile = $rFile; Deleted = $delTime })
                $mins = ($CheckStart - $delTime).TotalMinutes
                $recent = $mins -ge -1 -and $mins -le 120
                $when = if ($recent) { " (sters cu $([Math]::Max(0, [Math]::Round($mins))) min inainte de PC check)" } else { '' }
                $kw = Find-Keyword $name
                if ($kw) { Add-Finding $(if ($recent -and $kw.Severity -ne 'HIGH') { 'HIGH' } else { $kw.Severity }) 'Stergere' "In Recycle Bin: $(Split-Path $name -Leaf)$when" "Potrivire '$($kw.Word)'." $name $delTime }
                elseif ($name -match '(?i)\.(exe|dll|sys|asi|ahk|lua)$') { Add-Finding $(if ($recent) { 'MEDIUM' } else { 'LOW' }) 'Stergere' "Executabil sters in Recycle Bin: $(Split-Path $name -Leaf)$when" '' $name $delTime }
            } catch { }
        }
    }
}

# ============================================================================
#  10a. LONG-TERM HISTORY - Amcache (SHA1 of every executable Windows saw),
#       SRUM (30 days of program activity + network bytes), Jump Lists.
#       Locked system files are copied through a shadow copy into a private
#       temp folder, read read-only and deleted right after.
# ============================================================================
$AmcacheSha1 = @{}     # sha1 -> path (every inventoried file, for the hash list)
$LongHistory = @{ Amcache = $null; Srum = $null }
Invoke-Section 'Istoric lung (Amcache cu SHA1, SRUM 30 zile + trafic, Jump Lists)' {
    if (-not (Test-IsAdmin)) { $Notes.Add('Amcache si SRUM necesita Administrator.'); return }
    $work = Join-Path $env:TEMP ('pcc_' + $CheckId)
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        # ---- Amcache: every executable Windows inventoried, with SHA1 ----
        # Win11 24H2+/26xxx keeps the file inventory in InventoryApplicationFile.db (SQLite);
        # older builds keep it in the Amcache.hve hive. Both are read from shadow copies.
        $amDir = Join-Path $env:SystemRoot 'appcompat\Programs'
        $amRows = New-Object System.Collections.Generic.List[object]   # path, sha1, text, seen
        $iafDb = Join-Path $amDir 'InventoryApplicationFile.db'
        if (Test-Path -LiteralPath $iafDb) {
            $dbCopy = Join-Path $work 'iaf.db'
            & esentutl.exe /y $iafDb /vss /d $dbCopy 2>&1 | Out-Null
            if (Test-Path -LiteralPath $dbCopy) {
                foreach ($rec in [ReignPcCheck.Sqlite]::Records($dbCopy)) {
                    $fl = $rec.Split([char]0x1f)
                    $pi = -1
                    for ($i = 0; $i -lt $fl.Count; $i++) { if ($fl[$i] -match '^[a-z]:\\') { $pi = $i; break } }
                    if ($pi -lt 0) { continue }
                    $sha1 = if ($pi -gt 0 -and $fl[$pi - 1] -match '^0000([0-9a-f]{40})$') { $Matches[1] } else { '' }
                    $seen = $null
                    for ($i = $fl.Count - 1; $i -gt $pi; $i--) { if ($fl[$i] -match '^#(1[23]\d{16})$') { $seen = [DateTime]::FromFileTime([long]$Matches[1]); break } }
                    $amRows.Add([pscustomobject]@{ Path = $fl[$pi]; Sha1 = $sha1; Text = (($fl[($pi + 1)..([Math]::Min($fl.Count - 1, $pi + 10))] | Where-Object { $_ -and $_ -notmatch '^#' }) -join ' '); Seen = $seen })
                }
            }
        }
        if ($amRows.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $amDir 'Amcache.hve'))) {
            foreach ($fn in 'Amcache.hve', 'Amcache.hve.LOG1', 'Amcache.hve.LOG2') {
                $src = Join-Path $amDir $fn
                if (Test-Path -LiteralPath $src) { & esentutl.exe /y $src /vss /d (Join-Path $work $fn) 2>&1 | Out-Null }
            }
            $hive = [ReignPcCheck.Hive]::Load((Join-Path $work 'Amcache.hve'))
            if ($hive) {
                try {
                    $root = $hive.OpenSubKey('Root\InventoryApplicationFile')
                    if ($root) {
                        foreach ($sub in $root.GetSubKeyNames()) {
                            $k = $root.OpenSubKey($sub); if (-not $k) { continue }
                            try {
                                $path = [string]$k.GetValue('LowerCaseLongPath')
                                if (-not $path) { continue }
                                $sha1 = if ([string]$k.GetValue('FileId') -match '^0000([0-9a-f]{40})$') { $Matches[1] } else { '' }
                                $amRows.Add([pscustomobject]@{ Path = $path; Sha1 = $sha1; Text = "$($k.GetValue('Name')) $($k.GetValue('OriginalFileName')) $($k.GetValue('Publisher')) $($k.GetValue('ProductName'))"; Seen = [DateTime]::FromFileTime([ReignPcCheck.Native]::KeyLastWrite($k)) })
                            } finally { $k.Close() }
                        }
                        $root.Close()
                    }
                } finally { $hive.Close() }
            } else { $Notes.Add("Amcache.hve nu a putut fi incarcat (eroare $([ReignPcCheck.Hive]::LastError)).") }
        }
        if ($amRows.Count -gt 0) {
            $kept = 0
            foreach ($r in $amRows) {
                if ($r.Sha1) { $AmcacheSha1[$r.Sha1] = $r.Path }
                if ($r.Text) { $AmcacheMeta[$r.Path.ToLowerInvariant()] = $r.Text }
                # Name / original name / publisher / product: catches renamed cheats too
                $kw = Find-Keyword "$($r.Path) $($r.Text)"
                $recent = $r.Seen -and $r.Seen -ge $Since
                if ($kw -or ((Test-UserWritablePath $r.Path) -and $recent)) {
                    $script:LastTrace = $null
                    Add-ExecTrace $r.Path 'Amcache'
                    if ($LastTrace) { $LastTrace.Sha1 = $r.Sha1; if (-not $LastTrace.FirstSeen) { $LastTrace.FirstSeen = $r.Seen } }
                    $kept++
                    if ($kw -and -not (Find-Keyword $r.Path) -and -not (Test-Path -LiteralPath $r.Path)) {
                        Add-Finding $kw.Severity 'Executie' "Fisier cu metadate de cheat: $(Split-Path $r.Path -Leaf)" "Numele fisierului pare nevinovat, dar metadatele inventariate de Windows (nume original / produs / editor) contin '$($kw.Word)' ($($kw.Kind)). Fisierul $(if (Test-Path -LiteralPath $r.Path) { 'exista' } else { 'NU mai exista' })." "$($r.Path) | sha1=$($r.Sha1) | $($r.Text)" $r.Seen
                    }
                }
            }
            $LongHistory.Amcache = $amRows.Count
            Add-Finding INFO 'Executie' 'Amcache analizat' "$($amRows.Count) executabile inventariate de Windows (cu SHA1); $kept relevante (locatii ale userului vazute in ultimele $LookbackDays zile, sau nume/metadate suspecte)."
        } elseif ($null -eq $LongHistory.Amcache) { $Notes.Add('Amcache nu a putut fi citit (shadow copy indisponibil sau format necunoscut).') }
        # ---- SRUM (SRUDB.dat, ESE database) ----
        $sruDir = Join-Path $env:SystemRoot $(if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative\sru' } else { 'System32\sru' })
        $sruFile = Get-Item -LiteralPath (Join-Path $sruDir 'SRUDB.dat') -ErrorAction SilentlyContinue
        if ($sruFile) {
            # SRUDB.dat is created once, when Windows is installed. Created again long after the
            # install = the database (30 days of program history + network traffic) was deleted.
            $osInst = $null; try { $osInst = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).InstallDate } catch { }
            if ($osInst -and $sruFile.CreationTime -gt $osInst.AddDays(2) -and $sruFile.CreationTime -ge $Since) {
                Add-Finding HIGH 'Anti-forensic' 'Baza de date SRUM recreata (istoric sters)' ("SRUDB.dat a fost creat din nou la {0:yyyy-MM-dd HH:mm}, desi Windows e instalat din {1:yyyy-MM-dd}: istoricul de 30 de zile al programelor si traficului a fost sters." -f $sruFile.CreationTime, $osInst) ('SRUDB.dat creat {0:yyyy-MM-dd HH:mm:ss}' -f $sruFile.CreationTime) $sruFile.CreationTime
            }
        }
        if ($sruFile) {
            $sw = Join-Path $work 'sru'; New-Item -ItemType Directory -Force -Path $sw | Out-Null
            Get-ChildItem -LiteralPath $sruDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(SRUDB\.dat|SRU.*\.(log|chk|jrs))$' } | ForEach-Object {
                & esentutl.exe /y $_.FullName /vss /d (Join-Path $sw $_.Name) 2>&1 | Out-Null
            }
            $db = Join-Path $sw 'SRUDB.dat'
            if (Test-Path -LiteralPath $db) {
                Push-Location $sw
                & esentutl.exe /r sru /i 2>&1 | Out-Null                        # replay the copied logs (clean shutdown)
                if ($LASTEXITCODE -ne 0) { & esentutl.exe /p $db /o 2>&1 | Out-Null }   # fall back to repairing the copy
                Pop-Location
                $rows = [ReignPcCheck.Srum]::Read($db, $sw)
                if ($rows.Count -eq 0) { $Notes.Add("SRUM nu a putut fi citit ($([ReignPcCheck.Srum]::LastError)).") }
                $inPeriod = 0
                foreach ($row in $rows) {
                    $parts = $row.Split('|')
                    if ($parts.Count -lt 4) { continue }
                    $ft = [long]$parts[$parts.Count - 3]
                    if ($ft -le 0) { continue }
                    $when = [DateTime]::FromFileTime($ft)
                    if ($when -lt $Since) { continue }
                    $path = ($parts[0..($parts.Count - 4)] -join '|')
                    $inPeriod++
                    $script:LastTrace = $null
                    Add-ExecTrace $path 'SRUM' $when
                    if ($LastTrace) { $LastTrace.NetSent += [long]$parts[$parts.Count - 2]; $LastTrace.NetRecv += [long]$parts[$parts.Count - 1] }
                }
                $LongHistory.Srum = $rows.Count
                Add-Finding INFO 'Executie' 'SRUM analizat' "$($rows.Count) programe in baza de date SRUM (~30 zile); $inPeriod active in ultimele $LookbackDays zile. SRUM scrie pe disc o data pe ora: ultima ora poate lipsi."
            } else { $Notes.Add('SRUM nu a putut fi copiat (shadow copy indisponibil).') }
        }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }

    # ---- Jump Lists + Recent: programs/archives opened from Explorer or the taskbar ----
    # Only executable paths and names that match the signature lists are kept (no documents).
    $jl = 0
    $recent = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    $jfiles = @(Get-ChildItem -LiteralPath (Join-Path $recent 'AutomaticDestinations'), (Join-Path $recent 'CustomDestinations') -File -ErrorAction SilentlyContinue)
    $jfiles += @(Get-ChildItem -LiteralPath $recent -Filter '*.lnk' -File -ErrorAction SilentlyContinue)
    $rxPath = [regex]'(?i)[a-z]:\\[^\x00-\x1f"<>|*?:]{1,240}?\.(exe|zip|rar|7z|dll|ahk)(?![a-z0-9])'
    foreach ($jf in $jfiles) {
        if ($jf.LastWriteTime -lt $Since) { continue }
        try { $bytes = [IO.File]::ReadAllBytes($jf.FullName) } catch { continue }
        $txt = [Text.Encoding]::Unicode.GetString($bytes) + ' ' + [Text.Encoding]::Default.GetString($bytes)
        foreach ($m in $rxPath.Matches($txt)) {
            $p = $m.Value
            if ($p -match '(?i)\.(exe|dll)$') { Add-ExecTrace $p 'JumpList'; $jl++ }
            else {
                $kw = Find-Keyword (Split-Path $p -Leaf)
                if ($kw) { Add-Finding $kw.Severity 'Fisiere' "Arhiva deschisa: $(Split-Path $p -Leaf)" "Potrivire '$($kw.Word)' ($($kw.Kind)) in Jump Lists / Recent; fisierul $(if (Test-Path -LiteralPath $p) { 'exista' } else { 'NU mai exista' })." $p $jf.LastWriteTime }
            }
        }
    }
    Add-Finding INFO 'Executie' 'Jump Lists analizate' "$($jfiles.Count) fisiere, $jl cai de executabile extrase."
}

# Amcache hashes that match the list: file may be long gone, the hash stays
foreach ($h in $AmcacheSha1.Keys) {
    if ($KnownHashes.ContainsKey($h)) { Add-Finding HIGH 'Executie' "Hash de cheat cunoscut: $(Split-Path $AmcacheSha1[$h] -Leaf)" "SHA1 din Amcache corespunde cu '$($KnownHashes[$h])' din lista de hash-uri. Detectia nu depinde de numele fisierului." "$($AmcacheSha1[$h]) | sha1=$h" }
}

# Recycle Bin copies: hash list + origin (a loader named like AnyDesk, still in the bin)
foreach ($r in $RecycleItems) {
    if (-not (Test-Path -LiteralPath $r.RFile -PathType Leaf)) { continue }
    $leaf = Split-Path $r.Name -Leaf
    $hs = Get-FileHashes $r.RFile
    $known = $null; if ($hs) { foreach ($h in $hs.sha1, $hs.sha256) { if ($KnownHashes.ContainsKey($h)) { $known = $KnownHashes[$h] } } }
    if ($known) { Add-Finding HIGH 'Stergere' "Hash de cheat cunoscut in Recycle Bin: $leaf" "Fisierul din Recycle Bin corespunde cu '$known' din lista de hash-uri." "$($r.Name) | sha1=$($hs.sha1)" $r.Deleted; continue }
    $imp = Test-Impersonation $r.Name $r.RFile
    if ($imp) { Add-Finding $(if ($imp.MetaOk) { 'MEDIUM' } else { 'HIGH' }) 'Stergere' "Program deghizat in Recycle Bin: $leaf nu este $($imp.App)" "Copia din Recycle Bin nu este semnata de producatorul lui $($imp.App) ($($imp.Got))." "$($r.Name) | sha1=$(if ($hs) { $hs.sha1 })" $r.Deleted }
}

# ============================================================================
#  10a2. CODE INTEGRITY / SMART APP CONTROL - Windows keeps the path, the file
#        metadata and the SHA1/SHA256 of every image it refused to load, even
#        after the file is deleted. A DLL refused inside FiveM = blocked injection.
# ============================================================================
Invoke-Section 'Code Integrity / Smart App Control (programe si injectari blocate de Windows)' {
    $ev = @()
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3023, 3033, 3034, 3063, 3064, 3076, 3077; StartTime = $Since } -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { $Notes.Add("Jurnalul Code Integrity nu a putut fi citit: $($_.Exception.Message)") } else { Add-Finding INFO 'Sistem' 'Code Integrity / Smart App Control analizat' 'Niciun program sau DLL blocat de Windows in perioada verificata.' }; return }
    $seen = @{}
    foreach ($e in $ev) {
        $d = @{}
        try { foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' } } catch { continue }
        $file = Convert-DevicePath $d['File Name']
        if (-not $file) { continue }
        $proc = Convert-DevicePath $d['Process Name']
        $k = $file.ToLowerInvariant()
        if (-not $seen.ContainsKey($k)) { $seen[$k] = @{ File = $file; Proc = @{}; Last = $e.TimeCreated; Audit = $true; Sha1 = ''; Sha256 = ''; Meta = '' } }
        $s = $seen[$k]
        if ($proc) { $s.Proc[$proc] = 1 }
        if ($e.TimeCreated -gt $s.Last) { $s.Last = $e.TimeCreated }
        if ($e.Id -notin 3034, 3064, 3076) { $s.Audit = $false }
        if (-not $s.Sha1 -and $d['SHA1 Flat Hash'] -match '^[0-9a-fA-F]{40}$') { $s.Sha1 = $d['SHA1 Flat Hash'].ToLowerInvariant() }
        if (-not $s.Sha256 -and $d['SHA256 Flat Hash'] -match '^[0-9a-fA-F]{64}$') { $s.Sha256 = $d['SHA256 Flat Hash'].ToLowerInvariant() }
        if (-not $s.Meta) { $s.Meta = (@($d['OriginalFileName'], $d['FileDescription'], $d['ProductName']) | Where-Object { $_ } | Select-Object -Unique) -join ' / ' }
    }
    $gameRx = '(?i)\\(fivem|gta5|gtavlauncher|playgtav)[^\\]*\.exe$'
    foreach ($s in $seen.Values) {
        $leaf = Split-Path $s.File -Leaf
        $procs = @($s.Proc.Keys)
        $exists = Test-Path -LiteralPath $s.File -PathType Leaf
        $state = if ($exists) { 'fisierul exista' } else { 'fisierul NU mai exista' }
        $verb = if ($s.Audit) { 'ar fi blocat (mod audit)' } else { 'a blocat' }
        $evid = $s.File + $(if ($s.Sha1) { " | sha1=$($s.Sha1)" } else { '' }) + $(if ($procs.Count) { ' | incarcat de: ' + (($procs | ForEach-Object { Split-Path $_ -Leaf } | Select-Object -Unique) -join ', ') } else { '' })
        $metaTxt = if ($s.Meta) { " Metadatele fisierului: $($s.Meta)." } else { '' }
        $known = $null; foreach ($h in $s.Sha1, $s.Sha256) { if ($h -and $KnownHashes.ContainsKey($h)) { $known = $KnownHashes[$h] } }
        $inGame = @($procs | Where-Object { $_ -match $gameRx }).Count -gt 0
        $kw = Find-Keyword "$leaf $($s.Meta)"
        $imp = Test-Impersonation $s.File
        if ($known) {
            Add-Finding HIGH 'Executie' "Hash de cheat cunoscut, blocat de Windows: $leaf" "Hash-ul pastrat de Windows corespunde cu '$known' din lista; $state." $evid $s.Last
        } elseif ($inGame -and $s.File -notmatch '(?i)^[a-z]:\\windows\\') {
            $sig = if ($exists) { Get-Signer $s.File } else { $null }
            if ($sig -and $sig.Status -eq 'Valid') {
                Add-Finding MEDIUM 'FiveM' "DLL semnat refuzat in FiveM: $leaf" "Jocul a incercat sa incarce '$leaf' (semnat de $($sig.Signer)), iar Windows $verb incarcarea. De obicei un overlay legitim; de verificat producatorul.$metaTxt" $evid $s.Last
            } else {
                Add-Finding HIGH 'FiveM' "Injectare in FiveM blocata de Windows: $leaf" "Un proces FiveM/GTA a incercat sa incarce '$leaf', iar Windows $verb fisierul (nesemnat / nu respecta cerintele de semnatura). Asa arata un DLL de cheat injectat in joc; $state.$metaTxt" $evid $s.Last
            }
        } elseif ($s.File -match '(?i)\.sys$') {
            Add-Finding HIGH 'Kernel' "Driver blocat de Windows: $leaf" "Windows $verb driverul (nesemnat, revocat sau pe lista de drivere vulnerabile). Cheat-urile kernel incearca astfel de drivere; $state.$metaTxt" $evid $s.Last
        } elseif ($imp) {
            Add-Finding HIGH 'Executie' "Program deghizat blocat de Windows: $leaf nu este $($imp.App)" "Windows $verb fisierul. $($imp.App) original este semnat de producator si nu e blocat, deci numele ascunde alt program; $state.$metaTxt" $evid $s.Last
        } elseif ($kw) {
            Add-Finding $kw.Severity 'Executie' "Program blocat de Windows: $leaf" "Potrivire '$($kw.Word)'. Windows $verb fisierul; $state.$metaTxt" $evid $s.Last
        } elseif ($s.File -match '(?i)\.(exe|dll|asi|scr)$' -and (Test-UserWritablePath $s.File)) {
            Add-Finding LOW 'Executie' "Program blocat de Smart App Control: $leaf" "Windows $verb un program nesemnat/necunoscut; $state. Si programe mici legitime sunt blocate: conteaza numele si momentul.$metaTxt" $evid $s.Last
        }
    }
    Add-Finding INFO 'Sistem' 'Code Integrity / Smart App Control analizat' "$($ev.Count) evenimente, $($seen.Count) fisiere blocate sau auditate."
}

# ============================================================================
#  10b. CORRELATION - one finding per program, with every source that saw it
# ============================================================================
# ============================================================================
#  PROGRAMS STARTED FROM CMD / POWERSHELL, AND AS ADMINISTRATOR
#  A loader started from an admin cmd leaves no Explorer trace (UserAssist, PCA and
#  RunMRU only see "cmd"). What remains: the files cmd / PowerShell touched (their
#  Prefetch file list), the UAC prompt (consent.exe) right next to the run, "always run
#  as administrator" flags, Defender's own log (MPLog, kept for weeks and not touched
#  by Prefetch cleaners), process auditing when it is on, and the .bat files themselves.
# ============================================================================
Invoke-Section 'Programe pornite din cmd / PowerShell si ca administrator' {
    $st = @{ shell = 0; elev = 0; layers = 0; mplog = 0; mpFiles = 0; audit = 'oprit (implicit in Windows)'; adminShell = 0; scripts = 0 }
    $nRep = 0
    $shellRx = '(?i)^(cmd|powershell|pwsh|windowsterminal|wt|openconsole)\.exe$'
    $badCmdRx = '(?i)\bsc(\.exe)?\s+(create|start|config)\b|kdmapper|\bdrvmap|\.sys\b|bcdedit|fsutil\s+usn|wevtutil\s+(cl|clear-log|sl)|Clear-EventLog|\bdel\b[^\r\n]*\.(exe|dll|sys|pf)\b|Remove-Item[^\r\n]*\.(exe|dll|sys|pf)\b|\\Prefetch|reg(\.exe)?\s+(add|delete)[^\r\n]*(bam|AppCompat|UserAssist|Prefetch|Sysmon)|attrib\s+\+[sh]|cipher\s+/w|vssadmin|Add-MpPreference|Set-MpPreference|-enc(odedcommand)?\s|certutil[^\r\n]*-urlcache|bitsadmin|taskkill[^\r\n]*(MsMpEng|Sysmon|EventLog)|net\s+stop|sdelete'
    $ownRx = '(?i)pccheck|promoter\.onyxrp\.ro'
    function Test-Elevated([datetime]$When, $Consent) { foreach ($c in $Consent) { $d = ($When - $c).TotalSeconds; if ($d -ge -15 -and $d -le 45) { return $c } }; $null }

    # ---- 1. Defender support log (MPLog): processes that made Defender scan, with time; files
    #         sent to the cloud for a verdict (new, unknown executables). Survives Prefetch cleaning.
    $mpDir = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Support'
    $mpLogs = @(); $mpReadable = $false
    try { $mpLogs = @(Get-ChildItem -LiteralPath $mpDir -Filter 'MPLog-*.log' -File -Force -ErrorAction Stop); $mpReadable = $true } catch { $Notes.Add('Logul intern Defender (MPLog) nu poate fi citit (necesita Administrator).') }
    $st.mpFiles = $mpLogs.Count
    $mpQueried = @{}
    foreach ($lf in @($mpLogs | Where-Object { $_.LastWriteTime -ge $Since })) {
        $text = $null
        try { $fs = [IO.File]::Open($lf.FullName, 'Open', 'Read', 'ReadWrite'); $sr = New-Object IO.StreamReader($fs, $true); $text = $sr.ReadToEnd(); $sr.Close() } catch { continue }
        foreach ($m in [regex]::Matches($text, '(?im)^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})[^\r\n]*?(ProcessImageName:\s*|SDN:Issuing SDN query for\s+)([^,\r\n()]+?\.(exe|dll|sys|bat|cmd|ps1|scr))\b')) {
            $when = $null
            try { $when = [datetime]::ParseExact($m.Groups[1].Value, 'yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal) } catch { }
            if (-not $when -or $when -lt $Since) { continue }
            $path = Convert-DevicePath $m.Groups[3].Value.Trim()
            $st.mplog++
            if ($m.Groups[2].Value -like 'ProcessImageName*') { Add-ExecTrace $path 'MPLog' $when.AddSeconds(-$when.Second) }
            else {
                $k = $path.ToLowerInvariant()
                if (-not $mpQueried.ContainsKey($k) -or $mpQueried[$k] -lt $when) { $mpQueried[$k] = $when }
            }
        }
    }
    # a file Defender sent to the cloud = a new executable nobody had; deleted since and near a session
    foreach ($k in @($mpQueried.Keys)) {
        if ($nRep -ge 25) { break }
        $w = $mpQueried[$k]
        if ($k -notmatch '^[a-z]:\\' -or -not (Test-UserWritablePath $k) -or $k -match $DevToolPaths) { continue }
        $leaf = Split-Path $k -Leaf
        $kw = Find-Keyword $leaf
        if ($kw) { Add-Finding $kw.Severity 'Executie' "Defender a analizat un fisier suspect: $leaf" "Potrivire '$($kw.Word)' ($($kw.Kind)). Logul intern Defender (MPLog) pastreaza fisierul si ora, chiar daca Prefetch si fisierul au fost sterse." $k $w; $nRep++; continue }
        if ((Test-Path -LiteralPath $k) -or $leaf -match $InstallerNames -or $k -notmatch '(?i)\.(exe|dll|sys)$') { continue }
        $rel = Get-SessionRelation @($w)
        if (-not $rel) { continue }
        Add-Finding MEDIUM 'Executie' "Executabil nou, apoi sters: $leaf" ("Defender l-a trimis la verificare in cloud (fisier pe care nu-l mai vazuse nimeni) la {0:yyyy-MM-dd HH:mm}, {1}; fisierul nu mai exista." -f $w, $rel.Text) $k $w
        $nRep++
    }
    try {
        $mpOn = (Get-MpComputerStatus -ErrorAction Stop).AMServiceEnabled
        if ($mpOn -and $mpReadable -and $mpLogs.Count -eq 0) { Add-Finding MEDIUM 'Anti-forensic' 'Logurile interne Defender (MPLog) lipsesc' 'Defender ruleaza, dar folderul Support nu are niciun MPLog: au fost sterse (Defender le recreeaza la pornire).' $mpDir }
    } catch { }

    # ---- 2. Files that cmd / PowerShell touched (their Prefetch file list)
    $seenSh = @{}
    foreach ($s in $ShellLaunched) {
        $k = $s.Path.ToLowerInvariant()
        if ($seenSh.ContainsKey($k) -or $k -match $ownRx -or $k -match $DevToolPaths) { continue }
        # Byproducts of ANY PowerShell session (incl. this very check running): skip so the tool
        # does not report itself. __PSScriptPolicyTest*.ps1 = PowerShell's execution-policy probe;
        # %TEMP%\<rand>\<rand>.dll (folder name == dll base name) = Add-Type / .NET CodeDom temp assembly.
        $shLeaf = Split-Path $s.Path -Leaf
        if ($shLeaf -match '(?i)^__psscriptpolicytest') { continue }
        if ($s.Path -match '(?i)\\Temp\\' -and $shLeaf -match '(?i)\.dll$') {
            $shBase = [IO.Path]::GetFileNameWithoutExtension($shLeaf)
            $shPar = Split-Path (Split-Path $s.Path -Parent) -Leaf
            if ($shPar -eq $shBase -and $shBase -match '^[A-Za-z0-9]{6,12}$') { continue }
        }
        $seenSh[$k] = $s; $st.shell++
        Add-ExecTrace $s.Path "Prefetch $($s.Host -replace '\.exe$', '')" $null
    }
    foreach ($s in $seenSh.Values) {
        if ($nRep -ge 40) { break }
        $leaf = Split-Path $s.Path -Leaf
        $isScript = $leaf -match '(?i)\.(bat|cmd|ps1|vbs|js|ahk)$'
        $exists = $s.Path -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $s.Path -PathType Leaf)
        $del = $UsnDeleted[$leaf.ToLowerInvariant()]
        $rel = Get-SessionRelation $s.Runs
        $kw = Find-Keyword $s.Path
        $hostName = $s.Host -replace '\.exe$', ''
        $whyBase = "Prefetch-ul lui $hostName contine fisierul: a fost pornit sau citit dintr-o consola $hostName (ultima rulare $hostName {0:yyyy-MM-dd HH:mm})." -f $s.Last
        if ($kw) { Add-Finding $kw.Severity 'Executie' "Pornit din $($hostName): $leaf" "$whyBase Potrivire '$($kw.Word)' ($($kw.Kind))." $s.Path $s.Last; $nRep++; continue }
        if ($isScript) {
            # what the script does: only lines with driver loading, trace wiping, Defender changes
            if ($exists) {
                $hits = @()
                try { $hits = @(Get-Content -LiteralPath $s.Path -TotalCount 3000 -ErrorAction Stop | Where-Object { $_ -match $badCmdRx -and $_ -notmatch $ownRx } | Select-Object -First 8) } catch { }
                if ($hits.Count) {
                    $st.scripts++
                    $drv = @($hits | Where-Object { $_ -match '(?i)kdmapper|drvmap|\bsc(\.exe)?\s+(create|start)|\.sys\b' }).Count -gt 0
                    Add-Finding $(if ($drv -or $rel) { 'HIGH' } else { 'MEDIUM' }) $(if ($drv) { 'Kernel' } else { 'Anti-forensic' }) "Script rulat din $($hostName): $leaf" "$whyBase Contine comenzi de $(if ($drv) { 'incarcare de driver (asa se pornesc cheat-urile kernel)' } else { 'stergere de urme / modificare Defender' }); sunt afisate doar acele linii.$(if ($rel) { " $($rel.Text)." })" ("$($s.Path)`n" + ($hits -join "`n")) $s.Last
                    $nRep++
                }
            } elseif ($del -or $rel) {
                Add-Finding $(if ($rel) { 'HIGH' } else { 'MEDIUM' }) 'Executie' "Script rulat din $hostName, apoi sters: $leaf" ("$whyBase Scriptul nu mai exista{0}.{1}" -f $(if ($del) { ' (sters la {0:yyyy-MM-dd HH:mm})' -f $del } else { '' }), $(if ($rel) { " $($rel.Text)." } else { '' })) $s.Path $(if ($del) { $del } else { $s.Last })
                $nRep++
            }
            continue
        }
        if ($leaf -match $InstallerNames) { continue }
        if (-not $exists) {
            if (-not ($del -or $rel -or $s.Path -notmatch '^[A-Za-z]:\\')) { continue }
            Add-Finding $(if ($rel) { 'HIGH' } else { 'MEDIUM' }) 'Executie' "Program pornit din $hostName, apoi sters: $leaf" ("$whyBase Fisierul nu mai exista{0}.{1}" -f $(if ($del) { ' (sters la {0:yyyy-MM-dd HH:mm})' -f $del } elseif ($s.Path -notmatch '^[A-Za-z]:\\') { ' (era pe o unitate care nu mai e conectata)' } else { '' }), $(if ($rel) { " $($rel.Text)." } else { '' })) $s.Path $(if ($del) { $del } else { $s.Last })
            $nRep++
        } elseif ($rel -and $leaf -match '(?i)\.(exe|sys)$') {
            $sg = Get-Signer $s.Path
            if ($sg.Status -ne 'Valid') { Add-Finding MEDIUM 'Executie' "Program nesemnat pornit din $($hostName): $leaf" "$whyBase Semnatura: $($sg.Status). $($rel.Text)." $s.Path $s.Last; $nRep++ }
        }
    }

    # ---- 3. Run as administrator: every UAC prompt runs consent.exe (Prefetch keeps its last 8 runs)
    $consent = @(); foreach ($tr in $ExecTraces.Values) { if ($tr.Name -match '(?i)^consent\.exe$') { $consent += @($tr.Times) } }
    $consent = @($consent | Sort-Object -Unique)
    if ($consent.Count) {
        foreach ($tr in @($ExecTraces.Values)) {
            if ($nRep -ge 55) { break }
            if (-not $tr.Times.Count) { continue }
            $isShell = $tr.Name -match $shellRx
            $userPath = $tr.Path -and (Test-UserWritablePath $tr.Path) -and $tr.Path -notmatch $DevToolPaths -and -not (Test-GamePath $tr.Path)
            if (-not $isShell -and -not $userPath -and -not $tr.OffVolume) { continue }
            foreach ($tm in @($tr.Times | Sort-Object -Unique)) {
                $c = Test-Elevated $tm $consent
                if (-not $c) { continue }
                if ($isShell) {
                    # admin console: what ran from user folders in the next 30 minutes
                    $st.adminShell++
                    $after = @($ExecTraces.Values | Where-Object { $_.Name -notmatch $shellRx -and (($_.Path -and (Test-UserWritablePath $_.Path) -and $_.Path -notmatch $DevToolPaths) -or $_.OffVolume) -and $_.Name -notmatch $InstallerNames -and @($_.Times | Where-Object { ($_ - $tm).TotalSeconds -ge 0 -and ($_ - $tm).TotalMinutes -le 30 }).Count })
                    $after = @($after | Where-Object { (-not $_.Path -or -not (Test-Path -LiteralPath $_.Path) -or (Get-Signer $_.Path).Status -ne 'Valid' -or $seenSh.ContainsKey($_.Path.ToLowerInvariant())) -and -not (Test-RegisteredPublisher $_.Path) })
                    $rel = Get-SessionRelation (@($tm) + @($after | ForEach-Object { $_.Times }))
                    if ($after.Count -eq 0 -and -not $rel) { continue }
                    $gone = @($after | Where-Object { -not $_.Path -or -not (Test-Path -LiteralPath $_.Path) })
                    $sev = if ($gone.Count -and $rel) { 'HIGH' } elseif ($after.Count) { 'MEDIUM' } else { 'LOW' }
                    $list = @($after | Select-Object -First 8 | ForEach-Object { '{0}{1}{2}' -f $(if ($_.Path) { $_.Path } else { $_.Name }), $(if ($_.Path -and (Test-Path -LiteralPath $_.Path)) { '' } else { ' [STERS]' }), $(if ($_.Path -and $seenSh.ContainsKey($_.Path.ToLowerInvariant())) { ' [atins de consola]' } else { '' }) })
                    Add-Finding $sev 'Executie' "$($tr.Name) deschis ca administrator" ("Promptul UAC (consent.exe) a rulat la {0:yyyy-MM-dd HH:mm:ss}, odata cu {1}: consola a primit drepturi de administrator. {2}{3}" -f $c, $tr.Name, $(if ($after.Count) { "In urmatoarele 30 de minute au rulat din folderele userului $($after.Count) programe nesemnate sau sterse." } else { 'Nu s-a gasit ce a rulat din ea.' }), $(if ($rel) { " $($rel.Text)." } else { '' })) $(if ($list.Count) { $list -join "`n" } else { "$($tr.Path)" }) $tm
                    $nRep++
                } else {
                    # installer by name, or a file Windows recorded a real publisher for = a genuine installer
                    if ($tr.Name -match $InstallerNames -or (Test-RegisteredPublisher $tr.Path)) { break }
                    $exists = $tr.Path -and (Test-Path -LiteralPath $tr.Path)
                    $sg = if ($exists) { Get-Signer $tr.Path } else { $null }
                    if ($sg -and $sg.Status -eq 'Valid') { break }
                    $st.elev++
                    $rel = Get-SessionRelation @($tm)
                    Add-Finding $(if ($rel -and -not $exists) { 'HIGH' } elseif ($rel -or -not $exists) { 'MEDIUM' } else { 'LOW' }) 'Executie' "Program nesemnat rulat ca administrator: $($tr.Name)" ("Promptul UAC a fost acceptat la {0:yyyy-MM-dd HH:mm:ss}, chiar cand a pornit programul ({1:HH:mm:ss}). Loaderele cer administrator ca sa incarce driverul sau sa scrie in joc. {2}{3}" -f $c, $tm, $(if ($exists) { "Semnatura: $($sg.Status)." } else { 'Fisierul NU mai exista.' }), $(if ($rel) { " $($rel.Text)." } else { '' })) $(if ($tr.Path) { $(if ($tr.Sha1) { "$($tr.Path) | sha1=$($tr.Sha1)" } else { $tr.Path }) } else { $tr.Name }) $tm
                    $nRep++
                }
                break
            }
        }
    }

    # ---- 4. "Always run this program as an administrator" (Compatibility tab / registry)
    foreach ($root in 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers') {
        $lay = Get-ItemProperty -LiteralPath $root -ErrorAction SilentlyContinue
        if (-not $lay) { continue }
        foreach ($pr in $lay.PSObject.Properties) {
            if ($pr.Name -notmatch '^[A-Za-z]:\\' -or "$($pr.Value)" -notmatch '(?i)RUNASADMIN') { continue }
            Add-ExecTrace $pr.Name 'AppCompat Layers'
            if (-not (Test-UserWritablePath $pr.Name) -or $pr.Name -match $DevToolPaths -or (Test-GamePath $pr.Name)) { continue }
            $st.layers++
            $leaf = Split-Path $pr.Name -Leaf
            $exists = Test-Path -LiteralPath $pr.Name
            $sg = if ($exists) { Get-Signer $pr.Name } else { $null }
            if ($sg -and $sg.Status -eq 'Valid' -and (Test-TrustedSigner $sg)) { continue }
            $kw = Find-Keyword $pr.Name
            Add-Finding $(if ($kw) { $kw.Severity } elseif (-not $exists) { 'MEDIUM' } else { 'LOW' }) 'Executie' "Setat sa porneasca mereu ca administrator: $leaf" ("Programul are bifat 'Run as administrator' permanent. {0}{1}" -f $(if ($exists) { "Semnatura: $($sg.Status)." } else { 'Fisierul NU mai exista: setarea a ramas in registry dupa stergere.' }), $(if ($kw) { " Potrivire '$($kw.Word)' ($($kw.Kind))." } else { '' })) "$($pr.Name) = $($pr.Value)"
        }
    }

    # ---- 5. Process auditing (Security 4688), when on: process, parent, elevation, command line
    try {
        $aud = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 30000 -ErrorAction Stop)
        $st.audit = "activ, $($aud.Count) procese"
        $nAud = 0
        foreach ($e in $aud) {
            $x = [xml]$e.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
            $img = $d['NewProcessName']; $par = $d['ParentProcessName']; $cl = $d['CommandLine']
            if ($img -and (Test-UserWritablePath $img)) { Add-ExecTrace $img 'Audit 4688' $e.TimeCreated }
            if ($nAud -ge 15) { continue }
            $admin = $d['TokenElevationType'] -match '1937' -or $d['MandatoryLabel'] -match 'S-1-16-12288'
            if ($cl -and $cl -match $badCmdRx -and $cl -notmatch $ownRx) {
                Add-Finding $(if ($cl -match '(?i)kdmapper|drvmap|\bsc(\.exe)?\s+(create|start)') { 'HIGH' } else { 'MEDIUM' }) 'Anti-forensic' "Comanda suspecta (audit procese): $(Split-Path $img -Leaf)" ("Pornita din {0}{1}. Linia de comanda contine incarcare de driver sau stergere de urme." -f $(if ($par) { Split-Path $par -Leaf } else { '?' }), $(if ($admin) { ', ca administrator' } else { '' })) $cl $e.TimeCreated
                $nAud++
            } elseif ($par -and (Split-Path $par -Leaf) -match $shellRx -and $img -and (Test-UserWritablePath $img) -and $img -notmatch $DevToolPaths -and $img -notmatch $InstallerNames) {
                $ex = Test-Path -LiteralPath $img
                $rel = Get-SessionRelation @($e.TimeCreated)
                if ($ex -and (Get-Signer $img).Status -eq 'Valid' -and -not $rel) { continue }
                Add-Finding $(if ($rel -and ($admin -or -not $ex)) { 'HIGH' } else { 'MEDIUM' }) 'Executie' "Pornit din $(Split-Path $par -Leaf)$(if ($admin) { ' ca administrator' }): $(Split-Path $img -Leaf)" ("Auditul de procese Windows a inregistrat pornirea, cu parintele si drepturile. {0}{1}" -f $(if ($ex) { 'Fisierul exista, nesemnat.' } else { 'Fisierul NU mai exista.' }), $(if ($rel) { " $($rel.Text)." } else { '' })) $(if ($cl -and $cl -notmatch $ownRx) { $cl } else { $img }) $e.TimeCreated
                $nAud++
            }
        }
    } catch { $st.audit = if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { 'oprit (implicit in Windows), niciun eveniment' } else { 'nu a putut fi citit' } }

    # ---- 6. Win+R history: only commands that point at programs in user folders or wipe traces
    $mru = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' -ErrorAction SilentlyContinue
    if ($mru) {
        foreach ($pr in $mru.PSObject.Properties) {
            if ($pr.Name -notmatch '^[a-z]$') { continue }
            $cmdText = ("$($pr.Value)" -replace '\\1$', '').Trim()
            if ($cmdText -match $ownRx) { continue }
            $exe = if ($cmdText -match '(?i)([a-z]:\\[^"<>|]+?\.(exe|bat|cmd|ps1|vbs))') { $Matches[1] } else { $null }
            if ($exe) { Add-ExecTrace $exe 'RunMRU' }
            $kw = Find-Keyword $cmdText
            if ($kw -or $cmdText -match $badCmdRx -or ($exe -and (Test-UserWritablePath $exe) -and -not (Test-Path -LiteralPath $exe))) {
                Add-Finding $(if ($kw) { $kw.Severity } else { 'MEDIUM' }) 'Executie' 'Comanda din Win+R (istoric Run)' ("Comanda tastata in Win+R{0}." -f $(if ($kw) { ", potrivire '$($kw.Word)' ($($kw.Kind))" } elseif ($exe -and -not (Test-Path -LiteralPath $exe)) { '; programul nu mai exista' } else { '; contine comenzi de stergere urme / driver' })) $cmdText
            }
        }
    }
    Add-Finding INFO 'Executie' 'Programe pornite din consola / ca administrator analizate' ("Fisiere atinse de cmd/PowerShell (Prefetch): {0}. Console deschise ca administrator gasite: {1}. Programe nesemnate rulate cu prompt UAC: {2}. Setate 'mereu ca administrator': {3}. Scripturi cu comenzi suspecte: {4}. Log Defender (MPLog): {5} fisiere, {6} intrari in perioada. Audit procese (4688): {7}." -f $st.shell, $st.adminShell, $st.elev, $st.layers, $st.scripts, $st.mpFiles, $st.mplog, $st.audit)
}

# ============================================================================
#  SELF-DESTRUCT AND DISABLED LOGGING - a cheat's "destruct" unloads it, deletes
#  its files (often through "cmd /c ping ... & del"), and wipes what it can:
#  Prefetch, logs, Sysmon. What it cannot wipe: the helper processes it used,
#  the burst of deletions in the NTFS journal, and the logging it switched off.
#  Runs before the correlation so that Sysmon's history joins the other sources.
# ============================================================================
Invoke-Section 'Self-destruct, Sysmon si jurnale dezactivate' {
    $sdStats = @{ sysmon = 'neinstalat'; selfdel = 0; bursts = 0; sysEvents = 0 }
    # ---- 1. Sysmon: running (an extra source), installed but stopped/disabled, or removed
    $sysChan = 'Microsoft-Windows-Sysmon/Operational'
    $sysDrv = $null; $sysSvc = $null
    foreach ($k in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
        $q = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if (-not $q) { continue }
        if ($q.Type -in 1, 2) {
            # the driver keeps its rules under Parameters and registers minifilter altitude 385201,
            # whatever name it was installed under (sysmon -d <name>)
            $pp = Get-ItemProperty -LiteralPath (Join-Path $k.PSPath 'Parameters') -ErrorAction SilentlyContinue
            $alt = @(Get-ChildItem -LiteralPath (Join-Path $k.PSPath 'Instances') -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).Altitude }) -contains '385201'
            if ($alt -or ($pp -and $null -ne $pp.HashingAlgorithm -and $null -ne $pp.Rules)) { $sysDrv = [pscustomobject]@{ Name = $k.PSChildName; Start = $q.Start; Image = [string]$q.ImagePath } }
        } elseif ($q.Type -in 16, 32 -and "$($q.ImagePath)" -match '(?i)^"?[a-z]:\\windows\\[^\\]+\.exe"?$') {
            # the service exe sits directly in C:\Windows; recognise it by its version info, not its name
            $img = ("$($q.ImagePath)").Trim('"')
            $prod = ''; try { $prod = [Diagnostics.FileVersionInfo]::GetVersionInfo($img).ProductName } catch { }
            if ($prod -match '(?i)Sysmon' -or (Split-Path $img -Leaf) -match '(?i)^sysmon(64)?a?\.exe$') { $sysSvc = [pscustomobject]@{ Name = $k.PSChildName; Start = $q.Start; Image = $img } }
        }
    }
    $chanReg = Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\$sysChan"
    $evtx = Join-Path $env:SystemRoot 'System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx'
    $sysInfo = $null; try { $sysInfo = Get-WinEvent -ListLog $sysChan -ErrorAction Stop } catch { }
    $newest = $null; try { $newest = (Get-WinEvent -LogName $sysChan -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
    $drvRunning = $false; $svcRunning = $false
    if ($sysDrv) { try { $drvRunning = (Get-CimInstance Win32_SystemDriver -Filter "Name='$($sysDrv.Name)'" -ErrorAction Stop).State -eq 'Running' } catch { } }
    if ($sysSvc) { try { $svcRunning = (Get-Service -Name $sysSvc.Name -ErrorAction Stop).Status -eq 'Running' } catch { } }
    if ($sysDrv -or $sysSvc) {
        if ($sysDrv -and $sysSvc -and $drvRunning -and $svcRunning -and $sysInfo -and $sysInfo.IsEnabled) {
            $sdStats.sysmon = 'activ'
            Add-Finding INFO 'Sistem' 'Sysmon activ' 'Sysmon ruleaza: istoricul lui (programe pornite, fisiere sterse, acces la memoria FiveM) este folosit ca sursa suplimentara.' "$($sysSvc.Image) | driver $($sysDrv.Name)"
        } else {
            $sdStats.sysmon = 'oprit'
            $why = New-Object System.Collections.Generic.List[string]
            if (-not $sysSvc) { $why.Add('serviciul Sysmon lipseste') } elseif (-not $svcRunning) { $why.Add("serviciul $($sysSvc.Name) nu ruleaza (Start=$($sysSvc.Start))") }
            if (-not $sysDrv) { $why.Add('driverul Sysmon lipseste') } elseif (-not $drvRunning) { $why.Add("driverul $($sysDrv.Name) nu e incarcat (Start=$($sysDrv.Start))") }
            if ($sysInfo -and -not $sysInfo.IsEnabled) { $why.Add('jurnalul Sysmon este dezactivat') }
            Add-Finding HIGH 'Anti-forensic' 'Sysmon instalat, dar oprit sau dezactivat' ("Sysmon inregistreaza fiecare program pornit si fiecare fisier sters. Aici e instalat, dar nu mai functioneaza: {0}. Self-destruct-urile il opresc ca sa nu ramana urme.{1}" -f ($why -join '; '), $(if ($newest) { ' Ultimul eveniment: {0:yyyy-MM-dd HH:mm}.' -f $newest } else { '' })) ("{0} | driver {1}" -f $(if ($sysSvc) { $sysSvc.Image } else { '-' }), $(if ($sysDrv) { $sysDrv.Name } else { '-' })) $newest
        }
    } elseif ($chanReg -or (Test-Path -LiteralPath $evtx)) {
        # the log stays behind when the binaries are removed (sysmon -u)
        if ($newest -and $newest -ge $Since) {
            $sdStats.sysmon = 'dezinstalat'
            Add-Finding HIGH 'Anti-forensic' 'Sysmon dezinstalat recent' ("Jurnalul Sysmon are evenimente pana la {0:yyyy-MM-dd HH:mm}, dar Sysmon nu mai este instalat: a fost scos in perioada verificata." -f $newest) $evtx $newest
        } else { $sdStats.sysmon = 'dezinstalat inainte de perioada' }
    }
    # Sysmon's own events about itself
    if ($sysInfo) {
        try {
            Get-WinEvent -FilterHashtable @{ LogName = $sysChan; Id = 4, 16; StartTime = $Since } -MaxEvents 200 -ErrorAction Stop | ForEach-Object {
                $msg = [string]$_.Message
                if ($_.Id -eq 4 -and $msg -match '(?i)State:\s*Stopped') { Add-Finding HIGH 'Anti-forensic' 'Sysmon oprit (eveniment Sysmon 4)' 'Sysmon a inregistrat chiar oprirea propriului serviciu.' 'Sysmon/Operational 4' $_.TimeCreated }
                elseif ($_.Id -eq 16) { Add-Finding MEDIUM 'Anti-forensic' 'Configuratia Sysmon schimbata (eveniment Sysmon 16)' 'Regulile Sysmon au fost inlocuite. O configuratie goala opreste inregistrarea fara sa opreasca serviciul.' 'Sysmon/Operational 16' $_.TimeCreated }
            }
        } catch { }
    }
    # tracking services switched to Disabled inside the period (System 7040; key name is not localised)
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7040; StartTime = $Since } -ErrorAction Stop | ForEach-Object {
            if ($_.Properties.Count -lt 4) { return }
            $svcKey = [string]$_.Properties[3].Value; $newT = [string]$_.Properties[2].Value
            if ($svcKey -match '(?i)^(sysmon\w*|eventlog|sysmain|pcasvc|dps|wdiservicehost|wdisystemhost)$' -or ($sysSvc -and $svcKey -eq $sysSvc.Name)) {
                if ($newT -match '(?i)disabled|dezactivat|deaktiviert|desactiv|disattivat|uitgeschakeld') {
                    Add-Finding HIGH 'Anti-forensic' "Serviciu de urmarire dezactivat: $svcKey" ("Tipul de pornire a fost schimbat in '{0}' in perioada verificata. Fara el Windows nu mai inregistreaza programele rulate." -f $newT) "System 7040 | $([string]$_.Properties[0].Value)" $_.TimeCreated
                }
            }
        }
    } catch { }

    # ---- 2. Sysmon history as a source (process starts, injection / memory access into FiveM, deletions)
    if ($sysInfo -and $sysInfo.RecordCount -gt 0) {
        $nSelf = 0; $nAcc = 0
        try {
            $xp = "*[System[(EventID=1 or EventID=8 or EventID=10 or EventID=23 or EventID=25 or EventID=26) and TimeCreated[@SystemTime>='$($Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))']]]"
            Get-WinEvent -LogName $sysChan -FilterXPath $xp -MaxEvents 8000 -ErrorAction Stop | ForEach-Object {
                $ev = $_; $sdStats.sysEvents++
                $x = [xml]$ev.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
                if ($ev.Id -eq 1) {
                    Add-ExecTrace $d['Image'] 'Sysmon' $ev.TimeCreated
                    $cl = $d['CommandLine']
                    if ($nSelf -lt 10 -and $cl -match '(?i)\b(del|erase|Remove-Item|rd|rmdir)\b' -and $cl -match '(?i)\b(ping|timeout|choice|Start-Sleep|waitfor)\b' -and $cl -match '(?i)\.(exe|dll|sys)\b') {
                        Add-Finding HIGH 'Anti-forensic' 'Comanda de auto-stergere (istoric Sysmon)' 'O linie de comanda care asteapta cateva secunde si apoi sterge un executabil: exact cum se sterge singur un cheat la "destruct".' $cl $ev.TimeCreated
                        $nSelf++
                    }
                } elseif ($ev.Id -in 8, 10) {
                    if ($d['TargetImage'] -notmatch '(?i)\\FiveM[^\\]*\.exe$|GTAProcess|\\GTA5\.exe$') { return }
                    $src = $d['SourceImage']
                    if (-not $src -or $src -match '(?i)^[a-z]:\\windows\\' -or (Test-GamePath $src) -or $nAcc -ge 15) { return }
                    if ($ev.Id -eq 10) {
                        $ga = 0; try { $ga = [Convert]::ToInt32(($d['GrantedAccess'] -replace '^0x', ''), 16) } catch { }
                        if (-not ($ga -band 0x38)) { return }   # needs VM_OPERATION / VM_READ / VM_WRITE
                    }
                    $sg = Get-Signer $src
                    if ($sg.Status -eq 'Valid' -and (Test-TrustedSigner $sg)) { return }
                    $nAcc++
                    $inj = $ev.Id -eq 8
                    Add-Finding $(if ($inj -or $sg.Status -ne 'Valid') { 'HIGH' } else { 'MEDIUM' }) 'Extern' "Istoric Sysmon: $(Split-Path $src -Leaf) $(if ($inj) { 'a creat un thread in FiveM' } else { 'a deschis memoria FiveM' })" ("{0} Semnatura: {1} {2}. Sysmon pastreaza evenimentul chiar daca programul a fost inchis si sters intre timp." -f $(if ($inj) { 'Thread creat din alt proces = injectie de cod.' } else { "Acces $($d['GrantedAccess']) (citire/scriere memorie)." }), $sg.Status, $sg.Signer) $src $ev.TimeCreated
                } elseif ($ev.Id -eq 25) {
                    # ProcessTampering: process hollowing / herpaderping - the image in memory no longer
                    # matches the file on disk. Classic way to hide a cheat inside a legit-looking process.
                    $img = $d['Image']; $ty = $d['Type']
                    if ($img -and $img -notmatch '(?i)^[a-z]:\\windows\\') {
                        $sg = Get-Signer $img
                        Add-Finding HIGH 'Injectie' "Istoric Sysmon: proces modificat in memorie - $(Split-Path $img -Leaf)" ("Sysmon a inregistrat ca imaginea procesului din memorie nu mai corespunde fisierului de pe disc ($ty): process hollowing / herpaderping, metoda prin care un cheat se ascunde intr-un proces care pare legit. Semnatura fisierului: $($sg.Status) $($sg.Signer).") $img $ev.TimeCreated
                        $tpid = 0; try { $tpid = [int]$d['ProcessId'] } catch { }
                        if ($tpid -gt 4 -and $ProcById.ContainsKey($tpid)) { Add-Signal $tpid 5 'imagine modificata in memorie (hollowing, din Sysmon)' }
                    }
                } elseif ($ev.Id -in 23, 26) {
                    $tf = $d['TargetFilename']
                    if ($tf -match '(?i)\.(exe|dll|sys|asi|ahk|lua)$' -and $UsnDelList.Count -lt 20000) { $UsnDelList.Add([pscustomobject]@{ Name = (Split-Path $tf -Leaf); Path = $tf; When = $ev.TimeCreated }) }
                }
            }
        } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { $Notes.Add('Jurnalul Sysmon nu a putut fi citit complet.') } }
    }

    # ---- 3. Self-delete: a program that ran, then a helper (cmd/ping/timeout/powershell) ran and the
    #         program's file vanished seconds later. Needs no Sysmon: Prefetch keeps the helper's run times.
    $helperTimes = New-Object System.Collections.Generic.List[object]
    foreach ($tr in $ExecTraces.Values) { if ($tr.Name -match '(?i)^(cmd|ping|timeout|choice|powershell|pwsh|wscript|cscript|waitfor)\.exe$') { foreach ($tm in $tr.Times) { $helperTimes.Add([pscustomobject]@{ Name = $tr.Name.ToLowerInvariant(); When = $tm }) } } }
    $cands = @($UsnDelList | Where-Object { $_.Name -match '(?i)\.(exe|dll)$' -and $_.Path -match '^[A-Za-z]:\\' -and (Test-UserWritablePath $_.Path) -and $_.Name -notmatch $InstallerNames -and $_.Path -notmatch $DevToolPaths } | Sort-Object When -Descending)
    $doneSd = @{}
    foreach ($dl in $cands) {
        if ($sdStats.selfdel -ge 10) { break }
        if ($doneSd.ContainsKey($dl.Path.ToLowerInvariant())) { continue }
        $h = @($helperTimes | Where-Object { $s = ($dl.When - $_.When).TotalSeconds; $s -ge -5 -and $s -le 90 })
        if ($h.Count -eq 0) { continue }
        $tr = $ExecTraces[$dl.Path.ToLowerInvariant()]
        if (-not $tr) { $tr = $ExecTraces['name:' + $dl.Name.ToLowerInvariant()] }
        if (-not $tr) { continue }                       # never seen running: an ordinary deletion
        if (Test-AppUpdated $dl.Path) { continue }       # replaced by an update, still installed
        $ran = @($tr.Times | Where-Object { $_ -le $dl.When -and ($dl.When - $_).TotalMinutes -le 240 } | Sort-Object -Descending)[0]
        # cmd / powershell alone run all the time: they count only for a program deleted soon after it
        # ran, outside Temp (installers clean their own Temp files that way)
        $sleepers = @($h | Where-Object { $_.Name -match '^(ping|timeout|choice|waitfor)\.exe$' })
        if ($sleepers.Count -eq 0 -and (-not $ran -or ($dl.When - $ran).TotalMinutes -gt 15 -or $dl.Path -match '(?i)\\Temp\\')) { continue }
        $rel = Get-SessionRelation $tr.Times
        $afterSess = @($FiveMSessions | Where-Object { $dl.When -ge $_.Start -and $dl.When -le $_.End.AddMinutes(120) }).Count -gt 0
        $helpers = (@($h | ForEach-Object { $_.Name } | Select-Object -Unique) -join ', ')
        $doneSd[$dl.Path.ToLowerInvariant()] = 1
        Add-Finding $(if ($rel -or $afterSess) { 'HIGH' } else { 'MEDIUM' }) 'Anti-forensic' "Program care s-a sters singur (self-destruct): $($dl.Name)" ("Sters la {0:yyyy-MM-dd HH:mm:ss}; cu cateva secunde inainte au rulat {1}: tiparul 'asteapta, apoi sterge executabilul' folosit de cheat-uri la destruct.{2}{3}" -f $dl.When, $helpers, $(if ($ran) { ' Programul rulase la {0:yyyy-MM-dd HH:mm:ss}.' -f $ran } else { '' }), $(if ($rel) { " $($rel.Text)." } elseif ($afterSess) { ' Stergerea a avut loc in timpul sau imediat dupa o sesiune FiveM.' } else { '' })) $(if ($tr.Sha1) { "$($dl.Path) | sha1=$($tr.Sha1)" } else { $dl.Path }) $dl.When
        $sdStats.selfdel++
    }

    # ---- 4. Deletion burst: several executables from user folders gone within 2 minutes, at least one
    #         of which had run (installers in Temp and app updates are left out)
    $ex = @($UsnDelList | Where-Object { $_.Name -match '(?i)\.(exe|dll|sys|asi|ahk|lua|bat|ps1)$' -and $_.Path -match '^[A-Za-z]:\\' -and (Test-UserWritablePath $_.Path) -and $_.Path -notmatch '(?i)\\Temp\\' -and $_.Path -notmatch $DevToolPaths } | Sort-Object When)
    $i = 0
    while ($i -lt $ex.Count -and $sdStats.bursts -lt 5) {
        $j = $i
        while ($j + 1 -lt $ex.Count -and ($ex[$j + 1].When - $ex[$i].When).TotalSeconds -le 120) { $j++ }
        $grp = @($ex[$i..$j]); $i = $j + 1
        $files = @($grp | ForEach-Object { $_.Path } | Select-Object -Unique)
        if ($files.Count -lt 3) { continue }
        $ranOnes = @($grp | Where-Object { $x = $ExecTraces[$_.Path.ToLowerInvariant()]; $x -and $x.Times.Count -gt 0 -and -not (Test-AppUpdated $_.Path) })
        if ($ranOnes.Count -eq 0) { continue }
        $w = $grp[0].When
        $near = @($FiveMSessions | Where-Object { $w -ge $_.Start -and $w -le $_.End.AddMinutes(120) }).Count -gt 0
        Add-Finding $(if ($near) { 'HIGH' } else { 'MEDIUM' }) 'Anti-forensic' "Stergere in rafala: $($files.Count) executabile in 2 minute" ("La {0:yyyy-MM-dd HH:mm} au disparut {1} executabile/scripturi din locatii ale userului, printre ele programe care rulasera ({2}).{3} Asa arata curatenia facuta de un destruct." -f $w, $files.Count, (@($ranOnes | ForEach-Object { $_.Name } | Select-Object -Unique -First 4) -join ', '), $(if ($near) { ' S-a intamplat in timpul sau imediat dupa o sesiune FiveM.' } else { '' })) (@($files | Select-Object -First 12) -join "`n") $w
        $sdStats.bursts++
    }

    # ---- 5. Windows logs switched off or shrunk (all are on, with 20 MB, by default)
    foreach ($ln in 'System', 'Security', 'Application', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Partition/Diagnostic', 'Microsoft-Windows-Kernel-PnP/Configuration') {
        try {
            $li = Get-WinEvent -ListLog $ln -ErrorAction Stop
            if (-not $li.IsEnabled) { Add-Finding HIGH 'Anti-forensic' "Jurnal Windows dezactivat: $ln" 'Jurnalul este pornit implicit in Windows; cineva l-a oprit (wevtutil sl /e:false) ca sa nu mai inregistreze nimic.' $ln }
            elseif ($ln -in 'System', 'Security', 'Application' -and $li.MaximumSizeInBytes -lt 1MB) { Add-Finding MEDIUM 'Anti-forensic' "Jurnal Windows micsorat: $ln" ("Marime maxima {0:N0} KB (implicit 20 MB): evenimentele vechi se pierd aproape imediat." -f ($li.MaximumSizeInBytes / 1KB)) $ln }
        } catch { }
    }
    try { Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4719; StartTime = $Since } -MaxEvents 20 -ErrorAction Stop | Select-Object -First 2 | ForEach-Object { Add-Finding LOW 'Anti-forensic' 'Politica de audit schimbata (Security 4719)' 'Setarile de audit Windows au fost modificate: pot opri inregistrarea proceselor si a accesului la fisiere. Pe PC-uri de firma o face si Group Policy.' 'Security 4719' $_.TimeCreated } } catch { }

    # ---- 6. Standby-memory purge right after playing (clears what closed programs left in RAM)
    foreach ($tr in $ExecTraces.Values) {
        if ($tr.Name -notmatch '(?i)^(EmptyStandbyList|RAMMap(64)?|memreduct|ISLC|Intelligent standby list cleaner[^\\]*)\.exe$') { continue }
        $hit = @($tr.Times | Where-Object { $tm = $_; @($FiveMSessions | Where-Object { $tm -ge $_.End.AddMinutes(-5) -and $tm -le $_.End.AddMinutes(60) }).Count -gt 0 })
        if ($hit.Count) { Add-Finding LOW 'Anti-forensic' "Curatare de memorie dupa FiveM: $($tr.Name)" 'Programul goleste memoria standby, unde raman bucati din programele inchise. Unele destruct-uri il folosesc dupa joc; e si un utilitar folosit legitim pentru FPS.' $tr.Path ($hit | Sort-Object -Descending | Select-Object -First 1) }
    }
    Add-Finding INFO 'Anti-forensic' 'Self-destruct si jurnale analizate' ("Sysmon: {0}{1}. Auto-stergeri gasite: {2}. Stergeri in rafala: {3}. {4} stergeri de fisiere executabile in jurnalul NTFS." -f $sdStats.sysmon, $(if ($sdStats.sysEvents) { " ($($sdStats.sysEvents) evenimente citite)" } else { '' }), $sdStats.selfdel, $sdStats.bursts, $UsnDelList.Count)
}

Invoke-Section 'Corelare urme de executie (toate sursele)' {
    # Merge name-only traces (DPS) into full-path traces with the same file name
    $byName = @{}
    foreach ($t in $ExecTraces.Values) {
        if (-not $t.Path) { continue }
        $n = $t.Name.ToLowerInvariant()
        if (-not $byName.ContainsKey($n)) { $byName[$n] = New-Object System.Collections.Generic.List[object] }
        $byName[$n].Add($t)
    }
    foreach ($k in @($ExecTraces.Keys)) {
        $t = $ExecTraces[$k]
        if ($t.Path) { continue }
        $n = $t.Name.ToLowerInvariant()
        if ($byName.ContainsKey($n)) {
            foreach ($x in $byName[$n]) { foreach ($s in $t.Sources) { [void]$x.Sources.Add($s) } }
            $ExecTraces.Remove($k)
        }
    }
    # Sources that carry an execution time inside the analysed period
    $timedSources = @('BAM', 'Prefetch', 'PCA', 'UserAssist', 'WER', 'SRUM', 'MPLog', 'Audit 4688')
    $stats = @{ total = $ExecTraces.Count; reported = 0; hashed = 0; ctx = 0 }
    foreach ($t in $ExecTraces.Values) {
        $src = (@($t.Sources) | Sort-Object) -join ', '
        $isTimed = @($t.Sources | Where-Object { $timedSources -contains $_ }).Count -gt 0
        $usnPath = $null
        if (-not $t.Path -and $UsnDeletedPath.ContainsKey($t.Name.ToLowerInvariant())) { $usnPath = $UsnDeletedPath[$t.Name.ToLowerInvariant()]; $t.Path = $usnPath }
        $exists = if ($t.Path) { Test-Path -LiteralPath $t.Path } else { $null }
        $usnDel = $UsnDeleted[$t.Name.ToLowerInvariant()]
        $state = if ($exists -eq $true) { 'fisierul exista' } elseif ($exists -eq $false) { 'fisierul NU mai exista' } else { 'cale necunoscuta' }
        if ($usnPath) { $state += '; folderul aflat din jurnalul NTFS' }
        if ($usnDel) { $state += ('; STERGERE confirmata in jurnalul NTFS la {0:yyyy-MM-dd HH:mm}' -f $usnDel) }
        if (($t.NetSent + $t.NetRecv) -gt 0) { $state += ('; trafic de retea {0:N1} MB (SRUM)' -f (($t.NetSent + $t.NetRecv) / 1MB)) }
        if ($t.FirstSeen) { $state += ('; prima aparitie in Amcache {0:yyyy-MM-dd HH:mm}' -f $t.FirstSeen) }
        # Where does the run sit against FiveM play sessions?
        $rel = if (-not (Test-GamePath $t.Path)) { Get-SessionRelation $t.Times } else { $null }
        if ($rel) { $state += "; $($rel.Text)" }
        # Evidence carries the SHA1 (Amcache) so staff can look the file up even after deletion
        $label = if ($t.Path) { $t.Path } else { $t.Name }
        $ev = if ($t.Sha1) { "$label | sha1=$($t.Sha1)" } else { $label }

        # Known-hash list: independent of the file name
        $cand = $exists -eq $true -and $t.Path -match '(?i)\.(exe|dll)$' -and (Test-UserWritablePath $t.Path)
        if ($cand -and $KnownHashes.Count -gt 0) {
            $hh = Get-FileHashes $t.Path; $stats.hashed++
            $hit = $null
            if ($hh) { foreach ($hv in $hh.sha1, $hh.sha256) { if ($KnownHashes.ContainsKey($hv)) { $hit = $hv } } }
            if ($hit) {
                Add-Finding HIGH 'Executie' "Hash de cheat cunoscut: $($t.Name)" "Fisierul corespunde cu '$($KnownHashes[$hit])' din lista de hash-uri (detectie independenta de nume); $state. Surse: $src." "$label | $hit" $t.Last
                $stats.reported++; continue
            }
        }

        # Origin: named like a known program but not made by its vendor
        $imp = Test-Impersonation $t.Path
        if ($imp -and $imp.Basis -ne 'none') {
            Add-Finding $(if ($imp.MetaOk) { 'MEDIUM' } else { 'HIGH' }) 'Executie' "Program deghizat: $($t.Name) nu este $($imp.App)" "Fisierul poarta numele lui $($imp.App), dar NU provine de la producatorul lui ($($imp.Got)). Loaderele de cheat-uri sunt redenumite asa ca sa para programe legitime$(if ($imp.MetaOk) { ' (metadatele numesc producatorul, dar lipseste semnatura: poate fi o versiune portabila/de test inclusa de alta aplicatie - verifica folderul)' }); $state. Surse: $src." $ev $(if ($rel) { $rel.When } else { $t.Last })
            $stats.reported++; continue
        }
        # only where loaders live (Downloads / Desktop / Temp / a stick or other drive), not app folders that update themselves
        $looseSpot = $t.Path -match '(?i)\\(Downloads|Desktop|Documents)\\|\\Temp\\|^[d-z]:\\' -and $t.Path -notmatch '(?i)\\WindowsApps\\|\\Program Files'
        if ($imp -and $exists -eq $false -and $looseSpot -and ($rel -or $usnDel)) {
            Add-Finding MEDIUM 'Executie' "Program cu nume de $($imp.App), sters: originea nu poate fi verificata ($($t.Name))" "Fisierul a fost sters, iar Windows nu a pastrat editorul lui: nu se poate dovedi ca era $($imp.App) original. Cere instalarea oficiala a programului si compara SHA1 (din evidenta) cu cel al fisierului oficial; $state. Surse: $src." $ev $(if ($rel) { $rel.When } else { $t.Last })
            $stats.reported++; continue
        }

        $kw = Find-Keyword $label
        $kwMeta = $null
        if (-not $kw -and $exists -and $t.Path -match '(?i)\.exe$' -and $t.Path -notmatch $RxMsOwned) {
            try { $vi = (Get-Item -LiteralPath $t.Path).VersionInfo; $kwMeta = Find-Keyword "$($vi.OriginalFilename) $($vi.ProductName) $($vi.FileDescription) $($vi.InternalName)" } catch { }
        }
        if ($kw) {
            $sev = $kw.Severity; $age = ''
            if (-not $isTimed -and -not $usnDel -and $exists -ne $true) {
                # only undated sources (ShimCache, MuiCache, memory): could be older than the analysed period
                if ($sev -eq 'HIGH') { $sev = 'MEDIUM' }
                $age = ' Fara data: urma poate fi mai veche decat perioada verificata.'
            }
            Add-Finding $sev 'Executie' "Rulat: $($t.Name)" "Potrivire '$($kw.Word)' ($($kw.Kind)); $state. Surse: $src.$age" $ev $t.Last
            $stats.reported++; continue
        }
        if ($kwMeta) {
            Add-Finding HIGH 'Executie' "Program redenumit rulat: $($t.Name)" "Metadatele fisierului indica '$($kwMeta.Word)' ($($kwMeta.Kind)); $state. Surse: $src." $ev $t.Last
            $stats.reported++; continue
        }
        if ($t.Name -notmatch '(?i)\.exe$') { continue }
        if ($isTimed) {
            if ($exists -eq $false -and (Test-UserWritablePath $t.Path) -and -not (Test-AppUpdated $t.Path)) {
                $sev = Get-DeletedSeverity $t.Path
                # An installer / updater deleted after use, not run around a FiveM session: everyday behaviour
                # The NAME is not enough (a loader can be called setup.exe): Windows must also have recorded
                # a publisher/product for that file in Amcache, as real installers carry one.
                if (-not $rel -and ($t.Name -match $InstallerNames -or (Test-RegisteredPublisher $t.Path))) {
                    $am = $AmcacheMeta[$t.Path.ToLowerInvariant()]
                    $amPub = if ($am) { ($am -replace '(?i)\S+\.(exe|dll)', '').Trim() } else { '' }
                    if ($amPub) { $sev = 'LOW'; $state += "; installer cu editor inregistrat de Windows ($amPub)" }
                    elseif ($t.Name -match $InstallerNames) { $state += '; nume de installer, dar fara editor/producator inregistrat: nu se poate confirma ca era un installer real' }
                }
                $title = "Rulat apoi sters: $($t.Name)"
                if ($rel) {
                    $title = if ($rel.Kind -eq 'during') { "Rulat in timpul FiveM, apoi sters: $($t.Name)" } else { "Rulat inainte de FiveM, apoi sters: $($t.Name)" }
                    # ran while playing (or right before) and deleted within 24h after that session: the clean-up pattern.
                    # Installers / updaters delete themselves and are left out.
                    $isInstaller = $t.Name -match $InstallerNames
                    if (-not $isInstaller -and $usnDel -and $usnDel -ge $rel.Session.Start.AddMinutes(-15) -and ($usnDel - $rel.Session.End).TotalHours -le 24) {
                        $sev = if ($sev -eq 'MEDIUM') { 'HIGH' } else { 'MEDIUM' }
                        $state += '; sters la scurt timp dupa sesiunea de joc (tipar de curatare)'
                    }
                }
                Add-Finding $sev 'Executie' $title "Executie in perioada verificata, dar $state. Surse: $src." $ev $(if ($rel) { $rel.When } else { $t.Last })
                $stats.reported++
            } elseif ($cand) {
                # Unsigned + packed with a commercial protector: how almost every cheat loader ships
                $sig = Get-Signer $t.Path
                if ($sig.Status -ne 'Valid') {
                    $secs = [ReignPcCheck.Native]::PeSections($t.Path)
                    $pk = if ($secs) { @($secs.Split(',') | Where-Object { $_ -match $PackerSections }) } else { @() }
                    if ($pk.Count -gt 0) {
                        $psev = if ($rel) { 'HIGH' } else { 'MEDIUM' }
                        Add-Finding $psev 'Executie' "Executabil nesemnat si protejat rulat: $($t.Name)" "Sectiuni $($pk -join ', ') (VMProtect / Themida / Enigma / UPX). Loaderele de cheat-uri sunt aproape mereu impachetate asa, dar si unele programe legitime; $state. Surse: $src." $ev $(if ($rel) { $rel.When } else { $t.Last })
                        $stats.reported++
                    } elseif ($rel -and $sig.Status -ne 'Valid' -and (Test-LegitHash $t.Path $t.Sha1)) {
                        $HashStats.legit++
                    } elseif ($rel -and $sig.Status -ne 'Valid' -and $t.Path -notmatch $DevToolPaths -and $t.Name -notmatch $InstallerNames -and $stats.ctx -lt 20) {
                        $stats.ctx++
                        Add-Finding LOW 'Executie' "Program nesemnat rulat $(if ($rel.Kind -eq 'during') { 'in timpul' } else { 'inainte de' }) FiveM: $($t.Name)" "Program dintr-o locatie a userului, fara semnatura; $state. Surse: $src. Context: de intrebat ce face." $ev $rel.When
                        $stats.reported++
                    }
                }
            }
        } elseif ($usnDel -and $exists -ne $true -and ($null -eq $t.Path -or $t.Path -eq '' -or ((Test-UserWritablePath $t.Path) -and -not (Test-AppUpdated $t.Path)))) {
            # seen only in service memory / untimed registry, but its deletion is in the journal for this period
            $sev = if ($t.Path) { Get-DeletedSeverity $t.Path } else { 'LOW' }
            Add-Finding $sev 'Executie' "Urma de executie + stergere: $($t.Name)" "Programul apare in $src si a fost sters in perioada verificata; $state." $label $usnDel
            $stats.reported++
        }
    }
    Add-Finding INFO 'Executie' 'Corelare urme de executie' ("{0} programe unice vazute in toate sursele; {1} raportate." -f $stats.total, $stats.reported)
    # Game started (Prefetch run time) but no CitizenFX log for that session, while older logs still exist:
    # the log of exactly that session was deleted.
    $missing = @(Get-MissingSessionLog $FiveMGameStarts $FiveMLogStarts $FiveMSessions $Since)
    if ($missing.Count -gt 0) {
        Add-Finding $(if ($missing.Count -ge 2) { 'HIGH' } else { 'MEDIUM' }) 'Anti-forensic' "Sesiuni FiveM fara log CitizenFX ($($missing.Count))" 'Prefetch arata ca jocul a pornit, dar logul acelei sesiuni lipseste, desi loguri mai vechi exista: logul a fost sters (de obicei ca sa ascunda ce s-a intamplat in acea sesiune).' (($missing | ForEach-Object { 'joc pornit {0:yyyy-MM-dd HH:mm}' -f $_ }) -join ' | ') ($missing | Sort-Object -Descending | Select-Object -First 1)
    }
}

# ============================================================================
#  11. KERNEL DRIVERS
# ============================================================================
Invoke-Section 'Drivere kernel incarcate' {
    $UserDrv = @{}
    $drv = @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.State -eq 'Running' })
    foreach ($d in $drv) {
        $path = ($d.PathName -replace '^\\\?\?\\', '') -replace '(?i)^\\SystemRoot', $env:SystemRoot
        $file = (Split-Path $path -Leaf).ToLowerInvariant()
        if ($DriverHigh -contains $file) { Add-Finding HIGH 'Kernel' "Driver de cheat/mapper incarcat: $file" 'Driver folosit pentru incarcarea cheat-urilor kernel.' $path; continue }
        if ($DriverMedium -contains $file) {
            $vs = Get-VulnDriverVerdict $path
            if ($vs.Legit) { Add-Finding LOW 'Kernel' "Driver vulnerabil al unui program hardware: $file" "Semnat valid de $($vs.Signer) si incarcat din folderul programului ($($vs.Folder)): driverul lui de RGB/OC/monitorizare. Cheat-urile kernel pot abuza acelasi driver, de aceea apare ca context." $path }
            else { Add-Finding MEDIUM 'Kernel' "Driver vulnerabil incarcat: $file" "Driver legit dar abuzat frecvent de cheat-uri. $($vs.Why) Verifica ce program il foloseste." $path }
            continue
        }
        $kw = Find-Keyword "$($d.Name) $path"
        if ($kw) { Add-Finding $kw.Severity 'Kernel' "Driver suspect: $($d.Name)" "Potrivire '$($kw.Word)'." $path; continue }
        if (Test-UserWritablePath $path) {
            $UserDrv[$path.ToLowerInvariant()] = 1
            $hm = Get-HwMonitorDriver $path
            if ($hm) { Add-Finding LOW 'Kernel' "Driver de monitorizare hardware: $($d.Name)" "$hm De verificat ce program il foloseste." $path; continue }
            $sg = Get-Signer $path
            if ($sg.Status -eq 'Valid' -and $sg.Signer -match $HwVendorRx) {
                Add-Finding LOW 'Kernel' "Driver de monitorizare hardware: $($d.Name)" "Semnat valid de $($sg.Signer). Programele de monitorizare (HWMonitor, iCUE, NZXT CAM, utilitare de placa de baza) incarca driverul CPUID/hardware cu nume aleatoriu din ProgramData. De verificat ce program il foloseste." $path
            } elseif ($sg.Status -eq 'Valid') {
                Add-Finding MEDIUM 'Kernel' "Driver semnat incarcat din folder de user: $($d.Name)" "Semnat valid de $($sg.Signer), dar incarcat dintr-un folder in care poate scrie orice program. De verificat producatorul." $path
            } else {
                Add-Finding HIGH 'Kernel' "Driver incarcat din folder de user: $($d.Name)" "Semnatura: $($sg.Status)." $path
            }
            continue
        }
        $sig = Get-Signer $path
        if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'Missing') {
            Add-Finding MEDIUM 'Kernel' "Driver nesemnat incarcat: $($d.Name)" "Semnatura: $($sig.Status)" $path
        }
    }
    # Registered kernel services whose image lives in user folders or no longer exists
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
        if (-not $p -or $p.Type -notin 1, 2 -or -not $p.ImagePath) { return }
        $img = (([string]$p.ImagePath) -replace '^\\\?\?\\', '') -replace '(?i)^\\SystemRoot', $env:SystemRoot -replace '(?i)^system32', "$env:SystemRoot\System32"
        if (Test-UserWritablePath $img) {
            if ($UserDrv.ContainsKey($img.ToLowerInvariant())) { return }   # already reported as a loaded driver
            $hm = Get-HwMonitorDriver $img
            if ($hm) { Add-Finding INFO 'Kernel' "Driver de monitorizare hardware inregistrat: $($_.PSChildName)" $hm $img; return }
            $exists = Test-Path -LiteralPath $img
            if (-not $exists -and (Test-LegitTempDriver $_.PSChildName $img)) { return }
            $sev = if ($exists) { 'HIGH' } else { 'MEDIUM' }
            Add-Finding $sev 'Kernel' "Serviciu driver din folder de user: $($_.PSChildName)" ("Fisier exista: {0}" -f $exists) $img
        }
    }
}

# ============================================================================
#  12. HARDWARE HINTS (DMA cards, Arduino-style input spoofers)
# ============================================================================
# ============================================================================
#  12a. STEALTH TECHNIQUES - what a careful cheat does to leave no file behind:
#  runs from memory through PowerShell, hides its DLL next to a signed program
#  (sideloading), spoofs the network identity, moves the clock, runs from a USB
#  stick that is pulled out before the check. Only names, times and matches are
#  reported, never script text, file contents or the MAC address itself.
# ============================================================================
Invoke-Section 'Tehnici de ascundere (cod din memorie, DLL sideloading, spoofere, ora mutata)' {
    # -- 1. Code run from memory: PowerShell logs the script blocks that WINDOWS itself rates as
    #       suspicious (4104, Warning) by default, even when script logging is off. Such a block
    #       that also names a cheat / cheat tool = a loader run without any .exe on disk.
    #       (No API-name list here on purpose: Windows already did that rating.)
    try {
        $blocks = @{}
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 3; StartTime = $Since } -MaxEvents 2000 -ErrorAction Stop | ForEach-Object {
            $sid = [string]$_.Properties[3].Value
            if (-not $blocks.ContainsKey($sid)) { $blocks[$sid] = [pscustomobject]@{ Text = New-Object System.Text.StringBuilder; Path = [string]$_.Properties[4].Value; When = $_.TimeCreated } }
            [void]$blocks[$sid].Text.Append([string]$_.Properties[2].Value)
            if ($_.TimeCreated -lt $blocks[$sid].When) { $blocks[$sid].When = $_.TimeCreated }
        }
        $memHits = New-Object System.Collections.Generic.List[object]
        foreach ($b in $blocks.Values) {
            $txt = $b.Text.ToString()
            # this check's own blocks (its signature lists name cheats): by file and by marker
            if ($b.Path -match '(?i)\\(pcc_run_[0-9a-f]+|PCCheck)\.ps1$' -or $txt -match 'ReignPcCheck|ReigN FiveM PC Check') { continue }
            $kw = Find-Keyword $txt
            if ($kw -and $kw.Kind -in 'cheat', 'tool') {
                $memHits.Add([pscustomobject]@{ When = $b.When; Sev = $(if ($kw.Kind -eq 'cheat') { 'HIGH' } else { 'MEDIUM' }); Kw = "$($kw.Word) ($($kw.Kind))"; Src = $(if ($b.Path) { $b.Path } else { 'cod lipit/descarcat direct in memorie (fara fisier)' }) })
            }
        }
        foreach ($m in @($memHits | Sort-Object When -Descending | Select-Object -First 10)) {
            Add-Finding $m.Sev 'Injectie' 'Script PowerShell suspect cu nume de cheat (rulat din memorie)' "Windows a marcat singur acest script ca suspect, iar el contine '$($m.Kw)'. Asa ruleaza loaderele care nu lasa niciun .exe pe disc. Textul scriptului NU este inclus in raport." "sursa: $($m.Src)" $m.When
        }
        Add-Finding INFO 'Injectie' 'Log PowerShell analizat' "$($blocks.Count) blocuri marcate suspecte de Windows in perioada verificata; $($memHits.Count) legate de cheat-uri/unelte."
    } catch { $Notes.Add('Logul PowerShell/Operational nu a putut fi citit.') }

    # -- 2. DLL sideloading: a signed program + a DLL with a system name next to it in a user
    #       folder. Windows loads the local DLL first, so the cheat runs inside a signed process.
    $sideNames = '(?i)^(version|winmm|dxgi|d3d9|d3d10|d3d11|d3d12|dinput8|xinput1_3|xinput1_4|xinput9_1_0|winhttp|wininet|uxtheme|cryptbase|wtsapi32|userenv|profapi|dwmapi|iphlpapi|msimg32|hid|cryptsp|secur32|mswsock|dsound|wer|amsi)\.dll$'
    $sideRoots = @((Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Desktop'), (Join-Path $env:USERPROFILE 'Documents'), $env:TEMP, $env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    $sideSeen = @{}
    foreach ($root in $sideRoots) {
        $depth = if ($root -match '(?i)AppData|ProgramData') { 3 } else { 4 }
        Get-ChildItem -LiteralPath $root -Recurse -Depth $depth -Filter '*.dll' -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $sideNames -and $_.FullName -notmatch '(?i)\\FiveM\\FiveM\.app\\|\\WindowsApps\\|\\Microsoft\\(Edge|Teams|OneDrive)\\|\\NVIDIA Corporation\\|\\Packages\\|\\steamapps\\' } | ForEach-Object {
            $dll = $_
            if ($sideSeen.ContainsKey($dll.FullName.ToLowerInvariant())) { return }
            $sideSeen[$dll.FullName.ToLowerInvariant()] = 1
            $exes = @(Get-ChildItem -LiteralPath $dll.DirectoryName -Filter '*.exe' -File -Force -ErrorAction SilentlyContinue)
            if ($exes.Count -eq 0) { return }
            $sg = Get-Signer $dll.FullName
            if ($sg.Status -eq 'Valid' -and $sg.Signer -match '(?i)Microsoft') { return }    # Microsoft redistributable copy
            $vi = $null; try { $vi = $dll.VersionInfo } catch { }
            if ("$($vi.ProductName) $($vi.FileDescription)" -match '(?i)ReShade') { return }   # reported by the FiveM section when it matters
            $signedHost = @($exes | Where-Object { (Get-Signer $_.FullName).Status -eq 'Valid' } | Select-Object -First 1)
            $kw = Find-Keyword "$($dll.FullName) $($vi.ProductName) $($vi.FileDescription) $($vi.OriginalFilename)"
            # HIGH only with a cheat/tool match: many games ship their own unsigned helper DLLs
            $sev = if ($kw) { 'HIGH' } elseif ($signedHost.Count -gt 0 -and $sg.Status -ne 'Valid') { 'MEDIUM' } else { 'LOW' }
            $hostTxt = if ($signedHost.Count -gt 0) { "langa programul semnat $($signedHost[0].Name)" } else { "langa $($exes[0].Name)" }
            Add-Finding $sev 'Injectie' "DLL cu nume de sistem langa un program (sideloading): $($dll.Name)" "Windows incarca acest $($dll.Name) in locul celui din System32 cand porneste programul din acelasi folder ($hostTxt). Metoda prin care un cheat ruleaza ascuns intr-un proces semnat. Semnatura DLL: $($sg.Status) $($sg.Signer); descriere: $($vi.FileDescription) / $($vi.ProductName)." $dll.FullName $dll.LastWriteTime
        }
    }

    # -- 3. Network identity spoofing: a MAC address forced in the network card settings
    $nicClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    Get-ChildItem -LiteralPath $nicClass -ErrorAction SilentlyContinue | ForEach-Object {
        $q = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
        if ($q -and "$($q.NetworkAddress)".Trim() -and "$($q.DriverDesc)" -notmatch '(?i)virtual|hyper-v|vmware|virtualbox|tap-|wintun|wireguard|loopback') {
            Add-Finding MEDIUM 'Anti-forensic' "Adresa MAC schimbata manual: $($q.DriverDesc)" 'Placa de retea foloseste o adresa MAC setata de mana (NetworkAddress), nu cea din fabrica. Spooferele de HWID fac asta ca un cont banat sa nu fie recunoscut. Adresa nu este inclusa in raport.' "$nicClass\$($_.PSChildName) NetworkAddress=<setat>"
        }
    }

    # -- 4. Clock moved: changing the time hides when a program ran / was deleted
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1; StartTime = $Since } -ErrorAction Stop | ForEach-Object {
            $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
            if (-not $d['OldTime'] -or -not $d['NewTime']) { return }
            $old = [datetime]::Parse($d['OldTime']).ToUniversalTime(); $new = [datetime]::Parse($d['NewTime']).ToUniversalTime()
            $delta = ($new - $old).TotalMinutes
            if ([math]::Abs($delta) -lt 10) { return }                                   # normal NTP corrections
            if ($BootTime -and $_.TimeCreated -lt $BootTime.AddMinutes(5)) { return }    # RTC fix at boot
            $sev = if ($delta -lt 0 -or [math]::Abs($delta) -ge 60) { 'MEDIUM' } else { 'LOW' }
            Add-Finding $sev 'Anti-forensic' 'Ora sistemului mutata manual' ("Ceasul a fost mutat cu {0:N0} minute ({1}). Schimbarea orei falsifica momentul in care au rulat sau au fost sterse programele; uneori e doar un fus orar gresit corectat de user." -f $delta, $(if ($delta -lt 0) { 'inapoi' } else { 'inainte' })) ("{0:yyyy-MM-dd HH:mm:ss} -> {1:yyyy-MM-dd HH:mm:ss} (UTC)" -f $old, $new) $_.TimeCreated
        }
    } catch { }

}

# ============================================================================
#  USB STICKS AND EXTERNAL DRIVES - a loader kept on a stick (or external SSD,
#  card, phone, mounted image) never touches the internal disk and leaves with
#  the stick. What stays on the PC: the device, every plug-in time, and the
#  programs Windows saw running from a drive that is not an internal disk.
#  Only model names and times; no serial numbers.
# ============================================================================
Invoke-Section 'Stick-uri USB si drive-uri externe' {
    $timedSrc = @('BAM', 'Prefetch', 'PCA', 'UserAssist', 'WER', 'SRUM', 'MPLog', 'Audit 4688')
    # 1. Drive letters of internal disks right now; anything else in a program path was external
    $internal = @{}; $external = @{}
    try {
        foreach ($dk in @(Get-Disk -ErrorAction Stop)) {
            $isExt = "$($dk.BusType)" -in 'USB', 'SD', 'MMC', '1394', 'File Backed Virtual'
            foreach ($pt in @(Get-Partition -DiskNumber $dk.Number -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -match '^[A-Za-z]$' })) {
                $l = ([string]$pt.DriveLetter).ToUpperInvariant()
                if ($isExt) { $external[$l] = "$($dk.FriendlyName) ($($dk.BusType))" } else { $internal[$l] = 1 }
            }
        }
    } catch { }
    foreach ($ld in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue)) {
        $l = $ld.DeviceID.Substring(0, 1).ToUpperInvariant()
        if ($internal.ContainsKey($l) -or $external.ContainsKey($l)) { continue }
        if ($ld.DriveType -eq 3) { $internal[$l] = 1 }
        elseif ($ld.DriveType -eq 2) { $external[$l] = 'unitate amovibila' }
        elseif ($ld.DriveType -eq 4) { $external[$l] = 'unitate de retea' }
        elseif ($ld.DriveType -eq 5) { $external[$l] = 'CD/DVD sau imagine ISO' }
    }
    if ($env:SystemDrive) { $internal[$env:SystemDrive.Substring(0, 1).ToUpperInvariant()] = 1 }

    # 2. Storage devices ever attached through USB (sticks, card readers, external SSD/HDD incl. UASP)
    $devs = New-Object System.Collections.Generic.List[object]
    foreach ($d in @(Get-PnpDevice -Class DiskDrive -ErrorAction SilentlyContinue)) {
        $usb = $d.InstanceId -like 'USBSTOR\*'
        if (-not $usb) { try { $usb = "$((Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data)" -like 'USB\*' } catch { } }
        if (-not $usb) { continue }
        $pr = @{}
        try { Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_FirstInstallDate', 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_LastRemovalDate' -ErrorAction Stop | ForEach-Object { if ($_.Data -is [datetime]) { $pr[$_.KeyName] = $_.Data } } } catch { }
        $devs.Add([pscustomobject]@{ Name = $d.FriendlyName; Present = [bool]$d.Present; First = $pr['DEVPKEY_Device_FirstInstallDate']; Arrival = $pr['DEVPKEY_Device_LastArrivalDate']; Removal = $pr['DEVPKEY_Device_LastRemovalDate'] })
    }

    # 3. Every plug-in in the period (Partition/Diagnostic 1006: one event per connection, with the model)
    $plugs = New-Object System.Collections.Generic.List[object]
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Partition/Diagnostic'; Id = 1006; StartTime = $Since } -MaxEvents 500 -ErrorAction Stop | ForEach-Object {
            $x = [xml]$_.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
            if ("$($dd['BusType'])" -notin '7', '12', '13') { return }     # 7 USB, 12 SD, 13 MMC
            $cap = [int64]0; [void][int64]::TryParse("$($dd['Capacity'])", [ref]$cap)
            if ($cap -le 0) { return }                                       # capacity 0 = unplugged
            $model = ("$($dd['Manufacturer']) $($dd['Model'])").Trim()
            $last = $plugs | Where-Object { $_.Model -eq $model } | Select-Object -Last 1
            if ($last -and [math]::Abs(($last.When - $_.TimeCreated).TotalMinutes) -lt 2) { return }   # one plug-in = several partition events
            $plugs.Add([pscustomobject]@{ When = $_.TimeCreated; Model = $model; GB = [math]::Round($cap / 1GB, 1) })
        }
    } catch { }

    # 4. Programs Windows saw running from something that is not an internal disk
    $off = New-Object System.Collections.Generic.List[object]
    foreach ($t in $ExecTraces.Values) {
        $where = $null
        if ($t.Path -match '^([A-Za-z]):\\') {
            $l = $Matches[1].ToUpperInvariant()
            if ($internal.ContainsKey($l) -or (Test-GamePath $t.Path)) { continue }
            $where = if ($external.ContainsKey($l)) { "de pe $($l): ($($external[$l])), conectat acum" } else { "de pe $($l):, unitate care NU mai e conectata" }
            $gone = -not $external.ContainsKey($l)
        } elseif ($t.OffVolume) {
            $where = 'de pe un volum care NU mai e conectat (Windows nu ii mai gaseste litera)'; $gone = $true
        } else { continue }
        $off.Add([pscustomobject]@{ T = $t; Where = $where; Gone = $gone; Rel = (Get-SessionRelation $t.Times); Timed = (@($t.Sources | Where-Object { $timedSrc -contains $_ }).Count -gt 0) })
    }
    $nOff = 0
    foreach ($o in @($off | Sort-Object { if ($_.T.Last) { $_.T.Last } else { [datetime]::MinValue } } -Descending)) {
        if ($nOff -ge 15) { break }
        $t = $o.T
        if (-not $o.Timed -and -not $o.Rel) { continue }      # undated only (ShimCache): may be older than the period
        $label = if ($t.Path) { $t.Path } elseif ($t.OffPath) { $t.OffPath } else { $t.Name }
        $sev = if ($o.Gone -and $o.Rel) { 'HIGH' } elseif ($o.Gone -or $o.Rel) { 'MEDIUM' } else { 'LOW' }
        if ($t.Name -match $InstallerNames -and $sev -ne 'LOW') { $sev = 'LOW' }
        $det = "Rulat $($o.Where)$(if ($o.Rel) { "; $($o.Rel.Text)" }). Surse: $((@($t.Sources) | Sort-Object) -join ', ')."
        $det += if ($o.Gone) { ' Programul a plecat odata cu stick-ul/discul: cere sa il conecteze si sa arate fisierul.' } else { ' Unitatea e conectata acum: cere sa deschida folderul pe screenshare.' }
        Add-Finding $sev 'Fisiere' "Program rulat de pe stick/drive extern: $($t.Name)" $det $(if ($t.Sha1) { "$label | sha1=$($t.Sha1)" } else { $label }) $(if ($o.Rel) { $o.Rel.When } else { $t.Last })
        $nOff++
    }

    # 5. Plugged in around a FiveM session, or pulled out right before this check
    foreach ($pl in @($plugs | Select-Object -Last 50)) {
        $s = @($FiveMSessions | Where-Object { $pl.When -ge $_.Start.AddMinutes(-15) -and $pl.When -le $_.End })[0]
        if ($s) {
            Add-Finding $(if ($nOff -gt 0) { 'MEDIUM' } else { 'LOW' }) 'Fisiere' "Stick/disc USB conectat in jurul unei sesiuni FiveM: $($pl.Model)" ("Conectat la {0:yyyy-MM-dd HH:mm}, sesiunea FiveM {1:yyyy-MM-dd HH:mm}-{2:HH:mm}. Singur nu e o dovada (muzica, poze, incarcare telefon); conteaza impreuna cu programele rulate de pe el." -f $pl.When, $s.Start, $s.End) "$($pl.Model), $($pl.GB) GB" $pl.When
        }
    }
    foreach ($dv in $devs) {
        if ($dv.Present -or -not $dv.Removal -or $dv.Removal -lt $Since) { continue }
        $mins = [int]($CheckStart - $dv.Removal).TotalMinutes
        if ($mins -gt 120) { continue }
        $goneRuns = @($off | Where-Object { $_.Gone })
        $sev = if ($goneRuns.Count -gt 0) { 'HIGH' } else { 'MEDIUM' }
        $det = "Scos cu $mins min inainte de verificare."
        if ($goneRuns.Count -gt 0) { $det += " Programe rulate de pe unitati care nu mai sunt conectate: $(@($goneRuns | Select-Object -First 3 | ForEach-Object { $_.T.Name }) -join ', ')." }
        $det += ' Un cheat rulat de pe stick nu ramane pe PC; cere sa conecteze stick-ul si sa arate ce contine.'
        Add-Finding $sev 'Fisiere' "Stick/disc USB scos chiar inainte de verificare: $($dv.Name)" $det ('scos la {0:yyyy-MM-dd HH:mm}' -f $dv.Removal) $dv.Removal
    }

    # 6. Inventory for staff
    $recent = @($devs | Where-Object { ($_.Arrival -and $_.Arrival -ge $Since) -or ($_.Removal -and $_.Removal -ge $Since) -or $_.Present })
    $inv = @($recent | Select-Object -First 12 | ForEach-Object { '{0}{1}{2}' -f $_.Name, $(if ($_.Present) { ' [conectat acum]' } else { '' }), $(if ($_.Arrival) { ' conectat ultima data {0:yyyy-MM-dd HH:mm}' -f $_.Arrival } else { '' }) })
    Add-Finding INFO 'Fisiere' 'Stick-uri USB si drive-uri externe analizate' ("{0} dispozitive de stocare USB cunoscute de Windows, {1} folosite in perioada verificata; {2} conectari in jurnal; {3} programe rulate de pe unitati externe. Unitati externe acum: {4}." -f $devs.Count, $recent.Count, $plugs.Count, $off.Count, $(if ($external.Count) { (@($external.GetEnumerator() | ForEach-Object { "$($_.Key): $($_.Value)" }) -join '; ') } else { 'niciuna' })) ($inv -join ' || ')
}

# ============================================================================
#  SHA1 FINGERPRINTS - unsigned programs from user locations that ran in the
#  period. Only the hash and the file name go in the report: staff can look
#  each one up on VirusTotal and the staff server matches the same file across
#  players whatever it is renamed to. The file itself is never sent.
# ============================================================================
$HashInventory = New-Object System.Collections.Generic.List[object]
Invoke-Section 'Amprente SHA1 (programe nesemnate rulate)' {
    $timedSrc = @('BAM', 'Prefetch', 'PCA', 'UserAssist', 'WER', 'SRUM', 'MPLog', 'Audit 4688')
    $seen = @{}
    foreach ($t in @($ExecTraces.Values | Sort-Object { if ($_.Last) { $_.Last } else { [datetime]::MinValue } } -Descending)) {
        if ($HashInventory.Count -ge 150) { break }
        if (-not $t.Path -or $t.Path -notmatch '(?i)\.(exe|dll|scr|com)$') { continue }
        if (-not (Test-UserWritablePath $t.Path) -or (Test-GamePath $t.Path) -or $t.Path -match $DevToolPaths) { continue }
        $timed = @($t.Sources | Where-Object { $timedSrc -contains $_ }).Count -gt 0
        $rel = Get-SessionRelation $t.Times
        if (-not $timed -and -not $rel) { continue }
        $exists = Test-Path -LiteralPath $t.Path -PathType Leaf
        $sha1 = ''; $sig = 'sters'
        if ($exists) {
            $sg = Get-Signer $t.Path
            if ($sg.Status -eq 'Valid') { continue }
            $sig = $sg.Status
            $hs = Get-FileHashes $t.Path; if ($hs) { $sha1 = $hs.sha1 }
        }
        if (-not $sha1 -and $t.Sha1) { $sha1 = $t.Sha1.ToLowerInvariant() }   # deleted: Amcache kept the hash
        if ($sha1 -notmatch '^[0-9a-f]{40}$' -or $seen.ContainsKey($sha1)) { continue }
        $seen[$sha1] = 1
        $HashInventory.Add([ordered]@{
                sha1 = $sha1; name = (Hide-Personal $t.Name); path = (Hide-Personal $t.Path); exists = [bool]$exists; sig = $sig
                last = $(if ($t.Last) { $t.Last.ToString('yyyy-MM-dd HH:mm') } else { '' }); rel = $(if ($rel) { $rel.Kind } else { '' })
                known = $(if ($KnownHashes.ContainsKey($sha1)) { 'cheat' } elseif ($LegitHashes.ContainsKey($sha1)) { 'legit' } else { '' })
            })
    }
    Add-Finding INFO 'Executie' 'Amprente SHA1 colectate' ("{0} programe nesemnate din locatii ale userului, rulate in perioada verificata (lista Amprente, cu VirusTotal). {1} omise pentru ca staff le-a marcat legit." -f $HashInventory.Count, $HashStats.legit)
}

Invoke-Section 'Hardware (DMA / spoofere de input)' {
    # How a DMA cheat works: an FPGA card (35T/75T, Squirrel, Screamer, Captain...) sits in a PCIe
    # or M.2 slot of the GAMING PC and reads game memory over PCIe; a SECOND PC runs the cheat and
    # gets the data through the card's USB-C port (FTDI FT601 chip). Nothing runs on the gaming PC,
    # so the only traces here are the CARD itself (its PCIe identity, often spoofed as a network or
    # sound card), the card being REMOVED before the check, and the FT601 port if it was ever
    # plugged into this PC (flashing firmware / testing). Input spoofers (kmbox, Arduino Leonardo,
    # Makcu) sit between mouse and PC and appear as a mouse plus a serial port.
    $all = @(Get-PnpDevice -ErrorAction SilentlyContinue)
    if ($all.Count -eq 0) { $all = @(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ InstanceId = [string]$_.PNPDeviceID; FriendlyName = [string]$_.Name; Class = [string]$_.PNPClass; Status = [string]$_.Status; Present = $true } }) }
    function Get-DevDates([string]$InstanceId) {
        $v = @{}
        try { Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_FirstInstallDate', 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_LastRemovalDate' -ErrorAction Stop | ForEach-Object { if ($_.Data -is [datetime]) { $v[$_.KeyName -replace '^DEVPKEY_Device_', ''] = $_.Data } } } catch { }
        $v
    }
    function Format-DevDates($v) { (@('FirstInstallDate', 'LastArrivalDate', 'LastRemovalDate') | Where-Object { $v[$_] } | ForEach-Object { '{0}={1:yyyy-MM-dd HH:mm}' -f ($_ -replace 'Date$', ''), $v[$_] }) -join ' ' }

    # Vendors of normal PC parts (chipset, GPU, NIC, Wi-Fi, NVMe, USB/audio controllers, VMs)
    $knownVen = '8086|1022|1002|10DE|10EC|1B21|14E4|14C3|168C|17CB|1B4B|144D|1987|15B7|1C5C|1344|2646|1CC1|1E0F|126F|1E4B|1BB1|1179|1912|104C|1106|1B73|1102|13F6|1AF4|15AD|1414|80EE|1D6A|12D8|1283|1217|1180|1A03|15B3|1E49|1D79|1CC4|1D97|1B85|1E95|1F40|1DBE|1BC0|1C58|1E3B|1C5F|10B5|1000|9005|103C|1028|17AA|1849|1458|1043|1462|19E5|1D17|1D94|1BB0|1E81'
    $fpgaVen = '10EE|1172|1204|1556'   # Xilinx/AMD, Altera/Intel FPGA, Lattice, ... (pcileech default 10EE:0666)
    $pci = @($all | Where-Object { $_.InstanceId -like 'PCI\*' })
    $unknownVen = New-Object System.Collections.Generic.List[string]
    $removedRecent = New-Object System.Collections.Generic.List[object]
    foreach ($d in $pci) {
        $id = [string]$d.InstanceId
        $ven = if ($id -match '(?i)VEN_([0-9A-F]{4})') { $Matches[1].ToUpperInvariant() } else { '' }
        $vd = if ($id -match '(?i)(VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4})') { $Matches[1].ToUpperInvariant() } else { '' }
        $name = if ($d.FriendlyName) { $d.FriendlyName } else { '(fara nume)' }
        if ($ven -match "^($fpgaVen)$") {
            $dt = Get-DevDates $id
            if ($d.Present) { Add-Finding HIGH 'Hardware' "Placa FPGA PCIe conectata: $name" 'Placile FPGA (Xilinx/Altera/Lattice) sunt hardware-ul folosit de cheat-urile DMA. Exista si utilizari profesionale (rare pe un PC de gaming): cere explicatie si verificare fizica a sloturilor PCIe/M.2.' "$vd $(Format-DevDates $dt)" }
            else { Add-Finding HIGH 'Hardware' "Placa FPGA PCIe conectata anterior (acum scoasa): $name" 'Windows tine minte o placa FPGA (hardware tipic DMA) care a fost in PC si a fost scoasa.' "$vd $(Format-DevDates $dt)" $(if ($dt['LastRemovalDate']) { $dt['LastRemovalDate'] } else { $null }) }
            continue
        }
        if ($ven -and $ven -notmatch "^($knownVen)$") { $unknownVen.Add("$name [$vd]$(if (-not $d.Present) { ' (scos)' })") }
        if ($d.Present -and $d.Status -ne 'OK' -and $ven -and $ven -notmatch "^($knownVen)$") {
            Add-Finding MEDIUM 'Hardware' "Dispozitiv PCIe necunoscut fara driver functional: $name" 'Producator PCIe neobisnuit, iar dispozitivul nu functioneaza in Windows. Firmware-urile DMA se dau drept placa de retea/sunet, dar de obicei fara driver functional. Verificare fizica: ce placa e in sloturile PCIe/M.2?' "$vd status=$($d.Status) clasa=$($d.Class)"
        }
        if (-not $d.Present) {
            $dt = Get-DevDates $id
            $rm = $dt['LastRemovalDate']
            if ($rm -and $rm -ge $Since) { $removedRecent.Add([pscustomobject]@{ Name = $name; Id = $vd; Class = $d.Class; Removed = $rm; First = $dt['FirstInstallDate']; Dates = (Format-DevDates $dt) }) }
        }
    }
    # A PCIe card removed in the checked period. Many devices removed at the same minute = BIOS
    # update / CPU or motherboard change (context); one or two = a card taken out.
    foreach ($grp in @($removedRecent | Group-Object { $_.Removed.ToString('yyyy-MM-dd HH:mm') })) {
        $items = @($grp.Group)
        $lastRm = ($items | Sort-Object Removed -Descending | Select-Object -First 1).Removed
        $minsBefore = [int]($CheckStart - $lastRm).TotalMinutes
        $ev = ($items | ForEach-Object { "$($_.Name) [$($_.Id)] clasa=$($_.Class) $($_.Dates)" }) -join ' || '
        if ($items.Count -le 2) {
            $newCard = @($items | Where-Object { $_.First -and $_.First -ge $Since }).Count -gt 0
            $sev = if ($minsBefore -le 360 -and $newCard) { 'HIGH' } elseif ($minsBefore -le 360) { 'MEDIUM' } elseif ($newCard) { 'MEDIUM' } else { 'LOW' }
            $det = "Dispozitiv PCIe scos din PC cu $minsBefore min inainte de verificare."
            if ($newCard) { $det += ' Fusese montat pentru prima data tot in perioada verificata (placa adaugata si apoi scoasa).' }
            $det += ' Asa dispare o placa DMA inainte de screenshare. Explicatii legitime: schimbare de placa video/Wi-Fi, dock Thunderbolt. Cere explicatie.'
            Add-Finding $sev 'Hardware' "Placa PCIe scoasa recent: $($items[0].Name)" $det $ev $lastRm
        } else {
            Add-Finding LOW 'Hardware' "$($items.Count) dispozitive PCIe disparute in acelasi minut" 'De obicei update de BIOS, schimbare de procesor/placa de baza sau resetare de setari: context, nu dovada.' $ev $lastRm
        }
    }
    # ---- Deep PCIe identity check: a DMA firmware CLAIMS to be a common card (Realtek/Intel NIC,
    # sound card, NVMe). What gives it away is what it cannot fake well:
    #  - the real driver loads and fails (problem code 10/43...) because the FPGA is not that chip
    #  - no board-vendor subsystem ID (real add-in/onboard devices carry ASUS/MSI/Gigabyte/... IDs)
    #  - link speed of an Artix-7 card (PCIe Gen1/Gen2) on a device type that is never that slow
    #  - disabled in Device Manager so it stays out of sight
    $classNames = @{ 1 = 'stocare'; 2 = 'retea'; 3 = 'video'; 4 = 'multimedia/sunet'; 12 = 'USB/serial' }
    foreach ($d in @($pci | Where-Object { $_.Present })) {
        $id = [string]$d.InstanceId
        $pp = @{}
        try { Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_ProblemCode', 'DEVPKEY_PciDevice_BaseClass', 'DEVPKEY_PciDevice_SubClass', 'DEVPKEY_PciDevice_CurrentLinkSpeed', 'DEVPKEY_PciDevice_CurrentLinkWidth' -ErrorAction Stop | ForEach-Object { $pp[$_.KeyName -replace '^DEVPKEY_(Device_|PciDevice_)', ''] = $_.Data } } catch { }
        $base = if ($null -ne $pp['BaseClass']) { [int]$pp['BaseClass'] } else { -1 }
        if ($base -notin 1, 2, 3, 4) { continue }                    # endpoints a DMA card imitates; bridges/chipset functions excluded
        $vd = if ($id -match '(?i)(VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4})') { $Matches[1].ToUpperInvariant() } else { '' }
        $ven = if ($id -match '(?i)VEN_([0-9A-F]{4})') { $Matches[1].ToUpperInvariant() } else { '' }
        $subVen = if ($id -match '(?i)SUBSYS_[0-9A-F]{4}([0-9A-F]{4})') { $Matches[1].ToUpperInvariant() } else { '' }
        $name = if ($d.FriendlyName) { $d.FriendlyName } else { '(fara nume)' }
        $kind = $classNames[$base]
        $pc = if ($null -ne $pp['ProblemCode']) { [int]$pp['ProblemCode'] } else { 0 }
        $gen = if ($pp['CurrentLinkSpeed']) { [int]$pp['CurrentLinkSpeed'] } else { 0 }
        $width = if ($pp['CurrentLinkWidth']) { [int]$pp['CurrentLinkWidth'] } else { 0 }
        $facts = "$vd SUBSYS-vendor=$subVen clasa=$kind link=$(if ($gen) { "Gen$gen x$width" } else { 'n/a' }) problema=$pc"
        # every anomaly is a reason; one device with several independent ones is much stronger
        $why = New-Object System.Collections.Generic.List[string]
        if ($pc -in 10, 31, 39, 43, 52 -and $ven -match "^($knownVen)$") { $why.Add("Windows a incarcat driverul producatorului, dar dispozitivul nu raspunde (cod $pc): tipic pentru un firmware DMA care copiaza ID-ul unei placi reale fara sa fie acel cip") }
        if ($subVen -eq '0000' -and $base -in 1, 2, 4) { $why.Add("nu are ID de producator al placii (SUBSYS 0000); placile reale de $kind poarta ID-ul ASUS/MSI/Gigabyte/... al placii") }
        if ($base -eq 1 -and [int]$pp['SubClass'] -eq 8 -and $gen -ge 1 -and $gen -le 2) { $why.Add("NVMe la PCIe Gen$gen x${width}: un SSD NVMe real lucreaza la Gen3/Gen4, Gen1-2 este viteza placilor DMA Artix-7") }
        if ($why.Count -gt 0) {
            Add-Finding $(if ($why.Count -ge 2) { 'HIGH' } else { 'MEDIUM' }) 'Hardware' "Placa PCIe cu identitate suspecta ($kind): $name" ("Semne ($($why.Count)): " + ($why -join '; ') + '. O placa defecta/adaptor lent poate explica un singur semn; verificare fizica a sloturilor PCIe/M.2.') $facts
        } elseif ($pc -eq 22) {
            Add-Finding $(if ($ven -notmatch "^($knownVen)$") { 'MEDIUM' } else { 'LOW' }) 'Hardware' "Placa PCIe dezactivata manual: $name" "Dispozitiv $kind dezactivat din Device Manager. Asa se ascunde o placa DMA ca sa nu apara activa; de obicei insa e o placa de retea/Wi-Fi nefolosita. Cere sa arate de ce e dezactivata." $facts
        }
    }
    # ---- PCIe cards first set up in the checked period (Kernel-PnP log keeps it even after removal)
    try {
        $newPci = @{}
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'; Id = 400; StartTime = $Since } -MaxEvents 3000 -ErrorAction Stop | ForEach-Object {
            $iid = [string]$_.Properties[0].Value
            if ($iid -like 'PCI\*' -and -not $newPci.ContainsKey($iid)) { $newPci[$iid] = $_.TimeCreated }
        }
        $reinstPci = New-Object System.Collections.Generic.List[string]
        foreach ($iid in $newPci.Keys) {
            # event 400 also fires on driver UPDATES: keep only devices whose first install is in the period
            $fi = (Get-DevDates $iid)['FirstInstallDate']
            if ($fi -and $fi -lt $Since) { continue }
            $dev = $all | Where-Object { $_.InstanceId -eq $iid } | Select-Object -First 1
            $vd = if ($iid -match '(?i)(VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4})') { $Matches[1].ToUpperInvariant() } else { '' }
            $ven = if ($iid -match '(?i)VEN_([0-9A-F]{4})') { $Matches[1].ToUpperInvariant() } else { '' }
            $nm = if ($dev -and $dev.FriendlyName) { $dev.FriendlyName } else { '(necunoscut)' }
            $stateTxt = if ($dev -and $dev.Present) { 'montat si acum' } else { 'NU mai e in PC' }
            $sev = if ($ven -match "^($fpgaVen)$") { 'HIGH' } elseif ($ven -notmatch "^($knownVen)$") { 'MEDIUM' } else { 'INFO' }
            # On a fresh reinstall EVERY device is "first configured" at setup. Collapse the known-vendor
            # (INFO) ones into one line so they do not bury the report; keep MEDIUM/HIGH (real DMA signals).
            if ($script:FreshReinstall -and $sev -eq 'INFO') { $reinstPci.Add($nm); continue }
            Add-Finding $sev 'Hardware' "Dispozitiv PCIe configurat prima data recent: $nm" ("Windows l-a configurat pe {0:yyyy-MM-dd HH:mm} ({1}). O placa noua in PC in ultimele zile; impreuna cu alte semne DMA merita verificata fizic." -f $newPci[$iid], $stateTxt) "$vd ($stateTxt)" $newPci[$iid]
        }
        if ($reinstPci.Count -gt 0) {
            Add-Finding INFO 'Hardware' "$($reinstPci.Count) dispozitive PCIe configurate la reinstalarea Windows" 'Toate au producator cunoscut si au fost configurate odata cu reinstalarea recenta (vezi "Windows reinstalat recent"): zgomot normal de reinstalare, nu semne DMA.' (($reinstPci | Select-Object -First 30) -join ', ')
        }
    } catch { }

    # ---- Video going OUT to a capture device: the AI-aimbot / DMA "fuser" setup sends the game
    # picture to a second PC (capture card) or mixes the cheat's ESP into the monitor signal.
    # The gaming PC then sees the capture box / fuser as a "monitor".
    $rxCapture = '(?i)elgato|cam ?link|avermedia|live gamer|ezcap|ms2130|ms2109|macrosilicon|usb ?3?(\.0)? ?video|hdmi ?capture|capture|ultrastudio|magewell|fuser|dichen|hdmi ?mixer|splitter'
    try {
        Get-CimInstance -Namespace 'root\wmi' -ClassName WmiMonitorID -ErrorAction Stop | ForEach-Object {
            $mn = (-join (@($_.UserFriendlyName) | Where-Object { $_ } | ForEach-Object { [char]$_ })).Trim()
            $mf = (-join (@($_.ManufacturerName) | Where-Object { $_ } | ForEach-Object { [char]$_ })).Trim()
            if ("$mn $mf" -match $rxCapture) {
                Add-Finding MEDIUM 'Hardware' "Iesire video catre un dispozitiv de captura/mixare: $mn" 'PC-ul trimite imaginea catre o placa de captura sau un "fuser" vazut ca monitor. Asa functioneaza aimbot-ul AI pe al doilea PC si ESP-ul DMA suprapus pe monitor. Legitim la streamerii cu setup de 2 PC-uri: cere sa arate unde merge cablul.' "producator=$mf monitor=$mn"
            }
        }
    } catch { }
    foreach ($m in @($all | Where-Object { $_.InstanceId -like 'DISPLAY\*' -and $_.FriendlyName -match $rxCapture })) {
        Add-Finding $(if ($m.Present) { 'MEDIUM' } else { 'LOW' }) 'Hardware' "Monitor/dispozitiv de captura $(if ($m.Present) { 'conectat' } else { 'conectat anterior' }): $($m.FriendlyName)" 'Dispozitiv de captura/mixare video vazut ca monitor (vezi mai sus).' (($m.InstanceId -split '\\')[1])
    }

    if ($unknownVen.Count -gt 0) { Add-Finding INFO 'Hardware' "Dispozitive PCIe de la producatori neobisnuiti ($($unknownVen.Count))" 'Nu e o dovada (placi de captura, sunet, controlere RAID etc.), dar aici apare o placa DMA care nu se da drept un producator cunoscut.' (($unknownVen | Select-Object -Unique) -join ' || ') }

    # USB: present devices plus every device Windows remembers (Enum\USB keeps removed ones)
    $usbSeen = @{}
    foreach ($d in @($all | Where-Object { $_.InstanceId -match '(?i)^(USB|HID)\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}' })) {
        $vp = ([regex]::Match($d.InstanceId, '(?i)VID_[0-9A-F]{4}&PID_[0-9A-F]{4}')).Value.ToUpperInvariant()
        if (-not $usbSeen.ContainsKey($vp)) { $usbSeen[$vp] = [pscustomobject]@{ Names = New-Object System.Collections.Generic.List[string]; Classes = New-Object System.Collections.Generic.List[string]; Present = $false; Ids = New-Object System.Collections.Generic.List[string] } }
        $u = $usbSeen[$vp]
        if ($d.FriendlyName) { [void]$u.Names.Add($d.FriendlyName) }
        if ($d.Class) { [void]$u.Classes.Add([string]$d.Class) }
        [void]$u.Ids.Add($d.InstanceId)
        if ($d.Present) { $u.Present = $true }
    }
    $mcuVid = @{ '2341' = 'Arduino'; '2A03' = 'Arduino'; '1B4F' = 'SparkFun'; '239A' = 'Adafruit'; '16C0' = 'Teensy (PJRC)'; '2E8A' = 'Raspberry Pi Pico'; '303A' = 'Espressif ESP32'; '2886' = 'Seeed'; '1209' = 'pid.codes (hardware DIY)' }
    foreach ($vp in $usbSeen.Keys) {
        $u = $usbSeen[$vp]
        $vid = $vp.Substring(4, 4)
        $names = (($u.Names | Select-Object -Unique) -join ', ')
        $isMouse = @($u.Classes | Where-Object { $_ -eq 'Mouse' }).Count -gt 0 -or $names -match '(?i)mouse'
        $hasSerial = @($u.Classes | Where-Object { $_ -eq 'Ports' }).Count -gt 0 -or $names -match '(?i)\(COM\d+\)|serial'
        $state = if ($u.Present) { 'conectat acum' } else { 'conectat anterior' }
        if ($vp -match '^VID_0403&PID_601[EF]$') {
            Add-Finding HIGH 'Hardware' "Cip FTDI FT601 (USB 3.0) $state" 'FT601 este portul de date al placilor DMA (Squirrel/Screamer/75T): pe el ajunge memoria jocului la al doilea PC. Pe PC-ul de gaming apare cand placa a fost legata la el (flash de firmware, test). Aproape inexistent in hardware obisnuit.' "$vp $names"
        } elseif ($vp -match '^VID_0403&PID_6010$') {
            Add-Finding LOW 'Hardware' "Adaptor FTDI FT2232H (JTAG) $state" 'Folosit si la programarea firmware-ului placilor DMA, dar si in multe kit-uri de dezvoltare: context.' "$vp $names"
        } elseif ($mcuVid.ContainsKey($vid)) {
            if ($isMouse) { Add-Finding $(if ($u.Present) { 'HIGH' } else { 'MEDIUM' }) 'Hardware' "Microcontroler $($mcuVid[$vid]) care se prezinta ca MOUSE ($state)" 'O placa de dezvoltare (Arduino Leonardo/Pro Micro, Teensy, Pico, ESP32) programata sa fie mouse este metoda clasica de aimbot/no-recoil prin hardware: cheat-ul trimite miscari prin ea ca sa para input real.' "$vp $names" }
            else { Add-Finding MEDIUM 'Hardware' "Placa microcontroler $($mcuVid[$vid]) ($state)" 'Folosite pentru aimbot/macro prin emulare de mouse (kmbox/arduino). Poate fi hobby legitim.' "$vp $names" }
        } elseif ($isMouse -and $hasSerial) {
            Add-Finding MEDIUM 'Hardware' "Mouse care are si port serial ($state)" 'Acelasi dispozitiv USB apare ca mouse SI ca port COM: asa arata spooferele de input (kmbox B+, Makcu, Arduino cu VID de Logitech/Razer) prin care un cheat misca mouse-ul.' "$vp $names"
        } elseif ($vid -eq '1A86' -and $u.Present) {
            Add-Finding INFO 'Hardware' "Adaptor serial WCH (CH340/CH9350): $names" 'Prezent in multe dispozitive; si in kmbox B/B+.' $vp
        }
    }

    # IOMMU / Kernel DMA protection: context for the staff (DMA cards need it off or unsupported)
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        $dmaOk = @($dg.AvailableSecurityProperties) -contains 3
        Add-Finding INFO 'Hardware' $(if ($dmaOk) { 'Protectie DMA (IOMMU) disponibila' } else { 'Protectie DMA (IOMMU / VT-d) indisponibila sau oprita din BIOS' }) $(if ($dmaOk) { 'Windows raporteaza IOMMU activ: unele placi DMA ieftine nu pot citi memoria cu IOMMU pornit.' } else { 'Multe PC-uri desktop o au oprita implicit; placile DMA functioneaza cel mai usor asa. Context, nu dovada.' }) ("AvailableSecurityProperties=" + (@($dg.AvailableSecurityProperties) -join ','))
    } catch { }
    Add-Finding INFO 'Hardware' 'Limita verificarii DMA' 'Un firmware DMA bun copiaza identitatea unei placi reale si nu lasa urme in Windows; cheat-ul ruleaza pe alt PC. Daca exista suspiciune: cere sa vada sloturile PCIe/M.2 (camera/poza cu carcasa deschisa) si un cablu USB-C care iese din PC catre alt calculator.' ''
}

# ============================================================================
#  13. USER FOLDERS - file NAMES only, matched against signatures
# ============================================================================
Invoke-Section 'Fisiere cu nume de cheat (doar nume, Downloads/Desktop/Temp)' {
    $dirs = @(
        (Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Desktop'),
        $env:TEMP, (Join-Path $env:LOCALAPPDATA 'Temp'), (Join-Path $env:APPDATA ''), $env:LOCALAPPDATA, $env:ProgramData
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    foreach ($dir in $dirs) {
        $depth = if ($dir -match '(?i)AppData|ProgramData') { 1 } else { 3 }
        Get-ChildItem -LiteralPath $dir -Recurse -Depth $depth -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.PSIsContainer) {
                $kw = Find-Keyword $_.Name
                if ($kw -and $kw.Kind -eq 'cheat') { Add-Finding HIGH 'Fisiere' "Folder cu nume de cheat: $($_.Name)" '' $_.FullName $_.LastWriteTime }
                return
            }
            if ($_.Extension -notmatch '(?i)^\.(exe|dll|sys|asi|lua|ahk|zip|rar|7z|bat|ps1)$') { return }
            $kw = Find-Keyword $_.Name
            if ($kw) { Add-Finding $kw.Severity 'Fisiere' "Fisier: $($_.Name)" "Potrivire '$($kw.Word)' ($($kw.Kind))." $_.FullName $_.LastWriteTime }
        }
    }
}

# ============================================================================
#  POST-PROCESSING - correlate Defender with executions, flag deletions right before
#  the check, merge repeated rows (one tool = one finding, not twenty)
# ============================================================================
try {
    # 1. A file that Defender flagged as malware AND that left execution traces
    $defHits = @($Findings | Where-Object { $_.Category -eq 'Defender' -and $_.Title -like 'Detectie Defender:*' })
    $byName = @{}
    foreach ($d in $defHits) {
        $leaf = ((($d.Evidence -split '[;|]')[0]) -split '[\\/]')[-1].Trim()
        if ($leaf -match '(?i)\.(exe|dll|sys|scr|bat|ps1)$') {
            if (-not $byName.ContainsKey($leaf.ToLowerInvariant())) { $byName[$leaf.ToLowerInvariant()] = New-Object System.Collections.Generic.List[string] }
            [void]$byName[$leaf.ToLowerInvariant()].Add(($d.Title -replace '^Detectie Defender:\s*', ''))
        }
    }
    foreach ($name in $byName.Keys) {
        $base = [regex]::Escape(($name -replace '\.[a-z0-9]+$', '')) -replace '\\ ', ' '
        $runs = @($Findings | Where-Object { $_.Category -eq 'Executie' -and (($_.Evidence -split ' \| ')[0] -split '[\\/]')[-1] -match "(?i)^$base( \(\d+\))?\.[a-z0-9]+$" })
        if ($runs.Count -eq 0) { continue }
        $during = @($runs | Where-Object { $_.Title -match 'in timpul FiveM' -or $_.Detail -match 'IN TIMPUL sesiunii' })
        $threats = ($byName[$name] | Sort-Object -Unique) -join ', '
        $detail = "Windows Defender a detectat '$name' ca $threats, iar acelasi program are urme de executie ($($runs.Count) locatii)."
        if ($during.Count -gt 0) { $detail += ' A rulat IN TIMPUL sesiunilor FiveM.' }
        $detail += ' Un program legitim (de ex. AnyDesk original) nu este detectat ca troian: numele unei aplicatii cunoscute pe un loader este o deghizare frecventa. De cautat hash-ul SHA1 pe VirusTotal.'
        $ev = (($runs | ForEach-Object { $_.Evidence }) | Sort-Object -Unique) -join ' || '
        $last = ($runs | Where-Object { $_.When } | Sort-Object When -Descending | Select-Object -First 1).When
        # the execution rows are now part of this finding: keep their details, drop the duplicates
        $srcTxt = @($runs | ForEach-Object { if ($_.Detail -match 'Surse: ([^.]+)\.') { $Matches[1] -split ',\s*' } } | Sort-Object -Unique)
        if ($srcTxt.Count -gt 0) { $detail += " Surse executie: $($srcTxt -join ', ')." }
        foreach ($x in $runs) { [void]$Findings.Remove($x) }
        $shown = ((($runs[0].Evidence -split ' \| ')[0]) -split '[\\/]')[-1]
        $Findings.Add([pscustomobject]@{ Severity = 'HIGH'; Category = 'Executie'; Title = "Program detectat ca malware si rulat: $shown"; Detail = $detail; Evidence = $ev; When = $last })
    }

    # 2. Deleted shortly before the check (USN time in the detail)
    foreach ($x in @($Findings | Where-Object { $_.Category -eq 'Executie' })) {
        if ($x.Detail -notmatch 'STERGERE confirmata in jurnalul NTFS la (\d{4}-\d\d-\d\d \d\d:\d\d)') { continue }
        # A real installer/updater with a Windows-registered publisher deletes its own temp setup.exe
        # routinely; a deletion that lands near the check is not a "cleanup for PC check".
        if ($x.Detail -match 'installer cu editor inregistrat de Windows') { continue }
        $del = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm', $null)
        $mins = ($CheckStart - $del).TotalMinutes
        if ($mins -ge -1 -and $mins -le 120) {
            $x.Severity = 'HIGH'
            $x.Title = "Sters cu $([Math]::Max(0, [Math]::Round($mins))) min inainte de PC check: " + ($x.Title -replace '^[^:]+:\s*', '')
            $x.Detail += ' Stergerea a avut loc chiar inainte de verificare: tiparul curatarii pentru PC check.'
        }
    }

    # 3a. Defender real-time protection switched off: one row with all moments
    $rtp = @($Findings | Where-Object { $_.Title -eq 'Protectie Defender oprita (5001)' })
    if ($rtp.Count -gt 1) {
        foreach ($r in $rtp) { [void]$Findings.Remove($r) }
        $times = @($rtp | Where-Object { $_.When } | ForEach-Object { $_.When } | Sort-Object -Descending)
        $Findings.Add([pscustomobject]@{ Severity = 'MEDIUM'; Category = 'Defender'; Title = "Protectie Defender oprita de $($rtp.Count) ori (5001)"; Detail = 'Real-time protection a fost dezactivata de mai multe ori in perioada verificata (cheat-urile cer asta ca sa nu fie sterse). De corelat cu momentele de joc.'; Evidence = ($times | Select-Object -First 15) -join ' | '; When = $times[0] })
    }

    # 3c. Same Defender threat detected several times: one row with every file
    foreach ($g in @($Findings | Where-Object { $_.Category -eq 'Defender' -and $_.Title -like 'Detectie Defender:*' } | Group-Object Title | Where-Object Count -gt 1)) {
        $items = @($g.Group)
        foreach ($x in $items) { [void]$Findings.Remove($x) }
        $evs = @($items | ForEach-Object { $_.Evidence } | Sort-Object -Unique)
        $lastD = ($items | Where-Object { $_.When } | Sort-Object When -Descending | Select-Object -First 1).When
        $Findings.Add([pscustomobject]@{ Severity = $items[0].Severity; Category = 'Defender'; Title = "$($g.Name) ($($items.Count) detectii)"; Detail = "Defender a detectat aceeasi amenintare de $($items.Count) ori in perioada verificata (fisiere: $($evs.Count))."; Evidence = $evs -join ' || '; When = $lastD })
    }
    # 3b. Same macro / tool keyword on many files (an install = many exes): one row
    $groups = @{}
    foreach ($x in @($Findings | Where-Object { $_.Severity -in 'MEDIUM', 'LOW' -and $_.Category -in 'Executie', 'Fisiere' })) {
        if ($x.Detail -notmatch "Potrivire '([^']+)' \((macro|tool)\)") { continue }
        $w = $Matches[1].ToLowerInvariant()
        if (-not $groups.ContainsKey($w)) { $groups[$w] = New-Object System.Collections.Generic.List[object] }
        $groups[$w].Add($x)
    }
    foreach ($w in $groups.Keys) {
        $g = $groups[$w]
        if ($g.Count -lt 3) { continue }
        foreach ($x in $g) { [void]$Findings.Remove($x) }
        $sev = if (@($g | Where-Object Severity -eq 'MEDIUM').Count -gt 0) { 'MEDIUM' } else { 'LOW' }
        $kind = if ($g[0].Detail -match '\(macro\)') { 'macro' } else { 'tool' }
        $ev = @(($g | ForEach-Object { ($_.Evidence -split ' \| ')[0] }) | Sort-Object -Unique)
        $lastW = ($g | Where-Object { $_.When } | Sort-Object When -Descending | Select-Object -First 1).When
        $Findings.Add([pscustomobject]@{ Severity = $sev; Category = $g[0].Category; Title = "$($g[0].Detail -replace "^.*?Potrivire '([^']+)'.*$", '$1') ($kind): $($g.Count) urme (instalare, rulari, scripturi)"; Detail = "Acelasi program apare in $($g.Count) locuri (executabilele instalarii, rulari, fisiere). De intrebat pentru ce il foloseste si daca are scripturi/macro-uri pentru FiveM."; Evidence = (($ev | Select-Object -First 20) -join ' || ') + $(if ($ev.Count -gt 20) { " || ... (+$($ev.Count - 20))" } else { '' }); When = $lastW })
    }
    # 3d. Same finding title on several rows (same program in several folders): one row
    # browser download copies "X (1).exe", "X (2).exe" are the same program
    foreach ($g in @($Findings | Group-Object { "$($_.Severity)|$($_.Category)|$($_.Title -replace '\s*\(\d+\)(?=\.[A-Za-z0-9]{2,4}$)', '')" } | Where-Object Count -gt 1)) {
        $items = @($g.Group)
        foreach ($x in $items) { [void]$Findings.Remove($x) }
        $evs = @($items | ForEach-Object { $_.Evidence } | Where-Object { $_ } | Sort-Object -Unique)
        $lastS = ($items | Where-Object { $_.When } | Sort-Object When -Descending | Select-Object -First 1).When
        # Count what really differs: N distinct paths = "locatii"; the same path seen again = repeats
        $suffix = if ($evs.Count -gt 1) { "[$($evs.Count) locatii]" } else { "[de $($items.Count) ori]" }
        $Findings.Add([pscustomobject]@{ Severity = $items[0].Severity; Category = $items[0].Category; Title = "$($items[0].Title -replace '\s*\(\d+\)(?=\.[A-Za-z0-9]{2,4}$)', '') $suffix"; Detail = $items[0].Detail; Evidence = $evs -join ' || '; When = $lastS })
    }
    # 3e. Fresh reinstall: dozens of real installers/updaters run and self-delete while the machine is
    # being set up. Each is only LOW and carries a Windows-registered publisher, but together they pin
    # the Executie category at its cap. Collapse those verified ones into a single INFO summary.
    if ($script:FreshReinstall) {
        $inst = @($Findings | Where-Object { $_.Category -eq 'Executie' -and $_.Severity -eq 'LOW' -and $_.Title -match '(?i)Rulat apoi sters' -and $_.Detail -match 'installer cu editor inregistrat de Windows' })
        if ($inst.Count -ge 3) {
            foreach ($x in $inst) { [void]$Findings.Remove($x) }
            $names = @($inst | ForEach-Object { ($_.Title -replace '(?i)^Rulat apoi sters:\s*', '') } | Sort-Object -Unique)
            $lastI = ($inst | Where-Object { $_.When } | Sort-Object When -Descending | Select-Object -First 1).When
            $Findings.Add([pscustomobject]@{ Severity = 'INFO'; Category = 'Executie'; Title = "$($inst.Count) installere/update-uri rulate si auto-sterse la reinstalare"; Detail = 'Programe cu editor inregistrat de Windows (drivere, redistribuabile, update-uri) rulate si sterse singure in timpul instalarii recente a sistemului (vezi "Windows reinstalat recent"): comportament normal de installer, nu curatare de urme.'; Evidence = ($names | Select-Object -First 30) -join ', '; When = $lastI })
        }
    }
} catch { $Notes.Add("Post-procesarea constatarilor a esuat: $($_.Exception.Message)") }
# ============================================================================
#  ASSESSMENT - risk score, validity of the check, staff checklist
# ============================================================================
$order = @{ HIGH = 0; MEDIUM = 1; LOW = 2; INFO = 3 }
$sorted = @($Findings | Sort-Object @{ Expression = { $order[$_.Severity] } }, Category, When)
$i = 0
foreach ($f in $sorted) { $i++; $f | Add-Member -NotePropertyName Id -NotePropertyValue ('F{0:D3}' -f $i) -Force }
$cHigh = @($sorted | Where-Object Severity -eq 'HIGH').Count
$cMed = @($sorted | Where-Object Severity -eq 'MEDIUM').Count
$cLow = @($sorted | Where-Object Severity -eq 'LOW').Count
$cInfo = @($sorted | Where-Object Severity -eq 'INFO').Count

# Risk score: diminishing per category, so 20 rows of one kind never outweigh
# two independent kinds of evidence. 'Sistem' describes the check itself, not the player.
$weights = @{ HIGH = 30; MEDIUM = 10; LOW = 2; INFO = 0 }
$catScore = @{}
foreach ($f in $sorted) {
    if ($f.Category -eq 'Sistem') { continue }
    if (-not $catScore.ContainsKey($f.Category)) { $catScore[$f.Category] = 0 }
    $catScore[$f.Category] = [Math]::Min(45, $catScore[$f.Category] + $weights[$f.Severity])
}
$score = [int][Math]::Min(100, [double](($catScore.Values | Measure-Object -Sum).Sum))
# Without a single HIGH (direct evidence) indicators alone can never reach "RIDICAT"
$hasHigh = @($sorted | Where-Object { $_.Severity -eq 'HIGH' -and $_.Category -ne 'Sistem' }).Count -gt 0
if (-not $hasHigh) { $score = [Math]::Min($score, 50) }
$riskLevel = if ($score -ge 60) { 'RIDICAT' } elseif ($score -ge 25) { 'MODERAT' } else { 'SCAZUT' }
$antiForensic = @($sorted | Where-Object { $_.Category -eq 'Anti-forensic' -and $_.Severity -in 'HIGH', 'MEDIUM' }).Count
$directCats = @($sorted | Where-Object { $_.Severity -eq 'HIGH' -and $_.Category -notin 'Anti-forensic', 'Sistem' } | Select-Object -ExpandProperty Category -Unique)

# Validity of the check: can staff rely on it?
$validity = New-Object System.Collections.Generic.List[object]
function Add-Validity([string]$Name, [string]$Status, [string]$Detail) { $validity.Add([pscustomobject]@{ name = $Name; status = $Status; detail = $Detail }) }
$isAdmin = Test-IsAdmin
Add-Validity 'Rulat ca Administrator' $(if ($isAdmin) { 'ok' } else { 'fail' }) $(if ($isAdmin) { 'Toate sursele au putut fi citite.' } else { 'Prefetch, BAM, jurnalul NTFS, memoria serviciilor si handle-urile nu au fost verificate.' })
Add-Validity 'FiveM pornit in timpul verificarii' $(if ($FiveMPids.Count -gt 0) { 'ok' } else { 'warn' }) $(if ($FiveMPids.Count -gt 0) { "Procese de joc analizate: $($FiveMPids.Count)." } else { 'Overlay-urile, handle-urile externe si DLL-urile din joc nu au putut fi verificate.' })
$upMin = if ($BootTime) { [int]((Get-Date) - $BootTime).TotalMinutes } else { -1 }
Add-Validity 'Fara restart recent' $(if ($upMin -ge 30) { 'ok' } else { 'warn' }) $(if ($upMin -ge 0) { "PC pornit de $upMin minute. Urmele din memorie dispar la restart." } else { 'Ora pornirii necunoscuta.' })
$svcState = foreach ($s in 'PcaSvc', 'DPS', 'SysMain', 'EventLog') { $g = Get-Service -Name $s -ErrorAction SilentlyContinue; if (-not $g -or $g.Status -ne 'Running') { $s } }
Add-Validity 'Servicii de urmarire active' $(if (-not $svcState) { 'ok' } else { 'warn' }) $(if (-not $svcState) { 'PcaSvc, DPS, SysMain si Event Log ruleaza.' } else { "Oprite: $(@($svcState) -join ', '). Executiile nu se mai inregistreaza complet." })
if ($isAdmin) {
    Add-Validity 'Prefetch activ si populat' $(if ($PrefetchCount -ge 40) { 'ok' } elseif ($PrefetchCount -gt 0) { 'warn' } else { 'fail' }) "$PrefetchCount fisiere .pf."
    $usnC = [ReignPcCheck.Native]::QueryJournal($env:SystemDrive.TrimEnd(':'))
    Add-Validity "Jurnal NTFS pe $($env:SystemDrive)" $(if ($usnC.Ok) { 'ok' } elseif ($usnC.Error -eq 1179) { 'fail' } else { 'warn' }) $(if ($usnC.Ok) { 'Stergerile de fisiere pot fi verificate.' } elseif ($usnC.Error -eq 1179) { 'Jurnalul lipseste: stergerile nu pot fi verificate.' } else { "Eroare $($usnC.Error)." })
}
if ($isAdmin) {
    $lhOk = ($LongHistory.Amcache -gt 0) -and ($LongHistory.Srum -gt 0)
    $lhMissing = @(); if (-not ($LongHistory.Amcache -gt 0)) { $lhMissing += 'Amcache' }; if (-not ($LongHistory.Srum -gt 0)) { $lhMissing += 'SRUM' }
    Add-Validity 'Istoric lung (Amcache, SRUM)' $(if ($lhOk) { 'ok' } else { 'warn' }) $(if ($lhOk) { "Amcache: $($LongHistory.Amcache) fisiere; SRUM: $($LongHistory.Srum) programe." } else { "Necitit sau gol: $($lhMissing -join ', '). Urmele mai vechi de cateva zile pot lipsi (o citire esuata NU este dovada de stergere)." })
}
$is32on64 = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
Add-Validity 'PowerShell 64-bit standard' $(if ($is32on64) { 'warn' } else { 'ok' }) $(if ($is32on64) { "A rulat in PowerShell 32-bit ($($Host.Name)): unele chei de registry si fisiere de sistem se citesc altfel, rezultatul poate fi incomplet." } else { "Gazda: $($Host.Name)." })
Add-Validity 'Lista de hash-uri de cheat-uri' $(if ($KnownHashes.Count -gt 0) { 'ok' } else { 'warn' }) $(if ($KnownHashes.Count -gt 0) { "$($KnownHashes.Count) hash-uri comparate (fisiere existente + Amcache)." } else { $(if ($HashList) { 'Lista data este goala (0 hash-uri): adaugati cheat-uri confiscate cu Add-CheatHash.ps1.' } else { 'Nu a fost data o lista (-HashList): cheat-urile redenumite se prind doar dupa comportament si metadate.' }) })
$failedSections = @($SectionLog | Where-Object { -not $_.ok })
Add-Validity 'Toate modulele de verificare au rulat' $(if ($failedSections.Count -eq 0) { 'ok' } else { 'warn' }) $(if ($failedSections.Count -eq 0) { "$($SectionLog.Count) module rulate." } else { "Esuate: $(($failedSections | ForEach-Object name) -join '; ')" })
$validityStatus = if (-not $isAdmin) { 'INVALIDA' } elseif (@($validity | Where-Object { $_.status -ne 'ok' }).Count -gt 0) { 'PARTIALA' } else { 'VALIDA' }

$decision = if ($validityStatus -eq 'INVALIDA') { 'Verificarea nu este valida: a rulat fara Administrator. Rezultatul nu poate sta la baza unei decizii; reia check-ul ca Administrator.' }
elseif ($riskLevel -eq 'RIDICAT') { 'Dovezi multiple si independente. Parcurge checklist-ul cu jucatorul; daca dovezile HIGH nu au o explicatie verificabila, decizia apartine staff-ului.' }
elseif ($riskLevel -eq 'MODERAT') { 'Exista indicii care cer explicatii. Parcurge checklist-ul inainte de orice decizie.' }
else { 'Nu s-au gasit dovezi relevante in sursele verificate. Asta nu exclude un cheat DMA (alt PC) sau urme sterse inainte de un restart.' }

$reasons = @($sorted | Where-Object { $_.Severity -in 'HIGH', 'MEDIUM' -and $_.Category -ne 'Sistem' } |
    Group-Object Category | ForEach-Object { $_.Group | Select-Object -First 1 } |
    Sort-Object @{ Expression = { $order[$_.Severity] } } | Select-Object -First 6 |
    ForEach-Object { [pscustomobject]@{ id = $_.Id; severity = $_.Severity; category = $_.Category; title = $_.Title } })

# Staff checklist, with the manual review done automatically: whatever staff would open on the
# screenshare (file location, Recycle Bin, Protection history, FiveM.app, hidden devices, why the PC
# restarted) is read here and its result written next to the item. Only what software cannot see
# stays manual: the camera on the case, a local screenshot over the game, the seal in the console.
Write-Step 'Review automat (checklist)'
$checklist = New-Object System.Collections.Generic.List[object]
function Add-Check([string]$Text, [string]$Ref = '', $Auto = $null) {
    foreach ($c in $checklist) { if ($c.text -eq $Text) { return } }
    if ($checklist.Count -lt 24 -or $Text -like 'DMA*' -or $Text -like 'Compara sigiliul*') {
        $checklist.Add([pscustomobject]@{ text = $Text; ref = $Ref
                auto = $(if ($Auto) { Hide-Personal $Auto.text } else { '' }); state = $(if ($Auto) { $Auto.state } else { 'manual' }) })
    }
}
function New-Auto([string]$State, [string]$Text) { [pscustomobject]@{ state = $State; text = $Text } }
function Get-Subject([string]$Title) { $ix = $Title.LastIndexOf(': '); if ($ix -ge 0) { $Title.Substring($ix + 2) } else { $Title } }
function Get-RealPath([string]$Shown) { $pf = Split-Path $env:USERPROFILE -Leaf; ((($Shown -replace '(?i)\\Users\\<user>', "\Users\$pf") -replace '<user>', $env:USERNAME) -replace '<pc>', $env:COMPUTERNAME).Trim() }
function Get-SessionWord([datetime]$When) {
    foreach ($s in $FiveMSessions) {
        if ($When -ge $s.Start -and $When -le $s.End) { return ' - IN TIMPUL unei sesiuni FiveM' }
        if ($When -gt $s.End -and ($When - $s.End).TotalMinutes -le 60) { return (' - la {0:N0} min DUPA o sesiune FiveM' -f ($When - $s.End).TotalMinutes) }
    }
    ''
}
# What staff would see opening the file's location: state, signature, hash, origin, neighbours
function Get-FileFacts([string]$Shown) {
    $p = Get-RealPath $Shown
    if ($p -notmatch '^[A-Za-z]:\\') { return $null }
    $leaf = Split-Path $p -Leaf
    $parts = New-Object System.Collections.Generic.List[string]
    $state = 'info'; $refTime = $null
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        $fi = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; $refTime = $fi.LastWriteTime
        $sg = Get-Signer $p
        $parts.Add(('Fisierul exista ({0}, creat {1:yyyy-MM-dd HH:mm}, modificat {2:yyyy-MM-dd HH:mm})' -f $(if ($fi.Length -lt 1KB) { "$($fi.Length) B" } else { '{0:N0} KB' -f ($fi.Length / 1KB) }), $fi.CreationTime, $fi.LastWriteTime))
        if ($sg.Status -eq 'Valid') { $parts.Add("semnat de $($sg.Signer)"); if (Test-TrustedSigner $sg) { $state = 'ok' } }
        else { $parts.Add("NESEMNAT ($($sg.Status))"); $state = 'warn' }
        $hs = Get-FileHashes $p
        if ($hs) {
            $parts.Add("sha1=$($hs.sha1)")
            if ($KnownHashes.ContainsKey($hs.sha1) -or $KnownHashes.ContainsKey($hs.sha256)) { $parts.Add('HASH DE CHEAT CUNOSCUT'); $state = 'warn' }
            elseif ($LegitHashes.ContainsKey($hs.sha1)) { $parts.Add('marcat legit de staff'); $state = 'ok' }
        }
        try {
            $zi = Get-Content -LiteralPath $p -Stream Zone.Identifier -ErrorAction Stop
            $hu = ($zi | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=' } | Select-Object -First 1) -replace '^\w+=', ''
            $hn = ''; try { $hn = ([uri]$hu).Host } catch { }
            $parts.Add($(if ($hn) { "descarcat de pe $hn" } else { 'descarcat de pe internet (fara adresa)' }))
        } catch { }
    } else {
        $state = 'warn'
        $lk = $leaf.ToLowerInvariant()
        $rb = @($RecycleItems | Where-Object { (Split-Path $_.Name -Leaf) -eq $leaf } | Sort-Object Deleted -Descending | Select-Object -First 1)
        $refTime = if ($rb.Count) { $rb[0].Deleted } elseif ($UsnDeleted.ContainsKey($lk)) { $UsnDeleted[$lk] } else { $null }
        if ($rb.Count) { $parts.Add(('Fisierul NU mai e in folder: e in Recycle Bin, sters la {0:yyyy-MM-dd HH:mm}{1}' -f $rb[0].Deleted, (Get-SessionWord $rb[0].Deleted))) }
        elseif ($UsnDeleted.ContainsKey($lk)) { $parts.Add(('Fisierul NU mai exista: sters la {0:yyyy-MM-dd HH:mm} (jurnal NTFS){1}, nu e in Recycle Bin (sters definitiv)' -f $UsnDeleted[$lk], (Get-SessionWord $UsnDeleted[$lk]))) }
        else { $parts.Add('Fisierul NU mai exista si nu apare ca sters in perioada: mutat, redenumit sau pe un stick scos') }
        $tr = $ExecTraces[$p.ToLowerInvariant()]
        if ($tr -and $tr.Sha1) { $parts.Add("sha1 din Amcache=$($tr.Sha1)") }
    }
    # the rest of the folder: other executables next to it (a loader rarely comes alone)
    $dir = Split-Path $p -Parent
    if ((Test-Path -LiteralPath $dir) -and $dir -notmatch '(?i)^[a-z]:\\(windows|program files)') {
        # in a catch-all folder (Downloads, Desktop...) only what arrived the same day, installers left out
        $broadDir = $dir -match '(?i)\\Users\\[^\\]+(\\(Downloads|Desktop|Documents|OneDrive[^\\]*))?$|\\AppData\\Local\\Temp$|^[a-z]:\\?$'
        $nb = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|sys|asi|ahk|lua|bat|ps1)$' -and $_.Name -ne $leaf -and (-not $broadDir -or ($refTime -and [Math]::Abs(($_.LastWriteTime - $refTime).TotalHours) -le 24 -and $_.Name -notmatch $InstallerNames)) } | Sort-Object LastWriteTime -Descending | Select-Object -First 30)
        if ($nb.Count) {
            $uns = @($nb | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|sys)$' -and (Get-Signer $_.FullName).Status -ne 'Valid' })
            $parts.Add(('in acelasi folder{2}: {0} alte executabile/scripturi{1}' -f $nb.Count, $(if ($uns.Count) { ', nesemnate: ' + ((@($uns | Select-Object -First 6 | ForEach-Object Name)) -join ', ') } else { ', toate semnate' }), $(if ($broadDir) { ' (aparute in aceeasi zi)' } else { '' })))
        } else { $parts.Add($(if ($broadDir) { 'niciun alt executabil aparut in aceeasi zi in folder' } else { 'niciun alt executabil in folder' })) }
    } elseif (-not (Test-Path -LiteralPath $dir)) { $parts.Add('nici folderul nu mai exista') }
    New-Auto $state ($parts -join '; ')
}
function Get-RecycleReview {
    $rx = '(?i)\.(exe|dll|sys|asi|ahk|lua|bat|ps1|scr|zip|rar|7z)$'
    $items = @($RecycleItems | Where-Object { $_.Deleted -ge $Since -and $_.Name -match $rx } | Sort-Object Deleted -Descending)
    if ($items.Count -eq 0) { return New-Auto 'ok' ('Recycle Bin citit automat: niciun executabil sau arhiva stearsa in ultimele {0} zile ({1} elemente in total in cos).' -f $LookbackDays, $RecycleItems.Count) }
    $lines = @($items | Select-Object -First 8 | ForEach-Object { '{0} (sters {1:yyyy-MM-dd HH:mm}{2})' -f (Split-Path $_.Name -Leaf), $_.Deleted, (Get-SessionWord $_.Deleted) })
    New-Auto 'warn' ("Recycle Bin citit automat: {0} executabile/arhive sterse in perioada: {1}{2}" -f $items.Count, ($lines -join '; '), $(if ($items.Count -gt 8) { '; ...' } else { '' }))
}
# a Defender resource can be a whole command line (with arguments): keep only the file name
function Get-ResourceLeaf([string]$R) {
    $r2 = $R -replace '^\w+:_', ''
    if ($r2 -match '(?i)([A-Za-z]:\\[^"<>|*?]*?\.(exe|dll|sys|ps1|bat|cmd|vbs|js|jar|scr|zip|rar|7z|msi))\b') { return (Split-Path $Matches[1] -Leaf) }
    if ($r2 -match '[\s"]') { return 'linie de comanda' }
    Split-Path $r2 -Leaf
}
function Get-DefenderReview {
    $parts = New-Object System.Collections.Generic.List[string]; $state = 'ok'
    try {
        $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })
        $names = @{}; try { Get-MpThreat -ErrorAction Stop | ForEach-Object { $names[[string]$_.ThreatID] = $_.ThreatName } } catch { }
        if ($det.Count) {
            $state = 'warn'
            $parts.Add(('Protection history: {0} detectii in perioada: {1}' -f $det.Count, ((@($det | Sort-Object InitialDetectionTime -Descending | Select-Object -First 6 | ForEach-Object { '{0} {1:yyyy-MM-dd HH:mm} ({2})' -f $(if ($names[[string]$_.ThreatID]) { $names[[string]$_.ThreatID] } else { "ID $($_.ThreatID)" }), $_.InitialDetectionTime, (Get-ResourceLeaf (@($_.Resources) | Select-Object -First 1)) })) -join '; ')))
        } else { $parts.Add('Protection history: nicio detectie in perioada') }
    } catch { $parts.Add('Protection history nu a putut fi citit (Defender oprit sau alt antivirus)'); $state = 'info' }
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $ex = @(@($pref.ExclusionPath) + @($pref.ExclusionProcess) | Where-Object { $_ -and $_ -notmatch '^N/A' })
        $userEx = @($ex | Where-Object { Test-UserWritablePath $_ })
        if ($ex.Count) { $parts.Add(('Exclusions: {0} ({1})' -f $ex.Count, ((@($ex | Select-Object -First 6)) -join '; '))); if ($userEx.Count) { $state = 'warn' } }
        else { $parts.Add('Exclusions: niciuna') }
    } catch { }
    New-Auto $state ($parts -join '. ')
}
function Get-FiveMAppReview {
    if ($FiveMApps.Count -eq 0) { return New-Auto 'info' 'FiveM.app nu a fost gasit pe acest PC.' }
    $parts = New-Object System.Collections.Generic.List[string]; $state = 'ok'
    foreach ($app in $FiveMApps) {
        $pl = @(Get-ChildItem -LiteralPath (Join-Path $app 'plugins') -Recurse -File -Force -ErrorAction SilentlyContinue)
        $code = @($pl | Where-Object { $_.Extension -match '(?i)^\.(dll|asi|lua)$' })
        $mods = @(Get-ChildItem -LiteralPath (Join-Path $app 'mods') -Recurse -File -Force -ErrorAction SilentlyContinue)
        $root = @(Get-ChildItem -LiteralPath $app -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(dll|asi)$' })
        if ($code.Count) { $state = 'warn' }
        $parts.Add(('plugins: {0} fisiere{1}; mods: {2} fisiere{3}; DLL/ASI in radacina: {4}' -f $pl.Count, $(if ($code.Count) { ' (cod: ' + ((@($code | Select-Object -First 6 | ForEach-Object { '{0} {1}' -f $_.Name, $(if ((Get-Signer $_.FullName).Status -eq 'Valid') { 'semnat' } else { 'nesemnat' }) })) -join ', ') + ')' } else { '' }), $mods.Count, $(if ($mods.Count) { ' (' + ((@($mods | Select-Object -First 4 | ForEach-Object Name)) -join ', ') + ')' } else { '' }), $(if ($root.Count) { (@($root | ForEach-Object Name)) -join ', ' } else { 'doar ale jocului' })))
    }
    New-Auto $state ('FiveM.app citit automat: ' + ($parts -join ' | '))
}
function Get-DeviceReview {
    # Device Manager with "Show hidden devices": every PCI device, present or removed
    $all = @(); try { $all = @(Get-PnpDevice -ErrorAction Stop | Where-Object { $_.InstanceId -match '^PCI\\' }) } catch { }
    $gone = @($all | Where-Object { -not $_.Present }).Count
    $hw = @($Findings | Where-Object { $_.Category -eq 'Hardware' -and $_.Severity -in 'HIGH', 'MEDIUM' })
    New-Auto $(if ($hw.Count) { 'warn' } else { 'ok' }) ('Dispozitive PCI citite automat (inclusiv cele ascunse): {0} in total, {1} scoase/ascunse. {2}' -f $all.Count, $gone, $(if ($hw.Count) { 'Suspecte: ' + ((@($hw | Select-Object -First 5 | ForEach-Object Title)) -join '; ') } else { 'Niciun dispozitiv suspect.' }))
}
function Get-RestartReview {
    $parts = New-Object System.Collections.Generic.List[string]; $state = 'info'
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1074; StartTime = $BootTime.AddHours(-2) } -MaxEvents 5 -ErrorAction Stop | Select-Object -First 1
        if ($ev -and $ev.Properties.Count -ge 5) {
            $proc = Split-Path ([string]$ev.Properties[0].Value -replace '\s*\(.*$', '') -Leaf
            $parts.Add(('{0} cerut la {1:HH:mm} de {2}, motiv: {3}' -f [string]$ev.Properties[4].Value, $ev.TimeCreated, $proc, [string]$ev.Properties[2].Value))
            if ($proc -notmatch '(?i)^(explorer|winlogon|shutdown|wininit|TrustedInstaller|MoUsoCoreWorker|svchost|usoclient|wuauclt|StartMenuExperienceHost|ShellExperienceHost|ShellHost)\.exe$') { $state = 'warn'; $parts.Add('restartul a fost cerut de un program, nu din meniul Start') }
        }
    } catch { }
    try {
        $kp = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $BootTime.AddMinutes(-5) } -MaxEvents 1 -ErrorAction Stop
        if ($kp) { $parts.Add('oprire BRUSCA (Kernel-Power 41): PC-ul nu s-a inchis normal - buton de reset, cadere de curent sau crash'); $state = 'warn' }
    } catch { }
    if ($parts.Count -eq 0) { $parts.Add('nu s-a gasit cine a cerut restartul') }
    New-Auto $state ('Citit automat din jurnalul System: ' + ($parts -join '; '))
}

if (-not $isAdmin) { Add-Check 'Reia verificarea ca Administrator (Win+R, comanda, Ctrl+Shift+Enter). Fara admin rezultatul nu e valid.' }
if ($FiveMPids.Count -eq 0) { Add-Check 'Cere jucatorului sa porneasca FiveM, sa intre pe server si reia verificarea (overlay-uri, handle-uri si DLL-uri din joc).' }
if ($upMin -ge 0 -and $upMin -lt 30 -and $BootTime) { Add-Check "PC repornit acum $upMin minute, chiar inainte de verificare." '' (Get-RestartReview) }
$autoDone = @{}
foreach ($f in ($sorted | Where-Object { $_.Severity -in 'HIGH', 'MEDIUM' })) {
    $subj = Get-Subject $f.Title
    $path = ((($f.Evidence -split '\r?\n')[0]) -split '\s\|+\s')[0].Trim()
    $isPath = $path -match '^[A-Za-z]:\\[^"|?*]+$'   # <user> / <pc> are the masked names
    $facts = $null
    if ($isPath -and $f.Category -in 'Extern', 'Proces', 'Unload', 'Injectie', 'Crash', 'Executie', 'Stergere', 'Fisiere', 'GTA', 'Kernel', 'USB', 'Anti-forensic') {
        $pk = $path.ToLowerInvariant()
        if (-not $autoDone.ContainsKey($pk)) { try { $autoDone[$pk] = Get-FileFacts $path } catch { $autoDone[$pk] = $null } }
        $facts = $autoDone[$pk]
    }
    switch ($f.Category) {
        'Extern' { Add-Check "Program cu acces la memoria FiveM: $subj." $f.Id $facts }
        'Overlay' { Add-Check "Cere un screenshot local (Win+Shift+S) peste joc si compara-l cu stream-ul: o fereastra stream-proof apare doar local ($subj)." $f.Id }
        'Unload' { Add-Check "${subj}: incarcat in proces si apoi scos (unload)." $f.Id $facts }
        'Injectie' { Add-Check "DLL-ul $subj gasit in procesul jocului sau al unui overlay." $f.Id $facts }
        'Crash' { Add-Check "$subj, prezent in joc la un crash." $f.Id $facts }
        'Executie' { Add-Check "Program rulat: $subj$(if ($f.When) { " (ultima urma: $($f.When))" })." $f.Id $facts }
        'Stergere' { Add-Check "Fisier sters: $subj$(if ($f.When) { " ($($f.When))" })." $f.Id $facts }
        'Retea' { Add-Check "Intreaba de site-ul $subj, accesat de pe acest PC." $f.Id }
        'Anti-forensic' { Add-Check "Intreaba de ce: $($f.Title)." $f.Id $facts }
        'Defender' { Add-Check 'Windows Security > Protection history si Exclusions.' $f.Id (Get-DefenderReview) }
        'Kernel' { Add-Check "Cere explicatie pentru: $($f.Title)." $f.Id $facts }
        'Proces' { Add-Check "Proces suspect: $subj." $f.Id $facts }
        'Fisiere' { Add-Check $(if ($isPath) { "Fisier: $subj." } else { "$($f.Title)." }) $f.Id $facts }
        'USB' { Add-Check "Drive extern: $subj." $f.Id $facts }
        'FiveM' { Add-Check 'Folderul FiveM.app (plugins, mods, fisierele din radacina).' $f.Id (Get-FiveMAppReview) }
        'Hardware' { Add-Check "Dispozitiv: $subj." $f.Id (Get-DeviceReview) }
        'GTA' { Add-Check "Fisier in folderul GTA V: $subj." $f.Id $facts }
    }
}
# DMA: software can only point at it; the proof is physical
$dmaSigns = @($Findings | Where-Object { $_.Category -eq 'Hardware' -and $_.Severity -in 'HIGH', 'MEDIUM' })
if ($dmaSigns.Count -gt 0) {
    Add-Check "DMA ($($dmaSigns.Count) semne): cere camera pe carcasa DESCHISA - toate sloturile PCIe si M.2; o placa necunoscuta (de obicei verde/neagra, cu port USB-C) = placa DMA."
    Add-Check 'DMA: cere sa arate spatele PC-ului - un cablu USB-C/USB care pleaca spre ALT calculator, sau un cablu HDMI/DP care trece printr-o cutie intermediara (fuser) inainte de monitor.'
    Add-Check 'DMA: dispozitive ascunse din Device Manager.' '' (Get-DeviceReview)
}
Add-Check 'Recycle Bin: executabile si arhive sterse recent.' '' (Get-RecycleReview)
if (@($checklist | Where-Object { $_.text -like 'Windows Security*' }).Count -eq 0) { Add-Check 'Windows Security > Protection history si Exclusions.' '' (Get-DefenderReview) }
if (@($checklist | Where-Object { $_.text -like 'Folderul FiveM.app*' }).Count -eq 0) { Add-Check 'Folderul FiveM.app (plugins, mods, fisierele din radacina).' '' (Get-FiveMAppReview) }
Add-Check 'Compara sigiliul din consola cu cel din raportul primit (sectiunea Integritate).'
$autoStats = @{ auto = @($checklist | Where-Object { $_.state -ne 'manual' }).Count; warn = @($checklist | Where-Object { $_.state -eq 'warn' }).Count; manual = @($checklist | Where-Object { $_.state -eq 'manual' }).Count }

# Timeline: dated findings + system events
$timeline = New-Object System.Collections.Generic.List[object]
foreach ($f in $sorted) { if ($f.When) { $timeline.Add([pscustomobject]@{ when = $f.When; severity = $f.Severity; category = $f.Category; title = $f.Title; ref = $f.Id }) } }
if ($BootTime) { $timeline.Add([pscustomobject]@{ when = $BootTime.ToString('yyyy-MM-dd HH:mm:ss'); severity = 'SYS'; category = 'Sistem'; title = 'Pornire PC (ultimul boot)'; ref = '' }) }
$timeline.Add([pscustomobject]@{ when = $CheckStart.ToString('yyyy-MM-dd HH:mm:ss'); severity = 'SYS'; category = 'Sistem'; title = 'Inceputul verificarii'; ref = '' })
foreach ($s in $FiveMSessions) {
    $timeline.Add([pscustomobject]@{ when = $s.Start.ToString('yyyy-MM-dd HH:mm:ss'); severity = 'SYS'; category = 'FiveM'; title = 'Sesiune FiveM pornita'; ref = '' })
    if ($s.Source -notmatch 'proces activ') { $timeline.Add([pscustomobject]@{ when = $s.End.ToString('yyyy-MM-dd HH:mm:ss'); severity = 'SYS'; category = 'FiveM'; title = ('Sesiune FiveM inchisa ({0:N0} min)' -f ($s.End - $s.Start).TotalMinutes); ref = '' }) }
}
$timelineSorted = @($timeline | Sort-Object when -Descending)

# ============================================================================
#  REPORT - self-contained HTML case file. Data is embedded as JSON; the
#  content block is sealed with SHA-256 so staff can detect later edits.
# ============================================================================
$duration = (Get-Date) - $CheckStart
$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$content = [ordered]@{
    assessment = [ordered]@{
        score = $score; level = $riskLevel; decision = $decision
        counts = [ordered]@{ high = $cHigh; medium = $cMed; low = $cLow; info = $cInfo }
        antiForensic = $antiForensic; directCategories = @($directCats); reasons = @($reasons)
    }
    validity = [ordered]@{ status = $validityStatus; checks = $validity.ToArray() }
    checklist = $checklist.ToArray()
    timeline = @($timelineSorted)
    findings = @($sorted | ForEach-Object { [ordered]@{ id = $_.Id; severity = $_.Severity; category = $_.Category; title = $_.Title; detail = $_.Detail; evidence = $_.Evidence; when = $_.When } })
    sections = $SectionLog.ToArray()
    notes = @($Notes | ForEach-Object { Hide-Personal $_ })
    hashes = $HashInventory.ToArray()   # @($List[object]) throws "Argument types do not match" in PS 5.1
    session = [ordered]@{ keyId = $SessionKeyId; discord = $SessionDiscord;keyExpires = $(if ($SessionKeyExpires) { $SessionKeyExpires.ToString('yyyy-MM-dd HH:mm') } else { '' }) }
}
$contentJson = (ConvertTo-Json -InputObject $content -Depth 6 -Compress).Replace('</', '<\/')
$sha = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($contentJson))
$sealHex = (-join ($sha | ForEach-Object { $_.ToString('X2') })).Substring(0, 16)
$seal = '{0}-{1}-{2}-{3}' -f $sealHex.Substring(0, 4), $sealHex.Substring(4, 4), $sealHex.Substring(8, 4), $sealHex.Substring(12, 4)
$meta = [ordered]@{
    id = $CheckId; version = $ScriptVersion; seal = $seal; scriptHash = $ScriptHash; keyId = $SessionKeyId; discord = $SessionDiscord
    started = $CheckStart.ToString('yyyy-MM-dd HH:mm:ss'); durationSec = [int]$duration.TotalSeconds; lookbackDays = $LookbackDays
    os = $(if ($osInfo) { "$($osInfo.Caption) ($($osInfo.BuildNumber))" } else { 'Windows' })
    admin = $isAdmin; fivemRunning = ($FiveMPids.Count -gt 0)
    psHost = "$($Host.Name) $(if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' })"
}
$metaJson = (ConvertTo-Json -InputObject $meta -Depth 3 -Compress).Replace('</', '<\/')

$template = @'
<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PC Check - dosar __ID__</title>
<style>
:root{
  --bg:#0e0f11;--surface:#15171a;--surface2:#1b1e22;--line:#272b31;--line2:#323741;
  --text:#e8eaed;--muted:#a1a8b2;--faint:#838b96;
  --high:#f0575c;--med:#e6ac2e;--low:#6c9cf0;--info:#8a919b;--ok:#46b885;--focus:#9cc2ff;
  --sans:"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Arial,sans-serif;
  --mono:"Cascadia Mono","Cascadia Code",Consolas,"Courier New",monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important}}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 var(--sans);font-variant-numeric:tabular-nums}
a{color:inherit}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.mono{font-family:var(--mono)}
.wrap{max-width:1320px;margin:0 auto;padding:0 28px}
/* header */
.top{border-bottom:1px solid var(--line);background:var(--surface)}
.top .wrap{display:flex;gap:24px;align-items:flex-end;justify-content:space-between;padding-top:18px;padding-bottom:16px;flex-wrap:wrap}
.kicker{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--faint);margin:0 0 4px}
h1{font-size:20px;font-weight:600;margin:0;letter-spacing:.01em}
.meta{display:grid;grid-template-columns:repeat(6,auto);gap:4px 22px;font-size:12px}
.meta dt{color:var(--faint);font-size:10.5px;letter-spacing:.08em;text-transform:uppercase}
.meta dd{margin:0;font-family:var(--mono);color:var(--text)}
/* layout */
.layout{display:grid;grid-template-columns:196px 1fr;gap:36px;padding-top:26px;padding-bottom:60px}
nav.toc{position:sticky;top:20px;align-self:start;font-size:13px}
nav.toc ol{list-style:none;margin:0;padding:0;border-left:1px solid var(--line)}
nav.toc a{display:flex;justify-content:space-between;gap:8px;padding:6px 12px;color:var(--muted);text-decoration:none;border-left:2px solid transparent;margin-left:-1px}
nav.toc a:hover{color:var(--text)}
nav.toc a.active{color:var(--text);border-left-color:var(--text)}
nav.toc .n{font-family:var(--mono);color:var(--faint);font-size:11.5px}
section{margin-bottom:44px;scroll-margin-top:16px}
.sh{display:flex;align-items:baseline;gap:12px;border-bottom:1px solid var(--line);padding-bottom:8px;margin-bottom:16px}
.sh .idx{font-family:var(--mono);color:var(--faint);font-size:12px}
h2{font-size:16px;font-weight:600;margin:0}
.sh .aside{margin-left:auto;color:var(--muted);font-size:12.5px}
/* severity label: text + square marker, never colour alone */
.sev{display:inline-flex;align-items:center;gap:6px;font-family:var(--mono);font-size:11.5px;font-weight:600;letter-spacing:.04em;white-space:nowrap}
.sev::before{content:"";width:8px;height:8px;background:currentColor;display:inline-block}
.sev.HIGH{color:var(--high)}.sev.MEDIUM{color:var(--med)}.sev.LOW{color:var(--low)}.sev.INFO,.sev.SYS{color:var(--info)}
.sev.SYS::before{background:transparent;border:1px solid currentColor}
/* verdict */
.verdict{display:grid;grid-template-columns:minmax(230px,280px) 1fr minmax(240px,300px);border:1px solid var(--line);background:var(--surface)}
.verdict>div{padding:20px 22px}
.verdict>div+div{border-left:1px solid var(--line)}
.label{font-size:10.5px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);margin-bottom:6px}
.level{font-size:34px;font-weight:700;letter-spacing:.02em;line-height:1.1}
.level.RIDICAT{color:var(--high)}.level.MODERAT{color:var(--med)}.level.SCAZUT{color:var(--ok)}.level.NEVALID{color:var(--muted)}
.scorebar{margin-top:14px;position:relative;height:6px;background:var(--surface2);border:1px solid var(--line2)}
.scorebar i{position:absolute;left:0;top:0;bottom:0;background:currentColor}
.scorebar b{position:absolute;top:-4px;bottom:-4px;width:1px;background:var(--line2)}
.scorelegend{display:flex;justify-content:space-between;font-family:var(--mono);font-size:11px;color:var(--faint);margin-top:6px}
.counts{display:grid;grid-template-columns:repeat(4,1fr);margin-top:18px;border-top:1px solid var(--line);padding-top:12px}
.counts div{font-family:var(--mono);font-size:20px;font-weight:600}
.counts span{display:block;font-size:10.5px;color:var(--faint);letter-spacing:.06em;font-family:var(--sans);font-weight:400}
.decision{font-size:15px;line-height:1.55;margin:0 0 14px;max-width:62ch}
.reasons{list-style:none;margin:0;padding:0}
.reasons li{display:grid;grid-template-columns:92px 1fr;gap:10px;padding:7px 0;border-top:1px solid var(--line);font-size:13px}
.reasons a{text-decoration:none}.reasons a:hover .t{text-decoration:underline}
.reasons .c{color:var(--faint);font-size:12px;display:block}
.vstatus{font-size:22px;font-weight:700;letter-spacing:.02em}
.vstatus.VALIDA{color:var(--ok)}.vstatus.PARTIALA{color:var(--med)}.vstatus.INVALIDA{color:var(--high)}
.vmini{list-style:none;margin:12px 0 0;padding:0;font-size:12.5px}
.vmini li{display:flex;gap:8px;padding:4px 0;color:var(--muted)}
.mark{font-family:var(--mono);font-weight:700;width:14px;flex:none;text-align:center}
.mark.ok{color:var(--ok)}.mark.warn{color:var(--med)}.mark.fail{color:var(--high)}
/* generic tables */
table{width:100%;border-collapse:collapse}
th{font-size:10.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--faint);font-weight:600;text-align:left;padding:8px 10px;border-bottom:1px solid var(--line2)}
td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr.day td{background:var(--surface);color:var(--muted);font-family:var(--mono);font-size:12px;padding:6px 10px}
.vtable td:first-child{width:28px}
.vtable .d{color:var(--muted)}
/* evidence groups */
.group{border-top:1px solid var(--line);padding:14px 0}
.group:first-child{border-top:0;padding-top:0}
.gh{display:flex;align-items:baseline;gap:12px;margin-bottom:8px}
.gh h3{font-size:14px;margin:0;font-weight:600}
.gh .cnt{font-family:var(--mono);font-size:12px;color:var(--faint)}
.gdesc{color:var(--faint);font-size:12.5px;margin:-4px 0 8px}
.item{display:grid;grid-template-columns:92px 1fr;gap:10px;padding:8px 0}
.item+.item{border-top:1px dashed var(--line)}
.item .t{font-weight:600}
.item .dt{color:var(--muted);font-size:13px;margin-top:2px}
.ev{font-family:var(--mono);font-size:12px;color:#c9cfd6;background:var(--surface);border:1px solid var(--line);padding:6px 9px;margin-top:6px;white-space:pre-wrap;word-break:break-all;max-height:7.5em;overflow:hidden;position:relative}
.ev.open{max-height:none}
.more{background:none;border:0;color:var(--muted);font:12px var(--sans);padding:4px 0;cursor:pointer;text-decoration:underline}
.when{font-family:var(--mono);font-size:12px;color:var(--faint)}
.ref{font-family:var(--mono);font-size:11.5px;color:var(--faint);text-decoration:none}
.ref:hover{color:var(--text)}
/* checklist */
.checks{list-style:none;margin:0;padding:0;counter-reset:c}
.checks li{display:grid;grid-template-columns:28px 1fr auto;gap:10px;align-items:start;padding:10px 0;border-bottom:1px solid var(--line)}
.checks input{width:16px;height:16px;margin:2px 0 0;accent-color:var(--ok)}
.checks label{cursor:pointer}
.checks li.done label{color:var(--faint);text-decoration:line-through}
.checks .auto{display:block;margin-top:5px;padding:6px 9px;border-left:3px solid var(--line2);background:var(--surface);font-size:12.5px;line-height:1.5;color:var(--muted);word-break:break-word;text-decoration:none}
.checks .auto b{font-family:var(--mono);font-size:10.5px;letter-spacing:.06em;margin-right:6px}
.checks .auto.warn{border-left-color:var(--high)}.checks .auto.warn b{color:var(--high)}
.checks .auto.ok{border-left-color:var(--ok)}.checks .auto.ok b{color:var(--ok)}
.checks .auto.info b{color:var(--faint)}
.checks .manual{display:inline-block;margin-top:4px;font-family:var(--mono);font-size:10.5px;letter-spacing:.06em;color:var(--med)}
.autosum{margin:0 0 10px;color:var(--muted);font-size:13px}
.progress{font-family:var(--mono)}
/* filters */
.filters{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
.seg{display:inline-flex;border:1px solid var(--line2)}
.seg button{background:transparent;color:var(--muted);border:0;border-left:1px solid var(--line2);font:600 12px var(--mono);padding:7px 11px;cursor:pointer;min-height:32px}
.seg button:first-child{border-left:0}
.seg button[aria-pressed="false"]{color:var(--faint);text-decoration:line-through;text-decoration-color:var(--line2)}
.seg button[aria-pressed="true"]{background:#2a2f37;color:var(--text);box-shadow:inset 0 -2px 0 var(--text)}
select,input[type=search]{background:var(--surface);color:var(--text);border:1px solid var(--line2);font:13px var(--sans);padding:6px 10px;min-height:32px}
input[type=search]{flex:1;min-width:200px}
.shown{color:var(--faint);font-size:12.5px;margin-left:auto}
.ftable td.c1{width:92px}.ftable td.c2{width:118px;color:var(--muted)}.ftable td.c4{width:150px}
.empty{padding:28px 10px;color:var(--muted);text-align:center;border-bottom:1px solid var(--line)}
tr.flash td{background:#20242a}
/* methodology */
.cols{display:grid;grid-template-columns:1fr 1fr;gap:32px}
.notes{margin:0;padding-left:18px;color:var(--muted)}
.notes li{margin:4px 0}
.seal{display:flex;gap:18px;align-items:center;flex-wrap:wrap;border:1px solid var(--line);background:var(--surface);padding:14px 18px;margin-bottom:18px}
.seal .code{font-family:var(--mono);font-size:18px;letter-spacing:.06em}
.seal .st{font-weight:600}
.seal .st.ok{color:var(--ok)}.seal .st.bad{color:var(--high)}.seal .st.na{color:var(--muted)}
.small{font-size:12.5px;color:var(--muted)}
.vt{display:flex;flex-wrap:wrap;gap:8px;margin-top:6px}.vtl{font-size:12px;color:var(--focus);text-decoration:none;border:1px solid var(--line2);padding:2px 8px;display:inline-block;margin-top:4px}.vtl:hover{border-color:var(--focus)}.vtl:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
table.hashes td:first-child{min-width:220px}
footer{border-top:1px solid var(--line);color:var(--faint);font-size:12px;padding:16px 0 40px}
/* responsive */
@media (max-width:1100px){.verdict{grid-template-columns:1fr 1fr}.verdict>div:nth-child(2){grid-column:1/-1;border-left:0;border-top:1px solid var(--line);order:3}}
@media (max-width:900px){
  .layout{grid-template-columns:1fr;gap:12px}
  nav.toc{position:static;overflow-x:auto}
  nav.toc ol{display:flex;border-left:0;border-bottom:1px solid var(--line)}
  nav.toc a{border-left:0;border-bottom:2px solid transparent;margin:0;white-space:nowrap}
  nav.toc a.active{border-bottom-color:var(--text)}
  .meta{grid-template-columns:repeat(3,auto)}
  .verdict{grid-template-columns:1fr}.verdict>div+div{border-left:0;border-top:1px solid var(--line)}
  .cols{grid-template-columns:1fr}
  .ftable td.c2,.ftable th.c2{display:none}
}
@media print{
  body{background:#fff;color:#111}
  nav.toc,.filters,.more{display:none}
  .layout{display:block}
  .verdict,.seal,.ev,tr.day td{background:#fff}
  .ev{max-height:none}
}
</style>
</head>
<body>
<header class="top"><div class="wrap">
  <div><p class="kicker">FiveM PC Check &middot; dosar de verificare</p><h1 id="h-title">Raport __ID__</h1></div>
  <dl class="meta" id="meta"></dl>
</div></header>
<noscript><div class="wrap" style="padding:20px 28px">Raportul are nevoie de JavaScript activ in browser pentru afisare.</div></noscript>
<div class="wrap layout">
  <nav class="toc" aria-label="Cuprins"><ol id="toc"></ol></nav>
  <main id="main"></main>
</div>
<script type="application/json" id="report-content">__CONTENT__</script>
<script type="application/json" id="report-meta">__META__</script>
<script>
(function(){
"use strict";
var C=JSON.parse(document.getElementById("report-content").textContent);
var M=JSON.parse(document.getElementById("report-meta").textContent);
var SEV=["HIGH","MEDIUM","LOW","INFO"];
var CAT_ORDER=["Scor","Extern","Unload","Injectie","Overlay","Executie","Stergere","Retea","Crash","Kernel","Proces","Fisiere","FiveM","Anti-forensic","Defender","Hardware","GTA","Sistem"];
var CAT_DESC={
  "Extern":"Programe care au acces la memoria jocului - modul in care functioneaza un cheat extern.",
  "Unload":"DLL-uri incarcate si scoase din proces inainte de verificare.",
  "Injectie":"DLL-uri straine incarcate in FiveM sau in aplicatii de overlay/inregistrare.",
  "Overlay":"Ferestre ascunse de captura (stream-proof) sau desenate peste joc.",
  "Executie":"Programe rulate, corelate din mai multe surse Windows.",
  "Stergere":"Fisiere sterse, din jurnalul NTFS si Recycle Bin.",
  "Retea":"Domenii de cheat-uri sau de licentiere a loaderelor din cache-ul DNS.",
  "Crash":"Module prezente in joc la crash (dump-uri FiveM, WER).",
  "Kernel":"Drivere si setari care permit cheat-uri la nivel de kernel.",
  "Anti-forensic":"Actiuni care sterg sau opresc urmele Windows.",
  "Defender":"Detectii, excluderi si oprirea protectiei.",
  "Hardware":"Dispozitive folosite pentru cheat-uri DMA sau emulare de input.",
  "Scor":"Mai multe semne slabe pe acelasi proces, adunate intr-un verdict - prinde cheat-uri custom."
};
function el(t,a,k){var e=document.createElement(t);if(a){for(var n in a){if(a[n]==null)continue;if(n==="text")e.textContent=a[n];else if(n==="cls")e.className=a[n];else e.setAttribute(n,a[n]);}}(k||[]).forEach(function(x){if(x!=null)e.appendChild(typeof x==="string"?document.createTextNode(x):x);});return e;}
function sev(s){return el("span",{cls:"sev "+s,text:s});}
function arr(x){return x==null?[]:(Array.isArray(x)?x:[x]);}
var findings=arr(C.findings),byId={};findings.forEach(function(f){byId[f.id]=f;});
var main=document.getElementById("main"),toc=document.getElementById("toc");
var secs=[];
function section(id,title,aside){
  var n=String(secs.length+1).padStart(2,"0");
  var s=el("section",{id:id,"aria-labelledby":id+"-h"});
  var h=el("div",{cls:"sh"},[el("span",{cls:"idx",text:n}),el("h2",{id:id+"-h",text:title})]);
  if(aside)h.appendChild(el("span",{cls:"aside",text:aside}));
  s.appendChild(h);main.appendChild(s);
  var a=el("a",{href:"#"+id},[el("span",{text:title}),el("span",{cls:"n",text:n})]);
  toc.appendChild(el("li",null,[a]));secs.push({id:id,a:a});
  return s;
}
function refLink(id){return el("a",{cls:"ref",href:"#"+id,text:id,"data-ref":id});}

/* meta */
var meta=document.getElementById("meta");
[["ID",M.id]].concat(M.discord?[["Discord",M.discord]]:[]).concat([["Data",M.started],["Durata",M.durationSec+" s"],["Perioada",M.lookbackDays+" zile"],["Versiune",M.version],["Script",String(M.scriptHash||"").substr(0,12)]]).forEach(function(p){meta.appendChild(el("div",null,[el("dt",{text:p[0]}),el("dd",{text:p[1]})]));});

/* 01 conclusion */
var A=C.assessment,V=C.validity;
var s1=section("concluzie","Concluzie");
var v=el("div",{cls:"verdict"});
var lv=el("div");
var invalid=V.status==="INVALIDA";
lv.appendChild(el("div",{cls:"label",text:"Nivel de risc"}));
lv.appendChild(el("div",{cls:"level "+(invalid?"NEVALID":A.level),text:invalid?"NEVALID":A.level}));
if(invalid)lv.appendChild(el("div",{cls:"small",style:"margin-top:4px",text:"Verificare incompleta. Indicii gasite: "+A.level+"."}));
var bar=el("div",{cls:"scorebar level "+A.level,role:"img","aria-label":"Scor de risc "+A.score+" din 100"});
bar.appendChild(el("i",{style:"width:"+A.score+"%"}));
bar.appendChild(el("b",{style:"left:25%"}));bar.appendChild(el("b",{style:"left:60%"}));
lv.appendChild(bar);
lv.appendChild(el("div",{cls:"scorelegend"},[el("span",{text:"scor "+A.score+"/100"}),el("span",{text:"25 moderat \u00b7 60 ridicat"})]));
var cn=el("div",{cls:"counts"});
[["HIGH",A.counts.high],["MEDIUM",A.counts.medium],["LOW",A.counts.low],["INFO",A.counts.info]].forEach(function(c){cn.appendChild(el("div",null,[String(c[1]),el("span",{text:c[0]})]));});
lv.appendChild(cn);
var dc=el("div");
dc.appendChild(el("div",{cls:"label",text:"Recomandare pentru staff"}));
dc.appendChild(el("p",{cls:"decision",text:A.decision}));
var rs=arr(A.reasons);
if(rs.length){dc.appendChild(el("div",{cls:"label",text:"Motive principale"}));var ul=el("ul",{cls:"reasons"});
rs.forEach(function(r){ul.appendChild(el("li",null,[sev(r.severity),el("a",{href:"#"+r.id,"data-ref":r.id},[el("span",{cls:"t",text:r.title}),el("span",{cls:"c",text:r.category+" \u00b7 "+r.id})])]));});dc.appendChild(ul);}
else dc.appendChild(el("p",{cls:"small",text:"Nicio constatare HIGH sau MEDIUM."}));
var vd=el("div");
vd.appendChild(el("div",{cls:"label",text:"Validitatea verificarii"}));
vd.appendChild(el("div",{cls:"vstatus "+V.status,text:V.status}));
var vm=el("ul",{cls:"vmini"});
arr(V.checks).forEach(function(k){vm.appendChild(el("li",null,[el("span",{cls:"mark "+k.status,"aria-label":k.status,text:k.status==="ok"?"\u2713":(k.status==="warn"?"!":"\u00d7")}),el("span",{text:k.name})]));});
vd.appendChild(vm);
v.appendChild(lv);v.appendChild(dc);v.appendChild(vd);s1.appendChild(v);

/* 02 validity */
var s2=section("validitate","Validitate",V.status);
var vt=el("table",{cls:"vtable"});
vt.appendChild(el("thead",null,[el("tr",null,[el("th",{text:""}),el("th",{text:"Conditie"}),el("th",{text:"Detalii"})])]));
var vb=el("tbody");
arr(V.checks).forEach(function(k){vb.appendChild(el("tr",null,[el("td",null,[el("span",{cls:"mark "+k.status,text:k.status==="ok"?"\u2713":(k.status==="warn"?"!":"\u00d7")})]),el("td",{text:k.name}),el("td",{cls:"d",text:k.detail})]));});
vt.appendChild(vb);s2.appendChild(vt);

/* 03 evidence by category */
var key=findings.filter(function(f){return (f.severity==="HIGH"||f.severity==="MEDIUM")&&f.category!=="Sistem";});
var s3=section("dovezi","Dovezi cheie",key.length+" HIGH/MEDIUM");
if(!key.length)s3.appendChild(el("p",{cls:"empty",text:"Nu exista dovezi HIGH sau MEDIUM."}));
var cats={};key.forEach(function(f){(cats[f.category]=cats[f.category]||[]).push(f);});
Object.keys(cats).sort(function(a,b){var ia=CAT_ORDER.indexOf(a),ib=CAT_ORDER.indexOf(b);return (ia<0?99:ia)-(ib<0?99:ib);}).forEach(function(c){
  var list=cats[c];var hi=list.filter(function(f){return f.severity==="HIGH";}).length;
  var g=el("div",{cls:"group"});
  g.appendChild(el("div",{cls:"gh"},[el("h3",{text:c}),el("span",{cls:"cnt",text:hi+" HIGH \u00b7 "+(list.length-hi)+" MEDIUM"})]));
  if(CAT_DESC[c])g.appendChild(el("p",{cls:"gdesc",text:CAT_DESC[c]}));
  list.forEach(function(f){g.appendChild(itemView(f));});
  s3.appendChild(g);
});
/* VirusTotal lookup by hash only: nothing is uploaded, the page just searches the fingerprint */
function vtLink(h){return el("a",{cls:"vtl",href:"https://www.virustotal.com/gui/file/"+h,target:"_blank",rel:"noopener noreferrer",title:"Cauta amprenta "+h+" pe VirusTotal"},["VirusTotal "+h.substr(0,8)+"\u2026"]);}
function evBlock(text){
  var box=el("div",{cls:"ev",text:text});
  var wrap=el("div",null,[box]);
  var hs=[];(String(text).match(/\b([0-9a-f]{64}|[0-9a-f]{40})\b/gi)||[]).forEach(function(x){x=x.toLowerCase();if(hs.indexOf(x)<0)hs.push(x);});
  if(hs.length){var vl=el("div",{cls:"vt"});hs.slice(0,4).forEach(function(x){vl.appendChild(vtLink(x));});wrap.appendChild(vl);}
  if(text.split("\n").length>5||text.length>420){var b=el("button",{cls:"more",type:"button","aria-expanded":"false",text:"arata tot"});
    b.addEventListener("click",function(){var o=box.classList.toggle("open");b.setAttribute("aria-expanded",o);b.textContent=o?"restrange":"arata tot";});wrap.appendChild(b);}
  return wrap;
}
function itemView(f){
  var body=el("div",null,[el("div",{cls:"t",text:f.title})]);
  if(f.detail)body.appendChild(el("div",{cls:"dt",text:f.detail}));
  if(f.evidence)body.appendChild(evBlock(f.evidence));
  var side=el("div",null,[sev(f.severity),el("div",{cls:"when",text:f.when||""}),refLink(f.id)]);
  return el("div",{cls:"item"},[side,body]);
}

/* 04 timeline */
var tl=arr(C.timeline);
var s4=section("cronologie","Cronologie",tl.length+" evenimente");
var tt=el("table");tt.appendChild(el("thead",null,[el("tr",null,[el("th",{text:"Ora"}),el("th",{text:"Sev."}),el("th",{text:"Categorie"}),el("th",{text:"Eveniment"}),el("th",{text:"Ref"})])]));
var tb=el("tbody"),lastDay="";
tl.forEach(function(e){var d=(e.when||"").substr(0,10);if(d!==lastDay){lastDay=d;tb.appendChild(el("tr",{cls:"day"},[el("td",{colspan:"5",text:d})]));}
  tb.appendChild(el("tr",null,[el("td",{cls:"mono",text:(e.when||"").substr(11)}),el("td",null,[sev(e.severity)]),el("td",{cls:"small",text:e.category}),el("td",{text:e.title}),el("td",null,[e.ref?refLink(e.ref):""])]));});
if(!tl.length)tb.appendChild(el("tr",null,[el("td",{colspan:"5",cls:"empty",text:"Nicio constatare cu data."})]));
tt.appendChild(tb);s4.appendChild(tt);

/* 05 checklist */
var ck=arr(C.checklist);
var s5=section("checklist","Checklist screenshare + review automat");
var prog=el("span",{cls:"aside progress"});s5.querySelector(".sh").appendChild(prog);
var ol=el("ol",{cls:"checks"});
function updProg(){var all=ol.querySelectorAll("input").length,done=ol.querySelectorAll("input:checked").length;prog.textContent=done+"/"+all+" verificate";}
var nAuto=0,nWarn=0,nMan=0;
ck.forEach(function(c,ix){var id="ck"+ix;var cb=el("input",{type:"checkbox",id:id});var st=c.state||"manual";
  var body=el("div",null,[el("label",{"for":id,text:c.text})]);
  if(c.auto){nAuto++;if(st==="warn")nWarn++;
    var lab={warn:"VERIFICAT AUTOMAT - SUSPECT",ok:"VERIFICAT AUTOMAT - OK",info:"VERIFICAT AUTOMAT"}[st]||"VERIFICAT AUTOMAT";
    var a=el("span",{cls:"auto "+st},[el("b",{text:lab}),document.createTextNode(c.auto)]);
    body.appendChild(a);
    var hs=(c.auto.match(/\b[0-9a-f]{40}\b/gi)||[]).slice(0,2);hs.forEach(function(h){a.appendChild(document.createTextNode(" "));a.appendChild(vtLink(h));});
  }else{nMan++;body.appendChild(el("span",{cls:"manual",text:"DOAR MANUAL (pe screenshare)"}));}
  var li=el("li",null,[cb,body,c.ref?refLink(c.ref):el("span")]);
  if(st==="ok"){cb.checked=true;li.classList.add("done");}
  cb.addEventListener("change",function(){li.classList.toggle("done",cb.checked);updProg();});ol.appendChild(li);});
if(ck.length)s5.appendChild(el("p",{cls:"autosum",text:nAuto+" puncte verificate automat de script ("+nWarn+" suspecte, restul fara probleme sau doar informative); "+nMan+" raman de facut manual pe screenshare."}));
s5.appendChild(ol);updProg();

/* 06 all findings */
var s6=section("constatari","Toate constatarile",findings.length+" total");
var state={sev:{HIGH:true,MEDIUM:true,LOW:true,INFO:false},cat:"",q:""};
var fl=el("div",{cls:"filters",role:"group","aria-label":"Filtre"});
var seg=el("div",{cls:"seg",role:"group","aria-label":"Severitate"});
SEV.forEach(function(s){var n=findings.filter(function(f){return f.severity===s;}).length;
  var b=el("button",{type:"button","aria-pressed":String(state.sev[s]),text:s+" "+n});
  b.addEventListener("click",function(){state.sev[s]=!state.sev[s];b.setAttribute("aria-pressed",String(state.sev[s]));render();});seg.appendChild(b);});
var catSel=el("select",{"aria-label":"Categorie"},[el("option",{value:"",text:"Toate categoriile"})]);
Array.from(new Set(findings.map(function(f){return f.category;}))).sort().forEach(function(c){catSel.appendChild(el("option",{value:c,text:c}));});
catSel.addEventListener("change",function(){state.cat=catSel.value;render();});
var q=el("input",{type:"search",placeholder:"Cauta in titlu, detalii, dovezi...","aria-label":"Cauta"});
q.addEventListener("input",function(){state.q=q.value.toLowerCase();render();});
var shown=el("span",{cls:"shown","aria-live":"polite"});
fl.appendChild(seg);fl.appendChild(catSel);fl.appendChild(q);fl.appendChild(shown);s6.appendChild(fl);
var ft=el("table",{cls:"ftable"});
ft.appendChild(el("thead",null,[el("tr",null,[el("th",{text:"Sev."}),el("th",{cls:"c2",text:"Categorie"}),el("th",{text:"Constatare"}),el("th",{text:"Cand"})])]));
var fb=el("tbody");ft.appendChild(fb);s6.appendChild(ft);
function render(){
  fb.textContent="";var n=0;
  findings.forEach(function(f){
    if(!state.sev[f.severity])return;if(state.cat&&f.category!==state.cat)return;
    if(state.q&&(f.title+" "+f.detail+" "+f.evidence+" "+f.id).toLowerCase().indexOf(state.q)<0)return;
    n++;
    var body=el("td",null,[el("div",{cls:"t",text:f.title})]);
    if(f.detail)body.appendChild(el("div",{cls:"dt small",text:f.detail}));
    if(f.evidence)body.appendChild(evBlock(f.evidence));
    fb.appendChild(el("tr",{id:f.id},[el("td",{cls:"c1"},[sev(f.severity),el("div",null,[el("span",{cls:"ref",text:f.id})])]),el("td",{cls:"c2",text:f.category}),body,el("td",{cls:"c4 when",text:f.when||""})]));
  });
  if(!n)fb.appendChild(el("tr",null,[el("td",{colspan:"4",cls:"empty",text:"Nicio constatare nu corespunde filtrelor."})]));
  shown.textContent="Afisate "+n+" din "+findings.length;
}
render();
/* jumping to a finding: make sure it is visible in the table, then highlight it */
document.addEventListener("click",function(e){var a=e.target.closest("[data-ref]");if(!a)return;var id=a.getAttribute("data-ref"),f=byId[id];if(!f)return;
  e.preventDefault();state.sev[f.severity]=true;state.cat="";state.q="";catSel.value="";q.value="";
  seg.querySelectorAll("button").forEach(function(b,i){b.setAttribute("aria-pressed",String(state.sev[SEV[i]]));});render();
  var row=document.getElementById(id);if(row){row.scrollIntoView({block:"center"});row.classList.add("flash");setTimeout(function(){row.classList.remove("flash");},1600);row.setAttribute("tabindex","-1");row.focus({preventScroll:true});}});

/* fingerprints of unsigned programs: VirusTotal + staff verdicts */
var HS=arr(C.hashes);
var sH=section("amprente","Amprente SHA1",HS.length+" programe nesemnate");
sH.appendChild(el("p",{cls:"small",style:"margin:0 0 12px;max-width:72ch",text:"Programe fara semnatura, din locatii ale userului, rulate in perioada verificata. Amprenta identifica fisierul oricum ar fi redenumit: VirusTotal arata ce stiu antivirusurile despre el, iar pagina staff arata daca acelasi fisier a aparut si la alti jucatori. Nu s-a trimis niciun fisier, doar amprenta."}));
if(!HS.length){sH.appendChild(el("p",{cls:"small",text:"Niciun program nesemnat rulat din locatii ale userului."}));}else{
  var REL={during:"in timpul FiveM",before:"inainte de FiveM"};
  var ht=el("table",{cls:"hashes"});ht.appendChild(el("thead",null,[el("tr",null,["Program","Rulat","Staff","Amprenta"].map(function(x){return el("th",{text:x});}))]));
  var hb=el("tbody");HS.forEach(function(h){
    var stv=h.known==="cheat"?el("span",{cls:"sev HIGH",text:"CHEAT"}):h.known==="legit"?el("span",{cls:"mark ok",text:"legit"}):el("span",{cls:"small",text:"\u2014"});
    hb.appendChild(el("tr",null,[
      el("td",null,[el("div",{text:h.name}),el("div",{cls:"small mono",style:"word-break:break-all",text:h.path}),el("div",{cls:"small",text:h.exists?"exista \u00b7 semnatura: "+h.sig:"fisier sters (amprenta din Amcache)"})]),
      el("td",{cls:"when"},[el("div",{text:h.last||"\u2014"}),h.rel?el("div",{cls:"sev MEDIUM",text:REL[h.rel]||h.rel}):null]),
      el("td",null,[stv]),
      el("td",null,[el("div",{cls:"mono small",style:"word-break:break-all",text:h.sha1}),vtLink(h.sha1)])
    ]));});
  ht.appendChild(hb);sH.appendChild(el("div",{style:"overflow-x:auto"},[ht]));}

/* 07 integrity + methodology */
var s7=section("integritate","Integritate si metodologie");
var st=el("span",{cls:"st na",text:"se verifica..."});
s7.appendChild(el("div",{cls:"seal"},[el("div",null,[el("div",{cls:"label",text:"Sigiliu continut"}),el("div",{cls:"code",text:M.seal})]),el("div",null,[el("div",{cls:"label",text:"Stare"}),st]),el("p",{cls:"small",style:"margin:0;max-width:60ch",text:"Sigiliul este afisat si in consola la final. Daca difera de cel notat de staff in timpul screenshare-ului sau starea este MODIFICAT, raportul a fost editat."})]));
var raw=document.getElementById("report-content").textContent;
/* SHA-256 in plain JS: works on file:// in every browser, no secure context needed */
function sha256hex(bytes){
  var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  var l=bytes.length,bl=((l+9+63)>>6)<<6,m=new Uint8Array(bl),i,t;m.set(bytes);m[l]=0x80;
  var hi=Math.floor(l/0x20000000),lo=(l*8)>>>0;
  m[bl-8]=(hi>>>24)&255;m[bl-7]=(hi>>>16)&255;m[bl-6]=(hi>>>8)&255;m[bl-5]=hi&255;
  m[bl-4]=(lo>>>24)&255;m[bl-3]=(lo>>>16)&255;m[bl-2]=(lo>>>8)&255;m[bl-1]=lo&255;
  var w=new Array(64);
  for(var o=0;o<bl;o+=64){
    for(t=0;t<16;t++)w[t]=(m[o+4*t]<<24)|(m[o+4*t+1]<<16)|(m[o+4*t+2]<<8)|m[o+4*t+3];
    for(t=16;t<64;t++){var x=w[t-15],y=w[t-2];
      var s0=((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3),s1=((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10);
      w[t]=(w[t-16]+s0+w[t-7]+s1)|0;}
    var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
    for(t=0;t<64;t++){
      var S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)),ch=(e&f)^(~e&g),t1=(h+S1+ch+K[t]+w[t])|0;
      var S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)),mj=(a&b)^(a&c)^(b&c),t2=(S0+mj)|0;
      h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
    H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;}
  return H.map(function(v){return (v>>>0).toString(16).padStart(8,"0");}).join("").toUpperCase();
}
try{
  var bytes=window.TextEncoder?new TextEncoder().encode(raw):new Uint8Array(unescape(encodeURIComponent(raw)).split("").map(function(c){return c.charCodeAt(0);}));
  var okSeal=sha256hex(bytes).substr(0,16)===M.seal.replace(/-/g,"");
  st.textContent=okSeal?"INTACT - continutul corespunde sigiliului":"MODIFICAT - continutul nu corespunde sigiliului";
  st.className="st "+(okSeal?"ok":"bad");
}catch(err){st.textContent="nu poate fi verificat";}
var cols=el("div",{cls:"cols"});
var mt=el("table");mt.appendChild(el("thead",null,[el("tr",null,[el("th",{text:"Modul"}),el("th",{text:"Durata"}),el("th",{text:"Stare"})])]));
var mb=el("tbody");arr(C.sections).forEach(function(x){mb.appendChild(el("tr",null,[el("td",{text:x.name}),el("td",{cls:"mono",text:x.seconds+" s"}),el("td",null,[el("span",{cls:"mark "+(x.ok?"ok":"fail"),text:x.ok?"\u2713":"\u00d7"})])]));});
mt.appendChild(mb);
var right=el("div");
right.appendChild(el("div",{cls:"label",text:"Note"}));
var nl=el("ul",{cls:"notes"});arr(C.notes).forEach(function(n){nl.appendChild(el("li",{text:n}));});if(!arr(C.notes).length)nl.appendChild(el("li",{text:"Fara note."}));
right.appendChild(nl);
right.appendChild(el("div",{cls:"label",style:"margin-top:18px",text:"Confidentialitate"}));
right.appendChild(el("p",{cls:"small",text:"Verificare locala, doar citire. Nu s-au colectat fisiere personale, istoric browser, parole, IP sau HWID. Pe internet a plecat doar acest raport, catre serverul staff (cu amprentele SHA1 ale programelor nesemnate); niciun fisier de pe PC. Din memoria serviciilor Windows s-au extras doar nume de programe si domenii din lista de cheat-uri. La procesele deja suspecte s-a verificat doar structura memoriei (cate regiuni de cod nu au fisier in spate), nu si continutul ei; jocul nu a fost deschis pentru asta. Numele userului si al PC-ului sunt mascate."}));
right.appendChild(el("p",{cls:"small mono",style:"word-break:break-all",text:"Amprenta script (SHA256): "+(M.scriptHash||"necunoscut")}));
right.appendChild(el("p",{cls:"small",text:"Sistem: "+M.os+" \u00b7 Administrator: "+(M.admin?"da":"nu")+" \u00b7 FiveM pornit: "+(M.fivemRunning?"da":"nu")}));
cols.appendChild(el("div",null,[mt]));cols.appendChild(right);s7.appendChild(cols);

var fo=el("footer",null,[el("div",{text:"O potrivire de nume sau de semnatura este un indiciu pentru staff, nu o condamnare automata. Fiecare rezultat HIGH/MEDIUM se verifica manual cu jucatorul."})]);
main.appendChild(fo);

/* active section in the table of contents */
if("IntersectionObserver" in window){var io=new IntersectionObserver(function(es){es.forEach(function(en){if(en.isIntersecting){secs.forEach(function(s){s.a.classList.toggle("active",s.id===en.target.id);});}});},{rootMargin:"-10% 0px -80% 0px"});secs.forEach(function(s){io.observe(document.getElementById(s.id));});}
})();
</script>
</body>
</html>
'@
$html = $template.Replace('__ID__', $CheckId).Replace('__META__', $metaJson).Replace('__CONTENT__', $contentJson)

if (-not $ReportDir) { $ReportDir = [Environment]::GetFolderPath('Desktop') }
if (-not (Test-Path -LiteralPath $ReportDir)) { $ReportDir = $env:USERPROFILE }
$reportPath = Join-Path $ReportDir ("PCCheck_{0}_{1}.html" -f $CheckStart.ToString('yyyyMMdd_HHmm'), $CheckId)
[IO.File]::WriteAllText($reportPath, $html, (New-Object Text.UTF8Encoding $false))
$hash = (Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash

# ============================================================================
#  CONSOLE SUMMARY (what staff sees live on the screenshare)
# ============================================================================
$levelColor = switch ($riskLevel) { 'RIDICAT' { 'Red' } 'MODERAT' { 'Yellow' } default { 'Green' } }
$valColor = switch ($validityStatus) { 'VALIDA' { 'Green' } 'PARTIALA' { 'Yellow' } default { 'Red' } }
Write-Host ''
Write-Host '  =====================================================' -ForegroundColor DarkCyan
Write-Host ("   RISC: {0}  (scor {1}/100)" -f $riskLevel, $score) -ForegroundColor $levelColor
Write-Host ("   VALIDITATE: {0}" -f $validityStatus) -ForegroundColor $valColor
Write-Host ("   HIGH: {0}   MEDIUM: {1}   LOW: {2}   anti-forensic: {3}" -f $cHigh, $cMed, $cLow, $antiForensic)
Write-Host '  =====================================================' -ForegroundColor DarkCyan
foreach ($c in ($validity | Where-Object { $_.status -ne 'ok' })) { Write-Host ("  [!] {0}: {1}" -f $c.name, $c.detail) -ForegroundColor Yellow }
foreach ($f in ($sorted | Where-Object { $_.Severity -in 'HIGH', 'MEDIUM' } | Select-Object -First 30)) {
    $c = if ($f.Severity -eq 'HIGH') { 'Red' } else { 'Yellow' }
    Write-Host ("  {0} [{1}] {2} - {3}" -f $f.Id, $f.Severity, $f.Category, $f.Title) -ForegroundColor $c
    if ($f.Evidence) { Write-Host ("         {0}" -f (($f.Evidence -split "`n")[0])) -ForegroundColor DarkGray }
}
Write-Host ''
Write-Host "  Checklist pentru staff: $($checklist.Count) pasi in raport (sectiunea 05)." -ForegroundColor Gray
Write-Host "  Raport:   $(Hide-Personal $reportPath)" -ForegroundColor White
Write-Host "  ID:       $CheckId   (cheia de sesiune data de staff)" -ForegroundColor White
Write-Host "  SIGILIU:  $seal" -ForegroundColor White
Write-Host "  SHA256:   $hash" -ForegroundColor DarkGray
Write-Host "  SCRIPT:   $ScriptHash" -ForegroundColor DarkGray
Write-Host '  Staff: amprenta SCRIPT trebuie sa fie identica cu cea a fisierului oficial (Get-FileHash PCCheck.ps1).' -ForegroundColor DarkGray
Write-Host '  Staff: noteaza ID-ul si SIGILIUL acum; raportul primit trebuie sa arate acelasi sigiliu, cu stare INTACT.' -ForegroundColor DarkGray
$sent = Send-ToStaff 'report' ([IO.File]::ReadAllBytes($reportPath)) 'text/html; charset=utf-8' 60
switch -Wildcard ($sent) {
    'ok' { Write-Host '  Raportul a fost trimis automat staff-ului.' -ForegroundColor Green }
    'deja' { Write-Host '  Raportul pentru aceasta cheie a fost deja trimis.' -ForegroundColor Gray }
    'oprit' { }
    default { Write-Host "  Raportul NU a putut fi trimis automat ($sent). Trimite-l manual staff-ului: $(Hide-Personal $reportPath)" -ForegroundColor Yellow }
}
if (-not $NoOpen) { try { Start-Process $reportPath } catch { } }

# ============================================================================
#  SELF-DELETE (the report stays, the tool disappears)
# ============================================================================
if (-not $NoSelfDelete) {
    $targets = @()
    if ($ScriptPath -and (Test-Path -LiteralPath $ScriptPath)) { $targets += $ScriptPath }
    if ($Launcher -and (Test-Path -LiteralPath $Launcher)) { $targets += $Launcher }
    if ($targets.Count -gt 0) {
        $del = ($targets | ForEach-Object { "del /f /q `"$_`"" }) -join ' & '
        Start-Process -FilePath 'cmd.exe' -ArgumentList "/c timeout /t 3 /nobreak >nul & $del" -WindowStyle Hidden
        Write-Host '  Tool-ul de verificare se sterge automat.' -ForegroundColor DarkGray
    }
}
Write-Host ''
[ReignPcCheck.Native]::RestoreConsoleMode($ConsoleMode)
if (-not $AcceptConsent) { Read-Host '  Apasa Enter pentru a inchide' | Out-Null }
