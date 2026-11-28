# PRISM-PLUGIN-V1 STAGE-02B: diagnostic-only AppContainer token probe.
# No production sidecar, no child execution, no ACL or loopback changes.
# The existing workflow runs this without arguments. -OriginalOnly disables
# the controlled alternatives and is useful for reproducing the exact launch.
param([switch]$OriginalOnly)

$ErrorActionPreference = 'Stop'
Write-Host "[probe] revision=stage-02b PowerShell=$($PSVersionTable.PSVersion) OS=$([Environment]::OSVersion.VersionString) pointer_bits=$([IntPtr]::Size * 8)"
Write-Host "[probe] parent_session=$([System.Diagnostics.Process]::GetCurrentProcess().SessionId) interactive=$([Environment]::UserInteractive)"
Write-Host "[probe] Add-Type begin"

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class PrismIsolationProbe
{
    const uint CREATE_SUSPENDED = 0x00000004;
    const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    const uint CREATE_NO_WINDOW = 0x08000000;
    const uint BASE_FLAGS = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
                            EXTENDED_STARTUPINFO_PRESENT;
    const int ERROR_INSUFFICIENT_BUFFER = 122;
    const uint TOKEN_QUERY = 0x0008;
    const int TokenElevation = 20;
    const int TokenIsAppContainer = 29;
    const int TokenCapabilities = 30;
    const int TokenAppContainerSid = 31;
    static readonly IntPtr SecurityCapabilitiesAttribute = new IntPtr(0x00020009);

    [StructLayout(LayoutKind.Sequential)]
    struct Caps {
        public IntPtr sid, caps;
        public uint count, reserved;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct SI {
        public uint cb;
        public IntPtr reserved, desktop, title;
        public uint x, y, xs, ys, xc, yc, fill, flags;
        public ushort show, reserved2;
        public IntPtr ptr, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct SX { public SI si; public IntPtr attrs; }
    [StructLayout(LayoutKind.Sequential)]
    struct PI { public IntPtr process, thread; public uint pid, tid; }

    [DllImport("userenv.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int CreateAppContainerProfile(
        string n, string d, string x, IntPtr c, uint k, out IntPtr s);
    [DllImport("userenv.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int DeleteAppContainerProfile(string n);
    [DllImport("userenv.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int GetAppContainerFolderPath(string sid, out IntPtr path);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr text);
    [DllImport("advapi32.dll", ExactSpelling=true)]
    static extern bool IsValidSid(IntPtr s);
    [DllImport("advapi32.dll", ExactSpelling=true)]
    static extern bool EqualSid(IntPtr a, IntPtr b);
    [DllImport("advapi32.dll", ExactSpelling=true)]
    static extern IntPtr FreeSid(IntPtr s);
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern IntPtr LocalFree(IntPtr p);

    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool InitializeProcThreadAttributeList(
        IntPtr p, int n, uint f, ref IntPtr z);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool UpdateProcThreadAttribute(
        IntPtr p, uint f, IntPtr a, IntPtr v, IntPtr z, IntPtr q, IntPtr r);
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern void DeleteProcThreadAttributeList(IntPtr p);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode,
        SetLastError=true, ExactSpelling=true)]
    static extern bool CreateProcessW(
        string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string cwd, ref SX sx, out PI pi);

    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool GetTokenInformation(
        IntPtr t, int cls, IntPtr b, int n, out int z);
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool inJob);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool TerminateProcess(IntPtr p, uint e);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern uint WaitForSingleObject(IntPtr p, uint ms);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool CloseHandle(IntPtr p);

    static void Log(string message) {
        Console.WriteLine("[probe] " + message);
    }

    // Capture the native code immediately at EACH P/Invoke call site. Do not
    // run another P/Invoke or formatting/logging operation before saving it.
    static string NativeError(string where, int code) {
        return String.Format("{0} failed: win32={1} (0x{1:X8}); {2}",
            where, code, new Win32Exception(code).Message);
    }

    static void Need(bool ok, int code, string where) {
        if (!ok) {
            string message = NativeError(where, code);
            Log(message);
            throw new Win32Exception(code, message);
        }
        Log(where + " OK");
    }

    static void NeedHr(int hr, string where) {
        Log(String.Format("{0} HRESULT=0x{1:X8}", where, unchecked((uint)hr)));
        if (hr < 0) {
            Exception detail = Marshal.GetExceptionForHR(hr, new IntPtr(-1));
            throw new COMException(String.Format("{0} failed: HRESULT=0x{1:X8}; {2}",
                where, unchecked((uint)hr), detail == null ? "" : detail.Message), hr);
        }
    }

    static void CheckLayout() {
        int si = Marshal.SizeOf(typeof(SI));
        int sx = Marshal.SizeOf(typeof(SX));
        int caps = Marshal.SizeOf(typeof(Caps));
        int pi = Marshal.SizeOf(typeof(PI));
        int attrOffset = Marshal.OffsetOf(typeof(SX), "attrs").ToInt32();
        Log(String.Format("ABI SI={0} SX={1} Caps={2} PI={3} attr_offset={4}",
            si, sx, caps, pi, attrOffset));
        bool valid = IntPtr.Size == 8
            ? si == 104 && sx == 112 && caps == 24 && pi == 24 && attrOffset == 104
            : IntPtr.Size == 4 && si == 68 && sx == 72 && caps == 16 &&
              pi == 16 && attrOffset == 68;
        if (!valid) throw new InvalidOperationException("Unexpected Win32 ABI layout");
    }

    static int ReadDword(IntPtr token, int cls, string where) {
        IntPtr buf = Marshal.AllocHGlobal(4);
        try {
            int returned;
            bool ok = GetTokenInformation(token, cls, buf, 4, out returned);
            int error = Marshal.GetLastWin32Error();
            Need(ok, error, where);
            if (returned != 4) throw new InvalidOperationException(where + " invalid length");
            return Marshal.ReadInt32(buf);
        } finally { Marshal.FreeHGlobal(buf); }
    }

    static IntPtr ReadTokenBuffer(IntPtr token, int cls, string where, int minimum) {
        int n;
        bool ok = GetTokenInformation(token, cls, IntPtr.Zero, 0, out n);
        int error = Marshal.GetLastWin32Error();
        Log(String.Format("{0}/size ok={1} win32={2} required={3}", where, ok, error, n));
        if (ok || error != ERROR_INSUFFICIENT_BUFFER || n < minimum || n > 1024*1024)
            throw new InvalidOperationException(
                NativeError(where + "/size", error) + "; unexpected buffer contract");
        IntPtr buf = Marshal.AllocHGlobal(n);
        try {
            int returned;
            ok = GetTokenInformation(token, cls, buf, n, out returned);
            error = Marshal.GetLastWin32Error();
            Need(ok, error, where);
            if (returned < minimum || returned > n)
                throw new InvalidOperationException(where + " invalid returned length");
            return buf;
        } catch {
            Marshal.FreeHGlobal(buf);
            throw;
        }
    }

    static void ParentContext() {
        // Read-only diagnostics. No account name, SID, environment dump or
        // command line. Optional failures are logged, not mistaken for success.
        IntPtr token = IntPtr.Zero;
        bool inJob;
        bool ok = IsProcessInJob(GetCurrentProcess(), IntPtr.Zero, out inJob);
        int error = Marshal.GetLastWin32Error();
        Log(ok ? "parent_in_job=" + inJob : NativeError("IsProcessInJob", error));
        try {
            ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out token);
            error = Marshal.GetLastWin32Error();
            if (!ok) {
                Log(NativeError("OpenProcessToken(parent)", error));
                return;
            }
            Log("parent_elevated=" + ReadDword(token, TokenElevation, "TokenElevation(parent)"));
            Log("parent_is_appcontainer=" + ReadDword(token, TokenIsAppContainer,
                "TokenIsAppContainer(parent)"));
        } catch (Exception e) {
            Log("optional parent diagnostics: " + e.Message);
        } finally {
            if (token != IntPtr.Zero) CloseChecked(token, "parent token");
        }
    }

    static void CloseChecked(IntPtr handle, string name) {
        bool ok = CloseHandle(handle);
        int error = Marshal.GetLastWin32Error();
        Need(ok, error, "CloseHandle(" + name + ")");
    }

    static void VerifyChild(IntPtr process, IntPtr expectedSid) {
        IntPtr token = IntPtr.Zero;
        IntPtr buf = IntPtr.Zero;
        try {
            bool ok = OpenProcessToken(process, TOKEN_QUERY, out token);
            int error = Marshal.GetLastWin32Error();
            Need(ok, error, "OpenProcessToken(child)");
            int isContainer = ReadDword(token, TokenIsAppContainer, "TokenIsAppContainer(child)");
            Log("child_is_appcontainer=" + isContainer);
            if (isContainer != 1) throw new InvalidOperationException("Child is not an AppContainer");

            buf = ReadTokenBuffer(token, TokenCapabilities, "TokenCapabilities(child)", 4);
            int count = Marshal.ReadInt32(buf);
            Log("child_capability_count=" + count);
            if (count != 0) throw new InvalidOperationException("Unexpected token capabilities");
            Marshal.FreeHGlobal(buf);
            buf = IntPtr.Zero;

            buf = ReadTokenBuffer(token, TokenAppContainerSid, "TokenAppContainerSid(child)", IntPtr.Size);
            IntPtr actual = Marshal.ReadIntPtr(buf);
            bool matches = actual != IntPtr.Zero && IsValidSid(actual) && EqualSid(expectedSid, actual);
            Log("child_package_sid_matches=" + matches);
            if (!matches) throw new InvalidOperationException("Child package SID mismatch");
        } finally {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            if (token != IntPtr.Zero) CloseChecked(token, "child token");
        }
    }

    static void StopChild(PI pi) {
        // No ResumeThread: the executable never enters its user-mode code.
        // A failure to terminate/wait is not a passing probe.
        try {
            if (pi.process != IntPtr.Zero) {
                bool ok = TerminateProcess(pi.process, 0);
                int error = Marshal.GetLastWin32Error();
                if (!ok) Log(NativeError("TerminateProcess", error));
                uint wait = WaitForSingleObject(pi.process, 5000);
                int waitError = Marshal.GetLastWin32Error();
                Log(String.Format("child_cleanup terminate_ok={0} wait=0x{1:X8}", ok, wait));
                if (wait == 0xFFFFFFFFu)
                    Need(false, waitError, "WaitForSingleObject");
                if (wait != 0)
                    throw new InvalidOperationException("Suspended child did not exit; cleanup failed");
                Need(ok, error, "TerminateProcess");
            }
        } finally {
            try {
                if (pi.thread != IntPtr.Zero) CloseChecked(pi.thread, "child thread");
            } finally {
                if (pi.process != IntPtr.Zero) CloseChecked(pi.process, "child process");
            }
        }
    }

    static bool TryLaunch(string label, string exe, string args, string cwd,
        string cwdKind, uint flags, IntPtr env, IntPtr attrs, IntPtr sid,
        List<string> outcomes)
    {
        // Every attempt uses the SAME zero-capability security attribute,
        // the SAME restricted environment and a suspended primary thread.
        if ((flags & BASE_FLAGS) != BASE_FLAGS || attrs == IntPtr.Zero)
            throw new InvalidOperationException("Missing mandatory launch flags/attributes");
        PI pi = new PI();
        try {
            if (!File.Exists(exe)) {
                Log(label + " SKIP: system image unavailable: " + Path.GetFileName(exe));
                outcomes.Add(label + "=image_missing");
                return false;
            }
            SX sx = new SX();
            sx.si.cb = (uint)Marshal.SizeOf(typeof(SX));
            sx.attrs = attrs;
            StringBuilder cmd = new StringBuilder("\"" + exe + "\"" + args);
            Log(String.Format("attempt={0} image={1} cwd={2} flags=0x{3:X8} inherit_handles=false caps=0 env=SystemRoot-only",
                label, Path.GetFileName(exe), cwdKind, flags));

            bool ok = CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero,
                false, flags, env, cwd, ref sx, out pi);
            int error = Marshal.GetLastWin32Error();
            if (!ok) {
                Log(NativeError("CreateProcessW(" + label + ")", error));
                outcomes.Add(label + "=win32:" + error);
                return false;
            }
            Log("CreateProcessW(" + label + ") OK");
            if (pi.process == IntPtr.Zero || pi.thread == IntPtr.Zero)
                throw new InvalidOperationException("CreateProcessW returned incomplete handles");

            // Any token validation or cleanup failure is terminal, never
            // caught and retried as a mere launch failure.
            VerifyChild(pi.process, sid);
            outcomes.Add(label + "=verified");
            return true;
        } finally { StopChild(pi); }
    }

    static string ProfileDirectory(IntPtr sid) {
        IntPtr text = IntPtr.Zero;
        IntPtr folder = IntPtr.Zero;
        try {
            bool ok = ConvertSidToStringSidW(sid, out text);
            int error = Marshal.GetLastWin32Error();
            if (!ok) {
                Log(NativeError("ConvertSidToStringSidW", error));
                return null;
            }
            int hr = GetAppContainerFolderPath(Marshal.PtrToStringUni(text), out folder);
            Log(String.Format("GetAppContainerFolderPath HRESULT=0x{0:X8}", unchecked((uint)hr)));
            if (hr < 0 || folder == IntPtr.Zero) return null;
            string p = Marshal.PtrToStringUni(folder);
            bool exists = !String.IsNullOrEmpty(p) && Path.IsPathRooted(p) && Directory.Exists(p);
            Log("profile_directory_exists=" + exists);
            return exists ? p : null;
        } finally {
            if (folder != IntPtr.Zero) Marshal.FreeCoTaskMem(folder);
            if (text != IntPtr.Zero) LocalFree(text);
        }
    }

    public static void Run(bool originalOnly) {
        CheckLayout();
        ParentContext();
        string name = "PrismProbe." + Guid.NewGuid().ToString("N");
        IntPtr sid = IntPtr.Zero, attrs = IntPtr.Zero, cv = IntPtr.Zero, env = IntPtr.Zero;
        bool initialized = false, created = false;
        string verified = null;
        List<string> outcomes = new List<string>();
        try {
            int hr = CreateAppContainerProfile(name, name, name, IntPtr.Zero, 0, out sid);
            // HRESULT APIs return their error directly; don't use GetLastError.
            if (hr == 0) created = true;
            NeedHr(hr, "CreateAppContainerProfile");
            if (!created || sid == IntPtr.Zero || !IsValidSid(sid))
                throw new InvalidOperationException("Expected fresh valid profile SID");
            Log("profile_sid_valid=true");

            IntPtr bytes = IntPtr.Zero;
            bool ok = InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref bytes);
            int error = Marshal.GetLastWin32Error();
            Log(String.Format("InitializeProcThreadAttributeList/size ok={0} win32={1} bytes={2}",
                ok, error, bytes.ToInt64()));
            if (ok || error != ERROR_INSUFFICIENT_BUFFER ||
                bytes.ToInt64() <= 0 || bytes.ToInt64() > 1024*1024)
                throw new InvalidOperationException(
                    NativeError("InitializeProcThreadAttributeList/size", error) +
                    "; unexpected buffer contract");

            attrs = Marshal.AllocHGlobal(bytes);
            ok = InitializeProcThreadAttributeList(attrs, 1, 0, ref bytes);
            error = Marshal.GetLastWin32Error();
            Need(ok, error, "InitializeProcThreadAttributeList/init");
            initialized = true;

            Caps caps = new Caps();
            caps.sid = sid;
            cv = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Caps)));
            Marshal.StructureToPtr(caps, cv, false);
            ok = UpdateProcThreadAttribute(attrs, 0, SecurityCapabilitiesAttribute,
                cv, new IntPtr(Marshal.SizeOf(typeof(Caps))), IntPtr.Zero, IntPtr.Zero);
            error = Marshal.GetLastWin32Error();
            Need(ok, error, "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)");

            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (String.IsNullOrEmpty(sys) || !Path.IsPathRooted(sys) || !Directory.Exists(sys))
                throw new InvalidOperationException("System directory unavailable");
            string cmd = Path.Combine(sys, "cmd.exe");
            // Preserve the original explicit double-NUL UTF-16 block; never
            // inherit the CI environment (which can contain credentials).
            env = Marshal.StringToHGlobalUni("SystemRoot=" + Path.GetDirectoryName(sys) + "\0\0");
            uint originalFlags = BASE_FLAGS | CREATE_NO_WINDOW;

            // A: reproduce stage 2a. B/C/D change one launch factor relative to A.
            if (TryLaunch("A-original", cmd, " /d /c exit 0", sys, "system32",
                originalFlags, env, attrs, sid, outcomes)) {
                verified = "A-original";
            } else if (!originalOnly) {
                if (TryLaunch("B-no-create-no-window", cmd, " /d /c exit 0", sys, "system32",
                    BASE_FLAGS, env, attrs, sid, outcomes)) {
                    verified = "B-no-create-no-window";
                } else if (TryLaunch("C-alternate-image", Path.Combine(sys, "rundll32.exe"),
                    "", sys, "system32", originalFlags, env, attrs, sid, outcomes)) {
                    // Alternate known system image only; never resumed or passed DLL arguments.
                    verified = "C-alternate-image";
                } else {
                    string profile = ProfileDirectory(sid);
                    if (profile != null) {
                        if (TryLaunch("D-profile-cwd", cmd, " /d /c exit 0", profile, "appcontainer-profile",
                            originalFlags, env, attrs, sid, outcomes))
                            verified = "D-profile-cwd";
                    } else {
                        Log("D-profile-cwd SKIP: profile directory not available");
                        outcomes.Add("D-profile-cwd=skipped");
                    }
                }
            }
            Log("attempt_summary=" + String.Join("; ", outcomes.ToArray()));
            if (verified == null)
                throw new InvalidOperationException(
                    "No verified AppContainer launch. " + String.Join("; ", outcomes.ToArray()));
        } finally {
            try {
                if (initialized) {
                    DeleteProcThreadAttributeList(attrs);
                    Log("DeleteProcThreadAttributeList OK");
                }
                if (attrs != IntPtr.Zero) Marshal.FreeHGlobal(attrs);
                if (cv != IntPtr.Zero) Marshal.FreeHGlobal(cv);
                if (env != IntPtr.Zero) Marshal.FreeHGlobal(env);
                if (sid != IntPtr.Zero) FreeSid(sid);
            } finally {
                if (created) NeedHr(DeleteAppContainerProfile(name), "DeleteAppContainerProfile");
            }
        }

        if (verified != "A-original")
            Log("Original launch failed; alternate passed. Root cause not yet established.");
        Log("PASS: suspended child has matching AppContainer SID and zero capabilities; variant=" + verified);
        Log("scope=token_probe_only; filesystem/network_denial=NOT_TESTED; production_sidecar=NOT_TESTED");
    }
}
'@

Write-Host "[probe] Add-Type OK"
try {
    [PrismIsolationProbe]::Run([bool]$OriginalOnly)
} catch {
    # Preserve explicit native error even if PowerShell wraps the exception.
    $e = $_.Exception
    while ($null -ne $e) {
        if ($e -is [System.ComponentModel.Win32Exception]) {
            Write-Host ("[probe] exception NativeErrorCode={0} (0x{0:X8})" -f $e.NativeErrorCode)
        }
        Write-Host ("[probe] exception {0}: {1}" -f $e.GetType().FullName, $e.Message)
        $e = $e.InnerException
    }
    throw
}
