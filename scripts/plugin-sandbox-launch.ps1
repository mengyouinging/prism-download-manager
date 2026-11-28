# STAGE-03H: preserve 03G isolation; bound worker-only EOF shutdown.
# Invoke only with an audited runtime and entry point. RuntimeProbe is fixed CI code.
param([Parameter(Mandatory=$true)][string]$NodePath,
      [Parameter(Mandatory=$true)][string]$EntryPath,
      [string]$AdapterPath='',
      [ValidateRange(1,120)][int]$Seconds=90,
      [switch]$RuntimeProbe,
      [switch]$StopOnInputEof)
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){throw 'Use Windows PowerShell 5.1 for this launcher'}
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Diagnostics;
using Microsoft.Win32.SafeHandles;

public static class PrismSandboxLauncher
{
    const uint CREATE_SUSPENDED = 0x00000004;
    const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    const uint CREATE_NO_WINDOW = 0x08000000;
    const uint BASE_FLAGS = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
                            EXTENDED_STARTUPINFO_PRESENT;
    const int ERROR_INSUFFICIENT_BUFFER = 122;
    const int ERROR_ENVVAR_NOT_FOUND = 203;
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
        Console.Error.WriteLine("[sandbox] " + message);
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

    static void CloseChecked(IntPtr handle, string name) {
        bool ok = CloseHandle(handle);
        int error = Marshal.GetLastWin32Error();
        Need(ok, error, "CloseHandle(" + name + ")");
    }


    // Read-only query. Never call NetworkIsolationSetAppContainerConfig.
    [StructLayout(LayoutKind.Sequential)]
    struct SidAndAttributes {
        public IntPtr sid;
        public uint attributes;
    }
    [DllImport("FirewallAPI.dll", ExactSpelling=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint NetworkIsolationGetAppContainerConfig(out uint count,out IntPtr entries);
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern IntPtr GetProcessHeap();
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern bool HeapFree(IntPtr heap,uint flags,IntPtr memory);

    static void VerifyNoLoopbackExemption(IntPtr expectedSid,string phase) {
        uint count=0;
        IntPtr entries=IntPtr.Zero;
        uint result=NetworkIsolationGetAppContainerConfig(out count,out entries);
        Log("loopback_config_query phase="+phase+" win32="+result);
        if(result!=0)
            throw new Win32Exception(unchecked((int)result),"Loopback configuration query failed");
        if((count!=0&&entries==IntPtr.Zero)||count>65536)
            throw new InvalidOperationException("Invalid loopback exemption list");
        int stride=Marshal.SizeOf(typeof(SidAndAttributes));
        bool matched=false,valid=true,freed=true;
        IntPtr heap=GetProcessHeap();
        if(heap==IntPtr.Zero)throw new InvalidOperationException("Process heap unavailable");
        try{
            for(uint i=0;i<count;i++){
                IntPtr p=Marshal.ReadIntPtr(entries,checked((int)i*stride));
                if(p==IntPtr.Zero||!IsValidSid(p)){valid=false;continue;}
                if(EqualSid(p,expectedSid))matched=true;
            }
        }finally{
            if(entries!=IntPtr.Zero){
                for(uint i=0;i<count;i++){
                    IntPtr p=Marshal.ReadIntPtr(entries,checked((int)i*stride));
                    if(p!=IntPtr.Zero&&!HeapFree(heap,0,p))freed=false;
                }
                if(!HeapFree(heap,0,entries))freed=false;
            }
        }
        Log("loopback_config phase="+phase+" exemptions="+count+
            " current_package_exempt="+matched+" valid="+valid+" cleanup_ok="+freed);
        if(!valid||!freed||matched)
            throw new InvalidOperationException("AppContainer loopback policy prerequisite failed");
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


    [StructLayout(LayoutKind.Sequential)]
    struct SA { public int length; public IntPtr descriptor; public int inherit; }

    [StructLayout(LayoutKind.Sequential)]
    struct JobBasic {
        public long processTime, jobTime;
        public uint flags;
        public UIntPtr minWorkingSet, maxWorkingSet;
        public uint activeProcessLimit;
        public UIntPtr affinity;
        public uint priorityClass, schedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct IoCounters { public ulong readOps, writeOps, otherOps, readBytes, writeBytes, otherBytes; }
    [StructLayout(LayoutKind.Sequential)]
    struct JobExtended {
        public JobBasic basic; public IoCounters io;
        public UIntPtr processMemoryLimit, jobMemoryLimit, peakProcessMemory, peakJobMemory;
    }
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SA attributes,uint size);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    static extern IntPtr CreateJobObjectW(IntPtr attributes,string name);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool SetInformationJobObject(IntPtr job,int cls,ref JobExtended info,uint len);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool GetExitCodeProcess(IntPtr process,out uint exitCode);
    [DllImport("kernel32.dll", SetLastError=true, ExactSpelling=true)]
    static extern bool TerminateJobObject(IntPtr job,uint exitCode);

    static void Checked(bool ok,string where) {
        int error=Marshal.GetLastWin32Error();
        Need(ok,error,where);
    }
    static void Drop(ref IntPtr handle) {
        if(handle!=IntPtr.Zero) {
            IntPtr h=handle;handle=IntPtr.Zero;
            CloseChecked(h,"sandbox handle");
        }
    }
    static FileStream Own(ref IntPtr h,FileAccess access) {
        var safe=new SafeFileHandle(h,true);
        h=IntPtr.Zero;
        try{return new FileStream(safe,access,4096,false);}
        catch{safe.Dispose();throw;}
    }
    static void Pipe(out IntPtr read,out IntPtr write,bool childReads) {
        SA sa=new SA();sa.length=Marshal.SizeOf(typeof(SA));sa.inherit=1;
        bool ok=CreatePipe(out read,out write,ref sa,0);
        Checked(ok,"CreatePipe");
        Checked(SetHandleInformation(childReads?write:read,1,0),"SetHandleInformation(parent)");
    }
    static void DirectoryAcl(string path,SecurityIdentifier packageSid) {
        var owner=WindowsIdentity.GetCurrent().User;
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var acl=new DirectorySecurity();
        acl.SetAccessRuleProtection(true,false);
        var inheritance=InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit;
        foreach(var id in new[]{owner,system})
            acl.AddAccessRule(new FileSystemAccessRule(id,FileSystemRights.FullControl,inheritance,
                PropagationFlags.None,AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(packageSid,FileSystemRights.ReadAndExecute,inheritance,
            PropagationFlags.None,AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(acl);
    }
    static void FileAcl(string path,SecurityIdentifier packageSid) {
        var owner=WindowsIdentity.GetCurrent().User;
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var acl=new FileSecurity();
        acl.SetAccessRuleProtection(true,false);
        foreach(var id in new[]{owner,system})
            acl.AddAccessRule(new FileSystemAccessRule(id,FileSystemRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(packageSid,FileSystemRights.ReadAndExecute,AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(acl);
    }
    static string Stage(string source,string destination,SecurityIdentifier sid) {
        if(!Path.IsPathRooted(source)||!File.Exists(source)||
            (File.GetAttributes(source)&FileAttributes.ReparsePoint)!=0)
            throw new InvalidOperationException("Invalid explicitly supplied source file");
        File.Copy(source,destination,false);
        FileAcl(destination,sid);
        return destination;
    }
    static string ProfileFolder(SecurityIdentifier packageSid) {
        IntPtr path=IntPtr.Zero;
        try {
            int hr=GetAppContainerFolderPath(packageSid.Value,out path);
            NeedHr(hr,"GetAppContainerFolderPath");
            if(path==IntPtr.Zero)throw new InvalidOperationException("Empty profile folder");
            string folder=Marshal.PtrToStringUni(path);
            if(String.IsNullOrWhiteSpace(folder)||!Path.IsPathRooted(folder)||
                !Directory.Exists(folder)||
                (File.GetAttributes(folder)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("Invalid profile folder");
            return folder;
        }finally{if(path!=IntPtr.Zero)Marshal.FreeCoTaskMem(path);}
    }
    static void AuditReadExecuteAcl(string path,SecurityIdentifier packageSid,bool directory) {
        // Read the created DACL back. No paths or SID strings in logs.
        FileSystemSecurity security=directory?
            (FileSystemSecurity)new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access):
            (FileSystemSecurity)new FileInfo(path).GetAccessControl(AccessControlSections.Access);
        var owner=WindowsIdentity.GetCurrent().User;
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        bool packageRead=false;
        foreach(FileSystemAccessRule rule in security.GetAccessRules(true,true,typeof(SecurityIdentifier))){
            if(rule.AccessControlType!=AccessControlType.Allow)continue;
            if(rule.IdentityReference.Equals(packageSid)){
                // .NET may add SYNCHRONIZE to allow ACEs. No write/delete/ACL/owner rights.
                var allowed=FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize;
                if((rule.FileSystemRights&~allowed)!=0)
                    throw new InvalidOperationException("Unexpected package write right");
                if((rule.FileSystemRights&FileSystemRights.ReadAndExecute)==FileSystemRights.ReadAndExecute)
                    packageRead=true;
            }else if(!rule.IdentityReference.Equals(owner)&&!rule.IdentityReference.Equals(system)){
                throw new InvalidOperationException("Unexpected staging allow principal");
            }
        }
        if(!security.AreAccessRulesProtected||!packageRead)
            throw new InvalidOperationException("Staging DACL verification failed");
        Log("staging_acl_verified="+(directory?"directory":Path.GetFileName(path)));
    }
    static IntPtr EnvironmentBlock() {
        string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string sys=Environment.GetFolderPath(Environment.SpecialFolder.System);
        string root=Path.GetDirectoryName(sys);
        if(!Directory.Exists(local)||!Directory.Exists(root))
            throw new InvalidOperationException("Windows known folders unavailable");
        // Exactly the stage-02C proven environment keys; no parent secrets.
        return Marshal.StringToHGlobalUni("LOCALAPPDATA="+local+"\0SystemRoot="+root+"\0\0");
    }
    static bool CopyInput(Stream input,Stream output) {
        try{
            byte[] buffer=new byte[4096];int n;
            while((n=input.Read(buffer,0,buffer.Length))!=0){output.Write(buffer,0,n);output.Flush();}
            return true; // actual parent pipe EOF
        }catch(IOException){return false;}
        finally{output.Dispose();}
    }
    static int CopyOutput(Stream input,Stream output) {
        byte[] buf=new byte[4096];int total=0,n;
        while((n=input.Read(buf,0,buf.Length))!=0) {
            total+=n;
            if(total>8*1024*1024)throw new InvalidOperationException("sandbox output cap");
            output.Write(buf,0,n);output.Flush();
        }
        return total;
    }
    static void CaptureStderr(Stream input) {
        // Drain the pipe even after the diagnostic buffer is full. Never
        // forward arbitrary child output: it may contain private paths/URLs.
        const int cap=32768;
        byte[] buf=new byte[4096];long total=0;int n;
        using(var prefix=new MemoryStream()){
            while((n=input.Read(buf,0,buf.Length))!=0){
                total+=n;
                int keep=Math.Min(n,cap-(int)prefix.Length);
                if(keep>0)prefix.Write(buf,0,keep);
                if(total>8*1024*1024)throw new InvalidOperationException("sandbox stderr cap");
            }
            string text=Encoding.UTF8.GetString(prefix.ToArray());
            string[] tags={"ERR_MODULE_NOT_FOUND","MODULE_NOT_FOUND","ERR_ACCESS_DENIED",
                "ERR_INVALID_PACKAGE_CONFIG","ERR_INVALID_MODULE_SPECIFIER","ERR_INVALID_ARG_VALUE",
                "ERR_UNKNOWN_FILE_EXTENSION","ERR_UNSUPPORTED_ESM_URL_SCHEME","ERR_STREAM_DESTROYED",
                "EPERM","EACCES","ENOENT","EINVAL","EPIPE","EBADF","UNKNOWN","ENOTDIR",
                "realpath","lstat","uv_cwd","getcwd","Cannot find module","Cannot find package",
                "node:internal/modules","node:internal/bootstrap","SyntaxError","TypeError",
                "Assertion failed","Fatal error","open","read","write","pipe"};
            var found=new List<string>();
            foreach(string tag in tags)
                if(text.IndexOf(tag,StringComparison.OrdinalIgnoreCase)>=0)found.Add(tag);
            // Include numeric errno only if it has the standard error-property form.
            var errors=new List<string>();
            foreach(System.Text.RegularExpressions.Match m in
                System.Text.RegularExpressions.Regex.Matches(text,@"\berrno\s*:\s*(-?\d{1,10})\b")){
                if(errors.Count>=8)break;
                if(!errors.Contains(m.Groups[1].Value))errors.Add(m.Groups[1].Value);
            }
            Log("child_stderr_bytes="+total+" captured="+prefix.Length+
                " truncated="+(total>prefix.Length)+" tags=["+String.Join(",",found.ToArray())+
                "] errno=["+String.Join(",",errors.ToArray())+"]");
        }
    }
    // Fixed runtime probe only; no arbitrary eval source or secrets supplied
    // by caller. Normal worker still executes the staged ESM file.
    const string RuntimeProbeSource = @"const fs=require('node:fs');const crypto=require('node:crypto');const entry=process.argv[1];const safe=e=>typeof e?.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code)?e.code:null;const check=f=>{try{return {ok:true,value:f()}}catch(e){return {ok:false,code:safe(e)}}};const emit=x=>new Promise((r,j)=>process.stdout.write(JSON.stringify(x)+'\n',e=>e?j(e):r()));(async()=>{await emit({kind:'runtime_started',revision:'stage-03f'});const read=check(()=>crypto.createHash('sha256').update(fs.readFileSync(entry)).digest('hex'));const cwd=check(()=>{process.cwd();return true});const native=check(()=>{fs.realpathSync.native(entry);return true});const legacy=check(()=>{fs.realpathSync(entry);return true});let input={ok:false,code:null};try{const chunks=[];let n=0;for await(const c of process.stdin){n+=c.length;if(n>1024)throw Error('size');chunks.push(c)}input={ok:Buffer.concat(chunks).toString('utf8')==='prism-03f-runtime-nonce'};}catch(e){input={ok:false,code:safe(e)}}await emit({kind:'runtime_result',read,cwd,native,legacy,input});process.exitCode=read.ok&&input.ok?0:1;})().catch(()=>{process.exitCode=1});";
    static string Quote(string value) {
        if(value.IndexOf('"')>=0||value.IndexOf('\0')>=0)
            throw new InvalidOperationException("Invalid launch argument");
        return "\""+value+"\"";
    }
    static StringBuilder LaunchCommand(string image,string entryPath,bool runtimeProbe) {
        string cmd=Quote(image)+" --preserve-symlinks --preserve-symlinks-main ";
        if(runtimeProbe)
            cmd+="--input-type=commonjs --eval "+Quote(RuntimeProbeSource)+" -- "+Quote(entryPath);
        else
            cmd+=Quote(entryPath);
        return new StringBuilder(cmd);
    }

    // Trusted caller supplies the exact runtime and audited source files.
    // No arbitrary shell commands or plugin-controlled paths.
    public static int Run(string node,string entry,string adapter,int seconds,bool runtimeProbe,bool stopOnInputEof) {
        CheckLayout();
        if(seconds<1||seconds>120)throw new InvalidOperationException("invalid deadline");
        if(runtimeProbe&&stopOnInputEof)throw new InvalidOperationException("incompatible launch mode");
        string name="PrismSidecar."+Guid.NewGuid().ToString("N");
        IntPtr sid=IntPtr.Zero,attrs=IntPtr.Zero,cv=IntPtr.Zero,env=IntPtr.Zero,handles=IntPtr.Zero,job=IntPtr.Zero;
        IntPtr inRead=IntPtr.Zero,inWrite=IntPtr.Zero,outRead=IntPtr.Zero,outWrite=IntPtr.Zero,errRead=IntPtr.Zero,errWrite=IntPtr.Zero;
        bool created=false,initialized=false,assigned=false,exited=false;
        string staging=null; PI pi=new PI();
        FileStream input=null,output=null,errors=null;
        try{
            int hr=CreateAppContainerProfile(name,name,name,IntPtr.Zero,0,out sid);
            created=hr==0;NeedHr(hr,"CreateAppContainerProfile");
            if(!created||sid==IntPtr.Zero||!IsValidSid(sid))throw new InvalidOperationException("profile");
            var packageSid=new SecurityIdentifier(sid);
            string profile=ProfileFolder(packageSid);
            staging=Path.Combine(profile,"PrismStage-"+Guid.NewGuid().ToString("N"));
            if(Directory.Exists(staging)||File.Exists(staging))throw new InvalidOperationException("Staging collision");
            Directory.CreateDirectory(staging);
            DirectoryAcl(staging,packageSid);
            AuditReadExecuteAcl(staging,packageSid,true);
            string image=Stage(node,Path.Combine(staging,"node.exe"),packageSid);
            string entryPath=Stage(entry,Path.Combine(staging,"entry.mjs"),packageSid);
            if(!String.IsNullOrEmpty(adapter)){
                string stagedAdapter=Stage(adapter,Path.Combine(staging,"sandbox-adapter.mjs"),packageSid);
                AuditReadExecuteAcl(stagedAdapter,packageSid,false);
            }
            // Stop Node's package-scope lookup at the audited staging directory.
            string packageJson=Path.Combine(staging,"package.json");
            File.WriteAllText(packageJson,"{\"type\":\"module\",\"private\":true}",new UTF8Encoding(false));
            FileAcl(packageJson,packageSid);
            AuditReadExecuteAcl(image,packageSid,false);
            AuditReadExecuteAcl(entryPath,packageSid,false);
            AuditReadExecuteAcl(packageJson,packageSid,false);
            Log("staging_location=appcontainer_profile; runtime_and_entry_copied=true");
            Pipe(out inRead,out inWrite,true);
            Pipe(out outRead,out outWrite,false);
            Pipe(out errRead,out errWrite,false);
            IntPtr bytes=IntPtr.Zero;
            bool ok=InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref bytes);
            int error=Marshal.GetLastWin32Error();
            if(ok||error!=122||bytes.ToInt64()<=0||bytes.ToInt64()>1024*1024)throw new Win32Exception(error,"attribute size");
            attrs=Marshal.AllocHGlobal(bytes);
            Checked(InitializeProcThreadAttributeList(attrs,2,0,ref bytes),"InitializeProcThreadAttributeList");
            initialized=true;
            Caps caps=new Caps();caps.sid=sid;
            cv=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Caps)));Marshal.StructureToPtr(caps,cv,false);
            Checked(UpdateProcThreadAttribute(attrs,0,SecurityCapabilitiesAttribute,cv,
                new IntPtr(Marshal.SizeOf(typeof(Caps))),IntPtr.Zero,IntPtr.Zero),"SECURITY_CAPABILITIES");
            handles=Marshal.AllocHGlobal(IntPtr.Size*3);
            Marshal.WriteIntPtr(handles,0,inRead);Marshal.WriteIntPtr(handles,IntPtr.Size,outWrite);
            Marshal.WriteIntPtr(handles,IntPtr.Size*2,errWrite);
            Checked(UpdateProcThreadAttribute(attrs,0,new IntPtr(0x00020002),handles,
                new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero),"HANDLE_LIST");
            job=CreateJobObjectW(IntPtr.Zero,null);
            error=Marshal.GetLastWin32Error();Need(job!=IntPtr.Zero,error,"CreateJobObject");
            JobExtended limits=new JobExtended();limits.basic.flags=0x2000|0x8;
            limits.basic.activeProcessLimit=1;
            Checked(SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(typeof(JobExtended))),"Job kill-on-close / active process=1");
            SX sx=new SX();sx.si.cb=(uint)Marshal.SizeOf(typeof(SX));sx.attrs=attrs;
            sx.si.flags=0x100;sx.si.stdin=inRead;sx.si.stdout=outWrite;sx.si.stderr=errWrite;
            env=EnvironmentBlock();
            StringBuilder cmd=LaunchCommand(image,entryPath,runtimeProbe);
            Log("revision=stage-03h launch_mode="+(runtimeProbe?"runtime_eval":"staged_esm")+
                " preserve_symlinks=true preserve_symlinks_main=true worker_eof_stop="+stopOnInputEof);
            ok=CreateProcessW(image,cmd,IntPtr.Zero,IntPtr.Zero,true,
                BASE_FLAGS|CREATE_NO_WINDOW,env,staging,ref sx,out pi);
            error=Marshal.GetLastWin32Error();Need(ok,error,"CreateProcessW(suspended)");
            VerifyChild(pi.process,sid);
            VerifyNoLoopbackExemption(sid,"before_resume");
            Checked(AssignProcessToJobObject(job,pi.process),"AssignProcessToJobObject");
            assigned=true;
            Drop(ref inRead);Drop(ref outWrite);Drop(ref errWrite);
            input=Own(ref inWrite,FileAccess.Write);output=Own(ref outRead,FileAccess.Read);errors=Own(ref errRead,FileAccess.Read);
            // Separate streams; only fixed error tags/counts reach host stderr.
            Task<bool> inTask=Task.Run(()=>CopyInput(Console.OpenStandardInput(),input));
            Task<int> outTask=Task.Run(()=>CopyOutput(output,Console.OpenStandardOutput()));
            Task errTask=Task.Run(()=>CaptureStderr(errors));
            uint previous=ResumeThread(pi.thread);
            error=Marshal.GetLastWin32Error();Need(previous==1,error,"ResumeThread after verification");
            var deadline=DateTime.UtcNow.AddSeconds(seconds);
            var clock=Stopwatch.StartNew();
            long eofAt=-1,forcedAt=-1;
            for(;;){
                uint result=WaitForSingleObject(pi.process,100);
                error=Marshal.GetLastWin32Error();
                if(result==0){exited=true;break;}
                if(result!=258)Need(false,error,"WaitForSingleObject");
                if(outTask.IsFaulted||errTask.IsFaulted||inTask.IsFaulted||DateTime.UtcNow>=deadline)
                    throw new InvalidOperationException("sandbox timeout/output violation");
                // Probe/denial tests use EOF to delimit input and must not be
                // stopped here. Only the broker's long-lived worker opts in.
                if(stopOnInputEof&&inTask.IsCompleted&&eofAt<0){
                    eofAt=clock.ElapsedMilliseconds;
                    Log("worker_input_closed eof="+inTask.Result+" grace_ms=2000");
                }
                if(eofAt>=0&&forcedAt<0&&clock.ElapsedMilliseconds-eofAt>=2000){
                    // Terminate the verified Job, not the wrapper. A forced
                    // stop is nonzero and never substitutes for normal exit.
                    Checked(TerminateJobObject(job,1),"TerminateJobObject(worker input closed)");
                    forcedAt=clock.ElapsedMilliseconds;
                    Log("worker_shutdown_forced=true");
                }
                if(forcedAt>=0&&clock.ElapsedMilliseconds-forcedAt>=5000)
                    throw new InvalidOperationException("worker shutdown reap timeout");
            }
            Log("worker_process_signaled=true input_task_completed="+inTask.IsCompleted+
                " forced="+(forcedAt>=0));
            if(!Task.WaitAll(new Task[]{outTask,errTask},5000))throw new InvalidOperationException("sandbox pipe drain failed");
            Log("worker_output_drained=true");
            Log("child_stdout_bytes="+outTask.Result);
            uint exitCode;Checked(GetExitCodeProcess(pi.process,out exitCode),"GetExitCodeProcess");
            Log("child_exit="+exitCode);
            VerifyNoLoopbackExemption(sid,"after_exit");
            Log("loopback_policy_verified=true");
            return forcedAt>=0?1:unchecked((int)exitCode);
        }finally{
            try{
                if(pi.process!=IntPtr.Zero&&!exited){
                    if(assigned)Checked(TerminateJobObject(job,1),"TerminateJobObject");
                    else Checked(TerminateProcess(pi.process,1),"TerminateProcess");
                    uint wait=WaitForSingleObject(pi.process,5000);
                    if(wait!=0)throw new InvalidOperationException("sandbox cleanup failed");
                }
            }finally{
                if(input!=null)input.Dispose();if(output!=null)output.Dispose();if(errors!=null)errors.Dispose();
                Drop(ref inRead);Drop(ref inWrite);Drop(ref outRead);Drop(ref outWrite);Drop(ref errRead);Drop(ref errWrite);
                Drop(ref pi.thread);Drop(ref pi.process);Drop(ref job);
                if(initialized)DeleteProcThreadAttributeList(attrs);
                if(attrs!=IntPtr.Zero)Marshal.FreeHGlobal(attrs);
                if(cv!=IntPtr.Zero)Marshal.FreeHGlobal(cv);if(handles!=IntPtr.Zero)Marshal.FreeHGlobal(handles);
                if(env!=IntPtr.Zero)Marshal.FreeHGlobal(env);if(sid!=IntPtr.Zero)FreeSid(sid);
                // No host recursive walk through child-controlled profile data.
                // The system owns disposal of this newly created profile.
                if(created){
                    NeedHr(DeleteAppContainerProfile(name),"DeleteAppContainerProfile");
                    Log("staging_path_still_visible="+(staging!=null&&(Directory.Exists(staging)||File.Exists(staging))));
                }
            }
        }
    }
}

'@
try {
    $code=[PrismSandboxLauncher]::Run($NodePath,$EntryPath,$AdapterPath,$Seconds,[bool]$RuntimeProbe,[bool]$StopOnInputEof)
    exit $code
} catch {
    # Log wrapper and inner error types/codes only, never arbitrary messages.
    $e=$_.Exception
    while($null -ne $e){
        [Console]::Error.WriteLine(('[sandbox] launcher exception={0}; HRESULT=0x{1:X8}' -f $e.GetType().FullName,$e.HResult))
        if($e -is [System.ComponentModel.Win32Exception]){
            [Console]::Error.WriteLine(('[sandbox] NativeErrorCode={0}' -f $e.NativeErrorCode))
        }
        $e=$e.InnerException
    }
    exit 1
}
