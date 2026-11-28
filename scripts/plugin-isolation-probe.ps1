# Candidate only: no-capability AppContainer token probe.
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PrismIsolationProbe {
 [StructLayout(LayoutKind.Sequential)]
 struct Caps { public IntPtr sid, caps; public uint count, reserved; }
 [StructLayout(LayoutKind.Sequential)]
 struct SI {
  public uint cb;
  public IntPtr reserved,desktop,title;
  public uint x,y,xs,ys,xc,yc,fill,flags;
  public ushort show,reserved2;
  public IntPtr ptr,stdin,stdout,stderr;
 }
 [StructLayout(LayoutKind.Sequential)]
 struct SX { public SI si; public IntPtr attrs; }
 [StructLayout(LayoutKind.Sequential)]
 struct PI { public IntPtr process,thread; public uint pid,tid; }

 [DllImport("userenv.dll",CharSet=CharSet.Unicode)]
 static extern int CreateAppContainerProfile(
  string n,string d,string x,IntPtr c,uint k,out IntPtr s);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)]
 static extern int DeleteAppContainerProfile(string n);
 [DllImport("advapi32.dll")]
 static extern IntPtr FreeSid(IntPtr s);
 [DllImport("kernel32.dll",SetLastError=true)]
 static extern bool InitializeProcThreadAttributeList(
  IntPtr p,int n,uint f,ref IntPtr z);
 [DllImport("kernel32.dll",SetLastError=true)]
 static extern bool UpdateProcThreadAttribute(
  IntPtr p,uint f,IntPtr a,IntPtr v,IntPtr z,IntPtr q,IntPtr r);
 [DllImport("kernel32.dll")]
 static extern void DeleteProcThreadAttributeList(IntPtr p);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool CreateProcessW(
  string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,
  uint flags,IntPtr env,string cwd,ref SX sx,out PI pi);
 [DllImport("advapi32.dll",SetLastError=true)]
 static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t);
 [DllImport("advapi32.dll",SetLastError=true)]
 static extern bool GetTokenInformation(
  IntPtr t,int cls,IntPtr b,int n,out int z);
 [DllImport("kernel32.dll")]
 static extern bool TerminateProcess(IntPtr p,uint e);
 [DllImport("kernel32.dll")]
 static extern uint WaitForSingleObject(IntPtr p,uint ms);
 [DllImport("kernel32.dll")]
 static extern bool CloseHandle(IntPtr p);

 static void Need(bool ok,string where){
  if(!ok)throw new System.ComponentModel.Win32Exception(
   Marshal.GetLastWin32Error(),where);
 }

 public static void Run(){
  string name="PrismProbe."+Guid.NewGuid().ToString("N");
  IntPtr sid=IntPtr.Zero,attrs=IntPtr.Zero,cv=IntPtr.Zero,
    env=IntPtr.Zero,token=IntPtr.Zero,buf=IntPtr.Zero;
  bool initialized=false,created=false;
  PI pi=new PI();
  try{
   int hr=CreateAppContainerProfile(
    name,name,name,IntPtr.Zero,0,out sid);
   if(hr<0)Marshal.ThrowExceptionForHR(hr);
   created=true;
   IntPtr bytes=IntPtr.Zero;
   InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref bytes);
   attrs=Marshal.AllocHGlobal(bytes);
   Need(InitializeProcThreadAttributeList(attrs,1,0,ref bytes),
    "attribute list");
   initialized=true;
   Caps caps=new Caps();
   caps.sid=sid;
   cv=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Caps)));
   Marshal.StructureToPtr(caps,cv,false);
   Need(UpdateProcThreadAttribute(
    attrs,0,(IntPtr)0x20009,cv,
    (IntPtr)Marshal.SizeOf(typeof(Caps)),
    IntPtr.Zero,IntPtr.Zero),"security capabilities");
   SX sx=new SX();
   sx.si.cb=(uint)Marshal.SizeOf(typeof(SX));
   sx.attrs=attrs;
   string sys=Environment.GetFolderPath(
    Environment.SpecialFolder.System);
   string exe=System.IO.Path.Combine(sys,"cmd.exe");
   env=Marshal.StringToHGlobalUni(
    "SystemRoot="+System.IO.Path.GetDirectoryName(sys)+"\0\0");
   Need(CreateProcessW(
    exe,new StringBuilder("\""+exe+"\" /d /c exit 0"),
    IntPtr.Zero,IntPtr.Zero,false,
    0x00080000|0x00000400|0x00000004|0x08000000,
    env,sys,ref sx,out pi),"isolated CreateProcess");
   Need(OpenProcessToken(pi.process,8,out token),"open token");
   int n;
   buf=Marshal.AllocHGlobal(4);
   Need(GetTokenInformation(token,29,buf,4,out n),
    "TokenIsAppContainer");
   if(Marshal.ReadInt32(buf)!=1)
    throw new Exception("not AppContainer");
   Marshal.FreeHGlobal(buf);
   buf=IntPtr.Zero;
   GetTokenInformation(token,30,IntPtr.Zero,0,out n);
   if(n<4)throw new Exception("capability size");
   buf=Marshal.AllocHGlobal(n);
   Need(GetTokenInformation(token,30,buf,n,out n),
    "TokenCapabilities");
   if(Marshal.ReadInt32(buf)!=0)
    throw new Exception("unexpected capabilities");
   Console.WriteLine(
    "PASS: suspended child has AppContainer token and zero capabilities.");
  } finally {
   if(pi.process!=IntPtr.Zero){
    TerminateProcess(pi.process,0);
    WaitForSingleObject(pi.process,5000);
    CloseHandle(pi.process);
   }
   if(pi.thread!=IntPtr.Zero)CloseHandle(pi.thread);
   if(token!=IntPtr.Zero)CloseHandle(token);
   if(buf!=IntPtr.Zero)Marshal.FreeHGlobal(buf);
   if(initialized)DeleteProcThreadAttributeList(attrs);
   if(attrs!=IntPtr.Zero)Marshal.FreeHGlobal(attrs);
   if(cv!=IntPtr.Zero)Marshal.FreeHGlobal(cv);
   if(env!=IntPtr.Zero)Marshal.FreeHGlobal(env);
   if(sid!=IntPtr.Zero)FreeSid(sid);
   if(created)DeleteAppContainerProfile(name);
  }
 }
}
'@
[PrismIsolationProbe]::Run()
