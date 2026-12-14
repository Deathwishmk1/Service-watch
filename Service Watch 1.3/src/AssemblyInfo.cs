// Service Watch - the file's version information (what Explorer's Properties > Details shows).
// The version here is the only place it is written: the program and build.ps1 read it from here.
using System.Reflection;
using System.Runtime.InteropServices;

[assembly: AssemblyTitle("Service Watch")]
[assembly: AssemblyDescription("See which programs and services use the network, and where they connect")]
[assembly: AssemblyProduct("Service Watch")]
[assembly: AssemblyVersion("1.3.0.0")]
[assembly: AssemblyFileVersion("1.3.0.0")]

// Every Windows DLL Service Watch calls is loaded from System32 only, never from the program's own
// folder (which a per-user install leaves writable by the user), so a planted DLL can't ride along.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
