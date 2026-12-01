using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Vault.Ipc.Windows;

[SupportedOSPlatform("windows")]
public static class PipeNames
{
    /// <summary><c>NxtVault.Ipc.v1.&lt;user SID&gt;</c>: per-user and versioned (IPC_PROTOCOL §2, §8).</summary>
    public static string ForCurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return "NxtVault.Ipc.v1." + identity.User!.Value;
    }
}

/// <summary>Who is on the other end of a pipe: process image path and Authenticode status.</summary>
[SupportedOSPlatform("windows")]
public static class ProcessIdentity
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    public static string? ClientImagePath(NamedPipeServerStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        return NativeMethods.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid) ? ImagePath(pid) : null;
    }

    public static string? ServerImagePath(NamedPipeClientStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        return NativeMethods.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) ? ImagePath(pid) : null;
    }

    public static string? ImagePath(uint processId)
    {
        var handle = NativeMethods.OpenProcess(ProcessQueryLimitedInformation, false, processId);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var buffer = new char[1024];
            var size = buffer.Length;
            return NativeMethods.QueryFullProcessImageNameW(handle, 0, buffer, ref size) ? new string(buffer, 0, size) : null;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static bool SamePath(string? a, string? b) =>
        a is not null && b is not null
        && string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);

    /// <summary>True if the file has a valid Authenticode signature (WinVerifyTrust, no UI, revocation per policy).</summary>
    public static bool HasValidSignature(string path)
    {
        var fileInfo = new NativeMethods.WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<NativeMethods.WINTRUST_FILE_INFO>(),
            pcwszFilePath = path,
        };
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMethods.WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, filePtr, false);
            var data = new NativeMethods.WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<NativeMethods.WINTRUST_DATA>(),
                dwUIChoice = 2,            // WTD_UI_NONE
                fdwRevocationChecks = 0,   // WTD_REVOKE_NONE (offline-safe)
                dwUnionChoice = 1,         // WTD_CHOICE_FILE
                pFile = filePtr,
                dwStateAction = 0,
                dwProvFlags = 0x00000040,  // WTD_SAFER_FLAG? no: WTD_REVOCATION_CHECK_NONE
            };
            var action = NativeMethods.WINTRUST_ACTION_GENERIC_VERIFY_V2;
            return NativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data) == 0;
        }
        finally
        {
            Marshal.DestroyStructure<NativeMethods.WINTRUST_FILE_INFO>(filePtr);
            Marshal.FreeHGlobal(filePtr);
        }
    }

    /// <summary>
    /// Client check from IPC_PROTOCOL §2: same image path as expected; and if the expected-signed
    /// reference (our own executable) is signed, the client must be validly signed too.
    /// </summary>
    public static bool IsTrustedPeer(string? actualPath, string expectedPath, string ownExecutablePath)
    {
        if (!SamePath(actualPath, expectedPath))
        {
            return false;
        }

        return !HasValidSignature(ownExecutablePath) || HasValidSignature(actualPath!);
    }

    private static class NativeMethods
    {
        public static Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, [Out] char[] name, ref int size);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr handle);

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        public static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
    }
}

/// <summary>Raised when the pipe name is already taken by another process (possible squatting).</summary>
public sealed class PipeOwnershipException : Win32Exception
{
    public PipeOwnershipException()
        : base("Another process already owns the NxtVault pipe.")
    {
    }

    public PipeOwnershipException(string message)
        : base(message)
    {
    }

    public PipeOwnershipException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
