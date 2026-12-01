using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Vault.Core.Crypto;
using Vault.Presentation.Services;

namespace Vault.App.Platform;

internal static class AppPaths
{
    public static string Root { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NxtVault");

    public static string Ensure(params string[] parts)
    {
        var path = Path.Combine([Root, .. parts]);
        Directory.CreateDirectory(path);
        return path;
    }
}

/// <summary>Non-secret settings as JSON in %LOCALAPPDATA%\NxtVault\settings.json.</summary>
internal sealed class JsonSettingsStore : ISettingsStore
{
    private static readonly JsonSerializerOptions s_options = new() { WriteIndented = true, MaxDepth = 8 };
    private readonly string _path = Path.Combine(AppPaths.Ensure(), "settings.json");

    public AppSettings Load()
    {
        try
        {
            if (File.Exists(_path) && new FileInfo(_path).Length < 64 * 1024)
            {
                return (JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_path), s_options) ?? new AppSettings()).Normalized();
            }
        }
        catch (JsonException)
        {
        }
        catch (IOException)
        {
        }

        return new AppSettings();
    }

    public void Save(AppSettings settings)
    {
        var temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(settings.Normalized(), s_options));
        File.Move(temp, _path, overwrite: true);
    }
}

/// <summary>Failed-unlock counters per vault. Plain JSON: it only slows interactive guessing at this UI.</summary>
internal sealed class JsonThrottleStore : IThrottleStore
{
    public ThrottleState Load(Guid vaultId)
    {
        var path = PathFor(vaultId);
        try
        {
            if (File.Exists(path) && new FileInfo(path).Length < 4096)
            {
                return JsonSerializer.Deserialize<ThrottleState>(File.ReadAllText(path)) ?? new ThrottleState(0, null);
            }
        }
        catch (JsonException)
        {
        }
        catch (IOException)
        {
        }

        return new ThrottleState(0, null);
    }

    public void Save(Guid vaultId, ThrottleState state) => File.WriteAllText(PathFor(vaultId), JsonSerializer.Serialize(state));

    private static string PathFor(Guid vaultId) => Path.Combine(AppPaths.Ensure("throttle"), vaultId.ToString("N") + ".json");
}

/// <summary>
/// Secret Key on this device, DPAPI (CurrentUser) protected with the vault id as extra entropy
/// (CRYPTO_SPEC §4.4). Another Windows user, or the file copied to another machine, cannot read it.
/// </summary>
internal sealed class DpapiSecretKeyStore : ISecretKeyStore
{
    public SecretBuffer? Load(Guid vaultId)
    {
        var path = PathFor(vaultId);
        if (!File.Exists(path) || new FileInfo(path).Length > 4096)
        {
            return null;
        }

        byte[]? plain = null;
        try
        {
            plain = ProtectedData.Unprotect(File.ReadAllBytes(path), vaultId.ToByteArray(), DataProtectionScope.CurrentUser);
            return plain.Length == SecretKeyCodec.KeySize ? SecretBuffer.CopyOf(plain) : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            if (plain is not null)
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
    }

    public void Save(Guid vaultId, SecretBuffer secretKey)
    {
        var plain = secretKey.ReadOnlySpan.ToArray();
        try
        {
            var protectedBytes = ProtectedData.Protect(plain, vaultId.ToByteArray(), DataProtectionScope.CurrentUser);
            var path = PathFor(vaultId);
            File.WriteAllBytes(path + ".tmp", protectedBytes);
            File.Move(path + ".tmp", path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public void Delete(Guid vaultId) => File.Delete(PathFor(vaultId));

    private static string PathFor(Guid vaultId) => Path.Combine(AppPaths.Ensure("keys"), vaultId.ToString("N") + ".sk");
}

/// <summary>
/// The Windows Hello session secret S_sess (CRYPTO_SPEC §7), stored in Windows Credential Manager
/// with CRED_PERSIST_SESSION: Windows discards it at logoff and reboot, which is what forces the
/// master password after a restart.
/// </summary>
internal sealed class CredentialSessionSecretStore : ISessionSecretStore
{
    private const int CredTypeGeneric = 1;
    private const int CredPersistSession = 1;

    public SecretBuffer? Read(Guid vaultId)
    {
        if (!NativeMethods.CredReadW(Target(vaultId), CredTypeGeneric, 0, out var handle))
        {
            return null;
        }

        try
        {
            var credential = Marshal.PtrToStructure<NativeMethods.CREDENTIAL>(handle);
            if (credential.CredentialBlobSize != HelloUnlock.SessionSecretSize || credential.CredentialBlob == IntPtr.Zero)
            {
                return null;
            }

            var temp = GC.AllocateArray<byte>(credential.CredentialBlobSize, pinned: true);
            try
            {
                Marshal.Copy(credential.CredentialBlob, temp, 0, temp.Length);
                return SecretBuffer.CopyOf(temp);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(temp);
            }
        }
        finally
        {
            NativeMethods.CredFree(handle);
        }
    }

    public void Write(Guid vaultId, SecretBuffer secret)
    {
        var blob = Marshal.AllocHGlobal(secret.Length);
        var temp = GC.AllocateArray<byte>(secret.Length, pinned: true);
        try
        {
            secret.ReadOnlySpan.CopyTo(temp);
            Marshal.Copy(temp, 0, blob, temp.Length);
            var credential = new NativeMethods.CREDENTIAL
            {
                Type = CredTypeGeneric,
                TargetName = Target(vaultId),
                CredentialBlobSize = secret.Length,
                CredentialBlob = blob,
                Persist = CredPersistSession,
                UserName = "NxtVault",
            };
            if (!NativeMethods.CredWriteW(ref credential, 0))
            {
                throw new IOException("Could not store the Windows Hello session secret.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(temp);
            for (var i = 0; i < secret.Length; i++)
            {
                Marshal.WriteByte(blob, i, 0);
            }

            Marshal.FreeHGlobal(blob);
        }
    }

    public void Delete(Guid vaultId) => NativeMethods.CredDeleteW(Target(vaultId), CredTypeGeneric, 0);

    private static string Target(Guid vaultId) => "NxtVault/hello-session/" + vaultId.ToString("N");
}
