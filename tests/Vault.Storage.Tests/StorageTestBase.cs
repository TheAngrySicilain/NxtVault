using Vault.Core;
using Vault.Core.Crypto;

namespace Vault.Storage.Tests;

/// <summary>Each test gets its own temp directory, deleted afterwards. Fake data only.</summary>
public abstract class StorageTestBase : IDisposable
{
    protected const string Pw = "fake master password for tests";

    protected StorageTestBase()
    {
        Directory.CreateDirectory(Dir);
    }

    protected string Dir { get; } = Path.Combine(Path.GetTempPath(), "nxtvault-tests", Guid.NewGuid().ToString("N"));

    protected string VaultPath => Path.Combine(Dir, "test.nxtvault");

    protected static KdfParameters FastKdf() => KdfParameters.Create(KdfParameters.MinMemoryKiB, KdfParameters.MinIterations);

    protected static SecretBuffer Password(string text = Pw) => PasswordEncoding.FromChars(text);

    protected VaultStore CreateStore(bool secretKey = false)
    {
        using var pw = Password();
        var (store, key) = VaultStore.Create(VaultPath, pw, new VaultCreationOptions { Kdf = FastKdf(), UseSecretKey = secretKey });
        key?.Dispose();
        return store;
    }

    protected VaultStore OpenStore(string? path = null)
    {
        using var pw = Password();
        return VaultStore.Open(path ?? VaultPath, pw);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Dir, recursive: true);
        }
        catch (IOException)
        {
        }

        GC.SuppressFinalize(this);
    }
}
