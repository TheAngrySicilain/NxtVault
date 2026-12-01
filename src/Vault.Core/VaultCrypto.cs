using System.Security.Cryptography;
using Vault.Core.Crypto;

namespace Vault.Core;

/// <summary>Options for <see cref="VaultCrypto.Create"/>.</summary>
public sealed record VaultCreationOptions
{
    /// <summary>KDF cost. Null = calibrate on this machine (CRYPTO_SPEC §4.2).</summary>
    public KdfParameters? Kdf { get; init; }

    /// <summary>Generate a 128-bit Secret Key mixed into the KEK (CRYPTO_SPEC §4.4).</summary>
    public bool UseSecretKey { get; init; }
}

/// <summary>Result of creating a vault. Dispose it to wipe the session and Secret Key copies you no longer need.</summary>
public sealed class VaultCreationResult : IDisposable
{
    internal VaultCreationResult(VaultHeader header, VaultSession session, SecretBuffer? secretKey)
    {
        Header = header;
        Session = session;
        SecretKey = secretKey;
    }

    public VaultHeader Header { get; }

    public VaultSession Session { get; }

    /// <summary>The new Secret Key, if one was requested. Show it once for the recovery sheet and store it locally.</summary>
    public SecretBuffer? SecretKey { get; }

    public void Dispose()
    {
        Session.Dispose();
        SecretKey?.Dispose();
    }
}

/// <summary>Result of re-keying a vault (new Vault Key). The old session should be disposed by the caller.</summary>
public sealed class VaultRekeyResult : IDisposable
{
    internal VaultRekeyResult(VaultHeader header, VaultSession session, IReadOnlyList<EncryptedItem> items, IReadOnlyList<EncryptedHost> hosts, IReadOnlyList<EncryptedHostLink> links)
    {
        Header = header;
        Session = session;
        Items = items;
        Hosts = hosts;
        Links = links;
    }

    public VaultHeader Header { get; }

    public VaultSession Session { get; }

    public IReadOnlyList<EncryptedItem> Items { get; }

    public IReadOnlyList<EncryptedHost> Hosts { get; }

    public IReadOnlyList<EncryptedHostLink> Links { get; }

    public void Dispose() => Session.Dispose();
}

/// <summary>
/// Vault lifecycle: create, unlock, change password, re-key (CRYPTO_SPEC §4, §6.1, §8).
/// Every failure caused by a wrong secret or tampered data is a <see cref="VaultAuthenticationException"/>.
/// </summary>
public static class VaultCrypto
{
    public const ushort CurrentFormatVersion = 1;

    public static VaultCreationResult Create(SecretBuffer password, VaultCreationOptions options)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(options);

        var kdf = options.Kdf ?? PasswordKdf.Calibrate();
        kdf.Validate();

        var secretKey = options.UseSecretKey ? SecretKeyCodec.Generate() : null;
        var vaultKey = SecretBuffer.Random(Aead.KeySize);
        try
        {
            var vaultId = Uuid.NewRandom();
            var header = new VaultHeader(vaultId, CurrentFormatVersion, kdf, options.UseSecretKey, ReadOnlyMemory<byte>.Empty, DateTimeOffset.UtcNow);
            header = WrapVaultKey(header, vaultKey, password, secretKey);

            var session = new VaultSession(vaultId, CurrentFormatVersion, vaultKey);
            return new VaultCreationResult(header, session, secretKey);
        }
        catch
        {
            vaultKey.Dispose();
            secretKey?.Dispose();
            throw;
        }
    }

    /// <exception cref="VaultAuthenticationException">Wrong password or Secret Key, or the header was tampered with.</exception>
    /// <exception cref="VaultFormatException">Unsupported version or KDF parameters outside limits.</exception>
    /// <exception cref="SecretKeyRequiredException">The vault needs its Secret Key and none was given.</exception>
    public static VaultSession Unlock(VaultHeader header, SecretBuffer password, SecretBuffer? secretKey = null)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(password);

        var vaultKey = UnwrapVaultKey(header, password, secretKey);
        return new VaultSession(header.VaultId, header.FormatVersion, vaultKey);
    }

    /// <summary>
    /// New password: new salt, (optionally) new cost, new KEK, re-wrapped Vault Key. Items are not
    /// re-encrypted (CRYPTO_SPEC §8.1). The current password must be supplied and is verified first.
    /// </summary>
    public static VaultHeader ChangePassword(VaultSession session, VaultHeader header, SecretBuffer currentPassword, SecretBuffer newPassword, SecretBuffer? secretKey = null, KdfParameters? newKdf = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(currentPassword);
        ArgumentNullException.ThrowIfNull(newPassword);
        RequireSameVault(session, header);

        using var vaultKey = VerifyAndCopyVaultKey(session, header, currentPassword, secretKey);
        var kdf = newKdf ?? header.Kdf.WithNewSalt();
        kdf.Validate();
        if (kdf.Salt.SequenceEqual(header.Kdf.Salt))
        {
            throw new ArgumentException("A password change must use a new salt.", nameof(newKdf));
        }

        var updated = header with { Kdf = kdf, WrappedVaultKey = ReadOnlyMemory<byte>.Empty };
        return WrapVaultKey(updated, vaultKey, newPassword, header.SecretKeyRequired ? secretKey : null);
    }

    /// <summary>
    /// Rotates the Vault Key (CRYPTO_SPEC §8.2): re-wraps every item key and re-encrypts every
    /// host and link under subkeys of the new Vault Key. Item payloads are unchanged. All records
    /// are authenticated under the old key before anything new is produced.
    /// </summary>
    public static VaultRekeyResult Rekey(
        VaultSession session,
        VaultHeader header,
        SecretBuffer password,
        SecretBuffer? secretKey,
        IReadOnlyList<EncryptedItem> items,
        IReadOnlyList<EncryptedHost> hosts,
        IReadOnlyList<EncryptedHostLink> links)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(hosts);
        ArgumentNullException.ThrowIfNull(links);
        RequireSameVault(session, header);

        using (VerifyAndCopyVaultKey(session, header, password, secretKey))
        {
        }

        // The new session owns the new Vault Key from here on.
        var newSession = new VaultSession(header.VaultId, header.FormatVersion, SecretBuffer.Random(Aead.KeySize));
        try
        {
            VaultHeader newHeader;
            using (var newVaultKey = newSession.CopyVaultKey())
            {
                newHeader = WrapVaultKey(header with { WrappedVaultKey = ReadOnlyMemory<byte>.Empty }, newVaultKey, password, header.SecretKeyRequired ? secretKey : null);
            }

            var newItems = new List<EncryptedItem>(items.Count);
            foreach (var item in items)
            {
                using var itemKey = session.UnwrapItemKey(item);
                newItems.Add(item with { EncryptedKey = newSession.WrapItemKey(item.Id, item.Type, itemKey) });
            }

            var newHosts = new List<EncryptedHost>(hosts.Count);
            foreach (var host in hosts)
            {
                using var plaintext = session.DecryptHost(host);
                newHosts.Add(newSession.EncryptHost(host.Id, plaintext.ReadOnlySpan));
            }

            var newLinks = new List<EncryptedHostLink>(links.Count);
            foreach (var link in links)
            {
                using var plaintext = session.DecryptLink(link);
                newLinks.Add(newSession.EncryptLink(link.ItemId, link.HostId, plaintext.ReadOnlySpan));
            }

            var result = new VaultRekeyResult(newHeader, newSession, newItems, newHosts, newLinks);
            newSession = null; // ownership transferred to result
            return result;
        }
        finally
        {
            newSession?.Dispose();
        }
    }

    /// <summary>
    /// True if <paramref name="password"/> (and Secret Key) unlock this session's vault. Used to
    /// re-confirm the master password before sensitive actions such as a plaintext export.
    /// </summary>
    public static bool VerifyPassword(VaultSession session, VaultHeader header, SecretBuffer password, SecretBuffer? secretKey = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(password);
        RequireSameVault(session, header);
        try
        {
            using (VerifyAndCopyVaultKey(session, header, password, secretKey))
            {
                return true;
            }
        }
        catch (VaultAuthenticationException)
        {
            return false;
        }
    }

    private static VaultHeader WrapVaultKey(VaultHeader header, SecretBuffer vaultKey, SecretBuffer password, SecretBuffer? secretKey)
    {
        if (header.SecretKeyRequired != secretKey is not null)
        {
            throw new SecretKeyRequiredException();
        }

        ValidateSecretKey(secretKey);
        using var kek = DeriveKek(header, password, secretKey);
        var wrapped = Aead.Seal(kek.ReadOnlySpan, vaultKey.ReadOnlySpan, AssociatedData.VaultKeyPassword(header));
        return header with { WrappedVaultKey = wrapped };
    }

    private static SecretBuffer UnwrapVaultKey(VaultHeader header, SecretBuffer password, SecretBuffer? secretKey)
    {
        if (header.FormatVersion != CurrentFormatVersion)
        {
            throw new VaultFormatException("Unsupported vault format version.");
        }

        header.Kdf.Validate();
        if (header.SecretKeyRequired && secretKey is null)
        {
            throw new SecretKeyRequiredException();
        }

        var effectiveSecretKey = header.SecretKeyRequired ? secretKey : null;
        ValidateSecretKey(effectiveSecretKey);

        using var kek = DeriveKek(header, password, effectiveSecretKey);
        using var key = Aead.ImportKey(kek.ReadOnlySpan);
        return Aead.OpenKey(key, header.WrappedVaultKey.Span, AssociatedData.VaultKeyPassword(header));
    }

    private static SecretBuffer DeriveKek(VaultHeader header, SecretBuffer password, SecretBuffer? secretKey)
    {
        using var masterDerivedKey = PasswordKdf.DeriveMasterKey(password, header.Kdf);
        return KeyDerivation.DeriveKek(masterDerivedKey, secretKey, header.VaultId);
    }

    /// <summary>Proves the caller knows the current password (and Secret Key) for this session's vault.</summary>
    private static SecretBuffer VerifyAndCopyVaultKey(VaultSession session, VaultHeader header, SecretBuffer password, SecretBuffer? secretKey)
    {
        using var fromHeader = UnwrapVaultKey(header, password, secretKey);
        var fromSession = session.CopyVaultKey();
        if (!CryptographicOperations.FixedTimeEquals(fromHeader.ReadOnlySpan, fromSession.ReadOnlySpan))
        {
            fromSession.Dispose();
            throw new VaultAuthenticationException();
        }

        return fromSession;
    }

    private static void ValidateSecretKey(SecretBuffer? secretKey)
    {
        if (secretKey is not null && secretKey.Length != SecretKeyCodec.KeySize)
        {
            throw new ArgumentException("Secret Key has the wrong length.", nameof(secretKey));
        }
    }

    private static void RequireSameVault(VaultSession session, VaultHeader header)
    {
        if (session.VaultId != header.VaultId || session.FormatVersion != header.FormatVersion)
        {
            throw new ArgumentException("Session and header belong to different vaults.", nameof(header));
        }
    }
}
