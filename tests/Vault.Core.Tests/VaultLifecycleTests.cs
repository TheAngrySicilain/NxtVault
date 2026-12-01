using Vault.Core.Crypto;

namespace Vault.Core.Tests;

public class VaultLifecycleTests
{
    private const string Pw = "correct horse battery staple";

    [Fact]
    public void Create_then_unlock_gives_same_vault_key()
    {
        using var created = TestSupport.NewVault(Pw);
        var item = created.Session.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "payload"u8);

        using var password = TestSupport.Password(Pw);
        using var unlocked = VaultCrypto.Unlock(created.Header, password);
        using var plaintext = unlocked.DecryptItem(item);

        plaintext.ReadOnlySpan.ToArray().Should().Equal("payload"u8.ToArray());
        created.Header.FormatVersion.Should().Be(1);
        created.Header.SecretKeyRequired.Should().BeFalse();
        created.SecretKey.Should().BeNull();
        created.Header.WrappedVaultKey.Length.Should().Be(Aead.Overhead + Aead.KeySize);
    }

    [Fact]
    public void Wrong_password_fails_with_uniform_exception()
    {
        using var created = TestSupport.NewVault(Pw);
        using var wrong = TestSupport.Password(Pw + "!");

        var act = () => VaultCrypto.Unlock(created.Header, wrong);

        act.Should().Throw<VaultAuthenticationException>()
            .Which.Message.Should().NotContain(Pw);
    }

    [Fact]
    public void Secret_key_is_required_and_must_match()
    {
        using var created = TestSupport.NewVault(Pw, useSecretKey: true);
        created.Header.SecretKeyRequired.Should().BeTrue();
        created.SecretKey.Should().NotBeNull();
        using var password = TestSupport.Password(Pw);

        FluentActions.Invoking(() => VaultCrypto.Unlock(created.Header, password))
            .Should().Throw<SecretKeyRequiredException>();

        using var wrongKey = SecretKeyCodec.Generate();
        FluentActions.Invoking(() => VaultCrypto.Unlock(created.Header, password, wrongKey))
            .Should().Throw<VaultAuthenticationException>();

        using var session = VaultCrypto.Unlock(created.Header, password, created.SecretKey);
        session.IsLocked.Should().BeFalse();
    }

    [Fact]
    public void Secret_key_of_wrong_length_is_rejected()
    {
        using var created = TestSupport.NewVault(Pw, useSecretKey: true);
        using var password = TestSupport.Password(Pw);
        using var shortKey = SecretBuffer.Random(15);

        var act = () => VaultCrypto.Unlock(created.Header, password, shortKey);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Password_alone_cannot_open_a_secret_key_vault_even_if_flag_is_cleared()
    {
        using var created = TestSupport.NewVault(Pw, useSecretKey: true);
        using var password = TestSupport.Password(Pw);
        var stripped = created.Header with { SecretKeyRequired = false };

        var act = () => VaultCrypto.Unlock(stripped, password);
        act.Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Setting_secret_key_flag_on_a_password_only_vault_fails()
    {
        using var created = TestSupport.NewVault(Pw);
        using var password = TestSupport.Password(Pw);
        using var anyKey = SecretKeyCodec.Generate();

        var act = () => VaultCrypto.Unlock(created.Header with { SecretKeyRequired = true }, password, anyKey);
        act.Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Tampered_header_fields_fail()
    {
        using var created = TestSupport.NewVault(Pw);
        using var password = TestSupport.Password(Pw);
        var h = created.Header;
        var k = h.Kdf;

        VaultHeader[] tampered =
        [
            h with { VaultId = Uuid.NewRandom() },
            h with { Kdf = new KdfParameters(k.Algorithm, k.MemoryKiB + 1, k.Iterations, k.Parallelism, k.Salt) },
            h with { Kdf = new KdfParameters(k.Algorithm, k.MemoryKiB, k.Iterations + 1, k.Parallelism, k.Salt) },
            h with { Kdf = k.WithNewSalt() },
        ];

        foreach (var header in tampered)
        {
            FluentActions.Invoking(() => VaultCrypto.Unlock(header, password))
                .Should().Throw<VaultAuthenticationException>();
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(23)]
    [InlineData(24)]
    [InlineData(55)]
    [InlineData(71)]
    public void Tampered_wrapped_vault_key_fails(int index)
    {
        using var created = TestSupport.NewVault(Pw);
        using var password = TestSupport.Password(Pw);
        var header = created.Header with { WrappedVaultKey = TestSupport.Flip(created.Header.WrappedVaultKey, index) };

        var act = () => VaultCrypto.Unlock(header, password);
        act.Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Truncated_or_empty_wrapped_vault_key_fails()
    {
        using var created = TestSupport.NewVault(Pw);
        using var password = TestSupport.Password(Pw);

        FluentActions.Invoking(() => VaultCrypto.Unlock(created.Header with { WrappedVaultKey = ReadOnlyMemory<byte>.Empty }, password))
            .Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => VaultCrypto.Unlock(created.Header with { WrappedVaultKey = created.Header.WrappedVaultKey[..^1] }, password))
            .Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Downgraded_or_unsupported_header_is_rejected_before_derivation()
    {
        using var created = TestSupport.NewVault(Pw);
        using var password = TestSupport.Password(Pw);
        var weak = new KdfParameters(KdfAlgorithm.Argon2id, 8, 1, 1, created.Header.Kdf.Salt);

        FluentActions.Invoking(() => VaultCrypto.Unlock(created.Header with { Kdf = weak }, password))
            .Should().Throw<VaultFormatException>();
        FluentActions.Invoking(() => VaultCrypto.Unlock(created.Header with { FormatVersion = 2 }, password))
            .Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Change_password_keeps_items_readable_and_retires_old_password()
    {
        using var created = TestSupport.NewVault(Pw);
        var item = created.Session.EncryptItem(Uuid.NewRandom(), ItemType.SshKey, "ssh-ed25519 private"u8);
        using var oldPw = TestSupport.Password(Pw);
        using var newPw = TestSupport.Password("a much better passphrase");

        var newHeader = VaultCrypto.ChangePassword(created.Session, created.Header, oldPw, newPw);

        newHeader.VaultId.Should().Be(created.Header.VaultId);
        newHeader.Kdf.Salt.ToArray().Should().NotEqual(created.Header.Kdf.Salt.ToArray());
        FluentActions.Invoking(() => VaultCrypto.Unlock(newHeader, oldPw)).Should().Throw<VaultAuthenticationException>();

        using var session = VaultCrypto.Unlock(newHeader, newPw);
        using var plaintext = session.DecryptItem(item);
        plaintext.ReadOnlySpan.ToArray().Should().Equal("ssh-ed25519 private"u8.ToArray());
    }

    [Fact]
    public void Change_password_requires_correct_current_password()
    {
        using var created = TestSupport.NewVault(Pw);
        using var wrong = TestSupport.Password("not it");
        using var newPw = TestSupport.Password("new");

        var act = () => VaultCrypto.ChangePassword(created.Session, created.Header, wrong, newPw);
        act.Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Change_password_rejects_reused_salt()
    {
        using var created = TestSupport.NewVault(Pw);
        using var pw = TestSupport.Password(Pw);
        using var newPw = TestSupport.Password("new");

        var act = () => VaultCrypto.ChangePassword(created.Session, created.Header, pw, newPw, newKdf: created.Header.Kdf);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Change_password_preserves_secret_key_requirement()
    {
        using var created = TestSupport.NewVault(Pw, useSecretKey: true);
        using var pw = TestSupport.Password(Pw);
        using var newPw = TestSupport.Password("new one");

        var newHeader = VaultCrypto.ChangePassword(created.Session, created.Header, pw, newPw, created.SecretKey);

        newHeader.SecretKeyRequired.Should().BeTrue();
        FluentActions.Invoking(() => VaultCrypto.Unlock(newHeader, newPw)).Should().Throw<SecretKeyRequiredException>();
        using var session = VaultCrypto.Unlock(newHeader, newPw, created.SecretKey);
        session.VaultId.Should().Be(created.Header.VaultId);
    }

    [Fact]
    public void Session_from_another_vault_is_rejected()
    {
        using var a = TestSupport.NewVault(Pw);
        using var b = TestSupport.NewVault(Pw);
        using var pw = TestSupport.Password(Pw);

        var act = () => VaultCrypto.ChangePassword(a.Session, b.Header, pw, pw);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Rekey_keeps_everything_readable_and_old_key_stops_working()
    {
        using var created = TestSupport.NewVault(Pw);
        var session = created.Session;
        var itemId = Uuid.NewRandom();
        var hostId = Uuid.NewRandom();
        var item = session.EncryptItem(itemId, ItemType.ServerLogin, "root:toor"u8);
        var host = session.EncryptHost(hostId, "10.0.4.17"u8);
        var link = session.EncryptLink(itemId, hostId, "port 22"u8);
        using var pw = TestSupport.Password(Pw);

        using var result = VaultCrypto.Rekey(session, created.Header, pw, null, [item], [host], [link]);

        result.Items[0].EncryptedPayload.ToArray().Should().Equal(item.EncryptedPayload.ToArray(), "item payloads are not re-encrypted");
        result.Items[0].EncryptedKey.ToArray().Should().NotEqual(item.EncryptedKey.ToArray());

        using (var reopened = VaultCrypto.Unlock(result.Header, pw))
        {
            using var i = reopened.DecryptItem(result.Items[0]);
            using var h = reopened.DecryptHost(result.Hosts[0]);
            using var l = reopened.DecryptLink(result.Links[0]);
            i.ReadOnlySpan.ToArray().Should().Equal("root:toor"u8.ToArray());
            h.ReadOnlySpan.ToArray().Should().Equal("10.0.4.17"u8.ToArray());
            l.ReadOnlySpan.ToArray().Should().Equal("port 22"u8.ToArray());
        }

        FluentActions.Invoking(() => session.DecryptItem(result.Items[0])).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => session.DecryptHost(result.Hosts[0])).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => result.Session.DecryptHost(host)).Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Rekey_requires_correct_password_and_authentic_records()
    {
        using var created = TestSupport.NewVault(Pw);
        var item = created.Session.EncryptItem(Uuid.NewRandom(), ItemType.ApiKey, "sk_test"u8);
        using var wrong = TestSupport.Password("nope");
        using var pw = TestSupport.Password(Pw);

        FluentActions.Invoking(() => VaultCrypto.Rekey(created.Session, created.Header, wrong, null, [item], [], []))
            .Should().Throw<VaultAuthenticationException>();

        var forged = item with { EncryptedKey = TestSupport.Flip(item.EncryptedKey, 30) };
        FluentActions.Invoking(() => VaultCrypto.Rekey(created.Session, created.Header, pw, null, [forged], [], []))
            .Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Lock_wipes_vault_key_and_blocks_further_use()
    {
        using var created = TestSupport.NewVault(Pw);
        var session = created.Session;
        var item = session.EncryptItem(Uuid.NewRandom(), ItemType.SecureNote, "note"u8);
        var backing = session.VaultKeyBackingArrayForTests;
        backing.Should().Contain(b => b != 0);

        session.Lock();

        backing.Should().OnlyContain(b => b == 0);
        session.IsLocked.Should().BeTrue();
        FluentActions.Invoking(() => session.DecryptItem(item)).Should().Throw<ObjectDisposedException>();
        FluentActions.Invoking(() => session.EncryptHost(Uuid.NewRandom(), "x"u8)).Should().Throw<ObjectDisposedException>();
        FluentActions.Invoking(session.Lock).Should().NotThrow();
    }

    [Fact]
    public void Concurrent_lock_and_use_never_corrupts()
    {
        using var created = TestSupport.NewVault(Pw);
        var session = created.Session;
        var item = session.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "payload"u8);

        var workers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            for (var i = 0; i < 200; i++)
            {
                try
                {
                    using var p = session.DecryptItem(item);
                    p.ReadOnlySpan.ToArray().Should().Equal("payload"u8.ToArray());
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
            }
        })).ToArray();
        session.Lock();

        FluentActions.Invoking(() => Task.WaitAll(workers)).Should().NotThrow();
    }
}
