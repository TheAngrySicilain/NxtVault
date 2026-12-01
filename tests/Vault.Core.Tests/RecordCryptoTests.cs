using Vault.Core.Crypto;

namespace Vault.Core.Tests;

public sealed class TwoVaultsFixture : IDisposable
{
    public TwoVaultsFixture()
    {
        A = TestSupport.NewVault("vault a password");
        B = TestSupport.NewVault("vault b password");
    }

    public VaultCreationResult A { get; }

    public VaultCreationResult B { get; }

    public void Dispose()
    {
        A.Dispose();
        B.Dispose();
    }
}

/// <summary>Records must only open in their exact place: right vault, id, type, kind (CRYPTO_SPEC §6).</summary>
public class RecordCryptoTests(TwoVaultsFixture vaults) : IClassFixture<TwoVaultsFixture>
{
    private VaultSession A => vaults.A.Session;

    private VaultSession B => vaults.B.Session;

    [Theory]
    [InlineData(ItemType.WebLogin)]
    [InlineData(ItemType.ServerLogin)]
    [InlineData(ItemType.SshKey)]
    [InlineData(ItemType.ApiKey)]
    [InlineData(ItemType.SecureNote)]
    [InlineData(ItemType.DatabaseCredential)]
    public void Every_item_type_round_trips(ItemType type)
    {
        var payload = "{\"password\":\"hunter2\",\"ip\":\"10.0.4.17\"}"u8.ToArray();
        var item = A.EncryptItem(Uuid.NewRandom(), type, payload);

        using var plaintext = A.DecryptItem(item);

        plaintext.ReadOnlySpan.ToArray().Should().Equal(payload);
        item.Type.Should().Be(type);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(255)]
    [InlineData(256)]
    [InlineData(10_000)]
    public void Payload_sizes_round_trip_and_are_bucketed(int size)
    {
        var payload = Enumerable.Range(0, size).Select(i => (byte)(i & 0xFF)).ToArray();
        var item = A.EncryptItem(Uuid.NewRandom(), ItemType.SecureNote, payload);

        using var plaintext = A.DecryptItem(item);

        plaintext.ReadOnlySpan.ToArray().Should().Equal(payload);
        ((item.EncryptedPayload.Length - Aead.Overhead) % Padding.BlockSize).Should().Be(0);
    }

    [Fact]
    public void Ciphertext_does_not_contain_plaintext_and_is_randomized()
    {
        var payload = "10.0.4.17 prod-db-01.example.com hunter2"u8.ToArray();
        var id = Uuid.NewRandom();
        var first = A.EncryptItem(id, ItemType.ServerLogin, payload);
        var second = A.EncryptItem(id, ItemType.ServerLogin, payload);

        first.EncryptedPayload.ToArray().Should().NotEqual(second.EncryptedPayload.ToArray());
        IndexOf(first.EncryptedPayload.ToArray(), "10.0.4.17"u8.ToArray()).Should().Be(-1);
        IndexOf(first.EncryptedPayload.ToArray(), "hunter2"u8.ToArray()).Should().Be(-1);
    }

    [Fact]
    public void Every_byte_of_item_key_and_payload_is_authenticated()
    {
        var item = A.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "secret"u8);

        for (var i = 0; i < item.EncryptedKey.Length; i++)
        {
            var tampered = item with { EncryptedKey = TestSupport.Flip(item.EncryptedKey, i) };
            FluentActions.Invoking(() => A.DecryptItem(tampered)).Should().Throw<VaultAuthenticationException>($"key byte {i}");
        }

        for (var i = 0; i < item.EncryptedPayload.Length; i++)
        {
            var tampered = item with { EncryptedPayload = TestSupport.Flip(item.EncryptedPayload, i) };
            FluentActions.Invoking(() => A.DecryptItem(tampered)).Should().Throw<VaultAuthenticationException>($"payload byte {i}");
        }
    }

    [Fact]
    public void Changing_plaintext_id_or_type_fails()
    {
        var item = A.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "secret"u8);

        FluentActions.Invoking(() => A.DecryptItem(item with { Id = Uuid.NewRandom() })).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptItem(item with { Type = ItemType.SecureNote })).Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Payloads_cannot_be_swapped_between_items()
    {
        var alice = A.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "alice"u8);
        var bob = A.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "bob"u8);

        FluentActions.Invoking(() => A.DecryptItem(alice with { EncryptedPayload = bob.EncryptedPayload })).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptItem(alice with { EncryptedKey = bob.EncryptedKey })).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptItem(bob with { EncryptedKey = alice.EncryptedKey, EncryptedPayload = alice.EncryptedPayload }))
            .Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Records_from_another_vault_never_open()
    {
        var id = Uuid.NewRandom();
        var item = B.EncryptItem(id, ItemType.WebLogin, "from b"u8);
        var host = B.EncryptHost(id, "from b"u8);
        var link = B.EncryptLink(id, id, "from b"u8);

        FluentActions.Invoking(() => A.DecryptItem(item)).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptHost(host)).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptLink(link)).Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Hosts_and_links_round_trip_and_are_bound_to_ids()
    {
        var itemId = Uuid.NewRandom();
        var hostId = Uuid.NewRandom();
        var host = A.EncryptHost(hostId, "{\"ip\":\"2001:db8::5\"}"u8);
        var link = A.EncryptLink(itemId, hostId, "{\"port\":2222}"u8);

        using (var h = A.DecryptHost(host))
        using (var l = A.DecryptLink(link))
        {
            h.ReadOnlySpan.ToArray().Should().Equal("{\"ip\":\"2001:db8::5\"}"u8.ToArray());
            l.ReadOnlySpan.ToArray().Should().Equal("{\"port\":2222}"u8.ToArray());
        }

        FluentActions.Invoking(() => A.DecryptHost(host with { Id = Uuid.NewRandom() })).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptLink(link with { HostId = Uuid.NewRandom() })).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptLink(link with { ItemId = hostId, HostId = itemId })).Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Ciphertexts_cannot_cross_record_kinds()
    {
        var id = Uuid.NewRandom();
        var host = A.EncryptHost(id, "x"u8);
        var link = A.EncryptLink(id, id, "x"u8);
        var item = A.EncryptItem(id, ItemType.SecureNote, "x"u8);

        FluentActions.Invoking(() => A.DecryptLink(new EncryptedHostLink(id, id, host.EncryptedPayload))).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptHost(new EncryptedHost(id, link.EncryptedPayload))).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptHost(new EncryptedHost(id, item.EncryptedPayload))).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptItem(item with { EncryptedPayload = host.EncryptedPayload })).Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Update_keeps_item_key_and_old_payload_no_longer_matters()
    {
        var item = A.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "v1"u8);

        var updated = A.UpdateItem(item, "v2"u8);

        updated.EncryptedKey.ToArray().Should().Equal(item.EncryptedKey.ToArray());
        using var plaintext = A.DecryptItem(updated);
        plaintext.ReadOnlySpan.ToArray().Should().Equal("v2"u8.ToArray());
    }

    [Fact]
    public void Empty_ids_and_oversized_payloads_are_rejected()
    {
        FluentActions.Invoking(() => A.EncryptItem(Guid.Empty, ItemType.WebLogin, "x"u8)).Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => A.EncryptHost(Guid.Empty, "x"u8)).Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => A.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, new byte[VaultSession.MaxPayloadBytes + 1]))
            .Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Truncated_and_garbage_envelopes_fail_uniformly()
    {
        var item = A.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "secret"u8);

        FluentActions.Invoking(() => A.DecryptItem(item with { EncryptedPayload = item.EncryptedPayload[..^1] })).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptItem(item with { EncryptedPayload = ReadOnlyMemory<byte>.Empty })).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => A.DecryptItem(item with { EncryptedKey = new byte[3] })).Should().Throw<VaultAuthenticationException>();
    }

    private static int IndexOf(byte[] haystack, byte[] needle) => haystack.AsSpan().IndexOf(needle);
}
