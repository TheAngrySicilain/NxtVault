using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Ipc;

namespace Vault.Ipc.Tests;

public class IpcCryptoTests
{
    private static (PairingResult Ext, PairingResult App, byte[] PairingId) Pair(Func<byte[], byte[]>? tamperExtPubSeenByApp = null)
    {
        using var ext = new PairingKeyPair();
        using var app = new PairingKeyPair();
        var extNonce = IpcCrypto.NewNonce();
        var appNonce = IpcCrypto.NewNonce();
        var id = IpcCrypto.NewPairingId();
        var extPubAtApp = tamperExtPubSeenByApp?.Invoke(ext.PublicKey) ?? ext.PublicKey;
        var e = IpcCrypto.DerivePairing(ext, app.PublicKey, ext.PublicKey, app.PublicKey, extNonce, appNonce, id);
        var a = IpcCrypto.DerivePairing(app, extPubAtApp, extPubAtApp, app.PublicKey, extNonce, appNonce, id);
        return (e, a, id);
    }

    [Fact]
    public void Both_sides_derive_the_same_key_and_code()
    {
        var (ext, app, _) = Pair();
        using (ext)
        using (app)
        {
            ext.PairingKey.ReadOnlySpan.ToArray().Should().Equal(app.PairingKey.ReadOnlySpan.ToArray());
            ext.CodeWords.Should().HaveCount(6).And.Equal(app.CodeWords);
            IpcCrypto.VerifyPairProof(app.PairingKey, fromExtension: true, IpcCrypto.PairProof(ext.PairingKey, fromExtension: true)).Should().BeTrue();
            IpcCrypto.VerifyPairProof(app.PairingKey, fromExtension: false, IpcCrypto.PairProof(ext.PairingKey, fromExtension: true)).Should().BeFalse("proofs are direction-specific");
        }
    }

    [Fact]
    public void A_man_in_the_middle_changes_the_code()
    {
        using var attacker = new PairingKeyPair();
        var (ext, app, _) = Pair(_ => attacker.PublicKey);
        using (ext)
        using (app)
        {
            ext.Code.Should().NotBe(app.Code, "substituted keys produce different codes the user will notice");
            ext.PairingKey.ReadOnlySpan.ToArray().Should().NotEqual(app.PairingKey.ReadOnlySpan.ToArray());
        }
    }

    [Fact]
    public void Low_order_or_malformed_public_keys_are_rejected()
    {
        using var own = new PairingKeyPair();
        var nonce = IpcCrypto.NewNonce();
        var id = IpcCrypto.NewPairingId();
        var zero = new byte[32];

        FluentActions.Invoking(() => IpcCrypto.DerivePairing(own, zero, zero, own.PublicKey, nonce, nonce, id)).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => IpcCrypto.DerivePairing(own, new byte[31], new byte[31], own.PublicKey, nonce, nonce, id)).Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Session_round_trips_in_both_directions_with_strict_sequence()
    {
        var (ext, app, id) = Pair();
        using (ext)
        using (app)
        {
            var en = IpcCrypto.NewNonce();
            var an = IpcCrypto.NewNonce();
            using var extChannel = IpcCrypto.OpenSession(ext.PairingKey, id, en, an, isApp: false);
            using var appChannel = IpcCrypto.OpenSession(app.PairingKey, id, en, an, isApp: true);

            var (s1, c1) = extChannel.Seal("hello"u8);
            var (s2, c2) = extChannel.Seal("again"u8);
            using (var p1 = appChannel.Open(s1, c1))
            {
                p1.ReadOnlySpan.ToArray().Should().Equal("hello"u8.ToArray());
            }

            using (var p2 = appChannel.Open(s2, c2))
            {
                p2.ReadOnlySpan.ToArray().Should().Equal("again"u8.ToArray());
            }

            var (r1, rc1) = appChannel.Seal("reply"u8);
            using var reply = extChannel.Open(r1, rc1);
            reply.ReadOnlySpan.ToArray().Should().Equal("reply"u8.ToArray());
        }
    }

    [Fact]
    public void Replay_reorder_reflection_and_tampering_are_rejected_and_poison_the_channel()
    {
        var (ext, app, id) = Pair();
        using (ext)
        using (app)
        {
            var en = IpcCrypto.NewNonce();
            var an = IpcCrypto.NewNonce();

            SecureChannel Fresh(bool isApp, PairingResult r) => IpcCrypto.OpenSession(r.PairingKey, id, en, an, isApp);

            using (var e = Fresh(false, ext))
            using (var a = Fresh(true, app))
            {
                var (s1, c1) = e.Seal("one"u8);
                a.Open(s1, c1).Dispose();
                FluentActions.Invoking(() => a.Open(s1, c1)).Should().Throw<VaultAuthenticationException>("replay");
                a.IsPoisoned.Should().BeTrue();
            }

            using (var e = Fresh(false, ext))
            using (var a = Fresh(true, app))
            {
                e.Seal("one"u8);
                var (s2, c2) = e.Seal("two"u8);
                FluentActions.Invoking(() => a.Open(s2, c2)).Should().Throw<VaultAuthenticationException>("gap / reorder");
            }

            using (var e = Fresh(false, ext))
            {
                var (s1, c1) = e.Seal("one"u8);
                FluentActions.Invoking(() => e.Open(s1, c1)).Should().Throw<VaultAuthenticationException>("reflected back at the sender");
            }

            using (var e = Fresh(false, ext))
            using (var a = Fresh(true, app))
            {
                var (s1, c1) = e.Seal("one"u8);
                c1[0] ^= 1;
                FluentActions.Invoking(() => a.Open(s1, c1)).Should().Throw<VaultAuthenticationException>("tampered");
            }

            using (var e = Fresh(false, ext))
            using (var other = IpcCrypto.OpenSession(app.PairingKey, IpcCrypto.NewPairingId(), en, an, isApp: true))
            {
                var (s1, c1) = e.Seal("one"u8);
                FluentActions.Invoking(() => other.Open(s1, c1)).Should().Throw<VaultAuthenticationException>("bound to the pairing id");
            }

            using (var e = Fresh(false, ext))
            using (var newSession = IpcCrypto.OpenSession(app.PairingKey, id, IpcCrypto.NewNonce(), an, isApp: true))
            {
                var (s1, c1) = e.Seal("one"u8);
                FluentActions.Invoking(() => newSession.Open(s1, c1)).Should().Throw<VaultAuthenticationException>("old sessions cannot be replayed into new ones");
            }
        }
    }

    [Fact]
    public void Codes_differ_between_pairings()
    {
        var (a1, a2, _) = Pair();
        var (b1, b2, _) = Pair();
        using (a1)
        using (a2)
        using (b1)
        using (b2)
        {
            a1.Code.Should().NotBe(b1.Code);
        }
    }
}

public class FramingTests
{
    [Fact]
    public async Task Round_trip_and_clean_eof()
    {
        using var stream = new MemoryStream();
        await Framing.WriteAsync(stream, "{\"a\":1}"u8.ToArray(), TestContext.Current.CancellationToken);
        stream.Position = 0;

        (await Framing.ReadAsync(stream, TestContext.Current.CancellationToken)).Should().Equal("{\"a\":1}"u8.ToArray());
        (await Framing.ReadAsync(stream, TestContext.Current.CancellationToken)).Should().BeNull();
    }

    [Theory]
    [InlineData(new byte[] { 0, 0, 0, 0 })]
    [InlineData(new byte[] { 0x01, 0x00, 0x01, 0x00 })]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF })]
    [InlineData(new byte[] { 5, 0, 0, 0, 1, 2 })]
    [InlineData(new byte[] { 5, 0 })]
    public async Task Invalid_frames_are_rejected(byte[] data)
    {
        using var stream = new MemoryStream(data);
        var act = () => Framing.ReadAsync(stream, TestContext.Current.CancellationToken);
        await act.Should().ThrowAsync<IpcProtocolException>();
    }

    [Fact]
    public async Task Oversized_writes_are_refused()
    {
        using var stream = new MemoryStream();
        var act = () => Framing.WriteAsync(stream, new byte[Framing.MaxFrameBytes + 1], TestContext.Current.CancellationToken);
        await act.Should().ThrowAsync<IpcProtocolException>();
    }
}
