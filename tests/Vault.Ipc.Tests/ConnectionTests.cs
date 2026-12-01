using System.Text.Json;
using Vault.Core.Ipc;
using Vault.Core.Model;

namespace Vault.Ipc.Tests;

public class ConnectionTests
{
    private readonly FakeBackend _backend = new();
    private readonly MemoryPairings _pairings = new();

    public ConnectionTests()
    {
        _backend.Items.Add(new VaultItem(Guid.NewGuid(), new WebLogin { Title = "Example", Urls = ["https://www.example.com/login"], Username = "alice", Password = "Fake-Example-Pw" }));
        _backend.Items.Add(new VaultItem(Guid.NewGuid(), new WebLogin { Title = "Other", Urls = ["https://other.example.org"], Username = "bob", Password = "Fake-Other-Pw" }));
        _backend.Items.Add(new VaultItem(Guid.NewGuid(), new WebLogin { Title = "Insecure", Urls = ["http://example.com"], Username = "eve", Password = "Fake-Http-Pw" }));
    }

    [Fact]
    public async Task Pairing_then_session_returns_logins_for_one_origin_only()
    {
        var ext = await PairAsync();

        (await ext.HelloAsync()).GetProperty("t").GetString().Should().Be("hello_ok");

        var logins = (await ext.RequestAsync(new { id = 1, type = "logins", origin = "https://login.example.com" }))!.Value;
        logins.GetProperty("ok").GetBoolean().Should().BeTrue();
        var list = logins.GetProperty("logins").EnumerateArray().ToList();
        list.Should().ContainSingle("only the https example.com login matches");
        list[0].GetProperty("username").GetString().Should().Be("alice");
        logins.GetRawText().Should().NotContain("Fake-", "logins never carry secrets");

        var fill = (await ext.RequestAsync(new { id = 2, type = "fill", origin = "https://login.example.com", @ref = list[0].GetProperty("ref").GetString() }))!.Value;
        fill.GetProperty("password").GetString().Should().Be("Fake-Example-Pw");

        var wrongOrigin = (await ext.RequestAsync(new { id = 3, type = "fill", origin = "https://example-login.com", @ref = list[0].GetProperty("ref").GetString() }))!.Value;
        wrongOrigin.GetProperty("ok").GetBoolean().Should().BeFalse();
        wrongOrigin.GetProperty("error").GetString().Should().Be("origin_not_allowed");

        var http = (await ext.RequestAsync(new { id = 4, type = "logins", origin = "http://example.com" }))!.Value;
        http.GetProperty("error").GetString().Should().Be("origin_not_allowed");
    }

    [Fact]
    public async Task Locked_vault_reveals_nothing_but_lock_state()
    {
        var ext = await PairAsync();
        await ext.HelloAsync();
        _backend.Locked = true;

        (await ext.RequestAsync(new { id = 1, type = "status" }))!.Value.GetProperty("locked").GetBoolean().Should().BeTrue();
        (await ext.RequestAsync(new { id = 2, type = "logins", origin = "https://example.com" }))!.Value.GetProperty("error").GetString().Should().Be("locked");
    }

    [Fact]
    public async Task Save_and_generate()
    {
        var ext = await PairAsync();
        await ext.HelloAsync();

        var saved = (await ext.RequestAsync(new { id = 1, type = "save", origin = "https://new.example.net", username = "carol", password = "Fake-New-Pw" }))!.Value;
        saved.GetProperty("ok").GetBoolean().Should().BeTrue();
        _backend.Items.Last().Payload.Should().BeEquivalentTo(new WebLogin { Title = "new.example.net", Urls = ["https://new.example.net"], Username = "carol", Password = "Fake-New-Pw" });

        (await ext.RequestAsync(new { id = 2, type = "generate", length = 32 }))!.Value.GetProperty("password").GetString().Should().HaveLength(32);
        (await ext.RequestAsync(new { id = 3, type = "generate", length = 4 }))!.Value.GetProperty("error").GetString().Should().Be("bad_request");
        (await ext.RequestAsync(new { id = 4, type = "delete_everything" }))!.Value.GetProperty("error").GetString().Should().Be("bad_request");
    }

    [Fact]
    public async Task Rejected_pairing_stores_nothing()
    {
        var link = new MemoryLink();
        var approver = new FakeApprover(false);
        var server = Run(link, approver);
        var ext = new FakeExtension(link.Client);

        var reply = await ext.PairAsync();

        reply.GetProperty("t").GetString().Should().Be("error");
        _pairings.Keys.Should().BeEmpty();
        await server;
    }

    [Fact]
    public async Task Bad_pairing_proof_stores_nothing()
    {
        var link = new MemoryLink();
        var server = Run(link, new FakeApprover(true));
        var ext = new FakeExtension(link.Client);

        var reply = await ext.PairAsync(tamperProof: true);

        reply.GetProperty("error").GetString().Should().Be("rejected");
        _pairings.Keys.Should().BeEmpty();
        await server;
    }

    [Fact]
    public async Task Unpaired_client_is_rejected()
    {
        var link = new MemoryLink();
        var server = Run(link, new FakeApprover(true));
        var ext = new FakeExtension(link.Client);

        var reply = await ext.HelloAsync(IpcCrypto.NewPairingId());

        reply.GetProperty("error").GetString().Should().Be("unknown_pairing");
        await server;
    }

    [Fact]
    public async Task Replayed_message_closes_the_session()
    {
        var ext = await PairAsync();
        await ext.HelloAsync();
        await ext.RequestAsync(new { id = 1, type = "status" });

        await ext.SendRaw(ext.LastSentFrame!);

        (await ext.IsClosedAsync()).Should().BeTrue();
    }

    [Fact]
    public async Task Garbage_and_plaintext_requests_are_refused()
    {
        var link = new MemoryLink();
        var server = Run(link, new FakeApprover(true));
        var ext = new FakeExtension(link.Client);
        await ext.SendRaw("not json"u8.ToArray());
        (await ext.Receive()).GetProperty("error").GetString().Should().Be("bad_request");
        await server;

        var link2 = new MemoryLink();
        var server2 = Run(link2, new FakeApprover(true));
        var ext2 = new FakeExtension(link2.Client);
        await ext2.Send(new { id = 1, type = "logins", origin = "https://example.com" });
        (await ext2.Receive()).GetProperty("error").GetString().Should().Be("bad_request");
        await server2;
    }

    /// <summary>Regression (fuzzing, 2026-11-30): invalid UTF-8 inside a JSON string threw InvalidOperationException.</summary>
    [Fact]
    public async Task Invalid_utf8_in_a_field_is_a_bad_request()
    {
        var link = new MemoryLink();
        var server = Run(link, new FakeApprover(true));
        var ext = new FakeExtension(link.Client);
        var frame = "{\"t\":\"pair_init\",\"ext_pub\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"ext_nonce\":\"AAAAAAAAAAA?AAAAAAAAAAA==\"}"u8.ToArray();
        frame[Array.IndexOf(frame, (byte)'?')] = 0xFF;

        await ext.SendRaw(frame);

        (await ext.Receive()).GetProperty("error").GetString().Should().Be("bad_request");
        await server;
    }

    [Fact]
    public void Pairing_gate_allows_one_at_a_time_with_cooldown()
    {
        var time = new ManualTime();
        var gate = new PairingGate(time);

        gate.TryBegin().Should().BeTrue();
        gate.TryBegin().Should().BeFalse("one pending pairing");
        gate.End();
        gate.TryBegin().Should().BeFalse("cooldown");
        time.Now += PairingGate.Cooldown;
        gate.TryBegin().Should().BeTrue();
    }

    private async Task<FakeExtension> PairAsync()
    {
        var pairingLink = new MemoryLink();
        var approver = new FakeApprover(true);
        var pairing = Run(pairingLink, approver, new PairingGate(new ManualTime()));
        var ext = new FakeExtension(pairingLink.Client);
        var done = await ext.PairAsync();
        done.GetProperty("t").GetString().Should().Be("pair_done");
        approver.ShownCode.Should().Be(ext.Code, "the app and the extension show the same words");
        IpcCrypto.VerifyPairProof(ext.PairingKey!, fromExtension: false, done.GetProperty("proof").GetBytesFromBase64()).Should().BeTrue();
        await pairing;
        _pairings.Keys.Should().ContainSingle();

        var sessionLink = new MemoryLink();
        _ = Run(sessionLink, approver);
        return new FakeExtension(sessionLink.Client) { }.WithPairing(ext);
    }

    private Task Run(MemoryLink link, IPairingApprover approver, PairingGate? gate = null) =>
        Task.Run(async () =>
        {
            await new IpcConnection(link.Server, _backend, _pairings, approver, gate ?? new PairingGate(new ManualTime())).RunAsync(CancellationToken.None);
            ((MemoryLink.End)link.Server).Close();
        });
}

internal sealed class ManualTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 11, 30, 0, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

internal static class FakeExtensionExtensions
{
    public static FakeExtension WithPairing(this FakeExtension target, FakeExtension source)
    {
        typeof(FakeExtension).GetProperty(nameof(FakeExtension.PairingId))!.SetValue(target, source.PairingId);
        typeof(FakeExtension).GetProperty(nameof(FakeExtension.PairingKey))!.SetValue(target, source.PairingKey);
        return target;
    }
}
