using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Vault.Core.Ipc;
using Vault.Ipc.Windows;
using Vault.NativeHost;

namespace Vault.Ipc.Tests;

public class PipeIntegrationTests
{
    private static string UniqueName() => "NxtVault.Test." + Guid.NewGuid().ToString("N");

    [Fact]
    public async Task Trusted_client_reaches_the_protocol_and_unpaired_hello_is_refused()
    {
        var name = UniqueName();
        var pairings = new MemoryPairings();
        await using var server = new PipeServer(name, path => ProcessIdentity.SamePath(path, Environment.ProcessPath), (stream, token) =>
            new IpcConnection(new StreamFrameTransport(stream), new FakeBackend(), pairings, new FakeApprover(true), new PairingGate(TimeProvider.System)).RunAsync(token));
        server.Start();

        await using var client = await PipeConnector.ConnectAsync(name, path => ProcessIdentity.SamePath(path, Environment.ProcessPath), TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        client.Should().NotBeNull();
        var ext = new FakeExtension(new StreamFrameTransport(client!));

        var reply = await ext.HelloAsync(IpcCrypto.NewPairingId());

        reply.GetProperty("error").GetString().Should().Be("unknown_pairing");
        server.RejectedClients.Should().Be(0);
    }

    [Fact]
    public async Task Untrusted_client_is_disconnected_before_any_data()
    {
        var name = UniqueName();
        var handled = false;
        await using var server = new PipeServer(name, _ => false, (_, _) =>
        {
            handled = true;
            return Task.CompletedTask;
        });
        server.Start();

        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(5000, TestContext.Current.CancellationToken);
        var buffer = new byte[4];
        var read = await client.ReadAsync(buffer, TestContext.Current.CancellationToken);

        read.Should().Be(0, "the server hangs up on untrusted clients");
        handled.Should().BeFalse();
        await WaitUntil(() => server.RejectedClients == 1);
    }

    [Fact]
    public async Task Pipe_squatting_is_detected()
    {
        var name = UniqueName();
        await using var squatter = new PipeServer(name, _ => true, (_, _) => Task.CompletedTask);
        squatter.Start();

        await using var real = new PipeServer(name, _ => true, (_, _) => Task.CompletedTask);
        var act = real.Start;
        act.Should().Throw<PipeOwnershipException>();
    }

    [Fact]
    public async Task Host_refuses_a_server_that_is_not_the_app()
    {
        var name = UniqueName();
        await using var server = new PipeServer(name, _ => true, (_, token) => Task.Delay(1000, token));
        server.Start();

        var client = await PipeConnector.ConnectAsync(name, _ => false, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        client.Should().BeNull();
    }

    [Fact]
    public void Pipe_acl_allows_only_the_current_user_and_denies_network()
    {
        using var me = WindowsIdentity.GetCurrent();
        var rules = PipeServer.Security().GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();

        rules.Where(r => r.AccessControlType == AccessControlType.Allow).Should().ContainSingle()
            .Which.IdentityReference.Should().Be(me.User);
        rules.Should().ContainSingle(r => r.AccessControlType == AccessControlType.Deny
            && r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.NetworkSid, null)));
        PipeServer.Security().AreAccessRulesProtected.Should().BeTrue("no inherited access");
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (var i = 0; i < 100 && !condition(); i++)
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        condition().Should().BeTrue();
    }
}

public class NativeHostTests
{
    [Fact]
    public async Task Relays_frames_unchanged_to_the_app()
    {
        using var browserIn = new MemoryStream();
        await Framing.WriteAsync(browserIn, "{\"t\":\"hello\"}"u8.ToArray(), TestContext.Current.CancellationToken);
        await Framing.WriteAsync(browserIn, "{\"t\":\"msg\",\"seq\":1}"u8.ToArray(), TestContext.Current.CancellationToken);
        browserIn.Position = 0;
        using var toApp = new MemoryStream();
        using var pipe = new SplitStream(new BlockingEmptyStream(), toApp);
        using var browserOut = new MemoryStream();
        using var cancel = new CancellationTokenSource();

        var code = await Program.RelayAsync(browserIn, browserOut, pipe, cancel);

        code.Should().Be(0);
        toApp.Position = 0;
        (await Framing.ReadAsync(toApp, TestContext.Current.CancellationToken)).Should().Equal("{\"t\":\"hello\"}"u8.ToArray());
        (await Framing.ReadAsync(toApp, TestContext.Current.CancellationToken)).Should().Equal("{\"t\":\"msg\",\"seq\":1}"u8.ToArray());
    }

    [Fact]
    public async Task Oversized_browser_frame_stops_the_relay()
    {
        using var browserIn = new MemoryStream([0xFF, 0xFF, 0x00, 0x00, 1, 2, 3]);
        using var toApp = new MemoryStream();
        using var pipe = new SplitStream(new BlockingEmptyStream(), toApp);
        using var browserOut = new MemoryStream();
        using var cancel = new CancellationTokenSource();

        var code = await Program.RelayAsync(browserIn, browserOut, pipe, cancel);

        code.Should().Be(5);
        toApp.Length.Should().Be(0, "nothing is forwarded");
    }

    [Fact]
    public void Config_allows_only_listed_extension_origins()
    {
        var dir = Path.Combine(Path.GetTempPath(), "nxtvault-host-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            HostConfig.Load(dir).AllowedOrigins.Should().BeEmpty("no config, nothing allowed");

            File.WriteAllText(Path.Combine(dir, HostConfig.FileName), "{\"allowedOrigins\":[\"chrome-extension://abcdefghijklmnopabcdefghijklmnop/\",\"https://evil.example/\",42],\"appPath\":\"C:\\\\Vault\\\\Vault.App.exe\"}");
            var config = HostConfig.Load(dir);
            config.AllowedOrigins.Should().Equal("chrome-extension://abcdefghijklmnopabcdefghijklmnop/");
            config.AppPath.Should().Be("C:\\Vault\\Vault.App.exe");

            File.WriteAllText(Path.Combine(dir, HostConfig.FileName), "{ not json");
            HostConfig.Load(dir).AllowedOrigins.Should().BeEmpty();
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>Reads from one stream, writes to another.</summary>
    private sealed class SplitStream(Stream read, Stream write) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => write.Flush();

        public override int Read(byte[] buffer, int offset, int count) => read.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => read.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => write.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => write.WriteAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    /// <summary>A read side that never produces data until cancelled (an idle app).</summary>
    private sealed class BlockingEmptyStream : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
