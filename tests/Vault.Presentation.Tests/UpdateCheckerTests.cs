using System.Net;
using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;
using Vault.Core.Updates;
using Vault.Presentation.Services;

namespace Vault.Presentation.Tests;

public class UpdateCheckerTests
{
    private const string Url = "https://updates.example.test/nxtvault/manifest.json";
    private static readonly Version s_current = new(1, 0, 0);

    private readonly byte[] _privateKey;
    private readonly byte[] _publicKey;

    public UpdateCheckerTests()
    {
        var parameters = new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport };
        using var key = Key.Create(SignatureAlgorithm.Ed25519, in parameters);
        _privateKey = key.Export(KeyBlobFormat.RawPrivateKey);
        _publicKey = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
    }

    private static byte[] Manifest(string version = "1.2.0", string url = "https://downloads.example.test/NxtVault-1.2.0-win-x64.msi", string product = "NxtVault") =>
        Encoding.UTF8.GetBytes($$"""{"product":"{{product}}","version":"{{version}}","url":"{{url}}","sha256":"{{new string('a', 64)}}","published":"2026-12-01T00:00:00Z"}""");

    private UpdateChecker Checker(byte[] manifest, byte[] signature, Action<HttpRequestMessage>? seen = null) =>
        new(new HttpClient(new StubHandler(manifest, Encoding.ASCII.GetBytes(Convert.ToBase64String(signature)), seen)), new UpdateFeed(new Uri(Url), _publicKey));

    [Fact]
    public async Task Newer_signed_release_is_reported()
    {
        var manifest = Manifest();
        var requests = new List<HttpRequestMessage>();

        var result = await Checker(manifest, UpdateVerifier.Sign(manifest, _privateKey), requests.Add).CheckAsync(s_current, enabled: true, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(UpdateCheckOutcome.UpdateAvailable);
        result.Manifest!.Version.Should().Be(new Version(1, 2, 0));
        requests.Should().HaveCount(2).And.OnlyContain(r => r.Method == HttpMethod.Get && r.Content == null && r.RequestUri!.Scheme == "https");
    }

    [Fact]
    public async Task Disabled_by_default_and_sends_nothing()
    {
        var requests = new List<HttpRequestMessage>();
        new AppSettings().CheckForUpdates.Should().BeFalse();

        var result = await Checker(Manifest(), new byte[64], requests.Add).CheckAsync(s_current, enabled: false, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(UpdateCheckOutcome.Disabled);
        requests.Should().BeEmpty();
    }

    [Fact]
    public async Task Unconfigured_build_never_connects()
    {
        var checker = new UpdateChecker(new HttpClient(new StubHandler([], [], _ => throw new InvalidOperationException("no network"))), UpdateFeed.None);
        (await checker.CheckAsync(s_current, enabled: true, TestContext.Current.CancellationToken)).Outcome.Should().Be(UpdateCheckOutcome.NotConfigured);
    }

    [Fact]
    public async Task Bad_signatures_and_tampering_are_rejected()
    {
        var manifest = Manifest();
        var signature = UpdateVerifier.Sign(manifest, _privateKey);
        var tampered = Manifest(url: "https://evil.example.test/NxtVault.msi");
        var flipped = (byte[])signature.Clone();
        flipped[0] ^= 1;

        (await Checker(tampered, signature).CheckAsync(s_current, true, TestContext.Current.CancellationToken)).Outcome.Should().Be(UpdateCheckOutcome.Failed);
        (await Checker(manifest, flipped).CheckAsync(s_current, true, TestContext.Current.CancellationToken)).Outcome.Should().Be(UpdateCheckOutcome.Failed);

        var otherKeySig = UpdateVerifier.Sign(manifest, RandomNumberGenerator.GetBytes(32));
        (await Checker(manifest, otherKeySig).CheckAsync(s_current, true, TestContext.Current.CancellationToken)).Outcome.Should().Be(UpdateCheckOutcome.Failed);
    }

    [Theory]
    [InlineData("1.0.0")]
    [InlineData("0.9.9")]
    public async Task Same_or_older_versions_are_not_offered(string version)
    {
        var manifest = Manifest(version);
        (await Checker(manifest, UpdateVerifier.Sign(manifest, _privateKey)).CheckAsync(s_current, true, TestContext.Current.CancellationToken))
            .Outcome.Should().Be(UpdateCheckOutcome.UpToDate);
    }

    [Theory]
    [InlineData("http://downloads.example.test/x.msi", "NxtVault")]
    [InlineData("https://user:pw@downloads.example.test/x.msi", "NxtVault")]
    [InlineData("https://downloads.example.test/x.msi", "OtherProduct")]
    public void Signed_but_invalid_contents_are_rejected(string url, string product)
    {
        var manifest = Manifest(url: url, product: product);
        UpdateVerifier.Verify(manifest, UpdateVerifier.Sign(manifest, _privateKey), _publicKey).Should().BeNull();
    }

    [Fact]
    public void Signature_is_domain_separated()
    {
        var manifest = Manifest();
        var parameters = new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None };
        using var key = Key.Import(SignatureAlgorithm.Ed25519, _privateKey, KeyBlobFormat.RawPrivateKey, in parameters);
        var rawSignature = SignatureAlgorithm.Ed25519.Sign(key, manifest);

        UpdateVerifier.Verify(manifest, rawSignature, _publicKey).Should().BeNull("a signature over the bare bytes is not a manifest signature");
    }

    [Fact]
    public async Task Oversized_responses_are_refused()
    {
        var huge = new byte[UpdateVerifier.MaxManifestBytes + 1];
        (await Checker(huge, new byte[64]).CheckAsync(s_current, true, TestContext.Current.CancellationToken)).Outcome.Should().Be(UpdateCheckOutcome.Failed);
    }

    private sealed class StubHandler(byte[] manifest, byte[] signature, Action<HttpRequestMessage>? seen) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            seen?.Invoke(request);
            var body = request.RequestUri!.AbsoluteUri.EndsWith(".sig", StringComparison.Ordinal) ? signature : manifest;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) });
        }
    }
}
