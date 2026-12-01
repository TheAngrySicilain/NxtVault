using System.Text;
using Vault.Import.Ssh;

namespace Vault.Import.Tests;

public class SshKeyParserTests
{
    [Theory]
    [InlineData("ssh/id_ed25519_fake", "ed25519", "SHA256:WtKECZRHtbqIygXgq/7rnb8jMp6h902nAYaTa6oh9WM", true)]
    [InlineData("ssh/id_ed25519_fake.pub", "ed25519", "SHA256:WtKECZRHtbqIygXgq/7rnb8jMp6h902nAYaTa6oh9WM", false)]
    [InlineData("ssh/fake_putty.ppk", "ed25519", "SHA256:WtKECZRHtbqIygXgq/7rnb8jMp6h902nAYaTa6oh9WM", true)]
    [InlineData("ssh/id_rsa_fake.pem", "rsa", "SHA256:uezi6Z9qby/ceBX9kzzQHD17unPwqQXBUC0gV+ibQbM", true)]
    [InlineData("ssh/id_ecdsa_fake.pem", "ecdsa", "SHA256:2nmsVw98d75XEiaP+k3/sg4/CQJ0e1QDRXPyWgDlTR0", true)]
    [InlineData("ssh/id_ed25519_fake_encrypted", "ed25519", "SHA256:J9AU4gcavJOhyKHuJhauv3R6mGsXDantETmHwAnjWF4", true)]
    public void Fingerprints_match_ssh_keygen(string file, string keyType, string fingerprint, bool hasPrivate)
    {
        var bytes = Fixture.Bytes(file);
        SshKeyParser.LooksLikeKey(bytes).Should().BeTrue();

        var key = SshKeyParser.Parse(bytes, file);

        key.KeyType.Should().Be(keyType);
        key.Fingerprint.Should().Be(fingerprint);
        (key.PrivateKey is not null).Should().Be(hasPrivate);
        key.Title.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void Encrypted_openssh_key_is_flagged_and_stored_verbatim()
    {
        var text = Fixture.Text("ssh/id_ed25519_fake_encrypted");
        var key = SshKeyParser.Parse(Encoding.ASCII.GetBytes(text), "id_ed25519_fake_encrypted");

        key.Notes.Should().Contain("passphrase-protected");
        key.PrivateKey!.Replace("\r\n", "\n", StringComparison.Ordinal).Trim().Should().Be(text.Replace("\r\n", "\n", StringComparison.Ordinal).Trim());
    }

    [Theory]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\n!!!notbase64!!!\n-----END OPENSSH PRIVATE KEY-----")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA/////w==\n-----END OPENSSH PRIVATE KEY-----")]
    [InlineData("ssh-ed25519 AAAAC3NzaC1yc2E= mismatched")]
    [InlineData("ssh-ed25519")]
    [InlineData("PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 99\nAAAA")]
    [InlineData("hello\nworld")]
    public void Malformed_keys_are_rejected(string text)
    {
        var act = () => SshKeyParser.Parse(Encoding.ASCII.GetBytes(text), "bad");
        act.Should().Throw<ImportFormatException>();
    }

    /// <summary>Regression (fuzzing, 2026-11-30): EC PEM with an unknown curve OID threw PlatformNotSupportedException.</summary>
    [Fact]
    public void Unknown_ec_curve_is_kept_without_fingerprint()
    {
        var key = SshKeyParser.Parse(Fixture.Bytes("regressions/sshkey-unknown-ec-curve.pem"), "x.pem");

        key.KeyType.Should().Be("ecdsa");
        key.Fingerprint.Should().BeNull();
        key.PrivateKey.Should().NotBeNull();
    }

    /// <summary>Regression (fuzzing, 2026-11-30): overlapping BEGIN/END markers caused ArgumentOutOfRangeException.</summary>
    [Fact]
    public void Overlapping_markers_are_a_format_error()
    {
        var act = () => SshKeyParser.Parse(Fixture.Bytes("regressions/sshkey-argument-out-of-range.bin"), "x");
        act.Should().Throw<ImportFormatException>();
    }

    [Fact]
    public void Oversized_key_file_is_rejected()
    {
        var act = () => SshKeyParser.Parse(new byte[ImportLimits.MaxSshKeyFileBytes + 1], "big");
        act.Should().Throw<ImportFormatException>();
    }
}

public class SshConfigTests
{
    [Fact]
    public void Parses_hosts_skipping_wildcards_match_and_include()
    {
        var entries = SshConfigParser.Parse(Fixture.Bytes("ssh_config"));

        entries.Select(e => e.Alias).Should().Equal("prod-db-01", "db01", "bastion");
        var prod = entries[0];
        (prod.HostName, prod.Port, prod.User).Should().Be(("10.0.4.17", 2222, "deploy"));
        prod.IdentityFiles.Should().Equal("~/.ssh/id_ed25519_fake");
        entries[2].IdentityFiles.Should().Equal("C:\\Users\\fake\\.ssh\\missing_key");
    }

    [Fact]
    public void Builds_hosts_and_links_to_known_keys()
    {
        var keyId = Guid.NewGuid();
        var result = SshConfigParser.ToImport(SshConfigParser.Parse(Fixture.Bytes("ssh_config")), new Dictionary<string, Guid> { ["id_ed25519_fake"] = keyId });

        result.Hosts.Should().HaveCount(3);
        var prod = result.Hosts[0];
        prod.Addresses.Single().Value.Should().Be("10.0.4.17");
        prod.Hostname.Should().BeNull();
        prod.DefaultPort.Should().Be(2222);
        result.Hosts[2].Hostname.Should().Be("bastion.example.test");
        result.Links.Should().HaveCount(2).And.OnlyContain(l => l.ItemId == keyId && l.Username == "deploy");
        result.Warnings.Should().ContainSingle(w => w.Contains("missing_key", StringComparison.Ordinal));
    }

    [Fact]
    public void Invalid_port_is_rejected()
    {
        var act = () => SshConfigParser.Parse("Host x\n  Port 99999\n"u8.ToArray());
        act.Should().Throw<ImportFormatException>();
    }
}

public class ShredderTests
{
    [Fact]
    public void Overwrites_then_deletes()
    {
        var path = Path.Combine(Path.GetTempPath(), "nxtvault-shred-" + Guid.NewGuid().ToString("N") + ".csv");
        File.WriteAllText(path, "name,password\nx,Fake-Secret");

        SourceFileShredder.OverwriteAndDelete(path);

        File.Exists(path).Should().BeFalse();
        FluentActions.Invoking(() => SourceFileShredder.OverwriteAndDelete(path)).Should().NotThrow("missing files are ignored");
    }
}
