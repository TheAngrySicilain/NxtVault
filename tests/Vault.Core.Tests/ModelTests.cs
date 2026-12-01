using System.Net;
using System.Text;
using Vault.Core.Model;
using Vault.Core.Search;

namespace Vault.Core.Tests;

public class IpEntryTests
{
    [Theory]
    [InlineData("10.0.4.17", "10.0.4.17", IpKind.V4)]
    [InlineData(" 192.168.1.1 ", "192.168.1.1", IpKind.V4)]
    [InlineData("2001:DB8:0:0::5", "2001:db8::5", IpKind.V6)]
    [InlineData("::ffff:10.0.0.1", "10.0.0.1", IpKind.V4)]
    [InlineData("10.0.4.0/24", "10.0.4.0/24", IpKind.CidrV4)]
    [InlineData("0.0.0.0/0", "0.0.0.0/0", IpKind.CidrV4)]
    [InlineData("2001:db8::/32", "2001:db8::/32", IpKind.CidrV6)]
    [InlineData("10.0.4.17/32", "10.0.4.17/32", IpKind.CidrV4)]
    public void Valid_inputs_are_normalized(string input, string expected, IpKind kind)
    {
        IpEntry.TryParse(input, out var entry).Should().BeTrue();
        entry!.Value.Should().Be(expected);
        entry.Kind.Should().Be(kind);
    }

    [Theory]
    [InlineData("")]
    [InlineData("10.1")]               // short form .NET would accept
    [InlineData("0x0A.0.0.1")]         // hex form
    [InlineData("010.0.0.1")]          // octal-looking leading zero
    [InlineData("10.0.0.256")]
    [InlineData("10.0.0.1.5")]
    [InlineData("10.0.4.1/24")]        // host bits set
    [InlineData("10.0.4.0/33")]
    [InlineData("10.0.4.0/024")]
    [InlineData("10.0.4.0/")]
    [InlineData("fe80::1%eth0")]       // zone id
    [InlineData("[2001:db8::1]")]
    [InlineData("example.com")]
    [InlineData("1.2.3.4 ; rm -rf")]
    public void Ambiguous_or_invalid_inputs_are_rejected(string input)
    {
        IpEntry.TryParse(input, out var entry).Should().BeFalse();
        entry.Should().BeNull();
    }

    [Fact]
    public void Overlong_input_is_rejected()
    {
        IpEntry.TryParse(new string('1', 100), out _).Should().BeFalse();
    }

    [Fact]
    public void Matching_and_containment()
    {
        var range = IpEntry.Parse("10.0.4.0/24");
        var single = IpEntry.Parse("10.0.4.17");

        range.Matches(IPAddress.Parse("10.0.4.200")).Should().BeTrue();
        range.Matches(IPAddress.Parse("10.0.5.1")).Should().BeFalse();
        single.Matches(IPAddress.Parse("::ffff:10.0.4.17")).Should().BeTrue();
        single.IsWithin(IPNetwork.Parse("10.0.0.0/16")).Should().BeTrue();
        IpEntry.Parse("10.0.4.0/25").IsWithin(IPNetwork.Parse("10.0.4.0/24")).Should().BeTrue();
        IpEntry.Parse("10.0.0.0/8").IsWithin(IPNetwork.Parse("10.0.4.0/24")).Should().BeFalse();
        IpEntry.Parse("2001:db8::5").IsWithin(IPNetwork.Parse("10.0.0.0/8")).Should().BeFalse();
    }
}

public class PayloadSerializerTests
{
    public static TheoryData<ItemPayload> AllTypes() =>
    [
        new WebLogin { Title = "Example", Urls = ["https://example.test/login"], Username = "alice", Password = "Fake-P@ss-1", TotpSecret = "JBSWY3DPEHPK3PXP", Tags = ["work"] },
        new ServerLogin { Title = "prod db", Hostname = "db01.example.test", IpAddresses = [IpEntry.Parse("10.0.4.17", "private")], Port = 22, Protocol = ServerProtocol.Ssh, Username = "root", Password = "Fake-Root-Pw", Environment = "prod" },
        new SshKey { Title = "deploy", PrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----", Passphrase = "fake", KeyType = "ed25519", Fingerprint = "SHA256:fake" },
        new ApiKey { Title = "Stripe test", Service = "stripe", KeyId = "pk_fake", Secret = "sk_test_FAKE", Scopes = ["read", "write"], ExpiresAt = DateTimeOffset.Parse("2027-01-01T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture), AllowedIps = [IpEntry.Parse("203.0.113.0/24")] },
        new SecureNote { Title = "note", Body = "multi\nlineé \"quoted\"" },
        new DatabaseCredential { Title = "pg", Engine = "postgres", Host = "pg.example.test", IpAddresses = [IpEntry.Parse("2001:db8::5")], Port = 5432, Database = "app", Username = "app", Password = "Fake-Db-Pw", ConnectionString = "Host=pg;Password=Fake" },
    ];

    [Theory]
    [MemberData(nameof(AllTypes))]
    public void Every_payload_type_round_trips(ItemPayload payload)
    {
        payload = payload with { Meta = new ItemMeta { CreatedAt = DateTimeOffset.FromUnixTimeMilliseconds(1_700_000_000_000), ModifiedAt = DateTimeOffset.FromUnixTimeMilliseconds(1_700_000_001_000) } };

        using var json = PayloadSerializer.Serialize(payload);
        var back = PayloadSerializer.Deserialize(payload.Type, json.ReadOnlySpan);

        back.Should().BeEquivalentTo(payload, o => o.RespectingRuntimeTypes());
        back.GetType().Should().Be(payload.GetType());
    }

    [Fact]
    public void Computed_members_are_not_serialized()
    {
        using var json = PayloadSerializer.Serialize(new WebLogin { Title = "t" });
        var text = Encoding.UTF8.GetString(json.ReadOnlySpan);

        text.Should().NotContain("\"type\"").And.NotContain("searchable").And.NotContain("directAddresses");
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("{\"title\":\"a\",}")]
    [InlineData("{/*c*/\"title\":\"a\"}")]
    [InlineData("{\"ipAddresses\":[{\"value\":\"10.1\"}]}")]
    [InlineData("{\"ipAddresses\":[\"10.0.0.1\"]}")]
    [InlineData("{\"port\":\"22\"}")]
    [InlineData("{\"protocol\":\"Telnet\"}")]
    public void Malformed_payloads_fail_without_echoing_content(string json)
    {
        var act = () => PayloadSerializer.Deserialize(ItemType.ServerLogin, Encoding.UTF8.GetBytes(json));
        act.Should().Throw<VaultFormatException>().Which.Message.Should().NotContain("10.");
    }

    [Fact]
    public void Deeply_nested_json_is_rejected()
    {
        var json = "{\"title\":\"x\",\"z\":" + new string('[', 100) + new string(']', 100) + "}";
        var act = () => PayloadSerializer.Deserialize(ItemType.SecureNote, Encoding.UTF8.GetBytes(json));
        act.Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Unknown_type_is_rejected()
    {
        var act = () => PayloadSerializer.Deserialize((ItemType)99, "{}"u8);
        act.Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Host_and_link_round_trip()
    {
        var host = new Host { Id = Guid.NewGuid(), Label = "prod-db-01", Hostname = "db01.example.test", Addresses = [IpEntry.Parse("10.0.4.17"), IpEntry.Parse("2001:db8::5", "public")], DefaultPort = 22 };
        var link = new HostLink(Guid.NewGuid(), host.Id) { Port = 2222, Username = "deploy", Role = "target" };

        using var hj = PayloadSerializer.SerializeHost(host);
        using var lj = PayloadSerializer.SerializeLink(link);

        PayloadSerializer.DeserializeHost(hj.ReadOnlySpan).Should().BeEquivalentTo(host);
        PayloadSerializer.DeserializeLink(lj.ReadOnlySpan).Should().Be(link);
    }

    [Fact]
    public void Secret_buffer_writer_wipes_grown_buffers()
    {
        using var writer = new SecretBufferWriter();
        var first = writer.GetSpan(10);
        first[0] = 0xAA;
        writer.Advance(1);
        writer.GetSpan(5000); // forces growth
        writer.WrittenCount.Should().Be(1);
        using var result = writer.ToSecretBuffer();
        result.ReadOnlySpan.ToArray().Should().Equal([0xAA]);
    }
}

public class VaultIndexTests
{
    private static VaultItem Item(ItemPayload p) => new(Guid.NewGuid(), p);

    [Fact]
    public void Free_text_searches_visible_fields_only()
    {
        using var index = new VaultIndex();
        var login = Item(new WebLogin { Title = "GitHub", Urls = ["https://github.example.test"], Username = "alice", Password = "SuperSecretFake" });
        index.Upsert(login);

        index.Search("github").Should().ContainSingle(h => h.ItemId == login.Id);
        index.Search("ALICE").Should().ContainSingle();
        index.Search("SuperSecret").Should().BeEmpty("passwords are never searchable");
        index.Search("   ").Should().BeEmpty();
    }

    [Fact]
    public void Ip_and_cidr_search_cover_items_ranges_and_linked_hosts()
    {
        using var index = new VaultIndex();
        var server = Item(new ServerLogin { Title = "db", IpAddresses = [IpEntry.Parse("10.0.4.17")] });
        var api = Item(new ApiKey { Title = "api", AllowedIps = [IpEntry.Parse("10.0.4.0/24")] });
        var sshKey = Item(new SshKey { Title = "key" });
        var other = Item(new ServerLogin { Title = "other", IpAddresses = [IpEntry.Parse("192.168.1.1")] });
        var host = new Host { Id = Guid.NewGuid(), Label = "prod-db-01", Hostname = "db01.example.test", Addresses = [IpEntry.Parse("10.0.4.17"), IpEntry.Parse("2001:db8::5")] };
        foreach (var i in new[] { server, api, sshKey, other })
        {
            index.Upsert(i);
        }

        index.Upsert(host);
        index.Link(sshKey.Id, host.Id);

        index.Search("10.0.4.17").Select(h => h.ItemId).Should().BeEquivalentTo([server.Id, api.Id, sshKey.Id]);
        index.Search("10.0.4.17").Single(h => h.ItemId == sshKey.Id).ViaHostId.Should().Be(host.Id);
        index.Search("10.0.4.0/24").Select(h => h.ItemId).Should().BeEquivalentTo([server.Id, api.Id, sshKey.Id]);
        index.Search("10.0.0.0/8").Select(h => h.ItemId).Should().BeEquivalentTo([server.Id, api.Id, sshKey.Id]);
        index.Search("2001:db8::/32").Select(h => h.ItemId).Should().BeEquivalentTo([sshKey.Id]);
        index.Search("192.168.0.0/16").Select(h => h.ItemId).Should().BeEquivalentTo([other.Id]);
        index.Search("prod-db").Select(h => h.ItemId).Should().BeEquivalentTo([sshKey.Id], "host label matches reach linked items");
        index.FindHosts("10.0.4.17").Should().Equal(host.Id);
        index.ItemsForHost(host.Id).Should().Equal(sshKey.Id);
    }

    [Fact]
    public void Trashed_items_are_hidden_unless_requested()
    {
        using var index = new VaultIndex();
        var trashed = Item(new WebLogin { Title = "old", Meta = new ItemMeta { DeletedAt = DateTimeOffset.UnixEpoch } });
        index.Upsert(trashed);

        index.Search("old").Should().BeEmpty();
        index.Search("old", includeDeleted: true).Should().ContainSingle();
    }

    [Fact]
    public void Duplicate_addresses_are_reported()
    {
        using var index = new VaultIndex();
        var a = Item(new ServerLogin { Title = "a", IpAddresses = [IpEntry.Parse("10.0.4.17")] });
        var b = Item(new ServerLogin { Title = "b", IpAddresses = [IpEntry.Parse("10.0.4.18")] });
        var host = new Host { Id = Guid.NewGuid(), Label = "h", Addresses = [IpEntry.Parse("10.0.4.17")] };
        index.Upsert(a);
        index.Upsert(b);
        index.Upsert(host);

        var duplicates = index.FindDuplicateAddresses();

        duplicates.Should().ContainSingle().Which.Value.Should().Be("10.0.4.17");
        duplicates[0].HostIds.Should().Equal(host.Id);
        duplicates[0].ItemIds.Should().Equal(a.Id);
    }

    [Fact]
    public void Clear_drops_everything()
    {
        var index = new VaultIndex();
        index.Upsert(Item(new SecureNote { Title = "x" }));
        index.Dispose();

        index.ItemCount.Should().Be(0);
        index.Search("x").Should().BeEmpty();
    }
}
