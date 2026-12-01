namespace Vault.Ipc.Tests;

public class PublicSuffixTests
{
    [Theory]
    [InlineData("example.com", "example.com")]
    [InlineData("www.example.com", "example.com")]
    [InlineData("a.b.login.example.com", "example.com")]
    [InlineData("www.example.co.uk", "example.co.uk")]
    [InlineData("example.co.uk", "example.co.uk")]
    [InlineData("alice.github.io", "alice.github.io")]
    [InlineData("WWW.Example.COM.", "example.com")]
    [InlineData("m\u00fcnchen.de", "xn--mnchen-3ya.de")]
    [InlineData("co.uk", null)]
    [InlineData("github.io", null)]
    [InlineData("com", null)]
    [InlineData("", null)]
    [InlineData("bad..host", null)]
    public void Registrable_domains(string host, string? expected)
    {
        PublicSuffixList.Default.GetRegistrableDomain(host).Should().Be(expected);
    }

    [Fact]
    public void Wildcard_and_exception_rules()
    {
        var list = new PublicSuffixList(new StringReader("// test\nck\n*.ck\n!www.ck\ncom\n"));
        list.GetRegistrableDomain("a.b.ck").Should().Be("a.b.ck", "*.ck makes b.ck a public suffix");
        list.GetRegistrableDomain("b.ck").Should().BeNull();
        list.GetRegistrableDomain("www.ck").Should().Be("www.ck", "exception rule");
        list.GetRegistrableDomain("x.www.ck").Should().Be("www.ck");
        list.GetRegistrableDomain("unknown-tld").Should().BeNull("default rule *: a single label is a suffix");
        list.GetRegistrableDomain("a.unknown-tld").Should().Be("a.unknown-tld");
    }

    [Fact]
    public void Embedded_list_is_loaded()
    {
        PublicSuffixList.Default.RuleCount.Should().BeGreaterThan(9000);
    }
}

public class OriginPolicyTests
{
    [Theory]
    [InlineData("https://example.com", "example.com")]
    [InlineData("https://login.Example.com:8443", "login.example.com")]
    [InlineData("https://192.0.2.1", "192.0.2.1")]
    [InlineData("https://[2001:db8::5]", "2001:db8::5")]
    public void Valid_origins(string origin, string host)
    {
        OriginPolicy.ParseOrigin(origin).Should().Be(host);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://example.com")]
    [InlineData("https://example.com/")]
    [InlineData("https://example.com/login")]
    [InlineData("https://example.com?x=1")]
    [InlineData("https://example.com#x")]
    [InlineData("https://user@example.com")]
    [InlineData("https://")]
    [InlineData("chrome-extension://abc")]
    [InlineData("file:///C:/x")]
    [InlineData("https://exa mple.com")]
    [InlineData("https://example.com%2f.evil.com")]
    public void Invalid_origins(string? origin)
    {
        OriginPolicy.ParseOrigin(origin).Should().BeNull();
    }

    [Theory]
    [InlineData("https://www.example.com/login", "login.example.com", true)]
    [InlineData("example.com", "example.com", true)]
    [InlineData("https://example.com", "accounts.example.com", true)]
    [InlineData("http://example.com", "example.com", false)]
    [InlineData("https://example.com", "examp1e.com", false)]
    [InlineData("https://example.com", "example.com.evil.net", false)]
    [InlineData("https://example.com", "evil-example.com", false)]
    [InlineData("https://alice.github.io", "bob.github.io", false)]
    [InlineData("https://example.co.uk", "other.co.uk", false)]
    [InlineData("https://192.0.2.1/admin", "192.0.2.1", true)]
    [InlineData("https://192.0.2.1", "192.0.2.2", false)]
    [InlineData("ftp://example.com", "example.com", false)]
    [InlineData("javascript:alert(1)", "example.com", false)]
    public void Item_matching(string itemUrl, string originHost, bool expected)
    {
        OriginPolicy.Matches([itemUrl], originHost).Should().Be(expected);
    }

    /// <summary>Regression (fuzzing, 2026-11-30): bytes CE 74 61 70 made Uri.IdnHost throw UriFormatException.</summary>
    [Fact]
    public void Unconvertible_hosts_do_not_throw()
    {
        var text = System.Text.Encoding.UTF8.GetString([0xCE, 0x74, 0x61, 0x70]);

        FluentActions.Invoking(() => OriginPolicy.Matches([text], "example.com")).Should().NotThrow();
        OriginPolicy.Matches([text], "example.com").Should().BeFalse();
        OriginPolicy.ParseOrigin("https://" + text).Should().BeNull();
    }

    [Fact]
    public void A_public_suffix_origin_matches_nothing()
    {
        OriginPolicy.Matches(["https://github.io"], "github.io").Should().BeFalse();
    }
}
