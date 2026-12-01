using System.Text.RegularExpressions;
using Vault.Core.Crypto;

namespace Vault.Core.Tests;

public partial class SecretKeyCodecTests
{
    // Fixed key so typo-detection assertions are deterministic.
    private static readonly byte[] s_fixedKey = Convert.FromHexString("00112233445566778899aabbccddeeff");

    [Fact]
    public void Format_is_six_groups_of_five_and_round_trips()
    {
        using var key = SecretKeyCodec.Generate();
        var text = SecretKeyCodec.Format(key);

        Shape().IsMatch(text).Should().BeTrue(text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
        SecretKeyCodec.TryParse(text, out var parsed).Should().BeTrue();
        using (parsed)
        {
            parsed!.ReadOnlySpan.ToArray().Should().Equal(key.ReadOnlySpan.ToArray());
        }
    }

    [Fact]
    public void Parsing_is_forgiving_about_case_spacing_and_crockford_lookalikes()
    {
        using var key = SecretKeyCodec.Generate();
        var text = SecretKeyCodec.Format(key);
        var body = text[SecretKeyCodec.Prefix.Length..];
        var sloppy = "  nv1-" + body.ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal).Replace('1', 'l').Replace('0', 'o') + " ";

        SecretKeyCodec.TryParse(sloppy, out var parsed).Should().BeTrue();
        using (parsed)
        {
            parsed!.ReadOnlySpan.ToArray().Should().Equal(key.ReadOnlySpan.ToArray());
        }

        SecretKeyCodec.TryParse(text.Replace("NV1-", string.Empty, StringComparison.Ordinal), out var noPrefix).Should().BeTrue();
        noPrefix!.Dispose();
    }

    [Fact]
    public void Any_single_character_typo_is_detected()
    {
        using var key = SecretBuffer.CopyOf(s_fixedKey);
        var compact = SecretKeyCodec.Format(key)[SecretKeyCodec.Prefix.Length..].Replace("-", string.Empty, StringComparison.Ordinal);
        const string alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

        for (var position = 0; position < compact.Length; position++)
        {
            foreach (var replacement in alphabet)
            {
                if (replacement == compact[position])
                {
                    continue;
                }

                var typo = compact[..position] + replacement + compact[(position + 1)..];
                SecretKeyCodec.TryParse(typo, out var parsed).Should().BeFalse($"typo at {position} -> {replacement}");
                parsed.Should().BeNull();
            }
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("NV1-")]
    [InlineData("NV1-AAAAA-AAAAA")]
    [InlineData("NV1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A")]
    [InlineData("NV1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAU")]
    [InlineData("NV1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAA!")]
    public void Malformed_input_is_rejected(string text)
    {
        SecretKeyCodec.TryParse(text, out var parsed).Should().BeFalse();
        parsed.Should().BeNull();
    }

    [Fact]
    public void Non_canonical_padding_bits_are_rejected()
    {
        // All-zero key encodes as 26 '0's; '1' in the last key position sets a padding bit.
        using var zero = SecretBuffer.CopyOf(new byte[16]);
        var compact = SecretKeyCodec.Format(zero)[SecretKeyCodec.Prefix.Length..].Replace("-", string.Empty, StringComparison.Ordinal);
        var nonCanonical = compact[..25] + "1" + compact[26..];

        SecretKeyCodec.TryParse(nonCanonical, out _).Should().BeFalse();
    }

    [Fact]
    public void Wrong_length_key_cannot_be_formatted()
    {
        using var shortKey = SecretBuffer.Random(15);
        var act = () => SecretKeyCodec.Format(shortKey);
        act.Should().Throw<ArgumentException>();
    }

    [GeneratedRegex("^NV1-([0-9A-HJKMNP-TV-Z]{5}-){5}[0-9A-HJKMNP-TV-Z]{5}$")]
    private static partial Regex Shape();
}
