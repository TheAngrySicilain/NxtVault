using System.Security.Cryptography;
using System.Text;
using Vault.Core.Generation;

namespace Vault.Core.Tests;

public class PasswordGeneratorTests
{
    private const string Symbols = "!#$%&()*+,-./:;<=>?@[]^_{|}~";

    [Theory]
    [InlineData(4)]
    [InlineData(20)]
    [InlineData(256)]
    public void Has_requested_length_and_every_class(int length)
    {
        for (var run = 0; run < 50; run++)
        {
            using var secret = PasswordGenerator.Generate(new PasswordOptions { Length = length });
            var text = Encoding.ASCII.GetString(secret.Value.ReadOnlySpan);

            text.Should().HaveLength(length);
            text.Any(char.IsAsciiLetterLower).Should().BeTrue();
            text.Any(char.IsAsciiLetterUpper).Should().BeTrue();
            text.Any(char.IsAsciiDigit).Should().BeTrue();
            text.Any(c => Symbols.Contains(c, StringComparison.Ordinal)).Should().BeTrue();
        }
    }

    [Fact]
    public void Respects_disabled_classes_and_ambiguity_filter()
    {
        var options = new PasswordOptions { Length = 64, Symbols = false, Uppercase = false, ExcludeAmbiguous = true };
        for (var run = 0; run < 50; run++)
        {
            using var secret = PasswordGenerator.Generate(options);
            var text = Encoding.ASCII.GetString(secret.Value.ReadOnlySpan);

            text.Should().MatchRegex("^[a-z0-9]+$");
            text.Should().NotContainAny("l", "1", "0", "o");
        }
    }

    [Fact]
    public void Entropy_is_length_times_log2_alphabet()
    {
        using var secret = PasswordGenerator.Generate(new PasswordOptions { Length = 10, Uppercase = false, Symbols = false, Digits = false });
        secret.EntropyBits.Should().BeApproximately(10 * Math.Log2(26), 1e-9);
    }

    [Fact]
    public void Output_is_not_repeated()
    {
        var seen = new HashSet<string>();
        for (var i = 0; i < 500; i++)
        {
            using var secret = PasswordGenerator.Generate(new PasswordOptions { Length = 12 });
            seen.Add(Convert.ToHexString(secret.Value.ReadOnlySpan)).Should().BeTrue();
        }
    }

    [Fact]
    public void Character_distribution_is_roughly_uniform()
    {
        // 26 symbols × ~4000 draws: each count should be within ±25% of expected. Failure odds are negligible.
        var counts = new int[26];
        for (var i = 0; i < 4000; i++)
        {
            using var secret = PasswordGenerator.Generate(new PasswordOptions { Length = 26, Uppercase = false, Digits = false, Symbols = false });
            foreach (var b in secret.Value.ReadOnlySpan)
            {
                counts[b - 'a']++;
            }
        }

        var expected = 4000.0;
        counts.Should().AllSatisfy(c => ((double)c).Should().BeInRange(expected * 0.75, expected * 1.25));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(257)]
    public void Length_out_of_range_is_rejected(int length)
    {
        var act = () => PasswordGenerator.Generate(new PasswordOptions { Length = length });
        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public void No_character_classes_is_rejected()
    {
        var act = () => PasswordGenerator.Generate(new PasswordOptions { Lowercase = false, Uppercase = false, Digits = false, Symbols = false });
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Passphrase_has_requested_words_from_the_list()
    {
        var wordSet = Wordlist.Words.ToHashSet(StringComparer.Ordinal);
        using var secret = PasswordGenerator.GeneratePassphrase(new PassphraseOptions { WordCount = 7, Separator = ' ' });
        var words = Encoding.ASCII.GetString(secret.Value.ReadOnlySpan).Split(' ');

        words.Should().HaveCount(7);
        words.Should().OnlyContain(w => wordSet.Contains(w));
        secret.EntropyBits.Should().BeApproximately(7 * Math.Log2(7776), 1e-9);
    }

    [Fact]
    public void Passphrase_options_capitalize_and_digit()
    {
        using var secret = PasswordGenerator.GeneratePassphrase(new PassphraseOptions { WordCount = 5, Capitalize = true, IncludeDigit = true });
        var words = Encoding.ASCII.GetString(secret.Value.ReadOnlySpan).Split('-');

        words.Should().HaveCount(5);
        words.Should().OnlyContain(w => char.IsAsciiLetterUpper(w[0]));
        words.Count(w => char.IsAsciiDigit(w[^1])).Should().Be(1);
    }

    [Theory]
    [InlineData(3, '-')]
    [InlineData(21, '-')]
    [InlineData(6, 'a')]
    [InlineData(6, 'é')]
    public void Invalid_passphrase_options_are_rejected(int words, char separator)
    {
        var act = () => PasswordGenerator.GeneratePassphrase(new PassphraseOptions { WordCount = words, Separator = separator });
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Embedded_wordlist_is_the_unmodified_eff_large_list()
    {
        using var stream = typeof(PasswordGenerator).Assembly.GetManifestResourceStream(Wordlist.ResourceName)!;
        var hash = Convert.ToHexString(SHA256.HashData(stream));

        hash.Should().Be("ADDD35536511597A02FA0A9FF1E5284677B8883B83E986E43F15A3DB996B903E");
        Wordlist.Words.Should().HaveCount(7776).And.OnlyHaveUniqueItems();
        Wordlist.Words[0].Should().Be("abacus");
        Wordlist.Words[^1].Should().Be("zoom");
    }
}
