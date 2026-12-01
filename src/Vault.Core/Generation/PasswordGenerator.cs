using System.Security.Cryptography;
using System.Text;
using Vault.Core.Crypto;

namespace Vault.Core.Generation;

public sealed record PasswordOptions
{
    public const int MinLength = 4;
    public const int MaxLength = 256;

    public int Length { get; init; } = 20;

    public bool Lowercase { get; init; } = true;

    public bool Uppercase { get; init; } = true;

    public bool Digits { get; init; } = true;

    public bool Symbols { get; init; } = true;

    /// <summary>Drop characters that are easy to confuse: I l 1 O 0 o |.</summary>
    public bool ExcludeAmbiguous { get; init; }
}

public sealed record PassphraseOptions
{
    public const int MinWords = 4;
    public const int MaxWords = 20;

    public int WordCount { get; init; } = 6;

    public char Separator { get; init; } = '-';

    public bool Capitalize { get; init; }

    /// <summary>Append one random digit to one randomly chosen word.</summary>
    public bool IncludeDigit { get; init; }
}

/// <summary>A generated password/passphrase (UTF-8 bytes) and its entropy estimate.</summary>
public sealed class GeneratedSecret : IDisposable
{
    internal GeneratedSecret(SecretBuffer value, double entropyBits)
    {
        Value = value;
        EntropyBits = entropyBits;
    }

    public SecretBuffer Value { get; }

    public double EntropyBits { get; }

    public void Dispose() => Value.Dispose();
}

/// <summary>
/// Password and passphrase generation using only <see cref="RandomNumberGenerator"/> (CRYPTO_SPEC §11).
/// Selection is unbiased; required character classes are enforced by regenerating the whole
/// password, which keeps the result uniform over all valid passwords.
/// </summary>
public static class PasswordGenerator
{
    private const string LowerChars = "abcdefghijklmnopqrstuvwxyz";
    private const string UpperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string DigitChars = "0123456789";
    private const string SymbolChars = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
    private const string AmbiguousChars = "Il1O0o|";
    private const int MaxAttempts = 10_000;

    public static GeneratedSecret Generate(PasswordOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Length is < PasswordOptions.MinLength or > PasswordOptions.MaxLength)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Password length is out of range.");
        }

        var classes = new List<string>(4);
        AddClass(classes, options.Lowercase, LowerChars, options.ExcludeAmbiguous);
        AddClass(classes, options.Uppercase, UpperChars, options.ExcludeAmbiguous);
        AddClass(classes, options.Digits, DigitChars, options.ExcludeAmbiguous);
        AddClass(classes, options.Symbols, SymbolChars, options.ExcludeAmbiguous);
        if (classes.Count == 0)
        {
            throw new ArgumentException("Select at least one character set.", nameof(options));
        }

        if (options.Length < classes.Count)
        {
            throw new ArgumentException("Length is shorter than the number of required character sets.", nameof(options));
        }

        var alphabet = string.Concat(classes);
        var password = new SecretBuffer(options.Length);
        try
        {
            for (var attempt = 0; attempt < MaxAttempts; attempt++)
            {
                for (var i = 0; i < password.Length; i++)
                {
                    password.Span[i] = (byte)alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
                }

                if (ContainsEveryClass(password.ReadOnlySpan, classes))
                {
                    return new GeneratedSecret(password, options.Length * Math.Log2(alphabet.Length));
                }
            }
        }
        catch
        {
            password.Dispose();
            throw;
        }

        password.Dispose();
        throw new InvalidOperationException("Could not generate a password with the requested constraints.");
    }

    public static GeneratedSecret GeneratePassphrase(PassphraseOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.WordCount is < PassphraseOptions.MinWords or > PassphraseOptions.MaxWords)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Word count is out of range.");
        }

        if (options.Separator > 0x7F || char.IsLetterOrDigit(options.Separator))
        {
            throw new ArgumentException("Separator must be an ASCII symbol or space.", nameof(options));
        }

        var words = Wordlist.Words;
        var indices = new int[options.WordCount];
        for (var i = 0; i < indices.Length; i++)
        {
            indices[i] = RandomNumberGenerator.GetInt32(words.Count);
        }

        var digitWord = options.IncludeDigit ? RandomNumberGenerator.GetInt32(options.WordCount) : -1;
        var digit = options.IncludeDigit ? (char)('0' + RandomNumberGenerator.GetInt32(10)) : '\0';

        var length = options.WordCount - 1 + (options.IncludeDigit ? 1 : 0);
        foreach (var index in indices)
        {
            length += words[index].Length;
        }

        var passphrase = new SecretBuffer(length);
        var position = 0;
        for (var i = 0; i < indices.Length; i++)
        {
            if (i > 0)
            {
                passphrase.Span[position++] = (byte)options.Separator;
            }

            var word = words[indices[i]];
            for (var c = 0; c < word.Length; c++)
            {
                var ch = options.Capitalize && c == 0 ? char.ToUpperInvariant(word[c]) : word[c];
                passphrase.Span[position++] = (byte)ch;
            }

            if (i == digitWord)
            {
                passphrase.Span[position++] = (byte)digit;
            }
        }

        Array.Clear(indices);
        var entropy = (options.WordCount * Math.Log2(words.Count)) + (options.IncludeDigit ? Math.Log2(10.0 * options.WordCount) : 0);
        return new GeneratedSecret(passphrase, entropy);
    }

    private static void AddClass(List<string> classes, bool enabled, string chars, bool excludeAmbiguous)
    {
        if (!enabled)
        {
            return;
        }

        var filtered = excludeAmbiguous
            ? new string(chars.Where(c => !AmbiguousChars.Contains(c, StringComparison.Ordinal)).ToArray())
            : chars;
        classes.Add(filtered);
    }

    private static bool ContainsEveryClass(ReadOnlySpan<byte> password, List<string> classes)
    {
        foreach (var characterClass in classes)
        {
            var found = false;
            foreach (var b in password)
            {
                if (characterClass.Contains((char)b, StringComparison.Ordinal))
                {
                    found = true;
                    break;
                }
            }

            if (!found)
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>EFF large wordlist (7 776 words, CC BY 3.0 US), embedded as a resource.</summary>
internal static class Wordlist
{
    public const int ExpectedCount = 7776;
    public const string ResourceName = "Vault.Core.Resources.eff_large_wordlist.txt";

    private static readonly Lazy<IReadOnlyList<string>> s_words = new(Load);

    public static IReadOnlyList<string> Words => s_words.Value;

    private static System.Collections.ObjectModel.ReadOnlyCollection<string> Load()
    {
        using var stream = typeof(Wordlist).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException("Embedded wordlist is missing.");
        using var reader = new StreamReader(stream, Encoding.ASCII);

        var words = new List<string>(ExpectedCount);
        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0)
            {
                continue;
            }

            var tab = line.IndexOf('\t', StringComparison.Ordinal);
            var word = tab >= 0 ? line[(tab + 1)..].Trim() : line.Trim();
            words.Add(word);
        }

        var valid = words.Count == ExpectedCount
            && words.Distinct(StringComparer.Ordinal).Count() == ExpectedCount
            && words.All(w => w.Length > 0 && w.All(c => c is (>= 'a' and <= 'z') or '-'));
        if (!valid)
        {
            throw new InvalidOperationException("Embedded wordlist failed validation.");
        }

        return words.AsReadOnly();
    }
}
