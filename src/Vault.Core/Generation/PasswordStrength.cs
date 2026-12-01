namespace Vault.Core.Generation;

public enum StrengthLevel
{
    VeryWeak = 0,
    Weak = 1,
    Fair = 2,
    Strong = 3,
    VeryStrong = 4,
}

public sealed record StrengthEstimate(double Bits, StrengthLevel Level);

/// <summary>
/// Conservative, advisory strength estimate for typed passwords (setup strength meter). Starts from
/// length × log2(character pool) and removes credit for repeats, simple sequences, keyboard runs
/// and very common passwords/words. It is deliberately pessimistic; it is not a security boundary.
/// </summary>
public static class PasswordStrength
{
    private static readonly string[] s_common =
    [
        "password", "passw0rd", "123456", "12345678", "qwerty", "azerty", "letmein", "welcome", "admin",
        "iloveyou", "monkey", "dragon", "football", "baseball", "master", "shadow", "sunshine", "princess",
        "superman", "trustno1", "abc123", "111111", "000000", "login", "secret", "changeme", "hello",
        "freedom", "whatever", "summer", "winter", "spring", "autumn", "default", "root", "toor", "vault",
    ];

    private static readonly string[] s_keyboardRows = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

    public static StrengthEstimate Estimate(ReadOnlySpan<char> password)
    {
        if (password.IsEmpty)
        {
            return new StrengthEstimate(0, StrengthLevel.VeryWeak);
        }

        bool lower = false, upper = false, digit = false, symbol = false, other = false;
        foreach (var c in password)
        {
            if (char.IsAsciiLetterLower(c))
            {
                lower = true;
            }
            else if (char.IsAsciiLetterUpper(c))
            {
                upper = true;
            }
            else if (char.IsAsciiDigit(c))
            {
                digit = true;
            }
            else if (c <= 0x7E)
            {
                symbol = true;
            }
            else
            {
                other = true;
            }
        }

        var pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
        var bitsPerChar = Math.Log2(Math.Max(pool, 2));

        // Characters that merely continue a repeat, a +/-1 sequence or a keyboard run earn ~1 bit.
        double bits = bitsPerChar;
        for (var i = 1; i < password.Length; i++)
        {
            var prev = char.ToLowerInvariant(password[i - 1]);
            var cur = char.ToLowerInvariant(password[i]);
            var predictable = cur == prev || Math.Abs(cur - prev) == 1 || IsKeyboardNeighbour(prev, cur);
            bits += predictable ? 1 : bitsPerChar;
        }

        // Very common passwords/words: credit them as a single guess from a small dictionary (~10 bits).
        var lowered = GC.AllocateArray<char>(password.Length, pinned: true);
        try
        {
            password.ToLowerInvariant(lowered);
            foreach (var word in s_common)
            {
                if (lowered.AsSpan().IndexOf(word.AsSpan(), StringComparison.Ordinal) >= 0)
                {
                    bits -= Math.Max(0, (word.Length * bitsPerChar) - 10);
                }
            }
        }
        finally
        {
            Array.Clear(lowered);
        }

        bits = Math.Max(0, bits);
        var level = bits switch
        {
            < 28 => StrengthLevel.VeryWeak,
            < 40 => StrengthLevel.Weak,
            < 60 => StrengthLevel.Fair,
            < 80 => StrengthLevel.Strong,
            _ => StrengthLevel.VeryStrong,
        };
        return new StrengthEstimate(bits, level);
    }

    private static bool IsKeyboardNeighbour(char a, char b)
    {
        foreach (var row in s_keyboardRows)
        {
            var i = row.IndexOf(a, StringComparison.Ordinal);
            if (i >= 0 && ((i + 1 < row.Length && row[i + 1] == b) || (i > 0 && row[i - 1] == b)))
            {
                return true;
            }
        }

        return false;
    }
}
