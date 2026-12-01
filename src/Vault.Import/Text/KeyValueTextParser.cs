namespace Vault.Import.Text;

/// <summary>
/// Plain-text "key: value" blocks separated by blank lines, e.g.
/// <code>
/// Title: Router
/// URL: https://192.168.1.1
/// Username: admin
/// Password: ...
/// </code>
/// Lines without a recognizable key continue the previous value (multi-line notes).
/// </summary>
public static class KeyValueTextParser
{
    private const int MaxKeyLength = 32;

    /// <summary>True if most non-empty lines look like "key: value".</summary>
    public static bool LooksLikeKeyValue(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        int lines = 0, keyed = 0;
        foreach (var raw in text.Split('\n').Take(200))
        {
            var line = raw.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            lines++;
            if (TrySplit(line, out _, out _))
            {
                keyed++;
            }
        }

        return lines > 0 && keyed * 10 >= lines * 7;
    }

    public static ImportTable Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var headers = new List<string>();
        var rows = new List<IReadOnlyList<string>>();
        var current = new Dictionary<int, string>();
        var lastColumn = -1;

        void Flush()
        {
            if (current.Count == 0)
            {
                return;
            }

            if (rows.Count >= ImportLimits.MaxRows)
            {
                throw new ImportFormatException($"The file has more than {ImportLimits.MaxRows} entries.");
            }

            var row = new string[headers.Count];
            Array.Fill(row, string.Empty);
            foreach (var (column, value) in current)
            {
                row[column] = value;
            }

            rows.Add(row);
            current = [];
            lastColumn = -1;
        }

        foreach (var raw in text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').Split('\n'))
        {
            var line = raw.TrimEnd();
            if (line.Trim().Length == 0)
            {
                Flush();
                continue;
            }

            if (TrySplit(line.Trim(), out var key, out var value))
            {
                var column = headers.FindIndex(h => string.Equals(h, key, StringComparison.OrdinalIgnoreCase));
                if (column < 0)
                {
                    if (headers.Count >= ImportLimits.MaxColumns)
                    {
                        throw new ImportFormatException($"The file uses more than {ImportLimits.MaxColumns} different keys.");
                    }

                    headers.Add(key);
                    column = headers.Count - 1;
                }

                if (current.ContainsKey(column))
                {
                    // Same key twice without a blank line: treat as a new entry.
                    Flush();
                }

                current[column] = Limit(value);
                lastColumn = column;
            }
            else if (lastColumn >= 0)
            {
                current[lastColumn] = Limit(current[lastColumn] + "\n" + line);
            }
            else
            {
                throw new ImportFormatException($"Entry {rows.Count + 1} does not start with a \"key: value\" line.");
            }
        }

        Flush();

        // Pad rows created before later keys appeared.
        var padded = rows.Select(r => (IReadOnlyList<string>)[.. r, .. Enumerable.Repeat(string.Empty, headers.Count - r.Count)]).ToList();
        return new ImportTable(ImportFormat.KeyValueText, headers, padded);
    }

    private static bool TrySplit(string line, out string key, out string value)
    {
        key = value = string.Empty;
        var colon = line.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0 || colon > MaxKeyLength)
        {
            return false;
        }

        var candidate = line[..colon].Trim();
        if (candidate.Length == 0 || !candidate.All(c => char.IsLetterOrDigit(c) || c is ' ' or '_' or '-' or '.'))
        {
            return false;
        }

        // "https://..." on its own is a continuation, not a key called "https".
        if (colon + 2 < line.Length && line[colon + 1] == '/' && line[colon + 2] == '/')
        {
            return false;
        }

        key = candidate;
        value = line[(colon + 1)..].Trim();
        return true;
    }

    private static string Limit(string value) =>
        value.Length <= ImportLimits.MaxCellChars ? value : throw new ImportFormatException("A value is too long.");
}
