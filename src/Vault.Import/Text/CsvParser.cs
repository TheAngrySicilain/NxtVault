using System.Text;

namespace Vault.Import.Text;

/// <summary>
/// Small, strict RFC 4180 parser (quoted fields, doubled quotes, CR/LF/CRLF, embedded newlines)
/// with hard limits on rows, columns and cell size. Values are returned exactly as text: nothing is
/// ever evaluated, so "=HYPERLINK(...)" is just a string.
/// </summary>
public static class CsvParser
{
    private static readonly char[] s_candidates = [',', '\t', ';', '|'];

    /// <summary>Picks the delimiter that splits the first line into the most fields (outside quotes).</summary>
    public static char DetectDelimiter(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var best = ',';
        var bestCount = 0;
        foreach (var candidate in s_candidates)
        {
            var count = 0;
            var inQuotes = false;
            foreach (var c in text)
            {
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                }
                else if (!inQuotes && c is '\r' or '\n')
                {
                    break;
                }
                else if (!inQuotes && c == candidate)
                {
                    count++;
                }
            }

            if (count > bestCount)
            {
                best = candidate;
                bestCount = count;
            }
        }

        return best;
    }

    public static List<List<string>> Parse(string text, char delimiter)
    {
        ArgumentNullException.ThrowIfNull(text);
        var rows = new List<List<string>>();
        var row = new List<string>();
        var cell = new StringBuilder();
        var inQuotes = false;
        var cellWasQuoted = false;
        var i = 0;

        void EndCell()
        {
            if (row.Count >= ImportLimits.MaxColumns)
            {
                throw new ImportFormatException($"Row {rows.Count + 1} has more than {ImportLimits.MaxColumns} columns.");
            }

            row.Add(cell.ToString());
            cell.Clear();
            cellWasQuoted = false;
        }

        void EndRow()
        {
            EndCell();
            // Skip completely empty lines.
            if (!(row.Count == 1 && row[0].Length == 0))
            {
                if (rows.Count >= ImportLimits.MaxRows + 1)
                {
                    throw new ImportFormatException($"The file has more than {ImportLimits.MaxRows} rows.");
                }

                rows.Add(row);
            }

            row = [];
        }

        void Append(char c)
        {
            if (cell.Length >= ImportLimits.MaxCellChars)
            {
                throw new ImportFormatException($"A value in row {rows.Count + 1} is too long.");
            }

            cell.Append(c);
        }

        while (i < text.Length)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        Append('"');
                        i += 2;
                        continue;
                    }

                    inQuotes = false;
                }
                else
                {
                    Append(c);
                }

                i++;
                continue;
            }

            if (c == '"' && cell.Length == 0 && !cellWasQuoted)
            {
                inQuotes = true;
                cellWasQuoted = true;
            }
            else if (c == delimiter)
            {
                EndCell();
            }
            else if (c == '\r')
            {
                EndRow();
                if (i + 1 < text.Length && text[i + 1] == '\n')
                {
                    i++;
                }
            }
            else if (c == '\n')
            {
                EndRow();
            }
            else
            {
                // Lenient about stray quotes inside unquoted cells (some exporters emit them).
                Append(c);
            }

            i++;
        }

        if (inQuotes)
        {
            throw new ImportFormatException($"Row {rows.Count + 1} has an unclosed quoted value.");
        }

        if (cell.Length > 0 || row.Count > 0 || cellWasQuoted)
        {
            EndRow();
        }

        return rows;
    }
}
