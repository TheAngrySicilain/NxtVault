namespace Vault.Import;

/// <summary>
/// Hard limits for hostile input (CLAUDE.md rule 8). Anything bigger is rejected up front with an
/// <see cref="ImportFormatException"/>, never partially processed.
/// </summary>
public static class ImportLimits
{
    public const long MaxFileBytes = 32L * 1024 * 1024;
    public const int MaxRows = 100_000;
    public const int MaxColumns = 64;
    public const int MaxCellChars = 64 * 1024;
    public const int MaxSshKeyFileBytes = 64 * 1024;
    public const int MaxSshConfigBytes = 1024 * 1024;
    public const int MaxSshConfigHosts = 10_000;

    /// <summary>Uncompressed XML characters allowed per .xlsx part (zip-bomb guard).</summary>
    public const long MaxXlsxPartChars = 64L * 1024 * 1024;
}

/// <summary>
/// The only exception importers throw for bad input. Messages describe the problem and the row,
/// never the cell contents (which may be passwords).
/// </summary>
public sealed class ImportFormatException : Exception
{
    public ImportFormatException()
    {
    }

    public ImportFormatException(string message)
        : base(message)
    {
    }

    public ImportFormatException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public enum ImportFormat
{
    Unknown = 0,
    Csv,
    Tsv,
    KeyValueText,
    Xlsx,
    NxtVaultExport,
    SshKey,
    SshConfig,
}

/// <summary>A parsed spreadsheet-like source: header row plus data rows, all plain strings.</summary>
public sealed record ImportTable(ImportFormat Format, IReadOnlyList<string> Headers, IReadOnlyList<IReadOnlyList<string>> Rows)
{
    public string Cell(int row, int column) =>
        column >= 0 && column < Rows[row].Count ? Rows[row][column] : string.Empty;
}

internal static class InputGuard
{
    public static byte[] ReadAll(Stream stream, long maxBytes)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (stream.CanSeek && stream.Length - stream.Position > maxBytes)
        {
            throw new ImportFormatException("The file is too large to import.");
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                throw new ImportFormatException("The file is too large to import.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
