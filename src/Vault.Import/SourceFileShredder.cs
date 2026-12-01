namespace Vault.Import;

/// <summary>
/// Best-effort removal of a plaintext export after import (PLAN.md §5.3 step 6): overwrite with
/// zeros, flush to disk, delete. On SSDs, journaling file systems, cloud-synced folders and
/// shadow copies the old data may survive anyway; the UI says so.
/// </summary>
public static class SourceFileShredder
{
    public static void OverwriteAndDelete(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            return;
        }

        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            var zeros = new byte[81920];
            var remaining = stream.Length;
            while (remaining > 0)
            {
                var chunk = (int)Math.Min(zeros.Length, remaining);
                stream.Write(zeros, 0, chunk);
                remaining -= chunk;
            }

            stream.Flush(flushToDisk: true);
        }

        File.Delete(path);
    }
}
