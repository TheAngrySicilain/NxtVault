namespace Vault.Architecture.Tests;

internal static class RepoPaths
{
    private static readonly Lazy<string> s_root = new(FindRoot);

    public static string Root => s_root.Value;

    public static string Src => Path.Combine(Root, "src");

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "NxtVault.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Repository root (NxtVault.slnx) not found.");
    }

    /// <summary>All files under the repo, skipping build output, dependencies and VCS metadata.</summary>
    public static IEnumerable<string> RepoFiles(string root, string searchPattern)
    {
        string[] skipped = ["bin", "obj", "node_modules", ".git", ".vs", "artifacts", "TestResults"];
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            var current = pending.Pop();
            foreach (var file in Directory.EnumerateFiles(current, searchPattern))
            {
                yield return file;
            }

            foreach (var sub in Directory.EnumerateDirectories(current))
            {
                if (!skipped.Contains(Path.GetFileName(sub), StringComparer.OrdinalIgnoreCase))
                {
                    pending.Push(sub);
                }
            }
        }
    }
}
