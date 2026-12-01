using System.Reflection;
using System.Xml.Linq;

namespace Vault.Architecture.Tests;

/// <summary>Core → nothing; Storage/Import/Ipc → Core; App/NativeHost → everything else.</summary>
public class DependencyRuleTests
{
    private static readonly Dictionary<string, string[]> s_allowedProjectReferences = new()
    {
        ["Vault.Core"] = [],
        ["Vault.Storage"] = ["Vault.Core"],
        ["Vault.Import"] = ["Vault.Core"],
        ["Vault.Ipc"] = ["Vault.Core"],
        // ViewModels: platform-neutral, testable; uses Core/Storage public APIs (and Import/Ipc later).
        ["Vault.Presentation"] = ["Vault.Core", "Vault.Storage", "Vault.Import", "Vault.Ipc"],
        ["Vault.App"] = ["Vault.Core", "Vault.Storage", "Vault.Import", "Vault.Ipc", "Vault.Presentation"],
        ["Vault.NativeHost"] = ["Vault.Core", "Vault.Storage", "Vault.Import", "Vault.Ipc"],
    };

    // Vault.Core may only depend on vetted crypto. Anything else must be argued for in docs/DEPENDENCIES.md
    // and added here deliberately.
    private static readonly string[] s_allowedCorePackages = ["NSec.Cryptography"];

    public static TheoryData<string> SourceProjects()
    {
        var data = new TheoryData<string>();
        foreach (var dir in Directory.EnumerateDirectories(RepoPaths.Src))
        {
            data.Add(Path.GetFileName(dir));
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(SourceProjects))]
    public void Project_references_follow_dependency_rule(string project)
    {
        s_allowedProjectReferences.Should().ContainKey(project,
            "every src project must have an explicit entry in the dependency rule");

        var references = ReadItems(project, "ProjectReference")
            .Select(include => Path.GetFileNameWithoutExtension(include.Replace('\\', '/')))
            .ToList();

        references.Should().BeSubsetOf(s_allowedProjectReferences[project]);
    }

    [Fact]
    public void Core_only_uses_allowed_packages()
    {
        ReadItems("Vault.Core", "PackageReference").Should().BeSubsetOf(s_allowedCorePackages);
    }

    [Theory]
    [InlineData(typeof(Vault.Core.AssemblyMarker), new string[0])]
    [InlineData(typeof(Vault.Storage.AssemblyMarker), new[] { "Vault.Core" })]
    [InlineData(typeof(Vault.Import.AssemblyMarker), new[] { "Vault.Core" })]
    [InlineData(typeof(Vault.Ipc.AssemblyMarker), new[] { "Vault.Core" })]
    public void Compiled_assemblies_follow_dependency_rule(Type marker, string[] allowed)
    {
        var vaultReferences = marker.Assembly.GetReferencedAssemblies()
            .Select(a => a.Name!)
            .Where(n => n.StartsWith("Vault.", StringComparison.Ordinal));

        vaultReferences.Should().BeSubsetOf(allowed);
    }

    [Fact]
    public void Core_does_not_reference_io_or_ui_frameworks()
    {
        var forbidden = new[] { "Microsoft.Data.Sqlite", "Microsoft.WinUI", "Microsoft.WindowsAppRuntime", "System.IO.Pipes" };
        typeof(Vault.Core.AssemblyMarker).Assembly.GetReferencedAssemblies()
            .Select(a => a.Name)
            .Should().NotContain(n => forbidden.Contains(n));
    }

    private static IEnumerable<string> ReadItems(string project, string itemName)
    {
        var path = Path.Combine(RepoPaths.Src, project, project + ".csproj");
        var doc = XDocument.Load(path);
        return doc.Descendants(itemName)
            .Select(e => e.Attribute("Include")?.Value)
            .Where(v => !string.IsNullOrEmpty(v))
            .Select(v => v!);
    }
}
