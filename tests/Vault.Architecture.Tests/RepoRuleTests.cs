using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Vault.Architecture.Tests;

public partial class RepoRuleTests
{
    [Fact]
    public void Repo_contains_no_c_or_cpp_sources()
    {
        string[] patterns = ["*.c", "*.cc", "*.cpp", "*.cxx", "*.h", "*.hpp", "*.vcxproj"];
        var found = patterns.SelectMany(p => RepoPaths.RepoFiles(RepoPaths.Root, p)).ToList();

        found.Should().BeEmpty("CLAUDE.md: no C++ in this repo");
    }

    [Fact]
    public void Source_never_uses_System_Random()
    {
        // Backstop for analyzer CA5394. Catches `new Random(`, `Random.Shared`, `System.Random`.
        var offenders = RepoPaths.RepoFiles(RepoPaths.Src, "*.cs")
            .Where(f => InsecureRandom().IsMatch(File.ReadAllText(f)))
            .Select(f => Path.GetRelativePath(RepoPaths.Root, f))
            .ToList();

        offenders.Should().BeEmpty("use RandomNumberGenerator / libsodium for anything random (CLAUDE.md rule 1)");
    }

    [Fact]
    public void Every_central_package_is_documented_with_a_license()
    {
        var packages = XDocument.Load(Path.Combine(RepoPaths.Root, "Directory.Packages.props"))
            .Descendants("PackageVersion")
            .Select(e => e.Attribute("Include")!.Value)
            .ToList();
        var dependencyDoc = File.ReadAllText(Path.Combine(RepoPaths.Root, "docs", "DEPENDENCIES.md"));

        packages.Should().AllSatisfy(p =>
            dependencyDoc.Should().Contain($"`{p}`", "CLAUDE.md rule 9: every dependency is justified and license-checked"));
    }

    [Theory]
    [InlineData("docs/THREAT_MODEL.md")]
    [InlineData("docs/CRYPTO_SPEC.md")]
    [InlineData("docs/DEPENDENCIES.md")]
    public void Required_docs_exist(string relativePath)
    {
        File.Exists(Path.Combine(RepoPaths.Root, relativePath)).Should().BeTrue();
    }

    [GeneratedRegex(@"\bnew\s+(System\.)?Random\s*\(|\bRandom\.Shared\b|\bSystem\.Random\b")]
    private static partial Regex InsecureRandom();
}
