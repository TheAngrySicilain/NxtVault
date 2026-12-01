namespace Vault.Import.Tests;

public class SmokeTests
{
    [Fact]
    public void Assembly_loads()
    {
        typeof(AssemblyMarker).Assembly.GetName().Name.Should().Be("Vault.Import");
    }
}
