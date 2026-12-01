namespace Vault.Storage.Tests;

public class SmokeTests
{
    [Fact]
    public void Assembly_loads()
    {
        typeof(AssemblyMarker).Assembly.GetName().Name.Should().Be("Vault.Storage");
    }
}
