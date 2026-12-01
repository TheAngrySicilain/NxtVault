namespace Vault.Core;

/// <summary>Base type for vault errors. Messages never contain secrets or vault contents.</summary>
public abstract class VaultException : Exception
{
    protected VaultException()
    {
    }

    protected VaultException(string message)
        : base(message)
    {
    }

    protected VaultException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// The single, uniform failure for wrong password, wrong Secret Key, tampered or swapped
/// ciphertext, or bad padding (CRYPTO_SPEC §1.7). It deliberately says nothing about which check failed.
/// </summary>
public sealed class VaultAuthenticationException : VaultException
{
    private const string DefaultMessage = "The vault could not be unlocked, or a record failed authentication.";

    public VaultAuthenticationException()
        : base(DefaultMessage)
    {
    }

    public VaultAuthenticationException(string message)
        : base(message)
    {
    }

    public VaultAuthenticationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Structurally invalid or unsupported vault data (bad version, KDF parameters outside limits).</summary>
public sealed class VaultFormatException : VaultException
{
    public VaultFormatException()
    {
    }

    public VaultFormatException(string message)
        : base(message)
    {
    }

    public VaultFormatException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The vault header says a Secret Key is required and none was supplied.</summary>
public sealed class SecretKeyRequiredException : VaultException
{
    private const string DefaultMessage = "This vault requires its Secret Key.";

    public SecretKeyRequiredException()
        : base(DefaultMessage)
    {
    }

    public SecretKeyRequiredException(string message)
        : base(message)
    {
    }

    public SecretKeyRequiredException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
