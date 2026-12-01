using System.Security.Cryptography;
using System.Text;
using Vault.Core.Crypto;

namespace Vault.Core.Tests;

/// <summary>Known-answer tests against published vectors (CRYPTO_SPEC §14).</summary>
public class KnownAnswerTests
{
    [Fact]
    public void XChaCha20Poly1305_matches_draft_irtf_cfrg_xchacha_A_3_1()
    {
        var plaintext = Encoding.ASCII.GetBytes(
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
        var aad = Convert.FromHexString("50515253c0c1c2c3c4c5c6c7");
        var key = Convert.FromHexString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        var nonce = Convert.FromHexString("404142434445464748494a4b4c4d4e4f5051525354555657");
        var expectedCiphertext = Convert.FromHexString(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
            "21f9664c97637da9768812f615c68b13b52e");
        var expectedTag = Convert.FromHexString("c0875924c1c7987947deafd8780acf49");

        var output = Aead.SealWithNonceForTests(key, nonce, plaintext, aad);

        output.Should().Equal([.. expectedCiphertext, .. expectedTag]);

        // And our envelope format opens it.
        using var opened = Aead.Open(key, [.. nonce, .. output], aad);
        opened.ReadOnlySpan.ToArray().Should().Equal(plaintext);
    }

    [Theory]
    // RFC 5869 A.1
    [InlineData(
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "000102030405060708090a0b0c",
        "f0f1f2f3f4f5f6f7f8f9",
        42,
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")]
    // RFC 5869 A.2
    [InlineData(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        82,
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87")]
    // RFC 5869 A.3
    [InlineData(
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "",
        "",
        42,
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")]
    public void HkdfSha256_matches_RFC_5869(string ikm, string salt, string info, int length, string expectedOkm)
    {
        var okm = new byte[length];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, Convert.FromHexString(ikm), okm, Convert.FromHexString(salt), Convert.FromHexString(info));

        okm.Should().Equal(Convert.FromHexString(expectedOkm));
    }

    [Theory]
    // libsodium 1.0.22 test/default/pwhash_argon2id.c tests[0] / .exp line 1.
    // salt: first 16 bytes of the hex (crypto_pwhash_SALTBYTES); memory: memlimit 7256678 B / 1024 = 7086 KiB.
    [InlineData(
        "a347ae92bce9f80f6f595a4480fc9c2fe7e7d7148d371e9487d75f5c23008ffae065577a928febd9b1973a5a95073acdbeb6a030cfc0d79caa2dc5cd011cef02c08da232d76d52dfbca38ca8dcbd665b17d1665f7cf5fe59772ec909733b24de97d6f58d220b20c60d7c07ec1fd93c52c31020300c6c1facd77937a597c7a6",
        "5541fbc995d5c197ba290346d2c559de",
        5,
        7086,
        "18acec5d6507739f203d1f5d9f1d862f7c2cdac4f19d2bdff64487e60d969e3ced615337b9eec6ac4461c6ca07f0939741e57c24d0005c7ea171a0ee1e7348249d135b38f222e4dad7b9a033ed83f5ca27277393e316582033c74affe2566a2bea47f91f0fd9fe49ece7e1f79f3ad6e9b23e0277c8ecc4b313225748dd2a80f5679534a0700e246a79a49b3f74eb89ec6205fe1eeb941c73b1fcf1")]
    // libsodium 1.0.22 tests[1] / .exp line 2. memlimit 7849083 B / 1024 = 7665 KiB.
    [InlineData(
        "e125cee61c8cb7778d9e5ad0a6f5d978ce9f84de213a8556d9ffe202020ab4a6ed9074a4eb3416f9b168f137510f3a30b70b96cbfa219ff99f6c6eaffb15c06b60e00cc2890277f0fd3c622115772f7048adaebed86e",
        "f1192dd5dc2368b9cd421338b2243345",
        4,
        7665,
        "26bab5f101560e48c711da4f05e81f5a3802b7a93d5155b9cab153069cc42b8e9f910bfead747652a0708d70e4de0bada37218bd203a1201c36b42f9a269b675b1f30cfc36f35a3030e9c7f57dfba0d341a974c1886f708c3e8297efbfe411bb9d51375264bd7c70d57a8a56fc9de2c1c97c08776803ec2cd0140bba8e61dc0f4ad3d3d1a89b4b710af81bfe35a0eea193e18a6da0f5ec05542c9eefc4584458e1da715611ba09617384748bd43b9bf1f3a6df4ecd091d0875e08d6e2fd8a5c7ce08904b5160cd38167b76ec76ef2d310049055a564da23d4ebd2b87e421cc33c401e12d5cd8d936c9baf75ebdfb557d342d2858fc781da31860")]
    public void Argon2id_matches_libsodium_vectors(string password, string salt, long passes, long memoryKiB, string expected)
    {
        var expectedBytes = Convert.FromHexString(expected);

        using var output = PasswordKdf.DeriveRaw(Convert.FromHexString(password), Convert.FromHexString(salt), memoryKiB, passes, expectedBytes.Length);

        output.ReadOnlySpan.ToArray().Should().Equal(expectedBytes);
    }
}
