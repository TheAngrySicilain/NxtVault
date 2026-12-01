using System.Text;
using Vault.Core.Crypto;

namespace Vault.Core.Tests;

public class SecretBufferTests
{
    [Fact]
    public void Dispose_wipes_backing_array()
    {
        var buffer = SecretBuffer.Random(64);
        var backing = buffer.BackingArrayForTests;
        backing.Should().Contain(b => b != 0);

        buffer.Dispose();

        backing.Should().OnlyContain(b => b == 0);
        buffer.IsDisposed.Should().BeTrue();
    }

    [Fact]
    public void Access_after_dispose_throws()
    {
        var buffer = SecretBuffer.Random(8);
        buffer.Dispose();

        var act = () => buffer.Span.Length;
        act.Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void Double_dispose_is_safe()
    {
        var buffer = SecretBuffer.Random(8);
        buffer.Dispose();
        var act = buffer.Dispose;
        act.Should().NotThrow();
    }

    [Fact]
    public void ToString_never_reveals_contents()
    {
        using var buffer = SecretBuffer.CopyOf(Encoding.ASCII.GetBytes("hunter2"));
        buffer.ToString().Should().NotContain("hunter2").And.Contain("redacted");
    }

    [Fact]
    public void Negative_length_is_rejected()
    {
        var act = () => new SecretBuffer(-1);
        act.Should().Throw<ArgumentOutOfRangeException>();
    }
}

public class PaddingTests
{
    [Theory]
    [InlineData(0, 256)]
    [InlineData(1, 256)]
    [InlineData(255, 256)]
    [InlineData(256, 512)]
    [InlineData(257, 512)]
    [InlineData(1000, 1024)]
    public void Pads_to_next_block_with_at_least_one_byte(int length, int expectedPadded)
    {
        var data = new byte[length];
        Array.Fill(data, (byte)0xAB);

        using var padded = Padding.Pad(data);

        padded.Length.Should().Be(expectedPadded);
        Padding.UnpaddedLength(padded.ReadOnlySpan).Should().Be(length);
        using var unpadded = Padding.Unpad(padded);
        unpadded.ReadOnlySpan.ToArray().Should().Equal(data);
    }

    [Fact]
    public void Data_ending_in_marker_and_zero_bytes_round_trips()
    {
        byte[] data = [1, 2, 0x80, 0, 0];
        using var padded = Padding.Pad(data);
        using var unpadded = Padding.Unpad(padded);
        unpadded.ReadOnlySpan.ToArray().Should().Equal(data);
    }

    [Fact]
    public void Malformed_padding_is_rejected()
    {
        Padding.UnpaddedLength([]).Should().Be(-1);
        Padding.UnpaddedLength(new byte[255]).Should().Be(-1, "not a block multiple");
        Padding.UnpaddedLength(new byte[256]).Should().Be(-1, "no marker at all");

        var wrongMarker = new byte[256];
        wrongMarker[10] = 0x81;
        Padding.UnpaddedLength(wrongMarker).Should().Be(-1);

        var tooMuchPadding = new byte[512];
        tooMuchPadding[0] = 0x80; // padding longer than one block
        Padding.UnpaddedLength(tooMuchPadding).Should().Be(-1);

        using var buffer = SecretBuffer.CopyOf(new byte[256]);
        var act = () => Padding.Unpad(buffer);
        act.Should().Throw<VaultAuthenticationException>();
    }
}

public class AeadEnvelopeTests
{
    private static readonly byte[] s_key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

    [Fact]
    public void Fresh_nonce_every_time()
    {
        var a = Aead.Seal(s_key, "same"u8, "ad"u8);
        var b = Aead.Seal(s_key, "same"u8, "ad"u8);

        a.Should().NotEqual(b);
        a.AsSpan(0, Aead.NonceSize).ToArray().Should().NotEqual(b.AsSpan(0, Aead.NonceSize).ToArray());
    }

    [Fact]
    public void Every_byte_flip_fails_authentication()
    {
        var envelope = Aead.Seal(s_key, "secret payload"u8, "ad"u8);
        for (var i = 0; i < envelope.Length; i++)
        {
            var tampered = TestSupport.Flip(envelope, i);
            var act = () => Aead.Open(s_key, tampered, "ad"u8);
            act.Should().Throw<VaultAuthenticationException>($"byte {i} was flipped");
        }
    }

    [Fact]
    public void Wrong_associated_data_or_key_fails()
    {
        var envelope = Aead.Seal(s_key, "secret"u8, "ad"u8);
        var otherKey = s_key.Reverse().ToArray();

        FluentActions.Invoking(() => Aead.Open(s_key, envelope, "AD"u8)).Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => Aead.Open(otherKey, envelope, "ad"u8)).Should().Throw<VaultAuthenticationException>();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(Aead.Overhead - 1)]
    public void Short_envelopes_fail_uniformly(int length)
    {
        var act = () => Aead.Open(s_key, new byte[length], "ad"u8);
        act.Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Truncated_envelope_fails()
    {
        var envelope = Aead.Seal(s_key, "secret payload"u8, "ad"u8);
        var act = () => Aead.Open(s_key, envelope.AsSpan(0, envelope.Length - 1).ToArray(), "ad"u8);
        act.Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Wrong_key_length_is_rejected()
    {
        var act = () => Aead.ImportKey(new byte[31]);
        act.Should().Throw<ArgumentException>();
    }
}

public class ByteWriterTests
{
    [Fact]
    public void Label_is_length_prefixed_ascii_with_prefix()
    {
        var bytes = ByteWriter.EncodeLabel("item");

        bytes[0].Should().Be(16);
        Encoding.ASCII.GetString(bytes, 1, 16).Should().Be("NxtVault/v1/item");
        bytes.Should().HaveCount(17);
    }

    [Fact]
    public void Uuid_is_big_endian_and_integers_little_endian()
    {
        var bytes = new ByteWriter()
            .Uuid(Guid.Parse("00112233-4455-6677-8899-aabbccddeeff"))
            .U16(0x0102)
            .U32(0x03040506)
            .I64(0x0708090A0B0C0D0E)
            .ToArray();

        bytes.Should().Equal(Convert.FromHexString(
            "00112233445566778899aabbccddeeff" + "0201" + "06050403" + "0e0d0c0b0a090807"));
    }

    [Fact]
    public void Item_and_item_key_associated_data_differ()
    {
        var vault = Guid.NewGuid();
        var item = Guid.NewGuid();
        AssociatedData.ItemKey(vault, 1, item, ItemType.WebLogin)
            .Should().NotEqual(AssociatedData.ItemPayload(vault, 1, item, ItemType.WebLogin));
    }

    [Fact]
    public void Non_ascii_labels_are_rejected()
    {
        var act = () => ByteWriter.EncodeLabel("clé");
        act.Should().Throw<ArgumentException>();
    }
}

public class UuidTests
{
    [Fact]
    public void Random_uuids_are_version_4_and_unique()
    {
        var ids = Enumerable.Range(0, 1000).Select(_ => Uuid.NewRandom()).ToList();

        ids.Should().OnlyHaveUniqueItems();
        ids.Should().AllSatisfy(id => id.Version.Should().Be(4));
        ids.Should().AllSatisfy(id => (id.Variant & 0xC).Should().Be(0x8));
    }
}
