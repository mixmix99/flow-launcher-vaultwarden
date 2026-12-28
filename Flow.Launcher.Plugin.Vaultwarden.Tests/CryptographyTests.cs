using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks the formats against published values and against tampering.
    /// </summary>
    public class CryptographyTests
    {
        #region Public Methods

        #region DecryptFile_AnyChangedPart_IsRefused

        /// <summary>
        ///     A change in any part of a file is noticed, and short or unknown formats are refused.
        /// </summary>
        [Fact]
        public void DecryptFile_AnyChangedPart_IsRefused()
        {
            var keyBytes = RandomNumberGenerator.GetBytes(64);
            using var key = SymmetricKey.FromBytes(keyBytes);
            var file = VaultBuilder.EncryptFile("content"u8.ToArray(), keyBytes);
            Assert.Equal("content"u8.ToArray(), EncryptedText.DecryptFile(file, key));

            for (var index = 0; index < file.Length; index++)
            {
                var changed = file.ToArray();
                changed[index] ^= 1;
                Assert.Throws<CryptographicException>(() => EncryptedText.DecryptFile(changed, key));
            }

            Assert.Throws<CryptographicException>(() => EncryptedText.DecryptFile(file[..49], key));
            Assert.Throws<CryptographicException>(() => EncryptedText.DecryptFile([], key));
        }

        #endregion

        #region DecryptXAes_PublishedValue_Matches

        /// <summary>
        ///     XAES-256-GCM matches the values of its specification (c2sp.org/XAES-256-GCM).
        /// </summary>
        [Theory]
        [InlineData(1, "", "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")]
        [InlineData(3, "c2sp.org/XAES-256-GCM", "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d")]
        public void DecryptXAes_PublishedValue_Matches(byte keyByte, string authenticated, string encrypted)
        {
            var key = Enumerable.Repeat(keyByte, 32).ToArray();
            var data = CoseMessage.DecryptXAes(key, "ABCDEFGHIJKLMNOPQRSTUVWX"u8.ToArray(), Convert.FromHexString(encrypted), Encoding.UTF8.GetBytes(authenticated));

            Assert.Equal("XAES-256-GCM", Encoding.UTF8.GetString(data));
        }

        #endregion

        #region Decrypt_AnyChangedPart_IsRefused

        /// <summary>
        ///     A change in any part of a classic text is noticed, and formats without an integrity check are refused.
        /// </summary>
        [Fact]
        public void Decrypt_AnyChangedPart_IsRefused()
        {
            var keyBytes = RandomNumberGenerator.GetBytes(64);
            using var key = SymmetricKey.FromBytes(keyBytes);
            var text = VaultBuilder.Encrypt("value"u8.ToArray(), keyBytes);
            Assert.Equal("value", EncryptedText.DecryptText(text, key));

            var parts = text[2..].Split('|');
            for (var index = 0; index < parts.Length; index++)
            {
                var changed = parts.ToArray();
                var bytes = Convert.FromBase64String(changed[index]);
                bytes[0] ^= 1;
                changed[index] = Convert.ToBase64String(bytes);
                Assert.Throws<CryptographicException>(() => EncryptedText.DecryptText("2." + string.Join('|', changed), key));
            }

            Assert.Throws<CryptographicException>(() => EncryptedText.DecryptText($"0.{parts[0]}|{parts[1]}", key));
            Assert.Throws<CryptographicException>(() => EncryptedText.DecryptText($"2.{parts[0]}|{parts[1]}", key));
        }

        #endregion

        #region ReadValue_DeepNesting_IsRefused

        /// <summary>
        ///     A crafted item with endless nesting is refused instead of ending the program.
        /// </summary>
        [Fact]
        public void ReadValue_DeepNesting_IsRefused()
        {
            var data = Enumerable.Repeat((byte)0x81, 100_000).Append((byte)1).ToArray();

            Assert.Throws<CryptographicException>(() => ItemContent.ReadValue(new CborReader(data, CborConformanceMode.Lax), 0));
        }

        #endregion

        #region OneTimeCode_PublishedValue_Matches

        /// <summary>
        ///     One-time codes match the values of RFC 6238.
        /// </summary>
        [Theory]
        [InlineData("SHA1", 20, 59, "94287082")]
        [InlineData("SHA1", 20, 1111111109, "07081804")]
        [InlineData("SHA256", 32, 59, "46119246")]
        [InlineData("SHA512", 64, 59, "90693936")]
        [InlineData("SHA512", 64, 20000000000, "47863826")]
        public void OneTimeCode_PublishedValue_Matches(string algorithm, int length, long time, string expected)
        {
            var secret = ToBase32(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("1234567890", 7))[..length]));

            Assert.Equal(expected, OneTimeCode.Compute($"otpauth://totp/Test?secret={secret}&algorithm={algorithm}&digits=8", DateTimeOffset.FromUnixTimeSeconds(time)));
        }

        #endregion

        #region StoredKey_BothKinds_ReadBackEqual

        /// <summary>
        ///     Classic and COSE keys are the same after storing them. Other data is refused.
        /// </summary>
        [Theory]
        [InlineData(SymmetricKey.Aes256Gcm, 16)]
        [InlineData(SymmetricKey.XAes256Gcm, 16)]
        [InlineData(SymmetricKey.XAes256Gcm, 18)]
        [InlineData(SymmetricKey.XAes256Gcm, 0)]
        [InlineData(SymmetricKey.AesCbcHmac, 0)]
        public void StoredKey_BothKinds_ReadBackEqual(long algorithm, int keyIdLength)
        {
            var bytes = RandomNumberGenerator.GetBytes(64);
            var writer = new System.Formats.Cbor.CborWriter();
            writer.WriteStartMap(keyIdLength > 0 ? 3 : 2);
            if (keyIdLength > 0)
            {
                writer.WriteInt64(2);
                writer.WriteByteString(new byte[keyIdLength]);
            }

            writer.WriteInt64(3);
            writer.WriteInt64(algorithm);
            writer.WriteInt64(-1);
            writer.WriteByteString(bytes[..32]);
            writer.WriteEndMap();
            using var key = algorithm == SymmetricKey.AesCbcHmac ? SymmetricKey.FromBytes(bytes) : SymmetricKey.FromCose(writer.Encode());

            using var read = SymmetricKey.FromStored(key.ToStored());

            Assert.Equal((key.Algorithm, key.EncryptionKey, key.MacKey, key.KeyId), (read.Algorithm, read.EncryptionKey, read.MacKey, read.KeyId), (first, second) => first.Algorithm == second.Algorithm && first.EncryptionKey.SequenceEqual(second.EncryptionKey) && first.MacKey.SequenceEqual(second.MacKey) && (first.KeyId ?? []).SequenceEqual(second.KeyId ?? []));
            Assert.Throws<CryptographicException>(() => SymmetricKey.FromStored([]));
            Assert.Throws<CryptographicException>(() => SymmetricKey.FromStored([0, 1, 2]));
            Assert.Throws<CryptographicException>(() => SymmetricKey.FromStored([9, .. bytes]));
        }

        #endregion

        #region OneTimeCode_PlainSecret_IsAccepted

        /// <summary>
        ///     A plain secret works as people paste it, and other formats are refused.
        /// </summary>
        [Fact]
        public void OneTimeCode_PlainSecret_IsAccepted()
        {
            Assert.Equal("287082", OneTimeCode.Compute("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", DateTimeOffset.FromUnixTimeSeconds(59)));
            Assert.Throws<FormatException>(() => OneTimeCode.Compute("otpauth://totp/x?secret=GEZDGNBV&digits=99999999999", DateTimeOffset.UnixEpoch));
            Assert.Throws<FormatException>(() => OneTimeCode.Compute("steam://ABCDEF", DateTimeOffset.UnixEpoch));
        }

        #endregion

        #endregion

        #region Private Methods

        #region ToBase32

        /// <summary>
        ///     Encodes Base32.
        /// </summary>
        /// <param name="data">The data.</param>
        /// <returns>The text.</returns>
        private static string ToBase32(byte[] data)
        {
            var bits = string.Concat(data.Select(value => Convert.ToString(value, 2).PadLeft(8, '0')));
            return string.Concat(bits.Chunk(5).Select(chunk => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[Convert.ToInt32(new string(chunk).PadRight(5, '0'), 2)]));
        }

        #endregion

        #endregion
    }
}
