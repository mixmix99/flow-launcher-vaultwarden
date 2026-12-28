using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     Computes the current one-time code of a login (RFC 6238).
    /// </summary>
    internal static class OneTimeCode
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The characters of Base32.
        /// </summary>
        private const string Base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        #endregion

        #region Public Methods

        #region Compute

        /// <summary>
        ///     Computes the code.
        /// </summary>
        /// <param name="secret">The stored value: a Base32 secret or an <c>otpauth://</c> address.</param>
        /// <param name="time">The time.</param>
        /// <returns>The code.</returns>
        /// <exception cref="FormatException">The value is not supported.</exception>
        public static string Compute(string secret, DateTimeOffset time)
        {
            var (algorithm, digits, period) = ("SHA1", 6, 30);
            if (secret.StartsWith("otpauth://totp/", StringComparison.OrdinalIgnoreCase))
            {
                var parameters = new Uri(secret).Query.TrimStart('?').Split('&').Select(part => part.Split('=', 2)).Where(part => part.Length == 2)
                    .GroupBy(part => part[0].ToLowerInvariant()).ToDictionary(group => group.Key, group => Uri.UnescapeDataString(group.First()[1]));
                secret = parameters.GetValueOrDefault("secret") ?? string.Empty;
                algorithm = (parameters.GetValueOrDefault("algorithm") ?? algorithm).ToUpperInvariant();
                if (!int.TryParse(parameters.GetValueOrDefault("digits") ?? "6", out digits) || !int.TryParse(parameters.GetValueOrDefault("period") ?? "30", out period)) throw new FormatException("The one-time code settings are not supported.");
            }

            var key = DecodeBase32(secret);
            if (key.Length == 0 || digits is < 6 or > 8 || period is < 1 or > 3600) throw new FormatException("The one-time code settings are not supported.");

            var counter = new byte[8];
            BinaryPrimitives.WriteInt64BigEndian(counter, time.ToUnixTimeSeconds() / period);
            var hash = algorithm switch
            {
                "SHA1" => HMACSHA1.HashData(key, counter),
                "SHA256" => HMACSHA256.HashData(key, counter),
                "SHA512" => HMACSHA512.HashData(key, counter),
                _ => throw new FormatException("The one-time code algorithm is not supported.")
            };
            CryptographicOperations.ZeroMemory(key);
            var number = BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(hash[^1] & 15, 4)) & int.MaxValue;
            return (number % (int)Math.Pow(10, digits)).ToString().PadLeft(digits, '0');
        }

        #endregion

        #endregion

        #region Private Methods

        #region DecodeBase32

        /// <summary>
        ///     Decodes Base32. Spaces, dashes and lower case are accepted, because people paste secrets that way.
        /// </summary>
        /// <param name="text">The text.</param>
        /// <returns>The bytes.</returns>
        private static byte[] DecodeBase32(string text)
        {
            var result = new List<byte>();
            var (buffer, bits) = (0, 0);
            foreach (var character in text.Where(character => character is not (' ' or '-' or '=')))
            {
                var value = Base32.IndexOf(char.ToUpperInvariant(character));
                if (value < 0) throw new FormatException("The one-time code secret is not Base32.");

                buffer = ((buffer << 5) | value) & 0xFFFF;
                bits += 5;
                if (bits < 8) continue;

                bits -= 8;
                result.Add((byte)(buffer >> bits));
            }

            return result.ToArray();
        }

        #endregion

        #endregion
    }
}
