#pragma warning disable IDE0130 // Namespace does not match folder structure
namespace LibEmiddle.Domain
#pragma warning restore IDE0130 // Namespace does not match folder structure
{
    /// <summary>
    /// The version of the wire protocol this library speaks. It is independent of the package
    /// version, although a new protocol major version is only ever released in a new package
    /// major version.
    /// </summary>
    /// <remarks>
    /// Protocol 3 authenticates the header of every 1:1 message together with its ciphertext
    /// and derives the session identifier from the handshake. A protocol 2 peer does neither,
    /// so the two cannot read each other's messages and protocol 2 is not supported:
    /// bundles and key exchange messages of another major version are refused.
    /// </remarks>
    public static class ProtocolVersion
    {
        /// <summary>
        /// Major version changes indicate breaking protocol changes
        /// </summary>
        public const int MAJOR_VERSION = 3;

        /// <summary>
        /// Minor version changes indicate non-breaking enhancements
        /// </summary>
        public const int MINOR_VERSION = 0;

        /// <summary>
        /// The legacy version
        /// </summary>
        public const string? LEGACY_VERSION = null;

        /// <summary>
        /// Protocol identifier string
        /// </summary>
        public const string PROTOCOL_ID = "LibEmiddle";

        /// <summary>
        /// Full version string
        /// </summary>
        public static readonly string FULL_VERSION = $"{PROTOCOL_ID}/v{MAJOR_VERSION}.{MINOR_VERSION}";

        /// <summary>
        /// Minimum supported version for compatibility
        /// </summary>
        public const int MIN_SUPPORTED_MAJOR_VERSION = 3;

        /// <summary>
        /// Helper method to check compatibility
        /// </summary>
        /// <param name="otherMajorVersion"></param>
        /// <param name="otherMinorVersion"></param>
        /// <returns></returns>
        public static bool IsCompatible(int otherMajorVersion, int otherMinorVersion)
        {
            // A major version is a breaking protocol change, so only the supported range is
            // compatible: at or above the minimum, and no newer than this implementation.
            // A newer major cannot be understood and must not be assumed compatible.
            return otherMajorVersion >= MIN_SUPPORTED_MAJOR_VERSION
                && otherMajorVersion <= MAJOR_VERSION;
        }

        /// <summary>
        /// Parses a protocol version in either of the forms the library emits:
        /// <c>"2.0"</c> or <c>"LibEmiddle/v2.0"</c>.
        /// </summary>
        /// <param name="version">The version text.</param>
        /// <param name="majorVersion">The parsed major version.</param>
        /// <param name="minorVersion">The parsed minor version.</param>
        /// <returns>True if <paramref name="version"/> is well formed.</returns>
        public static bool TryParse(string? version, out int majorVersion, out int minorVersion)
        {
            majorVersion = 0;
            minorVersion = 0;

            if (string.IsNullOrEmpty(version))
                return false;

            ReadOnlySpan<char> text = version.AsSpan();
            string prefix = PROTOCOL_ID + "/v";
            if (text.StartsWith(prefix, StringComparison.Ordinal))
                text = text[prefix.Length..];

            int dot = text.IndexOf('.');
            if (dot <= 0 || dot == text.Length - 1)
                return false;

            // NumberStyles.None: digits only, no signs, whitespace or separators.
            return int.TryParse(text[..dot], System.Globalization.NumberStyles.None,
                       System.Globalization.CultureInfo.InvariantCulture, out majorVersion)
                && int.TryParse(text[(dot + 1)..], System.Globalization.NumberStyles.None,
                       System.Globalization.CultureInfo.InvariantCulture, out minorVersion);
        }

        /// <summary>
        /// Checks whether a peer's protocol version is compatible with this implementation
        /// and no older than a required minimum.
        /// </summary>
        /// <param name="majorVersion">The peer's major version.</param>
        /// <param name="minorVersion">The peer's minor version.</param>
        /// <param name="minimumMajorVersion">The lowest acceptable major version.</param>
        /// <param name="minimumMinorVersion">The lowest acceptable minor version within <paramref name="minimumMajorVersion"/>.</param>
        public static bool MeetsMinimum(int majorVersion, int minorVersion, int minimumMajorVersion, int minimumMinorVersion)
        {
            if (!IsCompatible(majorVersion, minorVersion))
                return false;

            return majorVersion > minimumMajorVersion
                || (majorVersion == minimumMajorVersion && minorVersion >= minimumMinorVersion);
        }
    }
}
