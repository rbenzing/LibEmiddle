using System.Buffers.Binary;

namespace LibEmiddle.Core;

/// <summary>
/// Unambiguous byte encoding for data that is signed or fed to a key derivation function.
/// </summary>
/// <remarks>
/// Variable-length fields are preceded by their length as a 4-byte big-endian unsigned
/// integer and integers are fixed-width big-endian, so two different sequences of fields
/// can never encode to the same bytes. Every signing or transcript schedule in the library
/// is built from these primitives; changing them invalidates every existing signature.
/// </remarks>
internal static class CanonicalEncoding
{
    internal static void WriteField(Stream stream, ReadOnlySpan<byte> value)
    {
        WriteUInt32(stream, (uint)value.Length);
        stream.Write(value);
    }

    internal static void WriteUInt32(Stream stream, uint value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(buffer, value);
        stream.Write(buffer);
    }

    internal static void WriteInt64(Stream stream, long value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(buffer, value);
        stream.Write(buffer);
    }
}
