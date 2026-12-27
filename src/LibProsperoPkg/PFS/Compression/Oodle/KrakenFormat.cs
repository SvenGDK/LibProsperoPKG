// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// How a packed half with matches looks. A half unpacks to at most 128 KiB.
//
//   8 bytes      the first bytes as they are, only in the first half of a block
//   1-2 bytes    0x80 and the size of the last part. Sizes above 31 need a second byte.
//   array        literals: the bytes, or their differences to the bytes at the last distance
//   array        commands
//   array        distances, only the new ones
//   array        lengths that do not fit into a command
//   bits         the low bits of the distances
//   bits         lengths that do not fit into a byte of the array
//
// An array is stored (3 bytes for the size, then the bytes) or coded, see KrakenHuffmanArrayEncoder. The
// two bit parts are read from both ends: entries with an even number from the front, the others from the
// back.
//
// A command is one byte: 2 bits for the number of literals (3: the lengths have the rest), 4 bits for the
// length of the match less 2 (15: the lengths have the rest) and 2 bits for the slot of the distance.
#nullable enable
using System.Numerics;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Numbers of the format that several classes need. The file header describes the format.</summary>
internal static class KrakenFormat
{
    /// <summary>The first half of a block starts with this many bytes as they are.</summary>
    public const int BytesInFront = 8;

    /// <summary>No match reaches the last bytes of a half.</summary>
    public const int LiteralsAtEnd = 8;

    /// <summary>No match starts in the last bytes of a half.</summary>
    public const int NoStartAtEnd = 16;

    /// <summary>A command has room for fewer literals than this. The lengths take the rest.</summary>
    public const int ManyLiterals = 3;

    /// <summary>A command has room for shorter matches than this. The lengths take the rest.</summary>
    public const int LongMatch = 17;

    /// <summary>The largest value in the array of lengths. It stands for a value in the last part.</summary>
    public const int LongLength = 255;

    /// <summary>The byte of a command.</summary>
    public static int CommandOf(int literals, int length, int slot)
        => (literals < ManyLiterals ? literals : ManyLiterals) | ((length < LongMatch ? length - 2 : 15) << 2) | (slot << 6);

    /// <summary>
    /// Splits a distance into the byte for the array and the low bits. The byte has the number of low bits
    /// less 4 in its upper half.
    /// </summary>
    public static int DistanceCode(int distance, out int lowBits, out int low)
    {
        int value = distance + 248;
        int top = BitOperations.Log2((uint)value) - 8;
        lowBits = top + 4;
        low = (value >> 4) & ((1 << lowBits) - 1);
        return (top << 4) | (value & 15);
    }
}
