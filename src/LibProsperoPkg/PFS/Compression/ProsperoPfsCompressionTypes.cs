// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The numbers in the headers of compressed data. The version of a PFSC container has nothing to do with the version
// of the file system PFS.
#nullable enable
namespace LibProsperoPkg.PFS.Compression;

/// <summary>The algorithm in the header of a container.</summary>
public enum ProsperoCompressionAlgorithm
{
    /// <summary>Zlib with its fastest level. PS5 containers don't use it.</summary>
    QuickZ = 0,

    /// <summary>Zlib. PS5 containers don't use it.</summary>
    Zlib = 1,

    /// <summary>Kraken, the algorithm of all PS5 containers.</summary>
    Kraken = 2,
}

/// <summary>The version in the header of a container. The library reads and writes version 2 and 3.</summary>
public enum ProsperoPfsCompressionFormat
{
    /// <summary>Not used by the PS5.</summary>
    Version0 = 0,

    /// <summary>Not used by the PS5.</summary>
    Version1 = 1,

    /// <summary>Pieces of 128 KiB with a table of their places.</summary>
    Version2 = 2,

    /// <summary>Blocks of up to 256 KiB with digests. This is the standard.</summary>
    Version3 = 3,
}

/// <summary>
/// An order for the bytes of a block, in which similar bytes are next to each other. The names have the sizes of
/// the fields in a vector of 8 or 16 bytes. See <see cref="ProsperoPfsShuffle"/>.
/// </summary>
public enum ProsperoPfsShufflePattern
{
    /// <summary>Not a pattern.</summary>
    Invalid = -1,

    /// <summary>The bytes keep their order.</summary>
    None = 0,

    /// <summary>Vectors of 8 bytes with the fields 4 and 4.</summary>
    Shuffle44 = 1,

    /// <summary>Vectors of 8 bytes with the fields 2, 2 and 4.</summary>
    Shuffle224 = 2,

    /// <summary>Vectors of 8 bytes with the fields 1, 1 and 6.</summary>
    Shuffle116 = 3,

    /// <summary>Vectors of 8 bytes with eight fields of 1 byte.</summary>
    Shuffle11111111 = 4,

    /// <summary>Vectors of 16 bytes with the fields 8, 2, 2 and 4.</summary>
    Shuffle8224 = 5,

    /// <summary>Vectors of 16 bytes with the fields 1, 1, 6, 2, 2 and 4.</summary>
    Shuffle116224 = 6,

    /// <summary>Vectors of 16 bytes with the fields 1, 1, 6, 1, 1 and 6.</summary>
    Shuffle116116 = 7,

    /// <summary>Vectors of 16 bytes with four fields of 4 bytes.</summary>
    Shuffle4444 = 8,

    /// <summary>Vectors of 16 bytes with the fields 8 and 8.</summary>
    Shuffle88 = 9,

    /// <summary>Vectors of 16 bytes with the fields 8, 4 and 4.</summary>
    Shuffle844 = 10,

    /// <summary>Vectors of 8 bytes with the fields 2 and 6.</summary>
    Shuffle26 = 11,

    /// <summary>Vectors of 16 bytes with the fields 2, 6, 2 and 6.</summary>
    Shuffle2626 = 12,
}

/// <summary>Values of the Kraken compression.</summary>
public static class ProsperoPfsCompressionConstants
{
    /// <summary>Matches reach back at most 2^18 bytes, which is the size of a block.</summary>
    public const uint KrakenWindowBits = 18;
}
