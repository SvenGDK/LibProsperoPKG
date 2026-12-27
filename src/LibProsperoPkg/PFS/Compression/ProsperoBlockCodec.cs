// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Packs and unpacks single blocks of at most 256 KiB. The 'PFSC' container and the inner image of a
// package use the same packed blocks. They only keep the description of a block in different places:
// the container in its boundary table, the inner image in naps_pkg_layout.dat.
#nullable enable
using LibProsperoPkg.PFS.Compression.Oodle;
using System;
using System.IO;

namespace LibProsperoPkg.PFS.Compression;

/// <summary>How one half (at most 128 KiB) of a packed block is stored.</summary>
[Flags]
public enum ProsperoHalfKind
{
    /// <summary>The block has no second half, or the half continues the first one without any mark.</summary>
    None = 0,

    /// <summary>The half can be unpacked without the one in front of it.</summary>
    Independent = 1,

    /// <summary>The literals are differences to earlier bytes.</summary>
    DeltaLiterals = 2,

    /// <summary>The half refers to earlier bytes. Without this mark it is a single coded array.</summary>
    Matches = 4,

    /// <summary>The bytes are stored as they are.</summary>
    Stored = 8,
}

/// <summary>A block after packing.</summary>
/// <param name="Data">The bytes for the package. The same array as the input when the block is stored.</param>
/// <param name="FirstSize">Packed size of the first half.</param>
/// <param name="First">How the first half is stored.</param>
/// <param name="Second">How the second half is stored.</param>
internal readonly record struct ProsperoPackedBlock(byte[] Data, int FirstSize, ProsperoHalfKind First, ProsperoHalfKind Second)
{
    /// <summary>The console reads a package in pages of this size.</summary>
    private const int PageSize = 4096;

    /// <summary>
    /// Places in the packed data where a coded array has the size of its first stream. The size has two bytes.
    /// </summary>
    public int[] StreamSizes { get; init; } = [];

    /// <summary>
    /// The two bytes of a stream size may not be on different pages. The publishing tools leave a byte free in
    /// front of a block when that would happen.
    /// </summary>
    /// <param name="position">Place for the block in the package.</param>
    /// <returns>Number of bytes to leave free, nearly always 0.</returns>
    public int BytesInFront(long position)
    {
        int bytes = 0;
        while (Array.Exists(StreamSizes, at => (position + bytes + at) % PageSize == PageSize - 1))
            bytes++;
        return bytes;
    }
}

/// <summary>Packs and unpacks single blocks. See the file header.</summary>
internal static class ProsperoBlockCodec
{
    /// <summary>The largest block.</summary>
    public const int BlockSize = 0x40000;

    /// <summary>Size of the first half of a block. Smaller blocks have one half only.</summary>
    public const int HalfSize = 0x20000;

    /// <summary>Blocks of at most this many bytes are never packed.</summary>
    private const int SmallestPacked = 256;

    /// <summary>The block as it is.</summary>
    public static ProsperoPackedBlock Store(byte[] data) => new(data, Math.Min(data.Length, HalfSize),
        ProsperoHalfKind.Independent | ProsperoHalfKind.Stored,
        data.Length > HalfSize ? ProsperoHalfKind.Independent | ProsperoHalfKind.Stored : ProsperoHalfKind.None);

    /// <summary>Packs a block, or stores it when that saves too little.</summary>
    /// <param name="data">The block.</param>
    /// <param name="codeArrays">False to store the arrays of literals and commands without coding them.</param>
    public static ProsperoPackedBlock Pack(byte[] data, bool codeArrays = true)
    {
        if (data.Length is <= SmallestPacked or > BlockSize)
            return Store(data);
        ProsperoPackedBlock packed = OodleKrakenEncoder.Encode(data, codeArrays);
        return IsWorthwhile(packed, data.Length) ? packed : Store(data);
    }

    /// <summary>
    /// Packs a block for the inner image. The packed form is only used when it gives the same bytes again.
    /// </summary>
    public static ProsperoPackedBlock PackChecked(byte[] data)
    {
        ProsperoPackedBlock packed = Pack(data);
        if (packed.Data.Length == data.Length)
            return packed;

        byte[] again = new byte[data.Length];
        return TryUnpack(packed.Data, packed.FirstSize, packed.First, packed.Second, again) && again.AsSpan().SequenceEqual(data)
            ? packed
            : Store(data);
    }

    /// <summary>Unpacks a block of <paramref name="size"/> bytes.</summary>
    /// <exception cref="InvalidDataException">The block is damaged.</exception>
    public static byte[] Unpack(ReadOnlySpan<byte> packed, int size, int firstSize, ProsperoHalfKind first, ProsperoHalfKind second)
    {
        byte[] data = new byte[size];
        if (!TryUnpack(packed, firstSize, first, second, data))
            throw new InvalidDataException("A packed block is damaged.");
        return data;
    }

    /// <summary>Unpacks a block into <paramref name="target"/>, which has the size of the unpacked block.</summary>
    /// <returns>False when the block is damaged.</returns>
    public static bool TryUnpack(ReadOnlySpan<byte> packed, int firstSize, ProsperoHalfKind first, ProsperoHalfKind second, Span<byte> target)
    {
        if (packed.Length == target.Length)
        {
            packed.CopyTo(target);
            return true;
        }
        int flags = ToContainerFlags(first) | (ToContainerFlags(second) << 4);
        return KrakenDecoder.DecodeBlock(packed, flags, firstSize, target) == KrakenDecodeStatus.Success;
    }

    /// <summary>
    /// The four bits of a half in the boundary table of a container: difference literals, matches,
    /// independent, stored.
    /// </summary>
    public static int ToContainerFlags(ProsperoHalfKind kind)
        => ((int)(kind & (ProsperoHalfKind.DeltaLiterals | ProsperoHalfKind.Matches)) >> 1)
           | ((int)(kind & ProsperoHalfKind.Independent) << 2)
           | (int)(kind & ProsperoHalfKind.Stored);

    /// <summary>Reverses <see cref="ToContainerFlags"/>.</summary>
    public static ProsperoHalfKind FromContainerFlags(int flags)
        => (ProsperoHalfKind)(((flags & 3) << 1) | ((flags & 4) >> 2) | (flags & 8));

    /// <summary>
    /// A packed block has to be at most 15/16 of its size. The size that counts is the one of the codec
    /// stream, which has five more bytes for the block and three more for each half that is not a single
    /// coded array.
    /// </summary>
    private static bool IsWorthwhile(in ProsperoPackedBlock block, int size)
    {
        const ProsperoHalfKind NotAnArray = ProsperoHalfKind.Matches | ProsperoHalfKind.Stored;
        int extra = 5 + ((block.First & NotAnArray) != 0 ? 3 : 0) + ((block.Second & NotAnArray) != 0 ? 3 : 0);
        return block.Data.Length + extra <= (size * 15) >> 4;
    }
}
