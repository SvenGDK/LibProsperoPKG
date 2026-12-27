// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reversible orders for the bytes of a block before it is packed. The data is seen as vectors of 8 or 16
// bytes, and a vector as a few fields. The first field of all vectors comes first, then the second field of all
// vectors, and so on. Bytes that are alike are then next to each other, for example the exponents of numbers or
// the colors of block-compressed textures. Every 64 KiB of a block are brought into order on their own.

#nullable enable
using System;

namespace LibProsperoPkg.PFS.Compression;

/// <summary>The orders of <see cref="ProsperoPfsShufflePattern"/> and their inverses. See the file header.</summary>
/// <remarks>Bytes at the end that are no complete vector stay where they are.</remarks>
public static class ProsperoPfsShuffle
{
    /// <summary>Parts of this size have an order of their own.</summary>
    private const int UnitSize = 0x10000;

    private static readonly int[] Fields44 = [4, 4];
    private static readonly int[] Fields224 = [2, 2, 4];
    private static readonly int[] Fields116 = [1, 1, 6];
    private static readonly int[] Fields11111111 = [1, 1, 1, 1, 1, 1, 1, 1];
    private static readonly int[] Fields8224 = [8, 2, 2, 4];
    private static readonly int[] Fields116224 = [1, 1, 6, 2, 2, 4];
    private static readonly int[] Fields116116 = [1, 1, 6, 1, 1, 6];
    private static readonly int[] Fields4444 = [4, 4, 4, 4];
    private static readonly int[] Fields88 = [8, 8];
    private static readonly int[] Fields844 = [8, 4, 4];
    private static readonly int[] Fields26 = [2, 6];
    private static readonly int[] Fields2626 = [2, 6, 2, 6];

    /// <summary>
    /// Returns the byte stride (8 or 16, or 0 for <see cref="ProsperoPfsShufflePattern.None"/>) and the
    /// field sizes that make up one vector for <paramref name="pattern"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="pattern"/> is not a defined pattern.</exception>
    public static (int Stride, int[] Fields) Describe(ProsperoPfsShufflePattern pattern) => pattern switch
    {
        ProsperoPfsShufflePattern.None => (0, []),
        ProsperoPfsShufflePattern.Shuffle44 => (8, Fields44),
        ProsperoPfsShufflePattern.Shuffle224 => (8, Fields224),
        ProsperoPfsShufflePattern.Shuffle116 => (8, Fields116),
        ProsperoPfsShufflePattern.Shuffle11111111 => (8, Fields11111111),
        ProsperoPfsShufflePattern.Shuffle8224 => (16, Fields8224),
        ProsperoPfsShufflePattern.Shuffle116224 => (16, Fields116224),
        ProsperoPfsShufflePattern.Shuffle116116 => (16, Fields116116),
        ProsperoPfsShufflePattern.Shuffle4444 => (16, Fields4444),
        ProsperoPfsShufflePattern.Shuffle88 => (16, Fields88),
        ProsperoPfsShufflePattern.Shuffle844 => (16, Fields844),
        ProsperoPfsShufflePattern.Shuffle26 => (8, Fields26),
        ProsperoPfsShufflePattern.Shuffle2626 => (16, Fields2626),
        _ => throw new ArgumentOutOfRangeException(nameof(pattern), pattern, "The pattern is unknown."),
    };

    /// <summary>Brings the bytes of a block into the order of a pattern.</summary>
    /// <returns>A new array of the same length.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="pattern"/> is not a defined pattern.</exception>
    public static byte[] Shuffle(ReadOnlySpan<byte> input, ProsperoPfsShufflePattern pattern) => Reorder(input, pattern, isInverse: false);

    /// <summary>Reverses <see cref="Shuffle"/>.</summary>
    /// <returns>A new array of the same length.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="pattern"/> is not a defined pattern.</exception>
    public static byte[] Deshuffle(ReadOnlySpan<byte> input, ProsperoPfsShufflePattern pattern) => Reorder(input, pattern, isInverse: true);

    private static byte[] Reorder(ReadOnlySpan<byte> input, ProsperoPfsShufflePattern pattern, bool isInverse)
    {
        var (stride, fields) = Describe(pattern);
        byte[] output = input.ToArray();
        for (int start = 0; stride > 0 && start < input.Length; start += UnitSize)
        {
            int vectors = Math.Min(UnitSize, input.Length - start) / stride, grouped = start, inside = start;
            foreach (int size in fields)
            {
                for (int i = 0; i < vectors; i++, grouped += size)
                {
                    int single = inside + (i * stride);
                    if (isInverse)
                        input.Slice(grouped, size).CopyTo(output.AsSpan(single));
                    else
                        input.Slice(single, size).CopyTo(output.AsSpan(grouped));
                }
                inside += size;
            }
        }
        return output;
    }
}
