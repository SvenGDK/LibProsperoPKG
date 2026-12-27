// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The bytes of a block together with the matches of every position. A match never leaves its block.
#nullable enable
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>A block and the matches that <see cref="KrakenSuffixTrieMatcher"/> found in it.</summary>
internal sealed class KrakenBlockMatches : IDisposable
{
    /// <summary>At most this many matches are known for a position, the longest one first.</summary>
    public const int PerPosition = KrakenSuffixTrieMatcher.PairsPerPosition;

    /// <summary>
    /// Distances below 8 can't be stored. A multiple of the distance repeats the same bytes, so the match
    /// uses the first one that can be stored.
    /// </summary>
    private static ReadOnlySpan<byte> Larger => [0, 8, 8, 9, 8, 10, 12, 14];

    private readonly int[] _table;

    public KrakenBlockMatches(byte[] data)
    {
        Data = data;
        _table = ArrayPool<int>.Shared.Rent(data.Length * KrakenSuffixTrieMatcher.IntsPerPosition);
        using var matcher = new KrakenSuffixTrieMatcher(data);
        matcher.Run(_table);
    }

    public void Dispose() => ArrayPool<int>.Shared.Return(_table);

    /// <summary>The bytes of the block.</summary>
    public byte[] Data { get; }

    /// <summary>
    /// The matches of a position: pairs of length and distance. A length of 0 ends the list. The lengths
    /// don't stop at the end of a half.
    /// </summary>
    public ReadOnlySpan<int> At(int position)
        => _table.AsSpan(position * KrakenSuffixTrieMatcher.IntsPerPosition, KrakenSuffixTrieMatcher.IntsPerPosition);

    /// <summary>
    /// Turns a pair of the table into a match that can be stored and ends at <paramref name="limit"/> or
    /// earlier.
    /// </summary>
    /// <returns>False when nothing is left of the match.</returns>
    public bool TryFit(int position, int limit, ref int length, ref int distance)
    {
        if (distance >= KrakenLastDistances.Smallest)
        {
            length = Math.Min(length, limit - position);
            return true;
        }
        distance = Larger[distance];
        if (distance > position)
            return false;
        length = CountEqual(position, distance, limit);
        return true;
    }

    /// <summary>
    /// Number of bytes at <paramref name="position"/> that are the same as the ones
    /// <paramref name="distance"/> bytes before them. Stops at <paramref name="limit"/>, which is at
    /// least 8 bytes before the end of the block.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int CountEqual(int position, int distance, int limit)
    {
        int earlier = position - distance;
        if (earlier < 0)
            return 0;
        ulong difference = BinaryPrimitives.ReadUInt64LittleEndian(Data.AsSpan(position)) ^ BinaryPrimitives.ReadUInt64LittleEndian(Data.AsSpan(earlier));
        return difference == 0
            ? Data.AsSpan(position, limit - position).CommonPrefixLength(Data.AsSpan(earlier))
            : Math.Min(BitOperations.TrailingZeroCount(difference) >> 3, limit - position);
    }
}
