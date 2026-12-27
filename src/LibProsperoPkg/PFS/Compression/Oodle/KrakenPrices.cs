// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Estimates how many bits a literal, a distance or a command needs. The estimates come from the counts of
// the values so far. All prices are whole numbers in 1/32 bit, so every computer gets the same result.
#nullable enable
using System;
using System.Numerics;
using System.Runtime.CompilerServices;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Prices of literals and matches in 1/32 bit.</summary>
internal sealed class KrakenPrices
{
    private const int Values = 256, Bit = 32;

    // Every command and distance costs a bit more than its bits. That keeps the number of commands low.
    private const int CommandExtra = 18, LengthExtra = 12, DistanceExtra = 36;

    /// <summary>Matches up to this length have their prices in a table.</summary>
    private const int LongestInTable = 128;

    private readonly int[] _literals = new int[Values], _commands = new int[Values], _lengths = new int[Values], _distances = new int[Values];
    private readonly bool _differences;

    // The prices of all commands with short matches. A row has the lengths from 2 on, and there is one row
    // for each number of literals (0 to 3) and each slot.
    private readonly int[] _table = new int[16 * LongestInTable];

    /// <param name="differences">True when the literals are stored as differences.</param>
    public KrakenPrices(bool differences) => _differences = differences;

    /// <summary>Makes new prices from the counts.</summary>
    public void Update(KrakenStatistics statistics)
    {
        Update(_literals, _differences ? statistics.Differences : statistics.Literals, 0);
        Update(_commands, statistics.Commands, CommandExtra);
        Update(_lengths, statistics.Lengths, LengthExtra);
        Update(_distances, statistics.Distances, DistanceExtra);

        for (int row = 0; row < 16; row++)
        {
            Span<int> prices = _table.AsSpan(row * LongestInTable, LongestInTable);
            int first = (row & 3) | (row >> 2) << 6;
            for (int length = 2; length < KrakenFormat.LongMatch; length++)
                prices[length - 2] = _commands[first | (length - 2) << 2];
            prices = prices[(KrakenFormat.LongMatch - 2)..];
            int price = _commands[first | 15 << 2];
            for (int i = 0; i < prices.Length; i++)
                prices[i] = price + _lengths[i];
        }
    }

    /// <summary>
    /// The prices of commands with the lengths 2, 3, 4 ... up to 127. A new distance is not part of them.
    /// </summary>
    public ReadOnlySpan<int> OfCommands(int literals, int slot)
        => _table.AsSpan((slot << 2 | Math.Min(literals, KrakenFormat.ManyLiterals)) * LongestInTable, LongestInTable);

    /// <summary>
    /// The price of a value is the number of bits its probability asks for. All values get the same price
    /// when they are nearly equally frequent.
    /// </summary>
    private static void Update(int[] prices, ReadOnlySpan<int> counts, int extra)
    {
        int total = 0;
        foreach (int count in counts)
            total += count;
        total = total * 4 + Values;

        int whole = LogOfReciprocal((uint)total);
        long sum = 0;
        for (int i = 0; i < prices.Length; i++)
        {
            int count = counts[i] * 4 + 1;
            int price = (LogOfReciprocal((uint)count) - whole) >> 8;
            sum += (long)price * count;
            prices[i] = price + extra;
        }
        if (sum > (8L * Bit - 1) * total)
            Array.Fill(prices, 8 * Bit + extra);
    }

    /// <summary>The binary logarithm of 2^32 / <paramref name="value"/> in steps of 1/8192.</summary>
    private static int LogOfReciprocal(uint value)
    {
        int zeros = BitOperations.LeadingZeroCount(value);
        uint fraction = (value << zeros) << 1;
        int i = (int)(fraction >> 26), part = (int)(fraction >> 10) & 0xFFFF;
        ReadOnlySpan<ushort> logs = Logs;
        int low = logs[i];
        return ((zeros + 1) << 13) - low - (((logs[i + 1] - low) * part + 0x8000) >> 16);
    }

    /// <summary>The binary logarithms of 1, 1 1/64, 1 2/64 ... 2 in steps of 1/8192.</summary>
    private static ReadOnlySpan<ushort> Logs =>
    [
        0x0000, 0x00B7, 0x016C, 0x021D, 0x02CC, 0x0379, 0x0423, 0x04CB, 0x0570, 0x0613, 0x06B4, 0x0752, 0x07EF, 0x088A, 0x0922, 0x09B9,
        0x0A4D, 0x0AE0, 0x0B71, 0x0C00, 0x0C8E, 0x0D1A, 0x0DA4, 0x0E2D, 0x0EB4, 0x0F39, 0x0FBD, 0x1040, 0x10C1, 0x1141, 0x11BF, 0x123C,
        0x12B8, 0x1332, 0x13AC, 0x1424, 0x149A, 0x1510, 0x1585, 0x15F8, 0x166A, 0x16DB, 0x174B, 0x17BA, 0x1828, 0x1895, 0x1901, 0x196C,
        0x19D6, 0x1A3F, 0x1AA7, 0x1B0E, 0x1B75, 0x1BDA, 0x1C3F, 0x1CA2, 0x1D05, 0x1D67, 0x1DC9, 0x1E29, 0x1E89, 0x1EE8, 0x1F46, 0x1FA3,
        0x2000,
    ];

    /// <summary>The price of the literal at <paramref name="position"/>.</summary>
    /// <param name="data">The block.</param>
    /// <param name="position">Position of the literal.</param>
    /// <param name="distance">The last distance in front of the literal.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int OfLiteral(byte[] data, int position, int distance)
        => _literals[_differences ? (byte)(data[position] - data[position - distance]) : data[position]];

    /// <summary>The price of several literals.</summary>
    public int OfLiterals(byte[] data, int start, int count, int distance)
    {
        int sum = 0;
        for (int i = 0; i < count; i++)
            sum += OfLiteral(data, start + i, distance);
        return sum;
    }

    /// <summary>What the number of literals in front of a match costs besides the command.</summary>
    public int OfLiteralCount(int count) => count < KrakenFormat.ManyLiterals ? 0 : OfLength(count - KrakenFormat.ManyLiterals);

    /// <summary>The price of a new distance.</summary>
    public int OfDistance(int distance) => _distances[KrakenFormat.DistanceCode(distance, out int lowBits, out _)] + lowBits * Bit;

    /// <summary>The price of a command. A new distance is not part of it.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int OfCommand(int literals, int length, int slot)
    {
        int price = _commands[KrakenFormat.CommandOf(literals, length, slot)];
        return length < KrakenFormat.LongMatch ? price : price + OfLength(length - KrakenFormat.LongMatch);
    }

    private int OfLength(int value)
    {
        if (value < KrakenFormat.LongLength)
            return _lengths[value];
        int bits = 2 * BitOperations.Log2((uint)(((value - KrakenFormat.LongLength) >> 6) + 1)) + 7;
        return _lengths[KrakenFormat.LongLength] + bits * Bit;
    }
}
