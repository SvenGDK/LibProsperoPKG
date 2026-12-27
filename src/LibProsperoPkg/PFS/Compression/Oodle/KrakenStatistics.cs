// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Counts how often each value occurs in the arrays of a half. KrakenOptimalParser starts with the counts of
// the best quick result, and adds its own commands on the way.
#nullable enable
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>The number of times each byte occurs in the arrays of a half.</summary>
internal sealed class KrakenStatistics
{
    private const int Values = 256;

    private readonly int[] _counts = new int[5 * Values];

    /// <summary>Literals as they are.</summary>
    public Span<int> Literals => _counts.AsSpan(0, Values);

    /// <summary>Literals as differences to the bytes at the last distance.</summary>
    public Span<int> Differences => _counts.AsSpan(Values, Values);

    /// <summary>The bytes of the commands.</summary>
    public Span<int> Commands => _counts.AsSpan(2 * Values, Values);

    /// <summary>The bytes of the lengths.</summary>
    public Span<int> Lengths => _counts.AsSpan(3 * Values, Values);

    /// <summary>The bytes of the new distances.</summary>
    public Span<int> Distances => _counts.AsSpan(4 * Values, Values);

    /// <summary>
    /// Counts all commands of a half and the literals behind the last one. Arrays that are too short for
    /// coding stay without counts.
    /// </summary>
    public static KrakenStatistics Of(List<KrakenCommand> commands, byte[] data, int start, int end)
    {
        var result = new KrakenStatistics();
        var last = new KrakenLastDistances();
        result.Add(CollectionsMarshal.AsSpan(commands), data, 1, ref last);
        result.AddLiterals(data, commands.Count > 0 ? commands[^1].End : start, end, 1, last.First);

        for (int i = 0; i < result._counts.Length; i += Values)
        {
            Span<int> counts = result._counts.AsSpan(i, Values);
            int sum = 0;
            foreach (int count in counts)
                sum += count;
            if (sum <= KrakenHuffmanArrayEncoder.LongestStored)
                counts.Clear();
        }
        return result;
    }

    /// <summary>Adds commands. Every value counts <paramref name="weight"/> times.</summary>
    /// <param name="commands">The commands, in their order.</param>
    /// <param name="data">The block.</param>
    /// <param name="weight">How much a value counts.</param>
    /// <param name="last">The last distances in front of the commands. Afterwards the ones behind them.</param>
    public void Add(ReadOnlySpan<KrakenCommand> commands, byte[] data, int weight, ref KrakenLastDistances last)
    {
        foreach (KrakenCommand command in commands)
        {
            AddLiterals(data, command.Start, command.Start + command.Literals, weight, last.First);
            Commands[KrakenFormat.CommandOf(command.Literals, command.Length, command.Slot)] += weight;
            if (command.Literals >= KrakenFormat.ManyLiterals)
                Lengths[Math.Min(command.Literals - KrakenFormat.ManyLiterals, KrakenFormat.LongLength)] += weight;
            if (command.Length >= KrakenFormat.LongMatch)
                Lengths[Math.Min(command.Length - KrakenFormat.LongMatch, KrakenFormat.LongLength)] += weight;
            if (command.Slot == KrakenCommand.NewDistance)
                Distances[KrakenFormat.DistanceCode(command.Distance, out _, out _)] += weight;
            last.Use(command.Slot, command.Distance);
        }
    }

    private void AddLiterals(byte[] data, int start, int end, int weight, int distance)
    {
        for (int i = start; i < end; i++)
        {
            _counts[data[i]] += weight;
            _counts[Values + (byte)(data[i] - data[i - distance])] += weight;
        }
    }

    /// <summary>Lowers all counts, so the commands that follow soon count more.</summary>
    public void Fade()
    {
        foreach (ref int count in _counts.AsSpan())
            count = (count >> 4) + 1;
    }

    /// <summary>
    /// Mixes the counts with the ones of the half in front of this one, and lowers them.
    /// </summary>
    /// <param name="earlier">The counts of the other half.</param>
    /// <param name="sameLiterals">
    /// True when both halves store their literals the same way. Otherwise the literals are not mixed.
    /// </param>
    public void Mix(KrakenStatistics earlier, bool sameLiterals)
    {
        for (int i = 0; i < _counts.Length; i++)
            _counts[i] = i < 2 * Values && !sameLiterals ? (_counts[i] >> 4) + 1 : ((_counts[i] + earlier._counts[i]) >> 5) + 1;
    }
}
