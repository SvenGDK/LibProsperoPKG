// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The quick way to split a half into literals and matches. It takes the best match of a position, but
// looks one and two positions ahead for a better one first. The packer uses it with three different
// shortest lengths. The best of the three results is the start for KrakenOptimalParser.
#nullable enable
using System;
using System.Collections.Generic;
using System.Numerics;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Splits a half of a block by taking the best match of each position.</summary>
internal sealed class KrakenGreedyParser
{
    /// <summary>With more literals than this in front of it, a match has to be one byte longer.</summary>
    private const int ManyLiterals = 55;

    private readonly KrakenBlockMatches _block;
    private readonly int _limit, _shortest;
    private KrakenLastDistances _last = new();

    /// <summary>A match at a position. Without a match the length is 0.</summary>
    private readonly record struct Match(int Length, int Distance, int Slot)
    {
        /// <summary>
        /// What the match is worth, roughly in quarters of a byte: 4 for each byte, less the bits that a new
        /// distance needs.
        /// </summary>
        public int Value => Length == 0 ? int.MinValue / 2
            : Slot < KrakenCommand.NewDistance ? Length * 4 : Length * 4 - (34 - BitOperations.LeadingZeroCount((uint)Distance));
    }

    private KrakenGreedyParser(KrakenBlockMatches block, int limit, int shortest)
    {
        _block = block;
        _limit = limit;
        _shortest = shortest;
    }

    /// <summary>Splits the bytes from <paramref name="start"/> to <paramref name="end"/>.</summary>
    /// <param name="block">The block with its matches.</param>
    /// <param name="start">The first byte that is not stored in front of the commands.</param>
    /// <param name="end">The end of the half.</param>
    /// <param name="shortest">The shortest match with a new distance.</param>
    public static List<KrakenCommand> Parse(KrakenBlockMatches block, int start, int end, int shortest)
        => new KrakenGreedyParser(block, end - KrakenFormat.LiteralsAtEnd, shortest).Parse(start, end - KrakenFormat.NoStartAtEnd);

    private List<KrakenCommand> Parse(int start, int lastStart)
    {
        var commands = new List<KrakenCommand>();
        int literals = start, position = start;
        while (position < lastStart)
        {
            Match match = Find(position, position - literals);
            if (match.Length == 0)
            {
                position++;
                continue;
            }

            while (position + 1 < lastStart)
            {
                Match next = Find(position + 1, position + 1 - literals);
                if (next.Value >= match.Value + 5)
                {
                    position++;
                    match = next;
                    continue;
                }
                if (position + 2 >= lastStart)
                    break;
                next = Find(position + 2, position + 2 - literals);
                if (next.Value < match.Value + 8)
                    break;
                position += 2;
                match = next;
            }

            // At the start of the half all last distances are the same. The second one is used then.
            int slot = position == start && match.Slot == 0 ? 1 : match.Slot;
            var command = new KrakenCommand(literals, position - literals, match.Length, match.Distance, slot);
            commands.Add(command);
            _last.Use(slot, match.Distance);
            literals = position = command.End;
        }
        return commands;
    }

    /// <summary>Finds the best match of a position.</summary>
    private Match Find(int position, int literals)
    {
        // The last distances first. Two bytes are enough because no distance has to be stored.
        var known = new Match(_block.CountEqual(position, _last.First, _limit), _last.First, 0);
        int length = _block.CountEqual(position, _last.Second, _limit);
        if (length > known.Length)
            known = new Match(length, _last.Second, 1);
        length = _block.CountEqual(position, _last.Third, _limit);
        if (length > known.Length)
            known = new Match(length, _last.Third, 2);
        if (known.Length >= 4)
            return known;

        int shortest = _shortest;
        if (literals > ManyLiterals)
        {
            shortest++;
            if (known.Length < 3)
                known = default;
        }

        var best = default(Match);
        ReadOnlySpan<int> matches = _block.At(position);
        for (int i = 0; i < matches.Length && matches[i] >= shortest; i += 2)
        {
            length = matches[i];
            int distance = matches[i + 1];
            if (_block.TryFit(position, _limit, ref length, ref distance) && length >= shortest && IsNearEnough(length, distance) && IsBetter(length, distance, best))
                best = new Match(length, distance, KrakenCommand.NewDistance);
        }

        if (known.Length < 2)
            return best;
        // A new distance has to win some bytes, the more the farther it goes back.
        int more = best.Distance >= 0x10000 ? 4 : best.Distance >= 0x400 ? 3 : 2;
        return best.Length >= known.Length + more ? best : known;
    }

    /// <summary>A short match does not pay when its distance is large.</summary>
    private static bool IsNearEnough(int length, int distance) => length switch
    {
        3 => distance < 0x4000,
        4 => distance < 0x20000,
        _ => true,
    };

    /// <summary>
    /// The longer match is better, and the nearer one when both have the same length. One byte more is not
    /// worth a distance that is more than 128 times as large.
    /// </summary>
    private static bool IsBetter(int length, int distance, Match best)
        => length > best.Length + 1
           || length == best.Length + 1 && distance >> 7 <= best.Distance
           || length == best.Length && distance < best.Distance;
}
