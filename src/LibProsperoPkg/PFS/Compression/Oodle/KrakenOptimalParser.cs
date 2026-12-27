// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Splits a half into literals and matches so that all of them together cost as little as possible.
//
// The parser goes through the bytes and keeps the cheapest way to each position. The prices depend on the
// commands themselves, so it works in short pieces: when the cheapest way for a piece is clear, its
// commands are fixed and counted, and the next piece gets new prices.
#nullable enable
using System;
using System.Buffers;
using System.Collections.Generic;
using System.Numerics;
using System.Runtime.InteropServices;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Finds the cheapest commands for a half of a block.</summary>
internal sealed class KrakenOptimalParser : IDisposable
{
    /// <summary>A piece has at least this many bytes.</summary>
    private const int ShortestPiece = 256;

    /// <summary>A piece ends when a match goes farther than this.</summary>
    private const int LongestPiece = 4096;

    /// <summary>A match of this size is only used as a whole, and the parser goes on behind it.</summary>
    private const int VeryLongMatch = 128;

    /// <summary>The fixed commands count twice, compared with the ones the parser starts with.</summary>
    private const int Weight = 2;

    /// <summary>No way to the position is known.</summary>
    private const int Unknown = int.MaxValue;

    /// <summary>The last command of the cheapest way to a position.</summary>
    private struct Step
    {
        public KrakenCommand Command;

        /// <summary>The last distances behind the command.</summary>
        public KrakenLastDistances Last;

        /// <summary>
        /// Literals and length of a second command that uses the same distance again. There is none when
        /// the length is 0.
        /// </summary>
        public int MoreLiterals, MoreLength;
    }

    private readonly KrakenBlockMatches _block;
    private readonly byte[] _data;
    private readonly int _start, _end, _limit, _lastStart;
    private readonly KrakenStatistics _statistics;
    private readonly KrakenPrices _prices;
    private readonly List<KrakenCommand> _commands = [];

    // What the way to each position costs, and its last command. Index 0 is the start of the half.
    private readonly int[] _costs;
    private readonly Step[] _steps;

    /// <summary>The farthest position with a known way, but at least the shortest size of the piece.</summary>
    private int _reached;

    /// <summary>The costs up to this position belong to the current piece.</summary>
    private int _ready;

    private KrakenOptimalParser(KrakenBlockMatches block, int start, int end, KrakenStatistics statistics, bool differences)
    {
        _block = block;
        _data = block.Data;
        _start = start;
        _end = end;
        _limit = end - KrakenFormat.LiteralsAtEnd;
        _lastStart = end - KrakenFormat.NoStartAtEnd;
        _statistics = statistics;
        _prices = new KrakenPrices(differences);
        _prices.Update(statistics);
        _costs = ArrayPool<int>.Shared.Rent(_limit - start + 1);
        _steps = ArrayPool<Step>.Shared.Rent(_limit - start + 1);
    }

    public void Dispose()
    {
        ArrayPool<int>.Shared.Return(_costs);
        ArrayPool<Step>.Shared.Return(_steps);
    }

    /// <summary>Splits the bytes from <paramref name="start"/> to <paramref name="end"/>.</summary>
    /// <param name="block">The block with its matches.</param>
    /// <param name="start">The first byte that is not stored in front of the commands.</param>
    /// <param name="end">The end of the half.</param>
    /// <param name="statistics">Counts for the first prices. The parser adds its commands to them.</param>
    /// <param name="differences">True when the literals will be stored as differences.</param>
    public static List<KrakenCommand> Parse(KrakenBlockMatches block, int start, int end, KrakenStatistics statistics, bool differences)
    {
        using var parser = new KrakenOptimalParser(block, start, end, statistics, differences);
        return parser.Parse();
    }

    private List<KrakenCommand> Parse()
    {
        var last = new KrakenLastDistances();
        _costs[0] = 0;
        _steps[0].Last = last;

        for (int piece = _start; ;)
        {
            int end = FindPiece(piece, out int anchor);
            bool isLast = end >= _end - KrakenFormat.NoStartAtEnd - 2;
            if (isLast)
                end = FindEnd(Math.Max(piece, anchor - 8));

            int count = _commands.Count;
            for (int position = end; position > piece;)
            {
                ref readonly Step step = ref _steps[position - _start];
                if (step.MoreLength > 0)
                    _commands.Add(new KrakenCommand(step.Command.End, step.MoreLiterals, step.MoreLength, step.Command.Distance, 0));
                _commands.Add(step.Command);
                position = step.Command.Start;
            }
            _commands.Reverse(count, _commands.Count - count);
            if (isLast)
                return _commands;

            _statistics.Add(CollectionsMarshal.AsSpan(_commands)[count..], _data, Weight, ref last);
            _prices.Update(_statistics);
            piece = end;
        }
    }

    /// <summary>Finds the ways to the positions behind <paramref name="piece"/>, until one of them is clear.</summary>
    /// <param name="piece">Start of the piece.</param>
    /// <param name="anchor">The last position that no way with literals only reaches as cheaply.</param>
    /// <returns>End of the piece.</returns>
    private int FindPiece(int piece, out int anchor)
    {
        int farthest = Ahead(piece, LongestPiece);
        _reached = Ahead(piece, ShortestPiece);
        _ready = piece;
        Prepare(_reached);

        anchor = piece;
        int literals = 0; // The price of all literals behind the anchor.
        for (int position = piece; position < _lastStart; position++)
        {
            if (_reached > farthest)
                return _reached;
            if (position > _ready)
                Prepare(position);

            if (position != anchor)
            {
                literals += _prices.OfLiteral(_data, position - 1, _steps[anchor - _start].Last.First);
                int cost = _costs[position - _start];
                if (cost != Unknown && cost < _costs[anchor - _start] + _prices.OfLiteralCount(position - anchor) + literals)
                {
                    anchor = position;
                    literals = 0;
                    if (position >= _reached)
                        return position;
                }
            }

            int longest = AddMatches(position, piece, anchor, literals);
            if (longest < VeryLongMatch)
                continue;
            int target = Math.Min(position + longest, _lastStart);
            if (_costs[target - _start] == Unknown)
                continue;
            anchor = target;
            literals = 0;
            if (target >= _reached)
                return target;
            position = target - 1;
        }
        return _reached > farthest ? _reached : _end;
    }

    /// <summary>A position some bytes behind another one. Near the end of the half it is the last start of a match.</summary>
    private int Ahead(int position, int bytes) => position + bytes < _lastStart - KrakenFormat.NoStartAtEnd ? position + bytes : _lastStart;

    /// <summary>Forgets the costs of the earlier piece up to <paramref name="position"/>.</summary>
    private void Prepare(int position)
    {
        position = Math.Min(Math.Max(position, _ready + ShortestPiece), _limit);
        _costs.AsSpan(_ready + 1 - _start, position - _ready).Fill(Unknown);
        _ready = position;
    }

    /// <summary>
    /// Finds the cheapest end of the last command. All bytes behind it are literals.
    /// </summary>
    private int FindEnd(int position)
    {
        int best = position, lowest = Unknown;
        for (int end = Math.Min(_ready, _limit); position <= end; position++)
        {
            int cost = _costs[position - _start];
            if (cost == Unknown)
                continue;
            cost += _prices.OfLiterals(_data, position, _end - position, _steps[position - _start].Last.First);
            if (cost < lowest)
                (best, lowest) = (position, cost);
        }
        return best;
    }

    /// <summary>Tries all matches that start at a position.</summary>
    /// <param name="position">Start of the matches.</param>
    /// <param name="piece">Start of the piece. The commands may not start before it.</param>
    /// <param name="anchor">The last position that a way with literals only does not reach as cheaply.</param>
    /// <param name="literalsBehindAnchor">Price of the literals between the anchor and the position.</param>
    /// <returns>Length of the longest match.</returns>
    private int AddMatches(int position, int piece, int anchor, int literalsBehindAnchor)
    {
        Span<int> lengths = stackalloc int[KrakenBlockMatches.PerPosition + 1];
        Span<int> distances = stackalloc int[KrakenBlockMatches.PerPosition + 1];
        int count = FindMatches(position, lengths, distances);
        int longest = 0, lowest = Unknown;

        // 0, 1 or 2 literals in front of the match, and then all of them back to the anchor.
        for (int i = 0; i <= KrakenFormat.ManyLiterals; i++)
        {
            int literals = i < KrakenFormat.ManyLiterals ? i : Math.Max(i, position - anchor);
            int source = position - literals;
            if (source < piece)
                break;
            int cost = _costs[source - _start];
            if (cost == Unknown)
                continue;
            KrakenLastDistances last = _steps[source - _start].Last;
            cost += _prices.OfLiteralCount(literals)
                + (source == anchor ? literalsBehindAnchor : _prices.OfLiterals(_data, source, literals, last.First));

            int longestKnown = 0;
            for (int slot = 0; slot < KrakenCommand.NewDistance; slot++)
            {
                int distance = slot == 0 ? last.First : slot == 1 ? last.Second : last.Third;
                int length = _block.CountEqual(position, distance, _limit);
                if (length < 2 || length <= longestKnown)
                    continue;
                longestKnown = length;
                AddMatch(new KrakenCommand(source, literals, length, distance, slot), last, cost, 2);
            }
            longest = Math.Max(longest, longestKnown);
            if (longest >= VeryLongMatch)
                break;

            // A new distance does not depend on the source, so it is only tried again from a cheaper one.
            if (cost >= lowest)
                continue;
            lowest = cost;
            for (int k = 0; k < count && lengths[k] > longestKnown; k++)
            {
                int distance = distances[k];
                if (distance == last.First || distance == last.Second || distance == last.Third)
                    continue;
                longest = Math.Max(longest, lengths[k]);
                AddMatch(new KrakenCommand(source, literals, lengths[k], distance, KrakenCommand.NewDistance), last, cost + _prices.OfDistance(distance), 3);
            }
        }
        return longest;
    }

    /// <summary>Collects the matches of a position that have a new distance.</summary>
    /// <returns>Number of matches.</returns>
    private int FindMatches(int position, Span<int> lengths, Span<int> distances)
    {
        int count = 0;
        ReadOnlySpan<int> matches = _block.At(position);
        for (int i = 0; i < matches.Length && matches[i] != 0; i += 2)
        {
            int length = matches[i], distance = matches[i + 1];
            int shortest = distance < KrakenLastDistances.Smallest ? 4 : 3;
            if (!_block.TryFit(position, _limit, ref length, ref distance) || length < shortest)
                continue;
            lengths[count] = length;
            distances[count++] = distance;
        }

        // The smallest distance is always worth a try.
        int repeated = _block.CountEqual(position, KrakenLastDistances.Smallest, _limit);
        if (repeated >= 3)
        {
            lengths[count] = repeated;
            distances[count++] = KrakenLastDistances.Smallest;
        }
        return count;
    }

    /// <summary>
    /// Adds the ways that use a match, also with a part of its length. Behind the whole match another one
    /// with the same distance often follows after a few literals, so this pair is tried as well.
    /// </summary>
    /// <param name="command">The command with the longest match.</param>
    /// <param name="last">The last distances in front of the command.</param>
    /// <param name="cost">Price of everything but the command itself.</param>
    /// <param name="shortest">The shortest length to try.</param>
    private void AddMatch(KrakenCommand command, KrakenLastDistances last, int cost, int shortest)
    {
        last.Use(command.Slot, command.Distance);
        int position = command.Start + command.Literals, end = command.End;
        if (end > _reached)
        {
            _reached = end;
            if (end > _ready)
                Prepare(end);
        }

        int price;
        if (command.Length < VeryLongMatch)
        {
            // Most lengths are not cheaper, so several of them are compared at once.
            int count = command.Length - shortest + 1, i = 0;
            ReadOnlySpan<int> prices = _prices.OfCommands(command.Literals, command.Slot).Slice(shortest - 2, count);
            Span<int> costs = _costs.AsSpan(position + shortest - _start, count);
            var costVector = new Vector<int>(cost);
            for (; i <= count - Vector<int>.Count; i += Vector<int>.Count)
            {
                if (Vector.LessThanAny(new Vector<int>(prices[i..]) + costVector, new Vector<int>(costs[i..])))
                    Compare(prices, costs, i, i + Vector<int>.Count);
            }
            Compare(prices, costs, i, count);
            price = cost + prices[^1];

            void Compare(ReadOnlySpan<int> prices, Span<int> costs, int from, int to)
            {
                for (int k = from; k < to; k++)
                {
                    if (cost + prices[k] >= costs[k])
                        continue;
                    costs[k] = cost + prices[k];
                    _steps[position + shortest + k - _start] = new Step { Command = command with { Length = shortest + k }, Last = last };
                }
            }
        }
        else
        {
            price = cost + _prices.OfCommand(command.Literals, command.Length, command.Slot);
            if (price < _costs[end - _start])
            {
                _costs[end - _start] = price;
                _steps[end - _start] = new Step { Command = command, Last = last };
            }
        }

        if (end + 5 >= _lastStart)
            return;
        int distance = command.Distance;
        int backwards = _data[end + 2] != _data[end + 2 - distance] ? 0 : _data[end + 1] != _data[end + 1 - distance] ? 1 : 2;
        int forwards = _block.CountEqual(end + 3, distance, _limit);
        if (backwards + forwards < 2)
            return;
        price += _prices.OfLiterals(_data, end, 3 - backwards, distance) + _prices.OfLiteralCount(3 - backwards)
            + _prices.OfCommand(3 - backwards, backwards + forwards, 0);
        end += 3 + forwards;
        if (end > _reached)
        {
            _reached = end;
            if (end > _ready)
                Prepare(end);
        }
        if (price < _costs[end - _start])
        {
            _costs[end - _start] = price;
            _steps[end - _start] = new Step { Command = command, Last = last, MoreLiterals = 3 - backwards, MoreLength = backwards + forwards };
        }
    }
}
