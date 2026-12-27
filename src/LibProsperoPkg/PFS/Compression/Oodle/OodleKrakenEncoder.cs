// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Packs a block of at most 256 KiB. Each half of 128 KiB is stored in the best one of three ways: as
// literals and matches, as a single coded array, or as it is.
//
// The packer makes the same decisions as the publishing tools at their highest level, so the packed bytes
// are the same.
#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Packs blocks. See the file header.</summary>
internal sealed class OodleKrakenEncoder : IDisposable
{
    /// <summary>Halves with at most this many bytes have no matches.</summary>
    private const int LongestWithoutMatches = 128;

    /// <summary>Halves with fewer bytes than this are always stored.</summary>
    private const int ShortestPacked = 32;

    /// <summary>The shortest new matches of the quick results.</summary>
    private static ReadOnlySpan<byte> ShortestMatches => [4, 3, 8];

    private readonly byte[] _data;
    private readonly bool _codeArrays;

    /// <summary>Places of the stream sizes in the packed half.</summary>
    private readonly List<int> _streamSizes = [];

    private readonly KrakenBlockMatches _matches;

    // The commands of the first half are part of the statistics for the second one. This is only the case
    // when the optimal parser found them.
    private KrakenStatistics? _earlier;
    private bool _earlierDifferences;

    private OodleKrakenEncoder(byte[] data, bool codeArrays)
    {
        _data = data;
        _codeArrays = codeArrays;
        _matches = new KrakenBlockMatches(data);
    }

    public void Dispose() => _matches.Dispose();

    /// <summary>Packs a block.</summary>
    /// <param name="data">The block.</param>
    /// <param name="codeArrays">False to store all arrays of literals and commands.</param>
    /// <returns>
    /// The packed block. A half is stored when packing does not make it smaller. The caller decides whether
    /// the whole block is worth it.
    /// </returns>
    public static ProsperoPackedBlock Encode(byte[] data, bool codeArrays)
    {
        // A block with one byte value only has nothing to compare.
        bool isOneValue = IsOneValue(data);
        using OodleKrakenEncoder? encoder = isOneValue ? null : new OodleKrakenEncoder(data, codeArrays);
        byte[] first = Encode(0, Math.Min(data.Length, ProsperoBlockCodec.HalfSize), out ProsperoHalfKind firstKind);
        int[] streamSizes = encoder is null ? [] : [.. encoder._streamSizes];
        if (data.Length <= ProsperoBlockCodec.HalfSize)
            return new ProsperoPackedBlock(first, first.Length, firstKind, ProsperoHalfKind.None) { StreamSizes = streamSizes };

        encoder?._streamSizes.Clear();
        byte[] second = Encode(ProsperoBlockCodec.HalfSize, data.Length, out ProsperoHalfKind secondKind);
        if (encoder is not null)
            streamSizes = [.. streamSizes, .. encoder._streamSizes.Select(at => first.Length + at)];
        return new ProsperoPackedBlock([.. first, .. second], first.Length, firstKind, secondKind) { StreamSizes = streamSizes };

        byte[] Encode(int start, int end, out ProsperoHalfKind kind)
        {
            if (encoder is not null)
                return encoder.EncodeHalf(start, end, out kind);
            byte[] array = EncodeOneValue(data[0], end - start);
            bool isSmaller = array.Length < end - start;
            kind = isSmaller ? ProsperoHalfKind.Independent : ProsperoHalfKind.Independent | ProsperoHalfKind.Stored;
            return isSmaller ? array : data[start..end];
        }
    }

    private static bool IsOneValue(ReadOnlySpan<byte> data) => !data.ContainsAnyExcept(data[0]);

    /// <summary>A half with one byte value only.</summary>
    private static byte[] EncodeOneValue(byte value, int count)
    {
        var code = new KrakenArrayCode(count, value);
        byte[] result = new byte[code.Size];
        code.Write([], result);
        return result;
    }

    /// <summary>Packs one half of the block.</summary>
    private byte[] EncodeHalf(int start, int end, out ProsperoHalfKind kind)
    {
        int size = end - start;
        ReadOnlySpan<byte> data = _data.AsSpan(start, size);
        kind = ProsperoHalfKind.Independent | ProsperoHalfKind.Stored;
        if (size < ShortestPacked)
            return data.ToArray();

        if (IsOneValue(data))
        {
            kind = ProsperoHalfKind.Independent;
            return EncodeOneValue(data[0], size);
        }

        KrakenArrayCode? array = null;
        if (_codeArrays)
        {
            array = KrakenHuffmanArrayEncoder.CreateCode(KrakenHuffmanArrayEncoder.Count(data), size, quick: false);
            if (!array.IsWorthwhile(0.57f * size - 50f))
                array = null;
        }

        if (size > LongestWithoutMatches)
        {
            using var writer = new KrakenHalfWriter(_data, start, end, _codeArrays);
            if (FindCommands(writer, end) is { } plan && plan.Size < size
                && plan.Score < size + KrakenArrayCode.PriceOfTime * KrakenArrayCode.TimeOfCopy(size)
                && (array is null || plan.Score + 3.6f < array.Estimate))
            {
                // The matches of a second half go back into the first one.
                kind = ProsperoHalfKind.Matches
                    | (start == 0 ? ProsperoHalfKind.Independent : ProsperoHalfKind.None)
                    | (plan.Differences ? ProsperoHalfKind.DeltaLiterals : ProsperoHalfKind.None);
                return writer.Write(plan, _streamSizes);
            }
        }

        if (array is null)
            return data.ToArray();
        kind = ProsperoHalfKind.Independent;
        byte[] result = new byte[array.Size];
        array.Write(data, result);
        _streamSizes.Add(array.StreamSizeAt);
        return result;
    }

    /// <summary>Finds the best literals and matches for a half.</summary>
    /// <returns>Null when the first try is not smaller than the half.</returns>
    private KrakenHalfWriter.Plan? FindCommands(KrakenHalfWriter writer, int end)
    {
        KrakenStatistics? earlier = _earlier;
        _earlier = null;

        int start = writer.FirstLiteral;
        KrakenHalfWriter.Plan? best = null;
        foreach (byte shortest in ShortestMatches)
        {
            KrakenHalfWriter.Plan plan = writer.CreatePlan(KrakenGreedyParser.Parse(_matches, start, end, shortest), quick: true);
            if (best is null && plan.Size >= writer.Length)
                return null;
            if (best is null || plan.Score < best.Score)
                best = plan;
        }

        KrakenStatistics statistics = KrakenStatistics.Of(best!.Commands, _data, start, end);
        if (earlier is null)
            statistics.Fade();
        else
            statistics.Mix(earlier, best.Differences == _earlierDifferences);

        List<KrakenCommand> commands = KrakenOptimalParser.Parse(_matches, start, end, statistics, best.Differences);
        if (commands.Count == 0)
            return best;
        KrakenHalfWriter.Plan optimal = writer.CreatePlan(commands, quick: false);
        if (optimal.Score >= best.Score)
            return best;
        _earlier = KrakenStatistics.Of(commands, _data, start, end);
        _earlierDifferences = optimal.Differences;
        return optimal;
    }
}
