// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Turns the commands of a half into bytes. KrakenFormat describes them. Most results are only compared, so
// their size is calculated first and only the best one is written.
#nullable enable
using System;
using System.Buffers;
using System.Collections.Generic;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Writes the packed form of one half of a block.</summary>
internal sealed class KrakenHalfWriter : IDisposable
{
    /// <summary>The commands of a half and how their arrays are stored.</summary>
    /// <param name="Commands">The commands.</param>
    /// <param name="Differences">True when the literals are stored as differences.</param>
    /// <param name="Codes">The codes of the four arrays, null for stored ones.</param>
    /// <param name="Size">Size of the packed half.</param>
    /// <param name="Score">The size and the price of the time that unpacking takes. The lowest score is the best.</param>
    public sealed record Plan(List<KrakenCommand> Commands, bool Differences, KrakenArrayCode?[] Codes, int Size, float Score);

    private readonly byte[] _data, _buffer;
    private readonly int _start, _end;
    private readonly bool _codeArrays;

    // The arrays of the commands that were collected last, as parts of the buffer.
    private Memory<byte> _literals, _differences, _commands, _distances, _lengths;

    // The bits behind the arrays.
    private KrakenTwoWayBits _distanceBits, _lengthBits;

    /// <param name="data">The block.</param>
    /// <param name="start">Start of the half.</param>
    /// <param name="end">End of the half.</param>
    /// <param name="codeArrays">False to store all arrays.</param>
    public KrakenHalfWriter(byte[] data, int start, int end, bool codeArrays)
    {
        _data = data;
        _start = start;
        _end = end;
        _codeArrays = codeArrays;
        FirstLiteral = start == 0 ? KrakenFormat.BytesInFront : start;
        _buffer = ArrayPool<byte>.Shared.Rent(4 * (end - start));
    }

    /// <summary>The first literal. The bytes in front of it are stored as they are.</summary>
    public int FirstLiteral { get; }

    /// <summary>Size of the half.</summary>
    public int Length => _end - _start;

    public void Dispose() => ArrayPool<byte>.Shared.Return(_buffer);

    /// <summary>Finds the best way to store the arrays of the commands.</summary>
    /// <param name="commands">All commands of the half.</param>
    /// <param name="quick">See <see cref="KrakenHuffmanArrayEncoder.CreateCode"/>.</param>
    public Plan CreatePlan(List<KrakenCommand> commands, bool quick)
    {
        Collect(commands);
        (bool differences, KrakenArrayCode? literals) = ChooseLiterals(quick);
        KrakenArrayCode?[] codes = [literals, FindCode(_commands, quick), FindCode(_distances, quick), FindCode(_lengths, quick)];

        int size = FirstLiteral - _start + SizeOfHeader + _distanceBits.Bytes + _lengthBits.Bytes
            + SizeOf(_literals, codes[0]) + SizeOf(_commands, codes[1]) + SizeOf(_distances, codes[2]) + SizeOf(_lengths, codes[3]);

        // Only the time for the literals counts.
        float time = literals?.Time ?? KrakenArrayCode.TimeOfCopy(_literals.Length);
        if (differences)
            time += _literals.Length / 64f;
        float score = size + KrakenArrayCode.PriceOfTime * Math.Max(time, 0.125f * Length + 90f);
        return new Plan(commands, differences, codes, size, score);
    }

    /// <summary>Size of the bytes that tell how large the last part is.</summary>
    private int SizeOfHeader => _lengthBits.Bytes > 31 ? 2 : 1;

    private static int SizeOf(Memory<byte> array, KrakenArrayCode? code) => code?.Size ?? array.Length + KrakenHuffmanArrayEncoder.StoredHeader;

    /// <summary>Finds the code for an array.</summary>
    /// <returns>Null when the array is better stored.</returns>
    private KrakenArrayCode? FindCode(Memory<byte> array, bool quick)
    {
        if (!_codeArrays || array.Length <= KrakenHuffmanArrayEncoder.LongestStored)
            return null;
        KrakenArrayCode code = KrakenHuffmanArrayEncoder.CreateCode(KrakenHuffmanArrayEncoder.Count(array.Span), array.Length, quick);
        return code.IsWorthwhile(float.MaxValue) ? code : null;
    }

    /// <summary>
    /// Decides whether the literals are stored as they are or as differences. Differences are only used
    /// when their array is coded.
    /// </summary>
    private (bool Differences, KrakenArrayCode? Code) ChooseLiterals(bool quick)
    {
        int count = _literals.Length;
        if (!_codeArrays || count <= KrakenHuffmanArrayEncoder.LongestStoredLiterals)
            return (false, null);

        // An array that takes longer than this is stored.
        float longestTime = 0.57f * Length - 15f;

        // Unpacking differences needs a little more time.
        float extra = KrakenArrayCode.PriceOfTime * count / 64;

        int[] counts = KrakenHuffmanArrayEncoder.Count(_literals.Span), differenceCounts = KrakenHuffmanArrayEncoder.Count(_differences.Span);
        KrakenArrayCode code, differences;
        if (quick)
        {
            float size = KrakenHuffmanArrayEncoder.EstimateBits(counts, count) * 0.125f, differenceSize = KrakenHuffmanArrayEncoder.EstimateBits(differenceCounts, count) * 0.125f;
            if (differenceSize + extra < size)
            {
                differences = KrakenHuffmanArrayEncoder.CreateCode(differenceCounts, count, quick);
                if (differences.IsWorthwhile(longestTime) && differences.Score + (extra - 5f) <= count + KrakenHuffmanArrayEncoder.StoredHeader)
                    return (true, differences);
            }
            code = KrakenHuffmanArrayEncoder.CreateCode(counts, count, quick);
        }
        else
        {
            code = KrakenHuffmanArrayEncoder.CreateCode(counts, count, quick);
            differences = KrakenHuffmanArrayEncoder.CreateCode(differenceCounts, count, quick);
            float score = differences.Score + (extra - 5f);
            if (differences.IsWorthwhile(longestTime) && score <= count + KrakenHuffmanArrayEncoder.StoredHeader
                && (code.Time > longestTime || code.Estimate >= score))
                return (true, differences);
        }
        return (false, code.IsWorthwhile(longestTime) ? code : null);
    }

    /// <summary>Writes the packed half.</summary>
    /// <param name="plan">The commands and codes.</param>
    /// <param name="streamSizes">Gets the places of the stream sizes in the packed half.</param>
    public byte[] Write(Plan plan, List<int> streamSizes)
    {
        Collect(plan.Commands);
        byte[] result = new byte[plan.Size];
        Span<byte> target = result;
        _data.AsSpan(_start, FirstLiteral - _start).CopyTo(target);
        target = target[(FirstLiteral - _start)..];

        int more = _lengthBits.Bytes;
        if (SizeOfHeader == 1)
        {
            target[0] = (byte)(0x80 | more);
        }
        else
        {
            target[0] = (byte)(0xA0 | more & 31);
            target[1] = (byte)((more >> 5) - 1);
        }
        target = target[SizeOfHeader..];
        for (int i = 0, at = plan.Size - target.Length; i < plan.Codes.Length; i++)
        {
            if (plan.Codes[i] is { StreamSizeAt: > 0 } code)
                streamSizes.Add(at + code.StreamSizeAt);
            at += SizeOf(i switch { 0 => _literals, 1 => _commands, 2 => _distances, _ => _lengths }, plan.Codes[i]);
        }

        target = WriteArray(target, plan.Differences ? _differences : _literals, plan.Codes[0]);
        target = WriteArray(target, _commands, plan.Codes[1]);
        target = WriteArray(target, _distances, plan.Codes[2]);
        target = WriteArray(target, _lengths, plan.Codes[3]);

        var distances = new KrakenTwoWayWriter();
        var lengths = new KrakenTwoWayWriter();
        foreach (KrakenCommand command in plan.Commands)
        {
            WriteLength(command.Literals - KrakenFormat.ManyLiterals);
            if (command.Slot == KrakenCommand.NewDistance)
            {
                KrakenFormat.DistanceCode(command.Distance, out int lowBits, out int low);
                distances.Next().Write(low, lowBits);
            }
            WriteLength(command.Length - KrakenFormat.LongMatch);
        }
        distances.CopyTo(target[..^more]);
        lengths.CopyTo(target[^more..]);
        return result;

        void WriteLength(int length)
        {
            if (length >= KrakenFormat.LongLength)
                lengths.Next().WriteNumber(length - KrakenFormat.LongLength + 64, 7);
        }
    }

    /// <summary>Writes an array.</summary>
    /// <returns>The bytes behind it.</returns>
    private static Span<byte> WriteArray(Span<byte> target, Memory<byte> array, KrakenArrayCode? code)
    {
        if (code is not null)
        {
            code.Write(array.Span, target);
            return target[code.Size..];
        }
        target[0] = (byte)(array.Length >> 16);
        target[1] = (byte)(array.Length >> 8);
        target[2] = (byte)array.Length;
        target = target[KrakenHuffmanArrayEncoder.StoredHeader..];
        array.Span.CopyTo(target);
        return target[array.Length..];
    }

    /// <summary>Makes the arrays of the commands.</summary>
    private void Collect(List<KrakenCommand> commands)
    {
        int size = Length, literals = 0, distances = 0, lengths = 0;
        Memory<byte> Part(int number) => _buffer.AsMemory(number * size / 2, size / 2);
        Span<byte> literalBytes = _buffer.AsSpan(0, size), differenceBytes = _buffer.AsSpan(size, size),
            commandBytes = Part(4).Span, distanceBytes = Part(5).Span, lengthBytes = Part(6).Span;
        _distanceBits = _lengthBits = default;

        int at = FirstLiteral, distance = KrakenLastDistances.Smallest;
        for (int i = 0; i < commands.Count; i++)
        {
            KrakenCommand command = commands[i];
            AddLiterals(at + command.Literals, literalBytes, differenceBytes);
            commandBytes[i] = (byte)KrakenFormat.CommandOf(command.Literals, command.Length, command.Slot);
            AddLength(command.Literals - KrakenFormat.ManyLiterals, lengthBytes);
            if (command.Slot == KrakenCommand.NewDistance)
            {
                distanceBytes[distances++] = (byte)KrakenFormat.DistanceCode(command.Distance, out int lowBits, out _);
                _distanceBits.Add(lowBits);
            }
            AddLength(command.Length - KrakenFormat.LongMatch, lengthBytes);
            distance = command.Distance;
            at = command.End;
        }
        AddLiterals(_end, literalBytes, differenceBytes);

        _literals = _buffer.AsMemory(0, literals);
        _differences = _buffer.AsMemory(size, literals);
        _commands = Part(4)[..commands.Count];
        _distances = Part(5)[..distances];
        _lengths = Part(6)[..lengths];

        void AddLiterals(int end, Span<byte> target, Span<byte> differenceTarget)
        {
            for (; at < end; at++, literals++)
            {
                target[literals] = _data[at];
                differenceTarget[literals] = (byte)(_data[at] - _data[at - distance]);
            }
        }

        void AddLength(int length, Span<byte> target)
        {
            if (length < 0)
                return;
            target[lengths++] = (byte)Math.Min(length, KrakenFormat.LongLength);
            if (length >= KrakenFormat.LongLength)
                _lengthBits.Add(KrakenBitWriter.BitsOfNumber(length - KrakenFormat.LongLength + 64, 7));
        }
    }
}
