// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The codes of one array: how large the coded array gets, whether that pays, and how it is written.
// KrakenHuffmanArrayEncoder describes the format.
#nullable enable
using System;
using System.Buffers.Binary;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>The codes for the bytes of an array.</summary>
internal sealed class KrakenArrayCode
{
    /// <summary>
    /// The price of a slow result. This many bytes are added for each unit of time that unpacking takes.
    /// </summary>
    public const float PriceOfTime = 0.04f;

    /// <summary>Bytes in front of a coded array.</summary>
    private const int Header = 5;

    /// <summary>With fewer byte values than this, the lengths of the codes are a simple list.</summary>
    private const int FewValues = 5;

    private readonly int _count, _headerBits, _firstStream, _secondStream, _thirdStream;
    private readonly byte[]? _lengths;
    private readonly byte _onlyValue;

    /// <summary>An array with only one byte value.</summary>
    public KrakenArrayCode(int count, byte onlyValue)
    {
        _count = count;
        _onlyValue = onlyValue;
        Size = Header + 3;
        Time = TimeOfCopy(count);
        Score = Estimate = PriceOfTime * Time + Size;
    }

    /// <param name="count">Size of the array.</param>
    /// <param name="lengths">The length of the code of each byte value, 0 for values that don't occur.</param>
    /// <param name="counts">How often each value occurs in the three streams.</param>
    public KrakenArrayCode(int count, byte[] lengths, int[] counts)
    {
        _count = count;
        _lengths = lengths;

        int first = 0, second = 0, third = 0, values = 0, runs = 0;
        for (int i = 0; i < lengths.Length; i++)
        {
            int length = lengths[i];
            if (length == 0)
                continue;
            values++;
            if (i == 0 || lengths[i - 1] == 0)
                runs++;
            first += counts[i] * length;
            second += counts[i + lengths.Length] * length;
            third += counts[i + 2 * lengths.Length] * length;
        }
        _firstStream = (first + 7) >> 3;
        _secondStream = (second + 7) >> 3;
        _thirdStream = (third + 7) >> 3;
        _headerBits = WriteLengths(null, values);
        int headerSize = (_headerBits + 7) >> 3, bits = first + second + third;
        Size = Header + headerSize + 2 + _firstStream + _secondStream + _thirdStream;

        // Codes with more than 6 bits on average are slower to unpack.
        float slower = Math.Clamp((float)bits / count - 6.0f, 0.0f, 1.0f);
        Time = (0.25f + slower * 0.125f) * count + 20.0f + values * 1.0f + runs * 4.0f;
        float extra = PriceOfTime * Time + 5.0f;
        Score = Size + extra;
        Estimate = ((bits + 7) >> 3) + 13 + headerSize + extra;
    }

    /// <summary>Size of the coded array in bytes.</summary>
    public int Size { get; }

    /// <summary>
    /// Place of the two bytes with the size of the first stream, or 0 when the array has no streams. See
    /// <see cref="ProsperoPackedBlock.BytesInFront"/>.
    /// </summary>
    public int StreamSizeAt => _lengths is null ? 0 : Header + ((_headerBits + 7) >> 3);

    /// <summary>How long unpacking takes. There is no unit, the number is only for comparisons.</summary>
    public float Time { get; }

    /// <summary>The size and the price of the time.</summary>
    public float Score { get; }

    /// <summary>A score with a rough size. The packing tool decides with it whether coding pays.</summary>
    public float Estimate { get; }

    /// <summary>How long it takes to copy a stored array.</summary>
    public static float TimeOfCopy(int count) => count * 0.0625f;

    /// <summary>True when the coded array is better than the stored one and not too slow.</summary>
    public bool IsWorthwhile(float longestTime) => Time <= longestTime && Estimate < _count + KrakenHuffmanArrayEncoder.StoredHeader;

    /// <summary>Writes the coded array.</summary>
    /// <param name="data">The array.</param>
    /// <param name="target">Gets <see cref="Size"/> bytes.</param>
    public void Write(ReadOnlySpan<byte> data, Span<byte> target)
    {
        ulong sizes = 2UL << 36 | (ulong)(_count - 1) << 18 | (uint)(Size - Header);
        target[0] = (byte)(sizes >> 32);
        BinaryPrimitives.WriteUInt32BigEndian(target[1..], (uint)sizes);
        target = target[Header..Size];
        if (_lengths is null)
        {
            target[0] = 0;
            target[1] = (byte)(0x40 | _onlyValue >> 2);
            target[2] = (byte)(_onlyValue << 6);
            return;
        }

        var bits = new KrakenBitWriter();
        WriteLengths(bits, _lengths.AsSpan().Length - _lengths.AsSpan().Count((byte)0));
        byte[] header = bits.ToArray();
        header.CopyTo(target);
        target = target[header.Length..];
        BinaryPrimitives.WriteUInt16LittleEndian(target, (ushort)_firstStream);
        target = target[2..];

        Span<uint> codes = stackalloc uint[_lengths.Length];
        FindCodes(codes);
        var first = new CodeStream(target[.._firstStream]);
        var third = new CodeStream(target.Slice(_firstStream, _thirdStream));
        var second = new CodeStream(target[(_firstStream + _thirdStream)..]);
        int i = 0;
        for (; i + 2 < data.Length; i += 3)
        {
            first.Write(codes[data[i]]);
            second.Write(codes[data[i + 1]]);
            third.Write(codes[data[i + 2]]);
        }
        if (i < data.Length)
            first.Write(codes[data[i]]);
        if (i + 1 < data.Length)
            second.Write(codes[data[i + 1]]);
        first.Finish();
        second.Finish();
        third.Finish();
        target[(_firstStream + _thirdStream)..].Reverse();
    }

    /// <summary>
    /// Writes the lengths of the codes. The complex form has the groups of values in a row, and each length
    /// as the difference to an average of the ones before it.
    /// </summary>
    /// <param name="bits">Gets the bits, null to count them only.</param>
    /// <param name="values">Number of byte values that occur.</param>
    /// <returns>Number of bits.</returns>
    private int WriteLengths(KrakenBitWriter? bits, int values)
    {
        byte[] lengths = _lengths!;
        if (values < FewValues)
        {
            int size = 0;
            foreach (byte length in lengths)
                size = Math.Max(size, length);
            size = 32 - int.LeadingZeroCount(size - 1);
            bits?.Write(0, 2);
            bits?.Write(values, 8);
            bits?.Write(size, 3);
            for (int i = 0; i < lengths.Length && bits is not null; i++)
            {
                if (lengths[i] != 0)
                {
                    bits.Write(i, 8);
                    bits.Write(lengths[i] - 1, size);
                }
            }
            return 13 + values * (8 + size);
        }

        // The differences can be written in four ways: with 0, 1, 2 or 3 low bits. The shortest one wins.
        Span<byte> differences = stackalloc byte[lengths.Length];
        Span<int> sizes = stackalloc int[4];
        int groups = 0, average = 32;
        for (int i = 0, behind = 0; i < lengths.Length; i++)
        {
            if (lengths[i] == 0)
                continue;
            int start = i;
            for (; i < lengths.Length && lengths[i] != 0; i++)
            {
                int difference = lengths[i] - ((average + 2) >> 2);
                differences[i] = (byte)((difference << 1) ^ (difference >> 31));
                average = lengths[i] + ((3 * average + 2) >> 2);
                for (int low = 0; low < sizes.Length; low++)
                    sizes[low] += (differences[i] >> low) + 1 + low;
            }
            if (start > 0)
                groups += KrakenBitWriter.BitsOfNumber(start - behind + 1, 2);
            groups += KrakenBitWriter.BitsOfNumber(i - start + 1, 2);
            behind = i;
        }
        int lowBits = 0;
        for (int low = 1; low < sizes.Length; low++)
        {
            if (sizes[low] < sizes[lowBits])
                lowBits = low;
        }
        int end = lengths.AsSpan().LastIndexOfAnyExcept((byte)0) + 1;
        if (end < lengths.Length)
            groups += KrakenBitWriter.BitsOfNumber(lengths.Length - end + 1, 2);
        if (bits is null)
            return 5 + groups + sizes[lowBits];

        bits.Write(1, 2);
        bits.Write(lowBits, 2);
        bits.Write(lengths[0] != 0 ? 1 : 0, 1);
        for (int i = 0, behind = 0; i < end; behind = i)
        {
            int start = i + lengths.AsSpan(i).IndexOfAnyExcept((byte)0);
            if (start > 0)
                bits.WriteNumber(start - behind + 1, 2);
            i = lengths.AsSpan(start).IndexOf((byte)0) is >= 0 and int count ? start + count : lengths.Length;
            bits.WriteNumber(i - start + 1, 2);
            for (int k = start; k < i; k++)
            {
                bits.Write(1, (differences[k] >> lowBits) + 1);
                bits.Write(differences[k] & ((1 << lowBits) - 1), lowBits);
            }
        }
        if (end < lengths.Length)
            bits.WriteNumber(lengths.Length - end + 1, 2);
        return _headerBits;
    }

    /// <summary>
    /// Gives each value its code: the short codes first, and values with the same length in their order. The
    /// streams start with the lowest bit, so the codes are reversed. The upper half of a number is the
    /// length of the code.
    /// </summary>
    private void FindCodes(Span<uint> codes)
    {
        const int Longest = KrakenHuffmanArrayEncoder.MaxCodeLength;
        uint next = 0;
        for (int length = 1; length <= Longest; length++)
        {
            for (int i = 0; i < codes.Length; i++)
            {
                if (_lengths![i] != length)
                    continue;
                uint code = 0;
                for (int bit = 0; bit < length; bit++)
                    code |= (next >> (Longest - 1 - bit) & 1) << bit;
                codes[i] = (uint)length << 16 | code;
                next += 1u << (Longest - length);
            }
        }
    }

    /// <summary>One of the three streams.</summary>
    private ref struct CodeStream(Span<byte> target)
    {
        private Span<byte> _target = target;
        private ulong _bits;
        private int _count;

        public void Write(uint code)
        {
            _bits |= (ulong)(ushort)code << _count;
            _count += (int)(code >> 16);
            if (_count < 32)
                return;
            BinaryPrimitives.WriteUInt32LittleEndian(_target, (uint)_bits);
            _target = _target[4..];
            _bits >>= 32;
            _count -= 32;
        }

        public void Finish()
        {
            for (int i = 0; i < _target.Length; i++)
                _target[i] = (byte)(_bits >> (8 * i));
        }
    }
}
