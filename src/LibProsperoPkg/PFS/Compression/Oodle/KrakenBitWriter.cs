// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Writes the bit parts of a packed half. The first bit goes to the top of the first byte, which is the
// order KrakenDecoder expects.
#nullable enable
using System;
using System.Collections.Generic;
using System.Numerics;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Collects bits into bytes, the top bit first.</summary>
internal sealed class KrakenBitWriter
{
    private readonly List<byte> _bytes = [];
    private ulong _bits;
    private int _count;

    /// <summary>Writes the low <paramref name="count"/> bits of a value, at most 32.</summary>
    public void Write(int value, int count)
    {
        _bits = (_bits << count) | (uint)value;
        _count += count;
        while (_count >= 8)
        {
            _count -= 8;
            _bytes.Add((byte)(_bits >> _count));
        }
    }

    /// <summary>
    /// Writes a number of at least 1. The zeros in front of it tell how many bits it has.
    /// </summary>
    /// <param name="value">The number.</param>
    /// <param name="saved">How many bits of the longest form are left out. Numbers have a smallest length then.</param>
    public void WriteNumber(int value, int saved = 1) => Write(value, BitsOfNumber(value, saved));

    /// <summary>Number of bits that <see cref="WriteNumber"/> needs.</summary>
    public static int BitsOfNumber(int value, int saved = 1) => 2 * (BitOperations.Log2((uint)value) + 1) - saved;

    /// <summary>All bytes. The last one is filled up with zeros.</summary>
    public byte[] ToArray()
    {
        if (_count > 0)
            Write(0, 8 - _count);
        return [.. _bytes];
    }
}

/// <summary>
/// The size of a part that is read from both ends: entries with an even number from the front, the others
/// from the back.
/// </summary>
internal struct KrakenTwoWayBits
{
    private int _entries, _front, _back;

    /// <summary>Adds an entry with this many bits.</summary>
    public void Add(int bits)
    {
        if ((_entries++ & 1) == 0)
            _front += bits;
        else
            _back += bits;
    }

    /// <summary>Size of the part.</summary>
    public readonly int Bytes => ((_front + 7) >> 3) + ((_back + 7) >> 3);
}

/// <summary>Writes a part that is read from both ends, see <see cref="KrakenTwoWayBits"/>.</summary>
internal sealed class KrakenTwoWayWriter
{
    private readonly KrakenBitWriter _front = new(), _back = new();
    private int _entries;

    /// <summary>The writer for the next entry.</summary>
    public KrakenBitWriter Next() => (_entries++ & 1) == 0 ? _front : _back;

    /// <summary>Copies the part into <paramref name="target"/>, which has the size of the part.</summary>
    public void CopyTo(Span<byte> target)
    {
        byte[] back = _back.ToArray();
        Array.Reverse(back);
        back.CopyTo(target[^back.Length..]);
        _front.ToArray().CopyTo(target);
    }
}
