// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The checksum CRC-32C (Castagnoli) for playgo-chunk.crc. The polynomial is 0x1EDC6F41. The checksum of "123456789" is
// 0xE3069283.

#nullable enable
using System;
using System.Buffers.Binary;
using System.Numerics;

namespace LibProsperoPkg.Util;

/// <summary>Calculates the checksum CRC-32C.</summary>
public static class ProsperoCrc32C
{
    /// <summary>The polynomial with its bits in the other order.</summary>
    public const uint ReflectedPolynomial = 0x82F63B78u;

    /// <summary>Adds data to a checksum. It starts with <see cref="uint.MaxValue"/>, and at the end all bits are inverted.</summary>
    public static uint Update(uint crc, ReadOnlySpan<byte> data)
    {
        uint c = crc;
        for (; data.Length >= sizeof(ulong); data = data[sizeof(ulong)..])
            c = BitOperations.Crc32C(c, BinaryPrimitives.ReadUInt64LittleEndian(data));
        foreach (byte b in data)
            c = BitOperations.Crc32C(c, b);
        return c;
    }

    /// <summary>The checksum of data.</summary>
    public static uint Compute(ReadOnlySpan<byte> data) => ~Update(uint.MaxValue, data);

}
