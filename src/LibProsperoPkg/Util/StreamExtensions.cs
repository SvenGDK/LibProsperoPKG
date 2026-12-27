// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads and writes numbers and texts in streams. The names end with the order of the bytes: LE or BE.
#nullable enable
using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace LibProsperoPkg.Util;

/// <summary>Numbers and texts in streams.</summary>
/// <remarks>All functions throw an <see cref="EndOfStreamException"/> when the stream ends too early, except <see cref="ReadBytes"/>.</remarks>
internal static class StreamExtensions
{
    public static byte ReadUInt8(this Stream s)
    {
        Span<byte> value = stackalloc byte[1];
        s.ReadExactly(value);
        return value[0];
    }

    public static ushort ReadUInt16LE(this Stream s) => BinaryPrimitives.ReadUInt16LittleEndian(Read(s, stackalloc byte[2]));
    public static ushort ReadUInt16BE(this Stream s) => BinaryPrimitives.ReadUInt16BigEndian(Read(s, stackalloc byte[2]));
    public static int ReadInt32LE(this Stream s) => BinaryPrimitives.ReadInt32LittleEndian(Read(s, stackalloc byte[4]));
    public static uint ReadUInt32LE(this Stream s) => BinaryPrimitives.ReadUInt32LittleEndian(Read(s, stackalloc byte[4]));
    public static uint ReadUInt32BE(this Stream s) => BinaryPrimitives.ReadUInt32BigEndian(Read(s, stackalloc byte[4]));
    public static long ReadInt64LE(this Stream s) => BinaryPrimitives.ReadInt64LittleEndian(Read(s, stackalloc byte[8]));
    public static ulong ReadUInt64LE(this Stream s) => BinaryPrimitives.ReadUInt64LittleEndian(Read(s, stackalloc byte[8]));

    public static void WriteUInt16LE(this Stream s, ushort value) => WriteLE(s, value);
    public static void WriteInt32LE(this Stream s, int value) => WriteLE(s, value);
    public static void WriteUInt32LE(this Stream s, uint value) => WriteLE(s, value);
    public static void WriteInt64LE(this Stream s, long value) => WriteLE(s, value);

    public static void WriteLE(this Stream s, short value) => WriteLE(s, unchecked((ushort)value));
    public static void WriteLE(this Stream s, int value) => WriteLE(s, unchecked((uint)value));
    public static void WriteLE(this Stream s, long value) => WriteLE(s, unchecked((ulong)value));

    public static void WriteLE(this Stream s, ushort value)
    {
        Span<byte> data = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(data, value);
        s.Write(data);
    }

    public static void WriteLE(this Stream s, uint value)
    {
        Span<byte> data = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(data, value);
        s.Write(data);
    }

    public static void WriteLE(this Stream s, ulong value)
    {
        Span<byte> data = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(data, value);
        s.Write(data);
    }

    public static void WriteUInt16BE(this Stream s, ushort value)
    {
        Span<byte> data = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(data, value);
        s.Write(data);
    }

    public static void WriteInt32BE(this Stream s, int value) => WriteUInt32BE(s, unchecked((uint)value));

    public static void WriteUInt32BE(this Stream s, uint value)
    {
        Span<byte> data = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(data, value);
        s.Write(data);
    }

    /// <summary>Reads a text up to its zero byte, the limit or the end of the stream.</summary>
    /// <param name="s">The stream.</param>
    /// <param name="limit">The most characters to read, or -1.</param>
    public static string ReadASCIINullTerminated(this Stream s, int limit = -1)
    {
        var text = new StringBuilder();
        int value;
        while ((limit == -1 || text.Length < limit) && (value = s.ReadByte()) > 0)
            text.Append((char)value);
        return text.ToString();
    }

    /// <summary>Reads bytes, fewer when the stream ends earlier.</summary>
    public static byte[] ReadBytes(this Stream s, int count)
    {
        byte[] data = new byte[Math.Clamp(s.Length - s.Position, 0, count)];
        s.ReadExactly(data);
        return data;
    }

    private static ReadOnlySpan<byte> Read(Stream s, Span<byte> target)
    {
        s.ReadExactly(target);
        return target;
    }
}
