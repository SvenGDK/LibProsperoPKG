// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads and writes UCP archives, which have the files of trophies and activities (sce_sys/trophy2/trophyNN.ucp and
// sce_sys/uds/udsNN.ucp). The console checks the SHA-1 digest in the header.
#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace LibProsperoPkg.Content;

/// <summary>A file in an archive.</summary>
/// <param name="Name">The name, up to 32 bytes and without folders.</param>
/// <param name="Data">The data.</param>
public sealed record UcpEntry(string Name, byte[] Data);

/// <summary>
/// Reads and writes archives. All numbers are big-endian. The header has 0x60 bytes: 0xB228C60A, the version 1, the size of the
/// file (8 bytes), the number of files, the size of a row (0x40), and at 0x1C the SHA-1 digest of the archive, which counts as
/// zeros itself. Then follow a row for each file with its name, place and size, and the data in the order of the names. Up to 16
/// zeros are behind each file, so that the next one starts at a multiple of 16.
/// </summary>
public static class ProsperoUcp
{
    /// <summary>The first four bytes.</summary>
    public const uint Magic = 0xB228C60A;

    /// <summary>The version of the format.</summary>
    public const uint Version = 1;

    private const int HeaderSize = 0x60;
    private const int EntryRecordSize = 0x40;
    private const int NameFieldSize = 0x20;
    private const int CountOffset = 0x10;
    private const int RecordSizeOffset = 0x14;
    private const int DigestOffset = 0x1C;
    private const int DigestSize = 20;
    private const int BlobAlignment = 0x10;

    /// <summary>True when the data starts like an archive.</summary>
    public static bool IsUcp(ReadOnlySpan<byte> data) =>
        data.Length >= HeaderSize && BinaryPrimitives.ReadUInt32BigEndian(data) == Magic;

    /// <summary>Reads the files of an archive.</summary>
    /// <exception cref="InvalidDataException">The data is not an archive, or it is damaged.</exception>
    public static IReadOnlyList<UcpEntry> Read(ReadOnlySpan<byte> data)
    {
        if (!Validate(data, out var error))
            throw new InvalidDataException(error);

        int count = (int)BinaryPrimitives.ReadUInt32BigEndian(data[CountOffset..]);
        var entries = new List<UcpEntry>(count);
        for (int i = 0; i < count; i++)
        {
            int rec = HeaderSize + i * EntryRecordSize;
            var nameField = data.Slice(rec, NameFieldSize);
            int nul = nameField.IndexOf((byte)0);
            string name = Encoding.Latin1.GetString(nul < 0 ? nameField : nameField[..nul]);
            ulong off = BinaryPrimitives.ReadUInt64BigEndian(data[(rec + NameFieldSize)..]);
            ulong size = BinaryPrimitives.ReadUInt64BigEndian(data[(rec + NameFieldSize + 8)..]);
            entries.Add(new UcpEntry(name, data.Slice((int)off, (int)size).ToArray()));
        }
        return entries;
    }

    /// <summary>Makes an archive.</summary>
    /// <exception cref="ArgumentException">A name is empty or too long, or it is there twice.</exception>
    public static byte[] Build(IEnumerable<UcpEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var ordered = entries.OrderBy(e => e.Name, StringComparer.Ordinal).ToArray();

        var names = new byte[ordered.Length][];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < ordered.Length; i++)
        {
            string name = ordered[i].Name;
            if (string.IsNullOrEmpty(name))
                throw new ArgumentException("A file for the archive has no name.", nameof(entries));
            if (name.AsSpan().ContainsAnyExceptInRange(' ', '~'))
                throw new ArgumentException($"'{name}' cannot be in the archive. Names can only have printable ASCII characters.", nameof(entries));
            byte[] nb = Encoding.Latin1.GetBytes(name);
            if (nb.Length > NameFieldSize)
                throw new ArgumentException($"'{name}' cannot be in the archive. Names have at most {NameFieldSize} characters.", nameof(entries));
            if (!seen.Add(name))
                throw new ArgumentException($"'{name}' is there twice.", nameof(entries));
            names[i] = nb;
        }

        // Each file starts at a multiple of 16. There is at least one byte between two files.
        var offsets = new long[ordered.Length];
        long cursor = HeaderSize + (long)ordered.Length * EntryRecordSize;
        for (int i = 0; i < ordered.Length; i++)
        {
            offsets[i] = cursor;
            cursor = AlignUpStrict(cursor + ordered[i].Data.Length);
        }
        long total = ordered.Length == 0 ? HeaderSize : cursor;

        var buffer = new byte[total];
        var span = buffer.AsSpan();
        BinaryPrimitives.WriteUInt32BigEndian(span, Magic);
        BinaryPrimitives.WriteUInt32BigEndian(span[4..], Version);
        BinaryPrimitives.WriteUInt64BigEndian(span[8..], (ulong)total);
        BinaryPrimitives.WriteUInt32BigEndian(span[CountOffset..], (uint)ordered.Length);
        BinaryPrimitives.WriteUInt32BigEndian(span[RecordSizeOffset..], EntryRecordSize);

        for (int i = 0; i < ordered.Length; i++)
        {
            int rec = HeaderSize + i * EntryRecordSize;
            names[i].CopyTo(span[rec..]);
            BinaryPrimitives.WriteUInt64BigEndian(span[(rec + NameFieldSize)..], (ulong)offsets[i]);
            BinaryPrimitives.WriteUInt64BigEndian(span[(rec + NameFieldSize + 8)..], (ulong)ordered[i].Data.Length);
            ordered[i].Data.CopyTo(span[(int)offsets[i]..]);
        }

        WriteDigest(buffer);
        return buffer;
    }

    /// <summary>Makes an archive from the files of a folder. Folders in it are left out.</summary>
    public static byte[] BuildFromDirectory(string directory)
    {
        ArgumentException.ThrowIfNullOrEmpty(directory);
        if (!Directory.Exists(directory))
            throw new DirectoryNotFoundException($"The folder {directory} does not exist.");
        var entries = Directory.EnumerateFiles(directory)
            .Select(p => new UcpEntry(Path.GetFileName(p), File.ReadAllBytes(p)));
        return Build(entries);
    }

    /// <summary>Checks the header and the rows. <see cref="VerifyDigest"/> checks the digest.</summary>
    public static bool Validate(ReadOnlySpan<byte> data, out string? error)
    {
        if (data.Length < HeaderSize) { error = "The file is too small for a UCP archive."; return false; }
        if (BinaryPrimitives.ReadUInt32BigEndian(data) != Magic) { error = "This is not a UCP archive."; return false; }
        if (BinaryPrimitives.ReadUInt32BigEndian(data[4..]) != Version) { error = "The archive has an unknown version."; return false; }

        ulong total = BinaryPrimitives.ReadUInt64BigEndian(data[8..]);
        if (total != (ulong)data.Length) { error = $"The archive is not complete. It should have {total:N0} bytes, but it has {data.Length:N0}."; return false; }

        uint recSize = BinaryPrimitives.ReadUInt32BigEndian(data[RecordSizeOffset..]);
        if (recSize != EntryRecordSize) { error = "The archive is damaged. The rows of its table have an unknown size."; return false; }

        long count = BinaryPrimitives.ReadUInt32BigEndian(data[CountOffset..]);
        long tableEnd = HeaderSize + count * EntryRecordSize;
        if (tableEnd > data.Length) { error = "The archive is damaged. Its table goes beyond its end."; return false; }

        for (int i = 0; i < count; i++)
        {
            int rec = HeaderSize + i * EntryRecordSize;
            ulong off = BinaryPrimitives.ReadUInt64BigEndian(data[(rec + NameFieldSize)..]);
            ulong size = BinaryPrimitives.ReadUInt64BigEndian(data[(rec + NameFieldSize + 8)..]);
            if (off < (ulong)tableEnd || off > total || size > total - off)
            {
                error = $"The archive is damaged. File {i + 1} is not inside of it.";
                return false;
            }
        }
        error = null;
        return true;
    }

    /// <summary>True when the digest is right.</summary>
    public static bool VerifyDigest(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderSize) return false;
        Span<byte> stored = stackalloc byte[DigestSize];
        data.Slice(DigestOffset, DigestSize).CopyTo(stored);
        byte[] copy = data.ToArray();
        Array.Clear(copy, DigestOffset, DigestSize);
        Span<byte> calc = stackalloc byte[DigestSize];
        SHA1.HashData(copy, calc);
        return calc.SequenceEqual(stored);
    }

    /// <summary>A copy of an archive with the right digest. The console refuses edited archives with the old one.</summary>
    public static byte[] WithRepairedDigest(ReadOnlySpan<byte> data)
    {
        if (!IsUcp(data))
            throw new InvalidDataException("This is not a UCP archive.");
        byte[] copy = data.ToArray();
        WriteDigest(copy);
        return copy;
    }

    private static void WriteDigest(byte[] buffer)
    {
        Array.Clear(buffer, DigestOffset, DigestSize);
        Span<byte> digest = stackalloc byte[DigestSize];
        SHA1.HashData(buffer, digest);
        digest.CopyTo(buffer.AsSpan(DigestOffset));
    }

    // The next multiple of 16. It is always larger than the value.
    private static long AlignUpStrict(long value) => ((value / BlobAlignment) + 1) * BlobAlignment;
}
