// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads, writes and creates license files of discs (license/rif). A record has 0x400 bytes: the content ID and the
// encrypted rights. A disc with several applications has one record for each of them.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace LibProsperoPkg.License;

/// <summary>A record of a license file. <see cref="ReadAll(Stream)"/> reads files with several records.</summary>
public sealed class ProsperoRif
{
    /// <summary>The size of a record.</summary>
    public const int RecordSize = 0x400;

    /// <summary>The size of the content ID.</summary>
    public const int ContentIdSize = 0x24;

    /// <summary>The place of the encrypted rights.</summary>
    public const int KeyBlobOffset = 0x240;

    /// <summary>The size of the encrypted rights.</summary>
    public const int KeyBlobSize = 0x1C0;

    /// <summary>The version of the format.</summary>
    public const ushort CurrentVersion = 2;

    /// <summary>The value of a license without an end.</summary>
    public const long NeverExpires = 0x7FFFFFFFFFFFFFFF;

    private const int VersionField = 0x04;
    private const int FlagsField = 0x06;
    private const int FormatTagField = 0x14;
    private const int ExpiryField = 0x18;
    private const int ContentIdField = 0x20;
    private const int FormatDescriptorField = 0x50;
    private const int FormatDescriptorSize = 0x08;
    private const int EntryCountField = 0x60;

    /// <summary>The first four bytes ("RIF" and a zero).</summary>
    public static ReadOnlySpan<byte> Magic => [0x52, 0x49, 0x46, 0x00];

    /// <summary>The four bytes at 0x14, which are the same in every record ("QPaC").</summary>
    public static ReadOnlySpan<byte> FormatTag => [0x51, 0x50, 0x61, 0x43];

    /// <summary>The eight bytes at 0x50, which are the same in every record.</summary>
    public static ReadOnlySpan<byte> DefaultFormatDescriptor => [0x01, 0x04, 0x00, 0x10, 0x00, 0x20, 0x00, 0x03];

    /// <summary>The version, at 0x04.</summary>
    public ushort Version { get; init; } = CurrentVersion;

    /// <summary>The flags at 0x06. All known records have 0xFFFF.</summary>
    public ushort Flags { get; init; } = 0xFFFF;

    /// <summary>The end of the license, at 0x18. <see cref="NeverExpires"/> is a license without an end.</summary>
    public long Expiry { get; init; } = NeverExpires;

    /// <summary>The content ID, at 0x20.</summary>
    public required string ContentId { get; init; }

    /// <summary>The eight bytes at 0x50.</summary>
    public byte[] FormatDescriptor { get; init; } = DefaultFormatDescriptor.ToArray();

    /// <summary>The number at 0x60. All known records have 1.</summary>
    public ulong EntryCount { get; init; } = 1;

    /// <summary>The rights, encrypted with keys of the console, at 0x240.</summary>
    public byte[] KeyBlob { get; init; } = new byte[KeyBlobSize];

    private byte[] _record = CreateRecord();

    /// <summary>True for a license without an end.</summary>
    public bool IsNonExpiring => Expiry == NeverExpires;

    /// <summary>True when the record has rights and not only zeros.</summary>
    public bool HasKeyBlob => !IsAllZero(KeyBlob);

    /// <summary>The title ID in the content ID, for example <c>PPSA00000</c>, or null when there is none.</summary>
    public string? TitleId
    {
        get
        {
            int dash = ContentId.IndexOf('-', StringComparison.Ordinal);
            if (dash < 0 || dash + 1 >= ContentId.Length) return null;
            int underscore = ContentId.IndexOf('_', dash + 1);
            if (underscore < 0) return null;
            return ContentId.Substring(dash + 1, underscore - dash - 1);
        }
    }

    /// <summary>The first part of the content ID, for example <c>EP0082</c>, or null when there is none.</summary>
    public string? ServiceLabel
    {
        get
        {
            int dash = ContentId.IndexOf('-', StringComparison.Ordinal);
            return dash > 0 ? ContentId[..dash] : null;
        }
    }

    /// <summary>Reads a record from the first <see cref="RecordSize"/> bytes.</summary>
    /// <exception cref="ArgumentException">There are not enough bytes.</exception>
    /// <exception cref="InvalidDataException">The data is not a license.</exception>
    public static ProsperoRif Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length < RecordSize)
            throw new ArgumentException($"A license needs {RecordSize} bytes.", nameof(record));

        record = record[..RecordSize];
        if (!record[..4].SequenceEqual(Magic))
            throw new InvalidDataException("This is not a license.");

        return new ProsperoRif
        {
            Version = BinaryPrimitives.ReadUInt16BigEndian(record[VersionField..]),
            Flags = BinaryPrimitives.ReadUInt16BigEndian(record[FlagsField..]),
            Expiry = BinaryPrimitives.ReadInt64BigEndian(record[ExpiryField..]),
            ContentId = ReadNulTrimmedAscii(record.Slice(ContentIdField, ContentIdSize)),
            FormatDescriptor = record.Slice(FormatDescriptorField, FormatDescriptorSize).ToArray(),
            EntryCount = BinaryPrimitives.ReadUInt64BigEndian(record[EntryCountField..]),
            KeyBlob = record.Slice(KeyBlobOffset, KeyBlobSize).ToArray(),
            _record = record.ToArray(),
        };
    }

    /// <summary>A record with the fields that always have the same value.</summary>
    private static byte[] CreateRecord()
    {
        byte[] record = new byte[RecordSize];
        Magic.CopyTo(record);
        FormatTag.CopyTo(record.AsSpan(FormatTagField));
        return record;
    }

    /// <summary>Reads a record from the current place of a stream.</summary>
    public static ProsperoRif Read(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        byte[] record = new byte[RecordSize];
        ReadExactly(stream, record);
        return Parse(record);
    }

    /// <summary>Reads all records of a license file.</summary>
    public static IReadOnlyList<ProsperoRif> ReadAll(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return ReadAll(fs);
    }

    /// <summary>Reads all records of a stream.</summary>
    /// <exception cref="InvalidDataException">The size is not a multiple of a record.</exception>
    public static IReadOnlyList<ProsperoRif> ReadAll(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        long remaining = stream.Length - stream.Position;
        if (remaining < RecordSize || remaining % RecordSize != 0)
            throw new InvalidDataException($"The size of a license file must be a multiple of {RecordSize} bytes.");

        int count = (int)(remaining / RecordSize);
        var list = new List<ProsperoRif>(count);
        for (int i = 0; i < count; i++)
            list.Add(Read(stream));
        return list;
    }

    /// <summary>Makes a record.</summary>
    /// <remarks>Only the store can make the rights of a real license. Without them the record has zeros there.</remarks>
    /// <exception cref="ArgumentException">The content ID is empty or too long, or the rights are too large.</exception>
    public static ProsperoRif Create(string contentId, byte[]? keyBlob = null, long expiry = NeverExpires)
    {
        ArgumentException.ThrowIfNullOrEmpty(contentId);
        if (Encoding.ASCII.GetByteCount(contentId) > ContentIdSize)
            throw new ArgumentException($"A content ID has at most {ContentIdSize} characters.", nameof(contentId));
        if (keyBlob is not null && keyBlob.Length > KeyBlobSize)
            throw new ArgumentException($"The encrypted rights have at most {KeyBlobSize} bytes.", nameof(keyBlob));

        byte[] blob = new byte[KeyBlobSize];
        keyBlob?.CopyTo(blob, 0);

        return new ProsperoRif
        {
            Version = CurrentVersion,
            Flags = 0xFFFF,
            Expiry = expiry,
            ContentId = contentId,
            FormatDescriptor = DefaultFormatDescriptor.ToArray(),
            EntryCount = 1,
            KeyBlob = blob,
        };
    }

    /// <summary>The record as it is in a file.</summary>
    public byte[] ToBytes()
    {
        // A record that was read keeps the parts that have no property here.
        byte[] record = [.. _record];
        var span = record.AsSpan();

        BinaryPrimitives.WriteUInt16BigEndian(span[VersionField..], Version);
        BinaryPrimitives.WriteUInt16BigEndian(span[FlagsField..], Flags);
        BinaryPrimitives.WriteInt64BigEndian(span[ExpiryField..], Expiry);

        span.Slice(ContentIdField, ContentIdSize).Clear();
        int idBytes = Math.Min(Encoding.ASCII.GetByteCount(ContentId), ContentIdSize);
        Encoding.ASCII.GetBytes(ContentId).AsSpan(0, idBytes).CopyTo(span[ContentIdField..]);

        FormatDescriptor.AsSpan(0, Math.Min(FormatDescriptor.Length, FormatDescriptorSize))
            .CopyTo(span[FormatDescriptorField..]);
        BinaryPrimitives.WriteUInt64BigEndian(span[EntryCountField..], EntryCount);
        KeyBlob.AsSpan(0, Math.Min(KeyBlob.Length, KeyBlobSize)).CopyTo(span[KeyBlobOffset..]);

        return record;
    }

    /// <summary>Writes the record to the current place of a stream.</summary>
    public void Write(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        stream.Write(ToBytes());
    }

    /// <summary>Writes a license file into a stream.</summary>
    public static void WriteAll(Stream stream, IEnumerable<ProsperoRif> records)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(records);
        foreach (ProsperoRif rif in records)
            rif.Write(stream);
    }

    /// <summary>Writes a license file.</summary>
    public static void WriteAll(string path, IEnumerable<ProsperoRif> records)
    {
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        WriteAll(fs, records);
    }

    /// <summary>Checks the fields that are the same in every record.</summary>
    /// <param name="error">The first problem, or null.</param>
    public bool Validate(out string? error)
    {
        if (Version != CurrentVersion)
        {
            error = $"The license has the unknown version {Version}.";
            return false;
        }
        if (string.IsNullOrEmpty(ContentId) || Encoding.ASCII.GetByteCount(ContentId) > ContentIdSize)
        {
            error = "The license has no right content ID.";
            return false;
        }
        if (KeyBlob.Length != KeyBlobSize)
        {
            error = $"The encrypted rights must have exactly {KeyBlobSize} bytes.";
            return false;
        }
        error = null;
        return true;
    }

    private static bool IsAllZero(ReadOnlySpan<byte> data)
    {
        foreach (byte b in data)
        {
            if (b != 0) return false;
        }
        return true;
    }

    private static string ReadNulTrimmedAscii(ReadOnlySpan<byte> span)
    {
        int len = span.IndexOf((byte)0);
        if (len < 0) len = span.Length;
        return Encoding.ASCII.GetString(span[..len]);
    }

    private static void ReadExactly(Stream stream, byte[] buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = stream.Read(buffer, total, buffer.Length - total);
            if (read == 0)
                throw new EndOfStreamException("The license is not complete.");
            total += read;
        }
    }
}
