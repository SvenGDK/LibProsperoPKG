// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads the headers of a package and the table of its container.
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace LibProsperoPkg.PKG;

/// <summary>Reads the headers of a package.</summary>
public static class ProsperoPkgReader
{
    /// <summary>The kind of a package, or null when the file is not a PS5 package.</summary>
    public static ProsperoPkgType? DetectType(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return DetectType(file);
    }

    /// <inheritdoc cref="DetectType(string)"/>
    /// <param name="stream">The package. It is read from its beginning.</param>
    public static ProsperoPkgType? DetectType(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        stream.Position = 0;
        byte[] head = stream.ReadBytes(ProsperoPkgLayout.FihSignedByteOffset + 1);
        if (head.Length <= ProsperoPkgLayout.FihSignedByteOffset)
            return null;
        if (head.AsSpan().StartsWith(ProsperoPkgLayout.CntMagic))
            return ProsperoPkgType.Meta;
        return !head.AsSpan().StartsWith(ProsperoPkgLayout.FihMagic) ? null : head[ProsperoPkgLayout.FihSignedByteOffset] switch
        {
            0x80 => ProsperoPkgType.FullRetail,
            0x00 => ProsperoPkgType.FullDebug,
            _ => null,
        };
    }

    /// <summary>Reads the headers and the table of the container. The data of the entries is not read.</summary>
    /// <exception cref="InvalidDataException">The file is not a PS5 package, or its headers are damaged.</exception>
    public static ProsperoPkg Read(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Read(file);
    }

    /// <inheritdoc cref="Read(string)"/>
    /// <param name="stream">The package.</param>
    public static ProsperoPkg Read(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ProsperoPkgType type = DetectType(stream) ?? throw new InvalidDataException("This is not a PS5 package.");
        ProsperoFihHeader? first = type == ProsperoPkgType.Meta ? null : ReadFihHeader(stream);
        bool hasPlainImage = first is not null && ReadHasPlainImage(stream);

        // The container is at the start of the file, or behind the image of a complete package.
        long container = (long)(first?.EmbeddedCntOffset ?? 0);
        if (first is not null && (container <= 0 || container > stream.Length - ProsperoPkgLayout.HeaderSize))
            return new ProsperoPkg { Type = type, Fih = first, HasPlainImage = hasPlainImage, Length = stream.Length };
        ProsperoPkgHeader header = ReadHeader(stream, container);
        List<ProsperoPkgEntry> entries = ReadEntryTable(stream, header, container);
        ResolveNames(stream, entries, container);
        return new ProsperoPkg { Type = type, Fih = first, Header = header, Entries = entries, HasPlainImage = hasPlainImage, Length = stream.Length };
    }

    /// <summary>Reads an entry of the container.</summary>
    /// <param name="stream">The package.</param>
    /// <param name="package">What <see cref="Read(Stream)"/> found in it.</param>
    /// <param name="entry">One of its entries.</param>
    /// <param name="passcode">The passcode for an encrypted entry.</param>
    /// <param name="contentId">The content ID when the package has none.</param>
    /// <returns>The data, or null when the entry is encrypted and the passcode is missing or wrong.</returns>
    /// <exception cref="InvalidDataException">The package is not complete.</exception>
    public static byte[]? ReadEntry(Stream stream, ProsperoPkg package, ProsperoPkgEntry entry, string? passcode = null, string? contentId = null)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(package);
        ArgumentNullException.ThrowIfNull(entry);
        long container = package.ContainerOffset;
        contentId ??= package.Header?.ContentId;
        if (!entry.Encrypted)
            return ReadPart(stream, container + entry.DataOffset, entry.DataSize);
        if (passcode is not { Length: 32 } || contentId is not { Length: 36 } || !IsPasscode(stream, package, container, contentId, passcode))
            return null;

        // Encrypted data is always a multiple of 16 bytes.
        byte[] data = ReadPart(stream, container + entry.DataOffset, (entry.DataSize + 15L) & ~15L);
        return Crypto.CryptEntry(data, RowOf(entry), entry.KeyIndex, contentId, passcode, encrypt: false)[..(int)entry.DataSize];
    }

    /// <summary>
    /// Checks the passcode. The image of a fake-signed package can be read without it, so a wrong one would only be
    /// noticed in the content of the encrypted files. The container has a digest for each of its seven keys.
    /// </summary>
    private static bool IsPasscode(Stream stream, ProsperoPkg package, long container, string contentId, string passcode)
    {
        const int Index = 3, DigestSize = 32;
        if (package.Entries.FirstOrDefault(e => e.Id == ProsperoEntryId.EntryKeys) is not { DataSize: >= (Index + 2) * DigestSize } keys)
            return false;
        byte[] derived = Crypto.ComputeKeys(contentId, passcode, Index, useSha3: true);
        return ReadPart(stream, container + keys.DataOffset + ((Index + 1) * DigestSize), DigestSize).AsSpan().SequenceEqual(Crypto.Sha3_256(derived).Xor(derived));
    }

    /// <summary>The 32 bytes of an entry in the table of the container.</summary>
    private static byte[] RowOf(ProsperoPkgEntry entry) => new ProsperoCntMetaEntry
    {
        id = (ProsperoCntEntryId)entry.RawId,
        NameTableOffset = entry.NameTableOffset,
        Flags1 = entry.Flags1,
        Flags2 = entry.Flags2,
        DataOffset = entry.DataOffset,
        DataSize = entry.DataSize,
    }.GetBytes();

    /// <summary>The header of the container with all of its hashes, up to its signature.</summary>
    /// <exception cref="InvalidDataException">The package has no container, or it is not complete.</exception>
    internal static byte[] ReadContainerHeader(Stream stream, ProsperoPkg package)
        => package.Header is null ? throw new InvalidDataException("The container of the package cannot be read.")
            : ReadPart(stream, package.ContainerOffset, ProsperoImageDigests.PackageDigestOffset + ProsperoImageDigests.DigestSize);

    internal static ProsperoFihHeader ReadFihHeader(Stream stream)
    {
        ReadOnlySpan<byte> data = ReadPart(stream, 0, 0x100);
        return new ProsperoFihHeader
        {
            SignedByte = data[ProsperoPkgLayout.FihSignedByteOffset],
            FormatVersion = BinaryPrimitives.ReadUInt16LittleEndian(data[ProsperoPkgLayout.FihFormatVersionField..]),
            PfsImageOffset = BinaryPrimitives.ReadUInt64LittleEndian(data[ProsperoPkgLayout.FihPfsImageOffsetField..]),
            PfsImageSize = BinaryPrimitives.ReadUInt64LittleEndian(data[ProsperoPkgLayout.FihPfsImageSizeField..]),
            SuperblockOffset = BinaryPrimitives.ReadUInt64LittleEndian(data[ProsperoPkgLayout.FihSuperblockOffsetField..]),
            EmbeddedCntOffset = BinaryPrimitives.ReadUInt64LittleEndian(data[ProsperoPkgLayout.FihEmbeddedCntOffsetField..]),
        };
    }

    /// <summary>The superblock of the image has a mark in the place of the seed.</summary>
    private static bool ReadHasPlainImage(Stream stream)
    {
        long place = (long)ReadFihHeader(stream).SuperblockOffset + ProsperoPkgLayout.SuperblockSeedField;
        int size = ProsperoPfsKeys.PlainImageSeed.Length;
        return place > 0 && place <= stream.Length - size && ProsperoPfsKeys.IsPlainImage(ReadPart(stream, place, size));
    }

    private static ProsperoPkgHeader ReadHeader(Stream stream, long container)
    {
        byte[] data = ReadPart(stream, container, ProsperoPkgLayout.HeaderSize);
        return new ProsperoPkgHeader
        {
            Magic = data[..4],
            Flags = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0x04)),
            EntryCount = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0x10)),
            ScEntryCount = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(0x14)),
            EntryTableOffset = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0x18)),
            BodyOffset = BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(0x20)),
            BodySize = BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(0x28)),
            ContentId = Encoding.ASCII.GetString(data, 0x40, ProsperoPkgLayout.ContentIdSize).Split('\0')[0],
            DrmType = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0x70)),
            ContentType = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0x74)),
            ContentFlags = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0x78)),
        };
    }

    private static List<ProsperoPkgEntry> ReadEntryTable(Stream stream, ProsperoPkgHeader header, long container)
    {
        const int MostEntries = 0x10000, RowSize = ProsperoPkgLayout.EntryMetaSize;
        if (header.EntryCount > MostEntries)
            throw new InvalidDataException("The container of the package is damaged. It has too many entries.");

        ReadOnlySpan<byte> table = ReadPart(stream, container + header.EntryTableOffset, header.EntryCount * RowSize);
        var entries = new List<ProsperoPkgEntry>();
        for (; table.Length > 0; table = table[RowSize..])
        {
            var id = (ProsperoEntryId)BinaryPrimitives.ReadUInt32BigEndian(table);
            entries.Add(new ProsperoPkgEntry
            {
                RawId = (uint)id,
                Id = Enum.IsDefined(id) ? id : ProsperoEntryId.Unknown,
                NameTableOffset = BinaryPrimitives.ReadUInt32BigEndian(table[0x04..]),
                Flags1 = BinaryPrimitives.ReadUInt32BigEndian(table[0x08..]),
                Flags2 = BinaryPrimitives.ReadUInt32BigEndian(table[0x0C..]),
                DataOffset = BinaryPrimitives.ReadUInt32BigEndian(table[0x10..]),
                DataSize = BinaryPrimitives.ReadUInt32BigEndian(table[0x14..]),
            });
        }
        return entries;
    }

    /// <summary>The names are in an entry of their own. Each one ends with a zero byte.</summary>
    private static void ResolveNames(Stream stream, List<ProsperoPkgEntry> entries, long container)
    {
        if (entries.Find(entry => entry.Id == ProsperoEntryId.EntryNames) is not { } list)
            return;
        ReadOnlySpan<byte> names = ReadPart(stream, container + list.DataOffset, list.DataSize);
        foreach (ProsperoPkgEntry entry in entries.Where(entry => entry.NameTableOffset > 0))
        {
            if (entry.NameTableOffset >= names.Length)
                continue;
            ReadOnlySpan<byte> name = names[(int)entry.NameTableOffset..];
            int end = name.IndexOf((byte)0);
            entry.Name = Encoding.ASCII.GetString(end < 0 ? name : name[..end]);
        }
    }

    internal static byte[] ReadPart(Stream stream, long place, long size)
    {
        if (place < 0 || place > stream.Length || size > Math.Min(stream.Length - place, Array.MaxLength))
            throw new InvalidDataException("The package is damaged or not complete.");
        byte[] data = new byte[size];
        stream.Position = place;
        stream.ReadExactly(data);
        return data;
    }
}
