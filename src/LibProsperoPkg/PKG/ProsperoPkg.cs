// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK

using System;
using System.Collections.Generic;

namespace LibProsperoPkg.PKG;

/// <summary>The header of the container. Its numbers are big-endian.</summary>
public sealed class ProsperoPkgHeader
{
    /// <summary>The first four bytes.</summary>
    public required byte[] Magic { get; init; }

    /// <summary>The flags at 0x04.</summary>
    public uint Flags { get; init; }

    /// <summary>The number of all entries, at 0x10.</summary>
    public uint EntryCount { get; init; }

    /// <summary>The number of the entries that are tables, at 0x14.</summary>
    public ushort ScEntryCount { get; init; }

    /// <summary>The place of the table of all entries, at 0x18.</summary>
    public uint EntryTableOffset { get; init; }

    /// <summary>The place of the first entry, at 0x20.</summary>
    public ulong BodyOffset { get; init; }

    /// <summary>The size of all entries, at 0x28.</summary>
    public ulong BodySize { get; init; }

    /// <summary>The content ID, at 0x40.</summary>
    public string ContentId { get; init; } = "";

    /// <summary>The license type, at 0x70.</summary>
    public uint DrmType { get; init; }

    /// <summary>The content type, at 0x74.</summary>
    public uint ContentType { get; init; }

    /// <summary>The content flags, at 0x78. <see cref="LibProsperoPkg.NpDrm.ProsperoNpDrmContentInfo"/> has the kind of an update.</summary>
    public uint ContentFlags { get; init; }
}

/// <summary>An entry of the container.</summary>
public sealed class ProsperoPkgEntry
{
    /// <summary>The number of the entry, when it is a known one.</summary>
    public ProsperoEntryId Id { get; init; }

    /// <summary>The number of the entry.</summary>
    public uint RawId { get; init; }

    /// <summary>The place of the file name in the list of names.</summary>
    public uint NameTableOffset { get; init; }

    /// <summary>The first flags. The highest bit marks an encrypted entry.</summary>
    public uint Flags1 { get; init; }

    /// <summary>The second flags. The bits 12 to 15 have the number of the key.</summary>
    public uint Flags2 { get; init; }

    /// <summary>The place of the data in the container.</summary>
    public uint DataOffset { get; init; }

    /// <summary>The size of the data.</summary>
    public uint DataSize { get; init; }

    /// <summary>The file name, or null when the entry has none.</summary>
    public string? Name { get; set; }

    /// <summary>The number of the key for an encrypted entry.</summary>
    public uint KeyIndex => (Flags2 & 0xF000) >> 12;

    /// <summary>True when the data is encrypted.</summary>
    public bool Encrypted => (Flags1 & ProsperoPkgLayout.EntryFlagEncrypted) != 0;
}

/// <summary>The first block of a complete package. Its numbers are little-endian. The image and the container are behind it.</summary>
public sealed class ProsperoFihHeader
{
    /// <summary>The byte at 0x05: 0x80 for packages of the store, 0 for all others.</summary>
    public byte SignedByte { get; init; }

    /// <summary>True for a package of the store.</summary>
    public bool IsOfficial => SignedByte == 0x80;

    /// <summary>The version of the format, at 0x06. The console needs <see cref="ProsperoPkgLayout.FihRequiredFormatVersion"/>.</summary>
    public ushort FormatVersion { get; init; }

    /// <summary>True when the console knows the version.</summary>
    public bool IsSupportedFormatVersion => FormatVersion == ProsperoPkgLayout.FihRequiredFormatVersion;

    /// <summary>The place of the image, at 0x10.</summary>
    public ulong PfsImageOffset { get; init; }

    /// <summary>The size of the image, at 0x18.</summary>
    public ulong PfsImageSize { get; init; }

    /// <summary>The place of the superblock of the image, at 0x20. It is behind the files.</summary>
    public ulong SuperblockOffset { get; init; }

    /// <summary>The place of the container, at 0x58.</summary>
    public ulong EmbeddedCntOffset { get; init; }
}

/// <summary>The headers of a package and the entries of its container.</summary>
public sealed class ProsperoPkg
{
    /// <summary>The kind of the package.</summary>
    public required ProsperoPkgType Type { get; init; }

    /// <summary>The header of the container, or null when it cannot be read.</summary>
    public ProsperoPkgHeader? Header { get; init; }

    /// <summary>The entries of the container.</summary>
    public IReadOnlyList<ProsperoPkgEntry> Entries { get; init; } = Array.Empty<ProsperoPkgEntry>();

    /// <summary>The first block of a complete package, or null when the file is only a container.</summary>
    public ProsperoFihHeader? Fih { get; init; }

    /// <summary>
    /// True when the image is not encrypted and has the mark of fake-signed packages, see
    /// <see cref="PFS.ProsperoPfsKeys.PlainImageSeed"/>.
    /// </summary>
    public bool HasPlainImage { get; init; }

    /// <summary>The size of the file.</summary>
    public long Length { get; init; }

    /// <summary>The place of the container in the file. It is 0 when the file is only a container.</summary>
    public long ContainerOffset => (long)(Fih?.EmbeddedCntOffset ?? 0);

    /// <summary>
    /// The place behind the container, or behind the image when the container cannot be read. A smaller file is not complete. Packages for
    /// debugging have installation data there.
    /// </summary>
    public long ContainerEnd => ContainerOffset + (long)((Header?.BodyOffset + Header?.BodySize) ?? 0);
}
