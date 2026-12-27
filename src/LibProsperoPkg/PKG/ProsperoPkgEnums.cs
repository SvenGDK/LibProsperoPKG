// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The kinds of packages and the places in their headers. The container (CNT) is big-endian. The first block of a
// complete package (FIH) is little-endian.

namespace LibProsperoPkg.PKG;

/// <summary>The kind of a package.</summary>
public enum ProsperoPkgType
{
    /// <summary>Only the container of a package (<c>\x7FCNT</c>). It cannot be installed.</summary>
    Meta,

    /// <summary>A complete package of the store (<c>\x7FFIH</c>, the byte at 0x05 is 0x80).</summary>
    FullRetail,

    /// <summary>
    /// A complete package for consoles with fake packages or debug settings (<c>\x7FFIH</c>, the byte at 0x05 is 0).
    /// </summary>
    FullDebug,
}

/// <summary>Places and sizes in the headers of a package.</summary>
public static class ProsperoPkgLayout
{
    /// <summary>The first bytes of a container.</summary>
    public static readonly byte[] CntMagic = [0x7F, (byte)'C', (byte)'N', (byte)'T'];

    /// <summary>The first bytes of a complete package.</summary>
    public static readonly byte[] FihMagic = [0x7F, (byte)'F', (byte)'I', (byte)'H'];

    /// <summary>The size of a row in the table of the container.</summary>
    public const int EntryMetaSize = 0x20;

    /// <summary>The size of the header of the container.</summary>
    public const int HeaderSize = 0x5A0;

    /// <summary>The size of the field with the content ID.</summary>
    public const int ContentIdSize = 0x30;

    /// <summary>The mark of an encrypted entry in its first flags.</summary>
    public const uint EntryFlagEncrypted = 0x80000000;

    // ---- The first block of a complete package ----

    /// <summary>The size of the first block.</summary>
    public const int FihHeaderRegionSize = 0x10000;

    /// <summary>The byte that is 0x80 for packages of the store.</summary>
    public const int FihSignedByteOffset = 0x05;

    /// <summary>The version of the format (2 bytes).</summary>
    public const int FihFormatVersionField = 0x06;

    /// <summary>The version that the console needs.</summary>
    public const ushort FihRequiredFormatVersion = 3;

    /// <summary>The place of the image (8 bytes).</summary>
    public const int FihPfsImageOffsetField = 0x10;

    /// <summary>The size of the image (8 bytes).</summary>
    public const int FihPfsImageSizeField = 0x18;

    /// <summary>The place of the superblock of the image (8 bytes).</summary>
    public const int FihSuperblockOffsetField = 0x20;

    /// <summary>The size of the superblock (8 bytes).</summary>
    public const int FihSuperblockSizeField = 0x28;

    /// <summary>The seed in the superblock (16 bytes).</summary>
    public const int SuperblockSeedField = 0x370;

    /// <summary>The place of the container (8 bytes).</summary>
    public const int FihEmbeddedCntOffsetField = 0x58;

    /// <summary>
    /// The place of the inner superblock (8 bytes). It counts blocks of 64 KiB in the unpacked inner image: all data in front of
    /// the tables of its file system.
    /// </summary>
    public const int FihDataRegionBlockCountField = 0x50;

    /// <summary>The number of blocks of the packed inner image (4 bytes).</summary>
    public const int FihInnerImageBlockCountField = 0x90;

    /// <summary>
    /// The number of entries in the block table (4 bytes): files with content, gaps between files, the empty area and the tables
    /// of the file system.
    /// </summary>
    public const int FihBlockTableEntryCountField = 0x94;

    /// <summary>The number of all files (4 bytes): the entries of the block table and the files without content.</summary>
    public const int FihFileCountField = 0x98;

    /// <summary>The content version (4 bytes). "01.002.003" is 0x01002003.</summary>
    public const int FihContentVersionField = 0x9C;

    /// <summary>The size of the packed inner image in whole blocks of 64 KiB (8 bytes).</summary>
    public const int FihInnerImageSizeField = 0xA0;

    /// <summary>The size of the block table <c>naps_pkg_layout.dat</c> (8 bytes).</summary>
    public const int FihBlockTableSizeField = 0xA8;

    /// <summary>The SHA3-256 of the block table (32 bytes).</summary>
    public const int FihBlockTableDigestField = 0xB0;

    /// <summary>The number of files outside of <c>sce_sys</c> (4 bytes).</summary>
    public const int FihApplicationFileCountField = 0xF0;

    /// <summary>The number of gaps between small files (4 bytes).</summary>
    public const int FihGapCountField = 0xF4;

    /// <summary>The number of parts of the PlayGo chunk (4 bytes): 2, or 1 for an image without data.</summary>
    public const int FihPartCountField = 0xF8;

    /// <summary>The number of files without content (4 bytes).</summary>
    public const int FihEmptyFileCountField = 0xFC;
}

/// <summary>The most important entries of a container. <see cref="ProsperoCntEntryId"/> has all of them.</summary>
public enum ProsperoEntryId : uint
{
    Unknown = 0x0000,
    Digests = 0x0001,
    EntryKeys = 0x0010,
    ImageKey = 0x0020,
    GeneralDigests = 0x0080,
    Metas = 0x0100,
    EntryNames = 0x0200,
    LicenseDat = 0x0400,
    LicenseInfo = 0x0401,
    Imagedigs = 0x040A,
    ParamSfo = 0x1000,
    PlaygoChunkDat = 0x1001,
    PlaygoChunkSha = 0x1002,
    PlaygoManifestXml = 0x1003,
    Icon0Png = 0x1200,
    Pic0Png = 0x1220,
    Snd0At9 = 0x1240,
    Icon0Dds = 0x1280,
    Pic0Dds = 0x12A0,
    Pic1Dds = 0x12C0,
    ParamJson = 0x2000,
    PlaygoHashTable = 0x2010,
    PlaygoFicm = 0x2011,
}
