// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads signed programs (SELF) and makes fake-signed ones from ELF files. They have the form of the publishing
// tools, which kstuff accepts too. All values are little-endian:
//
//   header     32 bytes  magic, version 16, mode 1, 1 = little-endian, attributes 0x12; type 0x10000101 (4 bytes);
//                        size of everything up to the metadata (2), size of the metadata (2), size of the file
//                        without the version data (8), number of entries (2), flags 0x32 (2), 0 (4)
//   entries    32 each   flags, place, size and size in memory, 8 bytes each. Two for every segment: one for its
//                        digests, one for its data
//   ELF header 64 bytes  followed by the program headers, both as in the ELF file. Filled up to 16 bytes
//   extended   64 bytes  authority id, program type (1 = fake-signed), versions of the application and the
//                        firmware, SHA-256 of the ELF file
//   control    48 bytes  3, then zeros
//   metadata             96 bytes for each entry and 432 bytes more
//   segments             32 bytes for the digest of every 16 KiB, then the data. Each one starts at a multiple of 16
//   version              the version data of the ELF file, directly behind the last segment
//
// Metadata and digests are zero. kstuff copies the blocks of a program with the type 1 without checking them. It
// gives a program rights that depend on its ELF header: the type 0xFE18 is a library, and an ABI version below 2 is a
// PS4 program. The metadata can hold other rights behind 80 bytes for each entry and 80 bytes more: the number 0x88
// (8 bytes) and 0x88 bytes.
//
// Older tools wrote other forms: the magic 1D3D154F, the type 0x101 without the mark of a PS5 title, a shorter
// signature, or no version data. Such programs start from a folder, but not from a package. Renew brings them
// into the form above.

#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace LibProsperoPkg.Content;

/// <summary>A decoded entry from a <see cref="ProsperoFself"/> segment table.</summary>
/// <param name="Flags">Raw 64-bit flags word.</param>
/// <param name="FileOffset">Offset of the segment data within the SELF file.</param>
/// <param name="FileSize">Stored size of the segment.</param>
/// <param name="MemSize">In-memory size of the segment.</param>
public sealed record SelfSegment(ulong Flags, ulong FileOffset, ulong FileSize, ulong MemSize)
{
    /// <summary>Segment id (bits 20..35), a program-header index for data segments.</summary>
    public int Id => (int)((Flags >> 20) & 0xFFFF);

    /// <summary>Whether the segment is ordered.</summary>
    public bool Ordered => (Flags & 0x1) != 0;

    /// <summary>Whether the segment data is encrypted.</summary>
    public bool Encrypted => (Flags & 0x2) != 0;

    /// <summary>Whether the segment is covered by a signature/digest.</summary>
    public bool Signed => (Flags & 0x4) != 0;

    /// <summary>Whether the segment data is deflate-compressed.</summary>
    public bool Compressed => (Flags & 0x8) != 0;

    /// <summary>Whether the segment is stored in fixed-size blocks.</summary>
    public bool Blocked => (Flags & 0x800) != 0;
}

/// <summary>SELF extended information (0x40 bytes) that follows the ELF program headers.</summary>
/// <param name="AuthorityId">Program authority id (PAID). Fake-signed programs have one with 0x41 or 0x31 in front.</param>
/// <param name="ProgramType">Program type (PTYPE).</param>
/// <param name="AppVersion">Application version.</param>
/// <param name="FirmwareVersion">Firmware version.</param>
/// <param name="Digest">SHA-256 of the original ELF file.</param>
public sealed record SelfExtInfo(ulong AuthorityId, ulong ProgramType, ulong AppVersion, ulong FirmwareVersion, byte[] Digest);

/// <summary>A parsed SELF image.</summary>
/// <param name="ProgramType">Container header program/key type field.</param>
/// <param name="HeaderSize">Size of the header region.</param>
/// <param name="MetaSize">Size of the metadata footer.</param>
/// <param name="FileSize">Total file size recorded in the header.</param>
/// <param name="Segments">Decoded segment table.</param>
/// <param name="Elf">The embedded ELF header and program headers region.</param>
/// <param name="ExtInfo">Extended info, when present.</param>
public sealed record SelfImage(
    uint ProgramType,
    int HeaderSize,
    int MetaSize,
    ulong FileSize,
    IReadOnlyList<SelfSegment> Segments,
    byte[] Elf,
    SelfExtInfo? ExtInfo);

/// <summary>Options for <see cref="ProsperoFself.MakeFself"/>.</summary>
public sealed class FselfOptions
{
    /// <summary>Application version written to the extended info.</summary>
    public ulong AppVersion { get; init; }

    /// <summary>Firmware version written to the extended info.</summary>
    public ulong FirmwareVersion { get; init; }

    /// <summary>The authority id. Without one the program gets the usual id for its type.</summary>
    public ulong? AuthorityId { get; init; }

    /// <summary>
    /// Corrects the header of the ELF file: a missing processor becomes x86-64, the system becomes FreeBSD, a missing
    /// type becomes a program, and an ABI version below 2 becomes 2. Without it kstuff treats the program as one for the PS4.
    /// Nothing else changes, and a right header stays as it is.
    /// </summary>
    public bool NormalizeHeader { get; init; } = true;

    /// <summary>Version data for a program that has none.</summary>
    internal byte[]? VersionData { get; init; }
}

/// <summary>
/// Reader and producer for the SELF container used by PS5 executable modules.
/// </summary>
/// <remarks>The file header describes the layout.</remarks>
public static class ProsperoFself
{
    /// <summary>Container header magic at file offset 0x00.</summary>
    public const uint Magic = 0xEEF51454;

    /// <summary>
    /// The magic of the older form. Everything behind it is the same. Many programs that were fake-signed for a
    /// PS5 have it, and a console starts them too.
    /// </summary>
    public const uint OlderMagic = 0x1D3D154F;

    /// <summary>The program type in the extended info of a fake-signed module.</summary>
    public const ulong FakeProgramType = 1;

    private const int ContainerHeaderSize = 0x20;
    private const int SegEntrySize = 0x20;
    private const int ExtInfoSize = 0x40;
    private const int ControlRegionSize = 0x30;
    private const int MetaEntrySize = 0x60;
    private const int MetaBaseSize = 0x1B0;
    private const int DigestSize = 0x20;
    private const int BlockSize = 0x4000;
    private const uint DefaultProgramType = 0x10000101;

    /// <summary>Size of the rights in the metadata.</summary>
    private const int RightsSize = 0x88;

    /// <summary>The authority id of a fake-signed program.</summary>
    public const ulong ProgramAuthorityId = 0x4100000000000001;

    /// <summary>The authority id of a fake-signed library.</summary>
    public const ulong LibraryAuthorityId = 0x4100000000000002;

    private const int ElfHeaderSize = 0x40;
    private const int ElfPhdrSize = 0x38;

    /// <summary>Returns whether the buffer begins with a SELF container header, in the newer or the older form.</summary>
    public static bool IsSelf(ReadOnlySpan<byte> data) =>
        data.Length >= ContainerHeaderSize && BinaryPrimitives.ReadUInt32LittleEndian(data) is Magic or OlderMagic;

    /// <summary>True for a fake-signed program for the PS5 with the form of the publishing tools.</summary>
    /// <param name="start">Its first bytes with the header of the ELF file. The first 64 KiB are always enough.</param>
    internal static bool HasPackageForm(ReadOnlySpan<byte> start)
    {
        if (start.Length < ContainerHeaderSize || BinaryPrimitives.ReadUInt32LittleEndian(start) != Magic || start[0x04] != 0x10
            || BinaryPrimitives.ReadUInt32LittleEndian(start[0x08..]) != DefaultProgramType)
            return false;
        int entries = BinaryPrimitives.ReadUInt16LittleEndian(start[0x18..]), elf = ContainerHeaderSize + (entries * SegEntrySize);
        return BinaryPrimitives.ReadUInt16LittleEndian(start[0x0E..]) == MetaSize(entries) && elf + ElfHeaderSize <= start.Length && !IsForPs4(start[elf..]);
    }

    /// <summary>kstuff gives a program the rights of a PS4 program when the ABI version in its ELF header is below 2.</summary>
    internal static bool IsForPs4(ReadOnlySpan<byte> elf) => elf[0x08] < 2;

    /// <summary>Returns whether the buffer begins with an ELF header.</summary>
    public static bool IsElf(ReadOnlySpan<byte> data) =>
        data.Length >= ElfHeaderSize && data[0] == 0x7F && data[1] == (byte)'E' && data[2] == (byte)'L' && data[3] == (byte)'F';

    /// <summary>Parses a SELF image.</summary>
    /// <exception cref="InvalidDataException">The buffer is not a structurally valid SELF.</exception>
    public static SelfImage Parse(ReadOnlySpan<byte> data)
    {
        if (!Validate(data, out var error))
            throw new InvalidDataException(error);

        uint programType = BinaryPrimitives.ReadUInt32LittleEndian(data[0x08..]);
        int headerSize = BinaryPrimitives.ReadUInt16LittleEndian(data[0x0C..]);
        int metaSize = BinaryPrimitives.ReadUInt16LittleEndian(data[0x0E..]);
        ulong fileSize = BinaryPrimitives.ReadUInt64LittleEndian(data[0x10..]);
        int segCount = BinaryPrimitives.ReadUInt16LittleEndian(data[0x18..]);

        var segments = new List<SelfSegment>(segCount);
        for (int i = 0; i < segCount; i++)
        {
            int e = ContainerHeaderSize + i * SegEntrySize;
            segments.Add(new SelfSegment(
                BinaryPrimitives.ReadUInt64LittleEndian(data[e..]),
                BinaryPrimitives.ReadUInt64LittleEndian(data[(e + 0x08)..]),
                BinaryPrimitives.ReadUInt64LittleEndian(data[(e + 0x10)..]),
                BinaryPrimitives.ReadUInt64LittleEndian(data[(e + 0x18)..])));
        }

        int elfStart = ContainerHeaderSize + segCount * SegEntrySize;
        SelfExtInfo? extInfo = null;
        byte[] elf = Array.Empty<byte>();
        if (IsElf(data[elfStart..]))
        {
            int phnum = BinaryPrimitives.ReadUInt16LittleEndian(data[(elfStart + 0x38)..]);
            int elfLen = ElfHeaderSize + phnum * ElfPhdrSize;
            if (elfStart + elfLen <= data.Length)
            {
                elf = data.Slice(elfStart, elfLen).ToArray();
                int extStart = AlignUp(elfStart + elfLen, 0x10);
                if (extStart + ExtInfoSize <= headerSize && extStart + ExtInfoSize <= data.Length)
                {
                    extInfo = new SelfExtInfo(
                        BinaryPrimitives.ReadUInt64LittleEndian(data[extStart..]),
                        BinaryPrimitives.ReadUInt64LittleEndian(data[(extStart + 0x08)..]),
                        BinaryPrimitives.ReadUInt64LittleEndian(data[(extStart + 0x10)..]),
                        BinaryPrimitives.ReadUInt64LittleEndian(data[(extStart + 0x18)..]),
                        data.Slice(extStart + 0x20, 0x20).ToArray());
                }
            }
        }

        return new SelfImage(programType, headerSize, metaSize, fileSize, segments, elf, extInfo);
    }

    /// <summary>Validates the container header and segment table of a SELF image.</summary>
    public static bool Validate(ReadOnlySpan<byte> data, out string? error)
    {
        if (data.Length < ContainerHeaderSize) { error = "The program is not complete."; return false; }
        if (!IsSelf(data)) { error = "This is not a signed program."; return false; }

        int headerSize = BinaryPrimitives.ReadUInt16LittleEndian(data[0x0C..]);
        int segCount = BinaryPrimitives.ReadUInt16LittleEndian(data[0x18..]);
        long tableEnd = ContainerHeaderSize + (long)segCount * SegEntrySize;
        if (tableEnd > data.Length) { error = "The table of the segments is damaged."; return false; }
        if (headerSize > data.Length) { error = "The program is not complete."; return false; }
        error = null;
        return true;
    }

    // ---- Writing ----

    // A program header becomes a segment of a signed program when it has content and one of these types.
    private const uint PtLoad = 0x00000001;
    private const uint PtModuleData = 0x61000000;
    private const uint PtRelro = 0x61000010;
    private const uint PtComment = 0x6FFFFF00;
    private const uint PtVersion = 0x6FFFFF01;

    /// <summary>A segment with content.</summary>
    /// <param name="Header">Number of its program header.</param>
    /// <param name="Data">Its content.</param>
    private readonly record struct Segment(int Header, ReadOnlyMemory<byte> Data);

    /// <summary>Everything a signed program consists of.</summary>
    /// <param name="Elf">The ELF header and the program headers.</param>
    /// <param name="Segments">Its segments with content.</param>
    /// <param name="Digest">SHA-256 of the ELF file.</param>
    /// <param name="Version">The version data behind the segments, or nothing.</param>
    /// <param name="Rights">The rights in the metadata, or nothing.</param>
    private sealed record Parts(ReadOnlyMemory<byte> Elf, List<Segment> Segments, byte[] Digest, ReadOnlyMemory<byte> Version, ReadOnlyMemory<byte> Rights);

    /// <summary>Makes a fake-signed program from an ELF file.</summary>
    /// <param name="elf">The ELF file. It is not changed.</param>
    /// <param name="options">Versions and authority id, or <see langword="null"/> for the usual ones.</param>
    /// <exception cref="ArgumentException">The input is not a supported ELF.</exception>
    public static byte[] MakeFself(byte[] elf, FselfOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(elf);
        options ??= new FselfOptions();
        if (!IsElf(elf))
            throw new ArgumentException("This is not an ELF file.", nameof(elf));
        if (elf[4] != (byte)ElfClass.Elf64 || elf[5] != (byte)ElfData.LittleEndian)
            throw new ArgumentException("This ELF file is not for the PS5. Its programs have 64 bits and are little-endian.", nameof(elf));
        if (options.NormalizeHeader)
        {
            elf = (byte[])elf.Clone();
            ProsperoElfHeader.NormalizeForModule(elf);
        }

        ulong phoff = BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(0x20));
        int phentSize = BinaryPrimitives.ReadUInt16LittleEndian(elf.AsSpan(0x36));
        int phnum = BinaryPrimitives.ReadUInt16LittleEndian(elf.AsSpan(0x38));
        if (phentSize != ElfPhdrSize)
            throw new ArgumentException($"The ELF file is damaged. Its program headers have {phentSize} instead of {ElfPhdrSize} bytes.", nameof(elf));
        if (phoff != ElfHeaderSize)
            throw new ArgumentException($"The program headers of the ELF file have to be at 0x{ElfHeaderSize:X}. They are at 0x{phoff:X}.", nameof(elf));
        int headers = ElfHeaderSize + (phnum * ElfPhdrSize);
        if (headers > elf.Length)
            throw new ArgumentException("The ELF file is not complete.", nameof(elf));

        var (segments, version) = SelectSegments(elf, phnum);
        return Write(new Parts(elf.AsMemory(0, headers), segments, SHA256.HashData(elf), version.IsEmpty ? options.VersionData : version, default), options);
    }

    /// <summary>
    /// Brings a program that another tool has fake-signed into the form of this library. Its code, version and rights
    /// stay the same.
    /// </summary>
    /// <param name="program">The signed program. It is not changed.</param>
    /// <param name="options">See <see cref="MakeFself"/>. The versions and the authority id of the program are kept without them.</param>
    /// <returns>The new program, or null when it is not fake-signed or already has this form.</returns>
    /// <exception cref="InvalidDataException">A part of the program is missing.</exception>
    public static byte[]? Renew(byte[] program, FselfOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(program);
        if (!IsSelf(program))
            return null;
        SelfImage image = Parse(program);
        if (image.ExtInfo is not { ProgramType: FakeProgramType } info || image.Elf.Length == 0 || image.Segments.Any(s => s.Encrypted || s.Compressed))
            return null;

        var segments = new List<Segment>();
        int dataEnd = 0, headerCount = (image.Elf.Length - ElfHeaderSize) / ElfPhdrSize;
        foreach (SelfSegment entry in image.Segments.Where(s => s.Blocked))
        {
            uint type = entry.Id < headerCount ? BinaryPrimitives.ReadUInt32LittleEndian(image.Elf.AsSpan(ElfHeaderSize + (entry.Id * ElfPhdrSize))) : 0;
            if (entry.FileOffset > (ulong)program.Length || entry.FileSize > (ulong)program.Length - entry.FileOffset)
            {
                if (type == PtComment)
                    continue;
                throw new InvalidDataException($"The signed program is damaged. Segment {entry.Id} goes beyond its end.");
            }
            segments.Add(new Segment(entry.Id, program.AsMemory((int)entry.FileOffset, (int)entry.FileSize)));
            dataEnd = Math.Max(dataEnd, (int)(entry.FileOffset + entry.FileSize));
        }
        if (segments.Count == 0)
            return null;

        // Some tools fill the last segment up to 16 bytes in the header, but write the version directly behind it.
        ReadOnlyMemory<byte> version = FindVersion(program, dataEnd);
        if (version.IsEmpty)
            version = FindVersion(program, AlignUp(dataEnd, 0x10));

        int rights = image.HeaderSize + PlaceOfRights(image.Segments.Count);
        bool hasRights = rights + 8 + RightsSize <= program.Length && rights + 8 + RightsSize <= image.HeaderSize + image.MetaSize
            && BinaryPrimitives.ReadUInt64LittleEndian(program.AsSpan(rights)) == RightsSize;

        // The usual ids of other tools are replaced. Others were chosen for a reason.
        ulong? authority = options?.AuthorityId ?? (info.AuthorityId is 0x3100000000000001 or 0x3100000000000002 or ProgramAuthorityId or LibraryAuthorityId ? null : info.AuthorityId);
        byte[] elf = [.. image.Elf];
        if (options?.NormalizeHeader ?? true)
            ProsperoElfHeader.NormalizeForModule(elf);
        byte[] result = Write(
            new Parts(elf, segments, info.Digest, version.IsEmpty ? options?.VersionData : version, hasRights ? program.AsMemory(rights + 8, RightsSize) : default),
            new FselfOptions
            {
                AppVersion = options is { AppVersion: > 0 } ? options.AppVersion : info.AppVersion,
                FirmwareVersion = options is { FirmwareVersion: > 0 } ? options.FirmwareVersion : info.FirmwareVersion,
                AuthorityId = authority,
            });
        return result.AsSpan().SequenceEqual(program) ? null : result;
    }

    private static byte[] Write(Parts parts, FselfOptions options)
    {
        if (parts.Segments.Count == 0)
            throw new ArgumentException("The program has no segments with content.");
        int entries = parts.Segments.Count * 2;
        int elfStart = ContainerHeaderSize + (entries * SegEntrySize);
        int extInfoStart = AlignUp(elfStart + parts.Elf.Length, 0x10);
        int headerSize = extInfoStart + ExtInfoSize + ControlRegionSize;
        int metaSize = MetaSize(entries), rights = headerSize + PlaceOfRights(entries);
        if (headerSize > ushort.MaxValue || metaSize > ushort.MaxValue)
            throw new ArgumentException($"The program has too many segments ({parts.Segments.Count}).");

        // The digests of a segment, then its data.
        var places = new int[entries];
        int end = headerSize + metaSize;
        try
        {
            for (int k = 0; k < parts.Segments.Count; k++)
            {
                places[k * 2] = checked(AlignUp(end, 0x10));
                places[(k * 2) + 1] = checked(places[k * 2] + DigestsSize(parts.Segments[k].Data.Length));
                end = checked(places[(k * 2) + 1] + parts.Segments[k].Data.Length);
            }
            _ = checked(end + parts.Version.Length);
        }
        catch (OverflowException ex)
        {
            throw new ArgumentException("The program is too large.", ex);
        }

        var buffer = new byte[end + parts.Version.Length];
        Span<byte> span = buffer;
        BinaryPrimitives.WriteUInt32LittleEndian(span, Magic);
        span[0x04] = 0x10; // version
        span[0x05] = 1;    // mode
        span[0x06] = 1;    // little-endian
        span[0x07] = 0x12; // attributes
        BinaryPrimitives.WriteUInt32LittleEndian(span[0x08..], DefaultProgramType);
        BinaryPrimitives.WriteUInt16LittleEndian(span[0x0C..], (ushort)headerSize);
        BinaryPrimitives.WriteUInt16LittleEndian(span[0x0E..], (ushort)metaSize);
        BinaryPrimitives.WriteUInt64LittleEndian(span[0x10..], (ulong)end);
        BinaryPrimitives.WriteUInt16LittleEndian(span[0x18..], (ushort)entries);
        BinaryPrimitives.WriteUInt16LittleEndian(span[0x1A..], 0x0032); // flags

        for (int k = 0; k < parts.Segments.Count; k++)
        {
            // The digests have the number of the entry with the data, the data has the one of its program header.
            ReadOnlySpan<byte> content = parts.Segments[k].Data.Span;
            int digests = k * 2, data = digests + 1;
            WriteEntry(span, digests, ((ulong)data << 20) | 0x10004, places[digests], DigestsSize(content.Length));
            WriteEntry(span, data, ((ulong)parts.Segments[k].Header << 20) | 0x2804, places[data], content.Length);
            content.CopyTo(span[places[data]..]);
        }

        parts.Elf.Span.CopyTo(span[elfStart..]);
        bool isLibrary = (ElfType)BinaryPrimitives.ReadUInt16LittleEndian(parts.Elf.Span[0x10..]) is ElfType.Dynamic or ElfType.ModuleDynamic or ElfType.ModuleStubLibrary;
        BinaryPrimitives.WriteUInt64LittleEndian(span[extInfoStart..], options.AuthorityId ?? (isLibrary ? LibraryAuthorityId : ProgramAuthorityId));
        BinaryPrimitives.WriteUInt64LittleEndian(span[(extInfoStart + 0x08)..], FakeProgramType);
        BinaryPrimitives.WriteUInt64LittleEndian(span[(extInfoStart + 0x10)..], options.AppVersion);
        BinaryPrimitives.WriteUInt64LittleEndian(span[(extInfoStart + 0x18)..], options.FirmwareVersion);
        parts.Digest.CopyTo(span[(extInfoStart + 0x20)..]);
        BinaryPrimitives.WriteUInt64LittleEndian(span[(extInfoStart + ExtInfoSize)..], 3); // control
        if (!parts.Rights.IsEmpty)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(span[rights..], RightsSize);
            parts.Rights.Span.CopyTo(span[(rights + 8)..]);
        }
        parts.Version.Span.CopyTo(span[end..]);
        return buffer;
    }

    private static int MetaSize(int entries) => (entries * MetaEntrySize) + MetaBaseSize;

    /// <summary>The place in the metadata where kstuff looks for rights.</summary>
    private static int PlaceOfRights(int entries) => (entries + 1) * 0x50;

    /// <summary>Size of the digests of a segment: one for every 16 KiB of its data.</summary>
    private static int DigestsSize(int size) => (int)(((long)size + BlockSize - 1) / BlockSize) * DigestSize;

    /// <summary>The segments with content, and the version data. It is empty when the program has none.</summary>
    /// <exception cref="ArgumentException">A part of the program is missing.</exception>
    private static (List<Segment> Segments, ReadOnlyMemory<byte> Version) SelectSegments(byte[] elf, int phnum)
    {
        var result = new List<Segment>();
        ReadOnlyMemory<byte> version = default;
        for (int i = 0; i < phnum; i++)
        {
            ReadOnlySpan<byte> header = elf.AsSpan(ElfHeaderSize + (i * ElfPhdrSize), ElfPhdrSize);
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(header);
            ulong offset = BinaryPrimitives.ReadUInt64LittleEndian(header[0x08..]), size = BinaryPrimitives.ReadUInt64LittleEndian(header[0x20..]);
            if (size == 0 || type is not (PtLoad or PtModuleData or PtRelro or PtComment or PtVersion))
                continue;
            if (offset > (ulong)elf.Length || size > (ulong)elf.Length - offset)
            {
                // Programs from the memory of a console often end in front of their version. They start without it.
                if (type is PtVersion or PtComment)
                    continue;
                throw new ArgumentException($"The ELF file is damaged. Segment {i} goes beyond its end.", nameof(elf));
            }
            ReadOnlyMemory<byte> data = elf.AsMemory((int)offset, (int)size);
            if (type == PtVersion)
                version = data;
            else
                result.Add(new Segment(i, data));
        }
        return (result, version);
    }

    private static void WriteEntry(Span<byte> span, int number, ulong flags, int place, int size)
    {
        Span<byte> entry = span.Slice(ContainerHeaderSize + (number * SegEntrySize), SegEntrySize);
        BinaryPrimitives.WriteUInt64LittleEndian(entry, flags);
        BinaryPrimitives.WriteUInt64LittleEndian(entry[0x08..], (ulong)place);
        BinaryPrimitives.WriteUInt64LittleEndian(entry[0x10..], (ulong)size);
        BinaryPrimitives.WriteUInt64LittleEndian(entry[0x18..], (ulong)size);
    }

    // ---- Version data ----

    // One record for each library that is a part of the program: 0 (2 bytes), size of the rest (2), 8 (1), the name with
    // a colon behind it, and twice the version of the SDK (8 bytes, big-endian).
    private const int RecordHeader = 5;
    private const int SdkVersionSize = 8;

    /// <summary>The version data between a place and the end of the file, or nothing when there is something else.</summary>
    private static ReadOnlyMemory<byte> FindVersion(byte[] program, int start)
        => start < program.Length && ReadVersion(program.AsSpan(start)) is not null ? program.AsMemory(start) : default;

    /// <summary>Checks version data.</summary>
    /// <returns>The highest version of the SDK in it, or null when it is something else.</returns>
    private static ulong? ReadVersion(ReadOnlySpan<byte> data)
    {
        ulong? highest = null;
        while (!data.IsEmpty)
        {
            if (data.Length < RecordHeader || data[0] != 0 || data[1] != 0 || data[4] != 8)
                return null;
            int size = 4 + BinaryPrimitives.ReadUInt16LittleEndian(data[2..]), name = size - RecordHeader - (2 * SdkVersionSize);
            if (name < 1 || size > data.Length || data[RecordHeader + name - 1] != (byte)':')
                return null;
            ulong version = BinaryPrimitives.ReadUInt64BigEndian(data[(RecordHeader + name)..]);
            if (version != BinaryPrimitives.ReadUInt64BigEndian(data[(RecordHeader + name + SdkVersionSize)..]))
                return null;
            highest = Math.Max(highest ?? 0, version);
            data = data[size..];
        }
        return highest;
    }

    /// <summary>Reads the version of the SDK a program was made with.</summary>
    /// <param name="program">An ELF file or a signed program.</param>
    /// <returns>The version, or null when the program does not have it.</returns>
    internal static ulong? FindSdkVersion(byte[] program)
    {
        if (IsElf(program))
        {
            int phnum = BinaryPrimitives.ReadUInt16LittleEndian(program.AsSpan(0x38));
            if (program[4] != (byte)ElfClass.Elf64 || BinaryPrimitives.ReadUInt64LittleEndian(program.AsSpan(0x20)) != ElfHeaderSize
                || ElfHeaderSize + (phnum * ElfPhdrSize) > program.Length)
                return null;
            for (int i = 0; i < phnum; i++)
            {
                ReadOnlySpan<byte> header = program.AsSpan(ElfHeaderSize + (i * ElfPhdrSize), ElfPhdrSize);
                ulong offset = BinaryPrimitives.ReadUInt64LittleEndian(header[0x08..]), size = BinaryPrimitives.ReadUInt64LittleEndian(header[0x20..]);
                if (BinaryPrimitives.ReadUInt32LittleEndian(header) == PtVersion && offset <= (ulong)program.Length && size <= (ulong)program.Length - offset)
                    return ReadVersion(program.AsSpan((int)offset, (int)size));
            }
            return null;
        }
        if (!IsSelf(program) || !Validate(program, out _))
            return null;
        ulong end = Parse(program).Segments.Where(s => s.Blocked).Select(s => s.FileOffset + s.FileSize).DefaultIfEmpty().Max();
        if (end == 0 || end > (ulong)program.Length)
            return null;
        ReadOnlyMemory<byte> version = FindVersion(program, (int)end);
        return ReadVersion((version.IsEmpty ? FindVersion(program, AlignUp((int)end, 0x10)) : version).Span);
    }

    /// <summary>Makes version data for a program without its own.</summary>
    /// <param name="name">Name of the program without its ending.</param>
    /// <param name="sdkVersion">Version of the SDK.</param>
    internal static byte[] CreateVersion(string name, ulong sdkVersion)
    {
        byte[] text = Encoding.ASCII.GetBytes(name + ":");
        byte[] data = new byte[RecordHeader + text.Length + (2 * SdkVersionSize)];
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(2), checked((ushort)(data.Length - 4)));
        data[4] = 8;
        text.CopyTo(data, RecordHeader);
        BinaryPrimitives.WriteUInt64BigEndian(data.AsSpan(RecordHeader + text.Length), sdkVersion);
        BinaryPrimitives.WriteUInt64BigEndian(data.AsSpan(RecordHeader + text.Length + SdkVersionSize), sdkVersion);
        return data;
    }

    private static int AlignUp(int value, int alignment) => (value + alignment - 1) & ~(alignment - 1);
}
