// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The values of a package that a console looks at before it uses its image: content ID, license and content type,
// and whether it is an update.

using LibProsperoPkg.PKG;
using System;
using System.Buffers.Binary;
using System.IO;

namespace LibProsperoPkg.NpDrm;

/// <summary>The kind of an update.</summary>
public enum ProsperoPatchKind
{
    /// <summary>The package is not an update.</summary>
    None = 0,

    /// <summary>The first update of an application.</summary>
    First,

    /// <summary>A later update.</summary>
    Subsequent,

    /// <summary>An update with only the changed parts.</summary>
    Delta,

    /// <summary>An update with all earlier ones.</summary>
    Cumulative,
}

/// <summary>The values of a package, see the file header.</summary>
public sealed class ProsperoNpDrmContentInfo
{
    // Bits of the content flags.
    private const uint FlagFirstPatch = 0x00100000;
    private const uint FlagSubsequentPatch = 0x40000000;
    private const uint FlagDeltaPatch = 0x41000000;
    private const uint FlagCumulativePatch = 0x60000000;

    // A bit of the first field with flags.
    private const uint FlagFinalized = 0x80000000;

    /// <summary>The place of the container. It is 0 when the file is only a container.</summary>
    public required long ContainerOffset { get; init; }

    /// <summary>The content ID, for example <c>UP0001-PPSA00001_00-XXXXXXXXXXXXXXXX</c>.</summary>
    public required string ContentId { get; init; }

    /// <summary>The title ID, which is a part of the content ID, for example <c>PPSA00001</c>.</summary>
    public required string TitleId { get; init; }

    /// <summary>The license type. It is 0x10 for packages with a license.</summary>
    public required uint DrmType { get; init; }

    /// <summary>The content type.</summary>
    public required uint ContentType { get; init; }

    /// <summary>The content flags.</summary>
    public required uint ContentFlags { get; init; }

    /// <summary>True for a complete package, false for a file that is only a container.</summary>
    public required bool IsNestedImage { get; init; }

    /// <summary>True when the container is marked as finished. Only packages of the store have this.</summary>
    public required bool IsFinalized { get; init; }

    /// <summary>The kind of the update.</summary>
    public required ProsperoPatchKind PatchKind { get; init; }

    /// <summary>True for an update.</summary>
    public bool IsPatch => PatchKind != ProsperoPatchKind.None;

    /// <summary>Reads the values of a package file.</summary>
    /// <exception cref="InvalidDataException">The file is not a PS5 package, or it is damaged.</exception>
    public static ProsperoNpDrmContentInfo Read(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Read(fs);
    }

    /// <inheritdoc cref="Read(string)"/>
    public static ProsperoNpDrmContentInfo Read(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        return FromPackage(ProsperoPkgReader.Read(stream));
    }

    /// <summary>The values of a package that was read before.</summary>
    /// <exception cref="InvalidDataException">The container of the package could not be read.</exception>
    public static ProsperoNpDrmContentInfo FromPackage(ProsperoPkg pkg)
    {
        ArgumentNullException.ThrowIfNull(pkg);

        var header = pkg.Header
            ?? throw new InvalidDataException("The container of the package cannot be read.");

        bool nested = pkg.Fih is not null;
        long containerOffset = nested ? (long)pkg.Fih!.EmbeddedCntOffset : 0;

        return new ProsperoNpDrmContentInfo
        {
            ContainerOffset = containerOffset,
            ContentId = header.ContentId,
            TitleId = DeriveTitleId(header.ContentId),
            DrmType = header.DrmType,
            ContentType = header.ContentType,
            ContentFlags = header.ContentFlags,
            IsNestedImage = nested,
            IsFinalized = (header.Flags & FlagFinalized) != 0,
            PatchKind = ClassifyPatch(header.ContentFlags),
        };
    }

    /// <summary>
    /// The place of the container in a file: 0 for a container, the value at 0x58 for a complete package (<c>\x7FFIH</c>), and
    /// the value at 0x30 for the older form (<c>\x7FLIH</c>).
    /// </summary>
    /// <exception cref="InvalidDataException">The file is not a PS5 package, or its version is unknown.</exception>
    public static long ResolveContainerOffset(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (stream.Length < 0x60)
            throw new InvalidDataException("The file is too small for a package.");

        Span<byte> head = stackalloc byte[0x60];
        stream.Position = 0;
        stream.ReadExactly(head);

        // The numbers in a container are big-endian. Both other forms are little-endian.

        // \x7FCNT
        if (head[0] == 0x7F && head[1] == 0x43 && head[2] == 0x4E && head[3] == 0x54)
        {
            ushort cntVersion = BinaryPrimitives.ReadUInt16BigEndian(head[0x06..]);
            if (cntVersion < 2) return 0;
            throw new InvalidDataException($"The container has the unknown version {cntVersion}.");
        }

        // \x7FLIH
        if (head[0] == 0x7F && head[1] == 0x4C && head[2] == 0x49 && head[3] == 0x48)
        {
            ushort lihVersion = BinaryPrimitives.ReadUInt16LittleEndian(head[0x06..]);
            if (lihVersion == 1) return (long)BinaryPrimitives.ReadUInt64LittleEndian(head[0x30..]);
            throw new InvalidDataException($"The package has the unknown version {lihVersion}.");
        }

        // \x7FFIH
        if (head[0] == 0x7F && head[1] == 0x46 && head[2] == 0x49 && head[3] == 0x48)
        {
            ushort fihVersion = BinaryPrimitives.ReadUInt16LittleEndian(head[0x06..]);
            if (fihVersion == ProsperoPkgLayout.FihRequiredFormatVersion)
                return (long)BinaryPrimitives.ReadUInt64LittleEndian(head[0x58..]);
            throw new InvalidDataException($"The package has the unknown version {fihVersion}. Version {ProsperoPkgLayout.FihRequiredFormatVersion} is needed.");
        }

        throw new InvalidDataException("This is not a PS5 package.");
    }

    /// <summary>The title ID in a content ID: the part between "-" and "_". It is empty when there is no such part.</summary>
    public static string DeriveTitleId(string contentId)
    {
        if (string.IsNullOrEmpty(contentId)) return string.Empty;

        int dash = contentId.IndexOf('-');
        if (dash < 0 || dash + 1 >= contentId.Length) return string.Empty;

        int start = dash + 1;
        int underscore = contentId.IndexOf('_', start);
        int end = underscore < 0 ? contentId.Length : underscore;
        return contentId[start..end];
    }

    private static ProsperoPatchKind ClassifyPatch(uint flags)
    {
        if ((flags & FlagCumulativePatch) == FlagCumulativePatch) return ProsperoPatchKind.Cumulative;
        if ((flags & FlagDeltaPatch) == FlagDeltaPatch) return ProsperoPatchKind.Delta;
        if ((flags & FlagSubsequentPatch) != 0) return ProsperoPatchKind.Subsequent;
        if ((flags & FlagFirstPatch) != 0) return ProsperoPatchKind.First;
        return ProsperoPatchKind.None;
    }
}
