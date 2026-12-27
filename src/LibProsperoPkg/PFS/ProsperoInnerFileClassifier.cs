// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Tells how a file is stored in the inner image. Signed programs are never packed, because the console reads their
// blocks directly. Every other file is packed, and each of its blocks is only stored when it does not get smaller.
// The first bytes of a file decide.
#nullable enable
using System;
using System.Buffers.Binary;

namespace LibProsperoPkg.PFS;

/// <summary>How a file is stored in the inner image.</summary>
public enum ProsperoInnerFilePolicy
{
    /// <summary>The file is packed. A block that does not get smaller is stored as it is.</summary>
    Compress,

    /// <summary>All blocks of the file are stored as they are.</summary>
    StoreVerbatim,

    /// <summary>The publishing tools make a signed program from such a file. When it is not signed it is packed like every other file.</summary>
    RequiresModuleConversion,
}

/// <summary>Tells how a file is stored in the inner image. See the file header.</summary>
public static class ProsperoInnerFileClassifier
{
    /// <summary>The first bytes of a signed program.</summary>
    private const uint SignedModuleMagic = 0xEEF51454;

    /// <summary>The first bytes of an ELF file.</summary>
    private const uint ExecutableImageMagic = 0x464C457F;

    // Places of the type and of the processor in an ELF file.
    private const int ImageTypeOffset = 0x10, ImageMachineOffset = 0x12;

    // An ELF file with a program for the graphics processor is data of the application.
    private const ushort GraphicsType = 2, GraphicsMachine = 0x00E0;

    /// <summary>The number of bytes that are needed to know a file.</summary>
    public const int HeaderLength = 0x14;

    /// <summary>Tells how a file is stored.</summary>
    /// <param name="header">Its first bytes, see <see cref="HeaderLength"/>. A shorter file has fewer.</param>
    public static ProsperoInnerFilePolicy Classify(ReadOnlySpan<byte> header)
    {
        if (header.Length < 4)
            return ProsperoInnerFilePolicy.Compress;

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (magic == SignedModuleMagic)
            return ProsperoInnerFilePolicy.StoreVerbatim;

        return magic == ExecutableImageMagic && header.Length >= HeaderLength && !IsGraphicsProgram(header)
            ? ProsperoInnerFilePolicy.RequiresModuleConversion : ProsperoInnerFilePolicy.Compress;
    }

    /// <summary>True for an ELF file with a program for the graphics processor. It is never signed.</summary>
    /// <param name="header">Its first bytes.</param>
    internal static bool IsGraphicsProgram(ReadOnlySpan<byte> header)
        => header.Length >= HeaderLength && BinaryPrimitives.ReadUInt32LittleEndian(header) == ExecutableImageMagic
            && BinaryPrimitives.ReadUInt16LittleEndian(header[ImageTypeOffset..]) == GraphicsType
            && BinaryPrimitives.ReadUInt16LittleEndian(header[ImageMachineOffset..]) == GraphicsMachine;
}
