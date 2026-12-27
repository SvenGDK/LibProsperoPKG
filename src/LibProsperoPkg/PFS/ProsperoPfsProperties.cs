// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The settings of ProsperoPfsBuilder.
#nullable disable

namespace LibProsperoPkg.PFS;

/// <summary>What <see cref="ProsperoPfsBuilder"/> puts into a plain image.</summary>
public class ProsperoPfsProperties
{
    /// <summary>The files.</summary>
    public ProsperoFsDir root;

    /// <summary>The time of all files, in seconds since 1970.</summary>
    public long FileTime;

    /// <summary>The size of a block.</summary>
    public uint BlockSize = 0x10000;

    /// <summary>The image has at least so many blocks.</summary>
    public uint MinBlocks = 0;

    /// <summary>
    /// PFS superblock version stamped into the image header
    /// (<see cref="ProsperoPfsHeader.VersionPs5"/>, 2).
    /// </summary>
    public long Version = ProsperoPfsHeader.VersionPs5;
}