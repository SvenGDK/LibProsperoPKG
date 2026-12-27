// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The header of the container and its special entries.
#nullable enable
using System.Collections.Generic;

namespace LibProsperoPkg.PKG;

/// <summary>The container of a package. It has param.json, pictures and all other files that the console reads without the image.</summary>
public class ProsperoCnt
{
    /// <summary>The size of a digest.</summary>
    public const int HASH_SIZE = 0x20;

    /// <summary>The first four bytes.</summary>
    public const string MAGIC = "\u007FCNT";

    /// <summary>The header, 0x000 to 0x5A0.</summary>
    public ProsperoCntHeader Header;

    /// <summary>The digest of the header, at 0xFE0.</summary>
    public byte[] HeaderDigest = [];

    /// <summary>The signature of the header, at 0x1000.</summary>
    public byte[] HeaderSignature = [];

    /// <summary>The keys of the package. This is the first entry, at 0x2000.</summary>
    public required ProsperoCntKeysEntry EntryKeys;

    /// <summary>The key of the image.</summary>
    public required ProsperoCntGenericEntry ImageKey;

    /// <summary>The digests of the parts of the package.</summary>
    public required ProsperoCntGeneralDigestsEntry GeneralDigests;

    /// <summary>The table of all entries.</summary>
    public required ProsperoCntMetasEntry Metas;

    /// <summary>The digests of all entries.</summary>
    public required ProsperoCntGenericEntry Digests;

    /// <summary>The file names.</summary>
    public required ProsperoCntNameTableEntry EntryNames;

    /// <summary>All entries in the order of their data.</summary>
    public List<ProsperoCntEntry> Entries = [];
}

/// <summary>The header of the container. The comments have the places of the fields.</summary>
public struct ProsperoCntHeader
{
    public string CNTMagic; // 0x00
    public ProsperoCntFlags flags; // 0x04
    public uint unk_0x08;
    public uint unk_0x0C;
    public uint entry_count; // 0x10
    public ushort sc_entry_count; // 0x14, the number of tables in front of the files
    public ushort entry_count_2; // 0x16, the same as entry_count
    public uint entry_table_offset; // 0x18
    public uint main_ent_data_size; // 0x1C, the size of the tables
    public ulong body_offset; // 0x20
    public ulong body_size; // 0x28
    public ulong mandatory_size; // 0x30, the place of imagedigs.dat. The console installs everything in front of it first.
    public string content_id; // 0x40, and again at 0x200
    public uint drm_type; // 0x70
    public uint content_type; // 0x74
    public ProsperoCntContentFlags content_flags; // 0x78
    public uint promote_size; // 0x7C
    public uint version_date; // 0x80
    public uint version_hash; // 0x84
    public uint unk_0x88;
    public uint unk_0x8C;
    public uint unk_0x90;
    public uint unk_0x94;
    public ProsperoCntIroTag iro_tag; // 0x98
    public uint ekc_version; // 0x9C
    public byte[] sc_entries1_hash; // 0x100
    public byte[] sc_entries2_hash; // 0x120
    public byte[] digest_table_hash; // 0x140
    public byte[] body_digest; // 0x160

    public uint unk_0x400;
    public uint pfs_image_count; // 0x404
    public ulong pfs_flags; // 0x408
    public ulong pfs_image_offset; // 0x410
    public ulong pfs_image_size; // 0x418
    public ulong mount_image_offset; // 0x420
    public ulong mount_image_size; // 0x428
    public ulong package_size; // 0x430
    public uint pfs_signed_size; // 0x438
    public uint pfs_cache_size; // 0x43C
    public byte[] pfs_image_digest; // 0x440, the digest of the superblock
    public byte[] pfs_signed_digest; // 0x460, the digest of the first block of the package
    public ulong pfs_split_size_nth_0; // 0x480
    public ulong pfs_split_size_nth_1; // 0x488
    public byte[] image_seed; // 0x4A0, the same 16 bytes as in the superblock

    // The place of the container in the package. Both numbers together are the size of the package.
    public ulong cnt_region_offset; // 0x4B0
    public ulong cnt_region_size; // 0x4B8

    // The places of the image key and of imagedigs.dat in the container, and the digests of both.
    public uint desc_image_key_offset; // 0x510
    public uint desc_image_key_size; // 0x514
    public uint desc_mandatory_offset; // 0x518
    public uint desc_mandatory_size; // 0x51C
    public byte[] desc_digest; // 0x520
}
