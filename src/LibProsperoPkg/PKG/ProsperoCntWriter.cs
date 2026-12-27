// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Writes the header and the entries of the container. All numbers are big-endian.
#nullable enable
using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace LibProsperoPkg.PKG;

/// <summary>Writes a container.</summary>
/// <param name="s">Gets the container. It starts at the beginning of the stream.</param>
public class ProsperoCntWriter(Stream s)
{
    /// <summary>Writes the data of all entries to their places.</summary>
    public void WriteBody(ProsperoCnt pkg, string contentId, string passcode)
    {
        foreach (ProsperoCntEntry entry in pkg.Entries)
        {
            s.Position = entry.meta.DataOffset;
            if (entry.meta.Encrypted)
                entry.WriteEncrypted(s, contentId, passcode);
            else
                entry.Write(s);
        }
    }

    /// <summary>Writes the header without its digest and signature. See <see cref="ProsperoCntHeader"/> for the fields.</summary>
    public void WriteHeader(in ProsperoCntHeader hdr)
    {
        Write(0x000, Encoding.ASCII.GetBytes(hdr.CNTMagic));
        Write(0x004, (uint)hdr.flags, hdr.unk_0x08, hdr.unk_0x0C, hdr.entry_count);
        Write(0x014, ((uint)hdr.sc_entry_count << 16) | hdr.entry_count_2, hdr.entry_table_offset, hdr.main_ent_data_size);
        Write(0x020, hdr.body_offset, hdr.body_size, hdr.mandatory_size);
        Write(0x040, Encoding.ASCII.GetBytes(hdr.content_id));
        Write(0x070, hdr.drm_type, hdr.content_type, (uint)hdr.content_flags, hdr.promote_size);
        Write(0x080, hdr.version_date, hdr.version_hash, hdr.unk_0x88, hdr.unk_0x8C, hdr.unk_0x90, hdr.unk_0x94, (uint)hdr.iro_tag, hdr.ekc_version);
        Write(0x100, hdr.sc_entries1_hash);
        Write(0x120, hdr.sc_entries2_hash);
        Write(0x140, hdr.digest_table_hash);
        Write(0x160, hdr.body_digest);
        Write(0x200, Encoding.ASCII.GetBytes(hdr.content_id));

        Write(0x400, hdr.unk_0x400, hdr.pfs_image_count);
        Write(0x408, hdr.pfs_flags, hdr.pfs_image_offset, hdr.pfs_image_size, hdr.mount_image_offset, hdr.mount_image_size, hdr.package_size);
        Write(0x438, hdr.pfs_signed_size, hdr.pfs_cache_size);
        Write(0x440, hdr.pfs_image_digest);
        Write(0x460, hdr.pfs_signed_digest);
        Write(0x480, hdr.pfs_split_size_nth_0, hdr.pfs_split_size_nth_1);
        Write(0x4A0, hdr.image_seed);
        Write(0x4B0, hdr.cnt_region_offset, hdr.cnt_region_size);
        Write(0x510, hdr.desc_image_key_offset, hdr.desc_image_key_size, hdr.desc_mandatory_offset, hdr.desc_mandatory_size);
        Write(0x520, hdr.desc_digest);
    }

    private void Write(long place, byte[]? data)
    {
        s.Position = place;
        s.Write(data);
    }

    private void Write(long place, params ReadOnlySpan<uint> values)
    {
        s.Position = place;
        Span<byte> number = stackalloc byte[sizeof(uint)];
        foreach (uint value in values)
        {
            BinaryPrimitives.WriteUInt32BigEndian(number, value);
            s.Write(number);
        }
    }

    private void Write(long place, params ReadOnlySpan<ulong> values)
    {
        s.Position = place;
        Span<byte> number = stackalloc byte[sizeof(ulong)];
        foreach (ulong value in values)
        {
            BinaryPrimitives.WriteUInt64BigEndian(number, value);
            s.Write(number);
        }
    }
}
