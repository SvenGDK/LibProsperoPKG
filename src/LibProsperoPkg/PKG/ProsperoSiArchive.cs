// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The installation data at the end of a debug package: a ZIP archive without compression. Its files:
//   common/etc/naps_meta_18.dat, 300, 301, 302, 308   see ProsperoNapsMeta
//   common/etc/pfsimage.xml                           see ProsperoPfsImageXml
//   common/etc/playgo-chunk.dat                       the same file as in the container
//   config/<content id>/playgo-chunk.crc              CRC-32C of every 64 KiB in front of the archive
#nullable enable
using LibProsperoPkg.PFS;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace LibProsperoPkg.PKG;

/// <summary>A single member (one stored file) of the installation data.</summary>
/// <param name="Path">ZIP entry path with forward slashes, e.g. <c>common/etc/pfsimage.xml</c>.</param>
/// <param name="Content">Raw, already-final bytes of the member.</param>
public readonly record struct ProsperoSiMember(string Path, byte[] Content);

/// <summary>Writes the installation data at the end of a debug package. See the file header.</summary>
public static class ProsperoSiArchive
{
    /// <summary>Path of the description of the package.</summary>
    public const string PfsImageXmlPath = "common/etc/pfsimage.xml";

    /// <summary>Path of the copied PlayGo chunk descriptor.</summary>
    public const string PlayGoChunkDatPath = "common/etc/playgo-chunk.dat";

    /// <summary>Path of the records about all files and blocks.</summary>
    public const string NapsMeta18Path = "common/etc/naps_meta_18.dat";

    /// <summary>The numbers of the four <c>naps_meta_*</c> files with 48 bytes, in file order.</summary>
    public static ReadOnlySpan<int> NapsMeta300Ids => [300, 301, 302, 308];

    /// <summary>Builds the complete archive.</summary>
    /// <param name="plan">The arrangement of the inner image.</param>
    /// <param name="image">The finished image.</param>
    /// <param name="container">The finished container.</param>
    /// <param name="param">The values of param.json.</param>
    /// <param name="checksums">CRC-32C of every 64 KiB from the start of the package to the end of the container.</param>
    internal static byte[] Build(
        ProsperoInnerImagePlan plan, ProsperoImageResult image, ProsperoContainer container, ProsperoPackageParam param, ReadOnlySpan<uint> checksums)
    {
        byte[] sizes = ProsperoNapsMeta.BuildSizes(plan, image);
        var members = new List<ProsperoSiMember> { new(NapsMeta18Path, ProsperoNapsMeta.BuildRecords(plan, image, sizes)) };
        foreach (int id in NapsMeta300Ids)
            members.Add(new ProsperoSiMember($"common/etc/naps_meta_{id}.dat", sizes));
        members.Add(new ProsperoSiMember(PfsImageXmlPath, ProsperoPfsImageXml.Build(plan, image, container, param)));
        members.Add(new ProsperoSiMember(PlayGoChunkDatPath, container.PlayGoChunks));

        byte[] list = new byte[checksums.Length * sizeof(uint)];
        for (int i = 0; i < checksums.Length; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(list.AsSpan(i * sizeof(uint)), checksums[i]);
        members.Add(new ProsperoSiMember($"config/{container.ContentId}/playgo-chunk.crc", list));
        return WriteZip(members);
    }

    /// <summary>
    /// Serialises <paramref name="members"/> into a ZIP archive in which every member is stored, and returns
    /// its bytes. The console depends on the exact fields: "version made by" is 0, there are no extra fields,
    /// and the time is always the same. <see cref="System.IO.Compression.ZipArchive"/> writes other values.
    /// </summary>
    public static byte[] WriteZip(IReadOnlyList<ProsperoSiMember> members)
    {
        ArgumentNullException.ThrowIfNull(members);
        const uint LocalHeader = 0x04034B50, DirectoryHeader = 0x02014B50, EndOfDirectory = 0x06054B50;
        const ushort VersionNeeded = 20;  // 2.0, stored members
        const uint Time = 0x0021_0000;    // 1980-01-01 00:00

        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.ASCII, leaveOpen: true);
        var places = new (uint Checksum, uint Offset)[members.Count];
        for (int i = 0; i < members.Count; i++)
        {
            places[i] = (Crc32(members[i].Content), (uint)stream.Position);
            writer.Write(LocalHeader);
            WriteCommon(members[i], places[i].Checksum);
            writer.Write(Encoding.ASCII.GetBytes(members[i].Path));
            writer.Write(members[i].Content);
        }

        uint directory = (uint)stream.Position;
        for (int i = 0; i < members.Count; i++)
        {
            writer.Write(DirectoryHeader);
            writer.Write((ushort)0);          // version made by
            WriteCommon(members[i], places[i].Checksum);
            writer.Write((ushort)0);          // size of the comment
            writer.Write((ushort)0);          // number of the disk
            writer.Write((ushort)0);          // internal attributes
            writer.Write((uint)0);            // external attributes
            writer.Write(places[i].Offset);
            writer.Write(Encoding.ASCII.GetBytes(members[i].Path));
        }

        uint directorySize = (uint)stream.Position - directory;
        writer.Write(EndOfDirectory);
        writer.Write((uint)0);                // numbers of the disks
        writer.Write((ushort)members.Count);  // members on this disk
        writer.Write((ushort)members.Count);  // all members
        writer.Write(directorySize);
        writer.Write(directory);
        writer.Write((ushort)0);              // size of the comment
        writer.Flush();
        return stream.ToArray();

        // The part that both headers have.
        void WriteCommon(ProsperoSiMember member, uint checksum)
        {
            writer.Write(VersionNeeded);
            writer.Write((ushort)0);          // flags
            writer.Write((ushort)0);          // method: stored
            writer.Write(Time);
            writer.Write(checksum);
            writer.Write((uint)member.Content.Length);
            writer.Write((uint)member.Content.Length);
            writer.Write((ushort)Encoding.ASCII.GetByteCount(member.Path));
            writer.Write((ushort)0);          // size of the extra field
        }
    }

    /// <summary>The checksum of ZIP archives (reflected polynomial 0xEDB88320).</summary>
    internal static uint Crc32(ReadOnlySpan<byte> data)
    {
        uint crc = uint.MaxValue;
        foreach (byte value in data)
            crc = Crc32Table[(byte)(crc ^ value)] ^ (crc >> 8);
        return ~crc;
    }

    private static readonly uint[] Crc32Table = BuildCrc32Table();

    private static uint[] BuildCrc32Table()
    {
        var table = new uint[256];
        for (uint i = 0; i < table.Length; i++)
        {
            uint value = i;
            for (int bit = 0; bit < 8; bit++)
                value = (value & 1) != 0 ? 0xEDB88320 ^ (value >> 1) : value >> 1;
            table[i] = value;
        }
        return table;
    }
}
