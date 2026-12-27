// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Makes the PlayGo files of a package and has the library right.sprx, which is the same in every package.
//
// playgo-chunk.dat of an application has one chunk with two parts: the files, and the tables of the file system. Only
// the content ID and the two sizes differ between packages. Additional content has no labels, and a package without
// data has only one part.
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;

namespace LibProsperoPkg.PlayGo;

/// <summary>Makes the PlayGo files of a package. See the file header.</summary>
public static class ProsperoPlayGo
{
    /// <summary>The size of <c>playgo-chunk.dat</c> with one chunk of two parts.</summary>
    public const int ChunkDatSize = 0x1A0;

    /// <summary>The size of the header of <c>playgo-ficm.dat</c>.</summary>
    public const int FicmHeaderSize = 0x10;

    private const string RightSprxResource = "LibProsperoPkg.PlayGo.Data.right.sprx";

    /// <summary>There is a checksum for so many bytes of the package.</summary>
    public const int ChunkCrcBlockSize = 0x10000;

    /// <summary>Makes <c>playgo-chunk.crc</c>: a CRC-32C for every 64 KiB, 4 bytes each.</summary>
    /// <param name="finalizedMountImage">The package without the installation data at its end.</param>
    public static byte[] BuildChunkCrc(ReadOnlySpan<byte> finalizedMountImage)
    {
        if (finalizedMountImage.Length == 0)
            return [];

        int blockCount = (finalizedMountImage.Length + ChunkCrcBlockSize - 1) / ChunkCrcBlockSize;
        byte[] crc = new byte[blockCount * 4];
        for (int i = 0; i < blockCount; i++)
        {
            int start = i * ChunkCrcBlockSize;
            int len = Math.Min(ChunkCrcBlockSize, finalizedMountImage.Length - start);
            uint value = ProsperoCrc32C.Compute(finalizedMountImage.Slice(start, len));
            BinaryPrimitives.WriteUInt32LittleEndian(crc.AsSpan(i * 4), value);
        }
        return crc;
    }

    /// <summary>Makes <c>playgo-chunk.crc</c> from a stream, so that a large package does not have to be in memory.</summary>
    /// <param name="finalizedMountImage">The package without the installation data at its end. It is read from the current position on.</param>
    public static byte[] BuildChunkCrc(Stream finalizedMountImage)
    {
        ArgumentNullException.ThrowIfNull(finalizedMountImage);
        using var checksums = new MemoryStream();
        byte[] block = new byte[ChunkCrcBlockSize];
        for (int size; (size = finalizedMountImage.ReadAtLeast(block, block.Length, throwOnEndOfStream: false)) > 0;)
            checksums.Write(BuildChunkCrc(block.AsSpan(0, size)));
        return checksums.ToArray();
    }

    /// <summary>Makes <c>sce_sys/playgo-chunk.dat</c> with one chunk and one scenario.</summary>
    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="mchunk0Size">Size of the first part: the files of the inner image and the first 64 KiB of its tables.</param>
    /// <param name="mchunk1Size">Size of the second part: everything behind it. An image without data has only the first part, and this value is 0.</param>
    /// <param name="hasLabels">False for additional content, which has no names for the chunk and the scenario.</param>
    public static byte[] BuildChunkDat(string contentId, ulong mchunk0Size = 0, ulong mchunk1Size = 0, bool hasLabels = true)
    {
        ArgumentException.ThrowIfNullOrEmpty(contentId);
        if (contentId.Length != 36)
            throw new ArgumentException("The content ID must have exactly 36 characters.", nameof(contentId));

        // The parts together are everything in front of the container.
        ulong[] regions = mchunk0Size > 0 && mchunk1Size == 0 ? [mchunk0Size] : [mchunk0Size, mchunk1Size];
        // An empty label is only its terminating zero.
        string chunkLabel = hasLabels ? "Chunk #0" : "", scenarioLabel = hasLabels ? "Scenario #0" : "";

        // Offsets of the sections.
        const int ChunkAttrs = 0x100, ChunkMchunks = 0x120, ChunkLabels = 0x130, MchunkAttrs = 0x140, MchunkAttrSize = 0x10;
        int innerAttrs = MchunkAttrs + (regions.Length * MchunkAttrSize), scenarioAttrs = innerAttrs + 0x20, scenarioLabels = innerAttrs + 0x30;

        byte[] d = new byte[scenarioLabels + 0x10];
        var s = d.AsSpan();

        // ---- Header (0x00 .. 0x40). ----
        Encoding.ASCII.GetBytes("plgx").CopyTo(s);                  // 0x00 magic
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x04..], 0x1000); // version_major (PS5)
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x06..], 0x0000); // version_minor
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x08..], 1);      // image_count
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x0A..], 1);      // chunk_count
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x0C..], 0);      // mchunk_count (in this profile)
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x0E..], 1);      // scenario_count
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x10..], (uint)d.Length); // file_size
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x14..], 0);      // default_scenario_id
        BinaryPrimitives.WriteUInt16LittleEndian(s[0x16..], 1);      // attrib
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x18..], 0);      // sdk_ver
        // 0x1C .. 0x40: fixed preamble.
        s[0x1E] = 0x85;                                             // layer/flags constant
        s[0x20] = (byte)regions.Length;
        s[0x24] = 0x01;
        s[0x30] = 0x11;
        s[0x38..0x40].Fill(0xFF);

        // ---- Content id (0x40, 36 bytes ASCII). ----
        Encoding.ASCII.GetBytes(contentId).CopyTo(s[0x40..]);

        // ---- Section pointer table (0xC0): (offset, size) pairs. ----
        WritePtr(s, 0xC0, ChunkAttrs, 0x20);
        WritePtr(s, 0xC8, ChunkMchunks, regions.Length * sizeof(uint));
        WritePtr(s, 0xD0, ChunkLabels, chunkLabel.Length + 1);
        WritePtr(s, 0xD8, MchunkAttrs, regions.Length * MchunkAttrSize);
        WritePtr(s, 0xE0, innerAttrs, 0x20);
        WritePtr(s, 0xE8, scenarioAttrs, 0x02);
        WritePtr(s, 0xF0, scenarioLabels, scenarioLabel.Length + 1);

        // ---- Chunk attribute. ----
        s[ChunkAttrs] = 0x80;                         // flag
        s[ChunkAttrs + 0x02] = 0x03;                  // req_locus
        s[ChunkAttrs + 0x04] = (byte)regions.Length;  // mchunk_count for the chunk
        s[ChunkAttrs + 0x08] = 0x11;                  // language/attr constant
        // language_mask: all-languages (0xFFFFFFFFFFFFFFFF).
        BinaryPrimitives.WriteUInt64LittleEndian(s[(ChunkAttrs + 0x10)..], ulong.MaxValue);
        Encoding.ASCII.GetBytes(chunkLabel).CopyTo(s[ChunkLabels..]);

        // ---- The numbers of the regions of the chunk, and offset and size of each region. ----
        ulong offset = 0;
        for (int i = 0; i < regions.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(s[(ChunkMchunks + (i * sizeof(uint)))..], (uint)i);
            BinaryPrimitives.WriteUInt64LittleEndian(s[(MchunkAttrs + (i * MchunkAttrSize))..], offset);
            BinaryPrimitives.WriteUInt64LittleEndian(s[(MchunkAttrs + (i * MchunkAttrSize) + 8)..], regions[i]);
            offset += regions[i];
        }

        // ---- inner mchunk_attrs: {0x21, 0} then a constant {1,1} marker at 0x14. ----
        BinaryPrimitives.WriteUInt64LittleEndian(s[innerAttrs..], 0x21);
        s[innerAttrs + 0x14] = 0x01;
        s[innerAttrs + 0x16] = 0x01;
        Encoding.ASCII.GetBytes(scenarioLabel).CopyTo(s[scenarioLabels..]);
        return d;
    }

    /// <summary>
    /// Builds the PS5 <c>sce_sys/playgo-ficm.dat</c>, the chunk of every file: a 16-byte header followed by
    /// two bytes for each file. All files are in chunk 0.
    /// </summary>
    /// <param name="fileCount">Number of files in the inner image, the same as in <see cref="BuildHashTable"/>.</param>
    public static byte[] BuildFicm(uint fileCount)
    {
        int tableSize = checked((int)fileCount * FicmEntrySize);
        byte[] d = new byte[FicmHeaderSize + tableSize];
        var s = d.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x00..], 1);               // version
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x08..], FicmHeaderSize);  // table offset
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x0C..], (uint)tableSize); // table size
        return d;
    }

    /// <summary>The size of the number of a chunk in <c>playgo-ficm.dat</c>.</summary>
    public const int FicmEntrySize = 2;

    /// <summary>The fixed size of the <c>playgo-hash-table.dat</c> header (the table follows at this offset).</summary>
    public const int HashTableTableOffset = 0x38;

    /// <summary>The size of one hash in <c>playgo-hash-table.dat</c>.</summary>
    public const int HashTableEntrySize = 8;

    /// <summary>
    /// Builds the PS5 <c>sce_sys/playgo-hash-table.dat</c>: the sorted hashes of the paths of all files. They
    /// are the same hashes as in the path tables of the inner image.
    /// </summary>
    /// <param name="paths">
    /// The paths of all files in the inner image from the root of the application, for example
    /// <c>sce_sys/keystone</c>.
    /// </param>
    public static byte[] BuildHashTable(IEnumerable<string> paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ulong[] hashes = [.. paths.Select(ProsperoPs5FlatPathTable.HashPath).Order()];
        int tableSize = checked(hashes.Length * HashTableEntrySize);
        byte[] d = new byte[HashTableTableOffset + tableSize];
        var s = d.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x00..], 1);                          // version
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x04..], 0x08000000);                 // const flags
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x08..], HashTableTableOffset);       // table offset
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x0C..], (uint)tableSize);            // table size
        "\u007FFLT"u8.CopyTo(s[0x18..]);                                                 // magic
        BinaryPrimitives.WriteUInt32LittleEndian(s[0x24..], (uint)hashes.Length);        // number of hashes
        ProsperoPs5FlatPathTable.HeaderSeed.CopyTo(s[0x28..]);                           // seed of the hashes
        for (int i = 0; i < hashes.Length; i++)
            BinaryPrimitives.WriteUInt64LittleEndian(s[(HashTableTableOffset + (i * HashTableEntrySize))..], hashes[i]);
        return d;
    }

    /// <summary>
    /// The fixed PS5 debug rights module embedded in every debug package, or <c>null</c> when the
    /// embedded resource is unavailable.
    /// </summary>
    public static byte[]? GetRightSprx()
    {
        using Stream? stream = typeof(ProsperoPlayGo).GetTypeInfo().Assembly
            .GetManifestResourceStream(RightSprxResource);
        if (stream is null) return null;
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    private static void WritePtr(Span<byte> s, int at, int offset, int size)
    {
        BinaryPrimitives.WriteInt32LittleEndian(s[at..], offset);
        BinaryPrimitives.WriteInt32LittleEndian(s[(at + 4)..], size);
    }
}
