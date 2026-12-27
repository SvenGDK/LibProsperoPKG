// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The files naps_meta_*.dat of the installation data. All numbers are little-endian.
//
// naps_meta_300.dat, 301, 302 and 308 have the same content: a row of 24 bytes for the files and one for the
// tables of the inner image. Images without data have only the second one.
//   0x00  mark: 0 for the files, 1001 for everything that belongs to the tables (8)
//   0x08  place in the packed image (8)
//   0x10  size in the packed image, rounded up to 64 KiB (8)
//
// naps_meta_18.dat describes every file and every block of the inner image. The complete file is one unit of
// AES-128-XTS with a fixed key. It is a list of records with a header of 16 bytes: name (4 letters, stored
// backwards), version (1 byte), three zero bytes, size of the content (8 bytes).
//   phdr 1   1, 0x30, number of packed blocks of 64 KiB, 256 KiB, 1, 64 KiB
//   file 2   for each file: size (8), number of its first block, count of blocks, mark, 1 for modules
//   ibcl 1   for each block one byte: 1 for modules, 0xF for everything else. Behind the first 2,048 blocks it
//            also depends on the blocks 2,048 places in front of it
//   i2ob 1   for each block: place (8), packed size, size, packed sizes of both halves, number of the packed
//            block of 64 KiB, 0, 1, how both halves are stored
//   i2op 1   for each block: place (8), number of the packed block of 64 KiB (8)
//   ihsh 1   for each block: checksum (8), SHA3-256 of the unpacked data (32), mark (8)
//   rhsh 1   for each block: checksum of its first 64 KiB (8)
//   fstr 1   the paths of all files, each with a zero at its end
//   twek 1   0, number of packed blocks of 64 KiB, 0, 0, 0
//   obdg 1   for each packed block of 64 KiB: SHA3-256 before the encryption
//   pgpl, pgil, pgpi, pgpu 1   the content of naps_meta_300.dat
//   zero 1   zeros up to a multiple of 16, only when they are needed
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace LibProsperoPkg.PKG;

/// <summary>Builds the files <c>naps_meta_*.dat</c> of the installation data. See the file header.</summary>
internal static class ProsperoNapsMeta
{
    private const int BlockSize = ProsperoOuterPfsTables.BlockSize;

    /// <summary>Marks everything that belongs to the tables of the inner image.</summary>
    private const int TablesMark = 1001;

    /// <summary>The name of these tables in the list of files.</summary>
    private const string TablesName = "*PFSmetadata";

    // The classes of blocks: modules and everything else.
    private const byte ModuleClass = 0x01, OtherClass = 0x0F;

    /// <summary>The publishing tools keep the classes of so many blocks and do not clear them for the next ones.</summary>
    private const int ClassPlaces = 2048;

    // Row sizes of the records.
    private const int AreaSize = 24, FileSize = 24, PlaceSize = 40, PositionSize = 16, DigestSize = 48, ShortChecksumSize = 8;

    private static readonly byte[] DataKey =
        [0x02, 0x2D, 0xCA, 0xF6, 0xD1, 0x11, 0xE5, 0x8F, 0x25, 0x93, 0x6E, 0xF5, 0x46, 0x93, 0x45, 0xAB];
    private static readonly byte[] TweakKey =
        [0xAD, 0xAC, 0x16, 0x37, 0x60, 0xDA, 0x51, 0x46, 0x98, 0xC2, 0x45, 0xAB, 0x4C, 0x9C, 0x42, 0x6C];
    private static ReadOnlySpan<byte> StartValue => [0x3C, 0xBA, 0x10, 0x7D, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// <summary>
    /// The checksums of an unpacked block: the one of all its data and the one of its first 64 KiB. Data that
    /// is shorter than 64 KiB counts for the second one as if zeros were behind it.
    /// </summary>
    public static (ulong Checksum, ulong ShortChecksum) ChecksumsOf(ReadOnlySpan<byte> data)
    {
        ulong sum = 0, sums = 0;
        int length = Math.Min(data.Length, BlockSize);
        foreach (byte value in data[..length])
            sums += sum += value;
        ulong shortChecksum = ((sums + (sum * (ulong)(BlockSize - length))) << 25) ^ sum;
        foreach (byte value in data[length..])
            sums += sum += value;
        return (((sums + (ulong)data.Length) << 32) | (uint)sum, shortChecksum);
    }

    /// <summary>The content of <c>naps_meta_300.dat</c>, 301, 302 and 308.</summary>
    public static byte[] BuildSizes(ProsperoInnerImagePlan plan, ProsperoImageResult image)
    {
        long tablesSize = plan.Blocks.Where(b => b.Content == ProsperoInnerBlockContent.Tables).Sum(b => (long)b.PackedSize);
        byte[] sizes = new byte[2 * AreaSize];
        BinaryPrimitives.WriteInt64LittleEndian(sizes.AsSpan(0x10), image.TablesOffset);
        Span<byte> tables = sizes.AsSpan(AreaSize);
        BinaryPrimitives.WriteInt64LittleEndian(tables, TablesMark);
        BinaryPrimitives.WriteInt64LittleEndian(tables[0x08..], image.TablesOffset);
        BinaryPrimitives.WriteInt64LittleEndian(tables[0x10..], (tablesSize + BlockSize - 1) / BlockSize * BlockSize);
        return image.TablesOffset > 0 ? sizes : sizes[AreaSize..];
    }

    /// <summary>The encrypted content of <c>naps_meta_18.dat</c>.</summary>
    /// <param name="plan">The arrangement of the inner image.</param>
    /// <param name="image">The finished image.</param>
    /// <param name="sizes">Result of <see cref="BuildSizes"/>.</param>
    public static byte[] BuildRecords(ProsperoInnerImagePlan plan, ProsperoImageResult image, ReadOnlySpan<byte> sizes)
    {
        using var records = new MemoryStream();
        Add("phdr", 1, Numbers(1, 0x30, image.PackedBlocks, ProsperoInnerImagePlan.UnitSize, 1, BlockSize));
        AddFiles(plan, Add, out byte[] names);
        AddBlocks(plan.Blocks, Add);
        Add("fstr", 1, names);
        Add("twek", 1, Numbers(0, image.PackedBlocks, 0, 0, 0));
        Add("obdg", 1, image.Digests.Span[..(image.PackedBlocks * ProsperoOuterPfsSignature.HashLength)]);
        foreach (string name in (string[])["pgpl", "pgil", "pgpi", "pgpu"])
            Add(name, 1, sizes);
        if (records.Length % 16 != 0)
            Add("zero", 1, new byte[16 - (records.Length % 16)]);

        byte[] data = records.ToArray();
        using var cipher = new XtsBlockTransform(DataKey, TweakKey);
        cipher.CryptUnit(data, StartValue, encrypt: true);
        return data;

        void Add(string name, byte version, ReadOnlySpan<byte> content)
        {
            Span<byte> header = stackalloc byte[16];
            header.Clear();
            for (int i = 0; i < 4; i++)
                header[i] = (byte)name[3 - i];
            header[4] = version;
            BinaryPrimitives.WriteInt64LittleEndian(header[8..], content.Length);
            records.Write(header);
            records.Write(content);
        }
    }

    private delegate void AddRecord(string name, byte version, ReadOnlySpan<byte> content);

    private static void AddFiles(ProsperoInnerImagePlan plan, AddRecord add, out byte[] names)
    {
        byte[] rows = new byte[(plan.Data.Count + 1) * FileSize];
        var list = new StringBuilder();
        int row = 0, block = 0;
        foreach (ProsperoInnerNode file in plan.Data)
        {
            int count = (int)((file.Size + ProsperoInnerImagePlan.UnitSize - 1) / ProsperoInnerImagePlan.UnitSize);
            AddFile(file.Path, file.Size, block, count, mark: 0, file.IsModule);
            block += count;
        }
        int tables = plan.Blocks.FindIndex(b => b.Content == ProsperoInnerBlockContent.Tables);
        AddFile(TablesName, plan.Tables.Length, tables, plan.Blocks.Count - tables, TablesMark, isModule: false);
        add("file", 2, rows);
        names = Encoding.ASCII.GetBytes(list.ToString());

        void AddFile(string name, long size, int first, int count, int mark, bool isModule)
        {
            Span<byte> target = rows.AsSpan(row++ * FileSize, FileSize);
            BinaryPrimitives.WriteInt64LittleEndian(target, size);
            BinaryPrimitives.WriteInt32LittleEndian(target[0x08..], first);
            BinaryPrimitives.WriteInt32LittleEndian(target[0x0C..], count);
            BinaryPrimitives.WriteInt32LittleEndian(target[0x10..], mark);
            BinaryPrimitives.WriteInt32LittleEndian(target[0x14..], isModule ? 1 : 0);
            list.Append(name).Append('\0');
        }
    }

    private static void AddBlocks(List<ProsperoInnerBlock> blocks, AddRecord add)
    {
        byte[] classes = new byte[blocks.Count];
        byte[] places = new byte[blocks.Count * PlaceSize];
        byte[] positions = new byte[blocks.Count * PositionSize];
        byte[] digests = new byte[blocks.Count * DigestSize];
        byte[] shortChecksums = new byte[blocks.Count * ShortChecksumSize];
        for (int i = 0; i < blocks.Count; i++)
        {
            ProsperoInnerBlock block = blocks[i];
            // Behind the first 2,048 blocks a module only counts as one when all blocks at the same place in front
            // of it were modules.
            classes[i] = block.IsModule && (i < ClassPlaces || classes[i - ClassPlaces] == ModuleClass) ? ModuleClass : OtherClass;

            Span<byte> place = places.AsSpan(i * PlaceSize, PlaceSize);
            BinaryPrimitives.WriteInt64LittleEndian(place, block.Offset);
            BinaryPrimitives.WriteInt32LittleEndian(place[0x08..], block.PackedSize);
            BinaryPrimitives.WriteInt32LittleEndian(place[0x0C..], block.Size);
            BinaryPrimitives.WriteInt32LittleEndian(place[0x10..], block.FirstPackedSize);
            BinaryPrimitives.WriteInt32LittleEndian(place[0x14..], block.PackedSize - block.FirstPackedSize);
            BinaryPrimitives.WriteInt32LittleEndian(place[0x18..], (int)(block.Offset / BlockSize));
            BinaryPrimitives.WriteInt32LittleEndian(place[0x20..], 1);
            BinaryPrimitives.WriteUInt32LittleEndian(place[0x24..], (block.IsMoved ? 0x80000000 : 0x40000000) | ((uint)block.FirstKind << 16) | ((uint)block.SecondKind << 20));

            Span<byte> position = positions.AsSpan(i * PositionSize, PositionSize);
            BinaryPrimitives.WriteInt64LittleEndian(position, block.Offset);
            BinaryPrimitives.WriteInt64LittleEndian(position[0x08..], block.Offset / BlockSize);

            Span<byte> digest = digests.AsSpan(i * DigestSize, DigestSize);
            BinaryPrimitives.WriteUInt64LittleEndian(digest, block.Checksum);
            block.Digest.CopyTo(digest[0x08..]);
            BinaryPrimitives.WriteInt64LittleEndian(digest[0x28..], block.Content == ProsperoInnerBlockContent.Tables ? TablesMark : 0);
            BinaryPrimitives.WriteUInt64LittleEndian(shortChecksums.AsSpan(i * ShortChecksumSize), block.ShortChecksum);
        }
        add("ibcl", 1, classes);
        add("i2ob", 1, places);
        add("i2op", 1, positions);
        add("ihsh", 1, digests);
        add("rhsh", 1, shortChecksums);
    }

    private static byte[] Numbers(params ReadOnlySpan<int> values)
    {
        byte[] data = new byte[values.Length * 4];
        for (int i = 0; i < values.Length; i++)
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(i * 4), values[i]);
        return data;
    }
}
