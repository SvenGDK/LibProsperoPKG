// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// naps_pkg_layout.dat: the table with the place of every block of the inner image. The image itself has
// only the bare packed blocks, so nothing in it can be read without this table.
//
// All values are little-endian:
//   header    16 bytes  number of starts - 1 (24 bits), 2 = Kraken (2), number of keys - 1 (2),
//                       number of patterns (4), number of units of 256 KiB (24);
//                       number of 64 KiB blocks of the packed image (24), number of records - 2 (24)
//   blocks     8 each   one empty entry for each 64 KiB block of the packed image
//   patterns   8 each   orders of bytes, see ProsperoPfsShuffle. Tables of this library have none
//   starts     6 each   place in the unpacked image (5 bytes) and a mark: 0x40 for gaps and for the end.
//                       One for every file with content and every gap, then the empty area, the tables
//                       of the file system and the end of the image. Images without data have only the last two
//   index     10 each   for 8 units: number of the first record (3 bytes) and 7 distances to it.
//                       One entry more than needed when the number of units is a multiple of 8
//   records    9 each   on the next multiple of 8
//
// A record is a block or a full position:
//   block      place in the package modulo 256 KiB (18 bits), 0 (2), place in the unpacked image modulo
//              256 KiB (18), packed size of the first 128 KiB - 1 (17), kind of both halves (3 + 3), 0 (7),
//              number of the pattern (4) or 0
//   position   end of the block in front of it modulo 256 KiB (18), 1 (1), place of the next block in
//              steps of 32 KiB, always even (28), key (2), the same in steps of 128 KiB, always even (24)
// The packed size of a block follows from the place of the next one. Every 16th record is a position. The
// table ends with a position and one more record.
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.PFS.Compression;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;

namespace LibProsperoPkg.PKG;

/// <summary>A block of at most 256 KiB in <c>naps_pkg_layout.dat</c>.</summary>
/// <param name="Offset">Place in the packed image (<c>pfs_image.dat</c>).</param>
/// <param name="PackedSize">Size in the packed image. The block is stored as it is when this is <paramref name="Size"/>.</param>
/// <param name="Start">Place in the unpacked image.</param>
/// <param name="Size">Size of the unpacked data.</param>
/// <param name="FirstPackedSize">Packed size of the first 128 KiB.</param>
/// <param name="FirstKind">How the first 128 KiB are stored.</param>
/// <param name="SecondKind">How the rest is stored.</param>
public readonly record struct ProsperoNapsBlock(
    long Offset, int PackedSize, long Start, int Size, int FirstPackedSize, ProsperoHalfKind FirstKind, ProsperoHalfKind SecondKind)
{
    /// <summary>The order the bytes of the block have been brought into before they were packed. This library uses none.</summary>
    public ProsperoPfsShufflePattern Pattern { get; init; }
}

/// <summary>The content of a <c>naps_pkg_layout.dat</c>.</summary>
public sealed class ProsperoNapsTable
{
    /// <summary>Number of 64 KiB blocks of the packed image.</summary>
    public required int ImageBlocks { get; init; }

    /// <summary>
    /// Places in the unpacked image: every file with content and every gap, then the empty area, the tables
    /// of the file system and the end of the image.
    /// </summary>
    public required IReadOnlyList<long> Starts { get; init; }

    /// <summary>All blocks in the order of their place in the unpacked image.</summary>
    public required IReadOnlyList<ProsperoNapsBlock> Blocks { get; init; }

    /// <summary>
    /// True for a table of LibProsperoPkg up to version 2.6.0. These tables have no mark for difference
    /// literals, no blocks for packed files over 256 KiB, and other mistakes.
    /// </summary>
    public required bool IsOld { get; init; }

    /// <summary>Place of the tables of the file system in the unpacked image.</summary>
    public long TablesStart => Starts[^2];

    /// <summary>Size of the unpacked image.</summary>
    public long ImageSize => Starts[^1];
}

/// <summary>Reads and writes <c>naps_pkg_layout.dat</c>. See the file header for the format.</summary>
public static class ProsperoNapsLayout
{
    /// <summary>Name of the table in the outer file system.</summary>
    public const string FileName = "naps_pkg_layout.dat";

    private const int UnitSize = ProsperoInnerImagePlan.UnitSize;
    private const int BlockSize = ProsperoInnerImagePlan.BlockSize;
    private const int HeaderSize = 16;
    private const int PatternSize = 8;
    private const int StartSize = 6;
    private const int UnitsPerGroup = 8;
    private const int GroupSize = 10;
    private const int RecordSize = 9;
    private const byte UnusedMark = 0x40;
    private const ulong UnitMask = UnitSize - 1;
    private const ulong PositionBit = 1UL << 18;

    /// <summary>Places of the parts of a table.</summary>
    private readonly record struct Sections(int Starts, int Index, int Records, int End)
    {
        public static Sections Of(int entries, int starts, int units, int records)
        {
            int startsAt = checked(HeaderSize + (entries * 8)), indexAt = checked(startsAt + (starts * StartSize));
            int recordsAt = (indexAt + (((units / UnitsPerGroup) + 1) * GroupSize) + 7) & ~7;
            return new Sections(startsAt, indexAt, recordsAt, (checked(recordsAt + (records * RecordSize)) + 14) & ~7);
        }
    }

    // ---- Writing ----

    /// <summary>Builds the table for an image. All blocks of the plan have to be packed.</summary>
    /// <param name="plan">The arrangement of the image.</param>
    /// <param name="imageBlocks">Number of 64 KiB blocks of the packed image.</param>
    internal static byte[] Build(ProsperoInnerImagePlan plan, int imageBlocks)
    {
        int units = checked((int)((plan.End + UnitSize - 1) / UnitSize)), records = plan.Records, starts = plan.Starts.Count;
        Sections sections = Sections.Of(imageBlocks, starts, units, records + 2);
        byte[] table = new byte[sections.End];
        BinaryPrimitives.WriteUInt64LittleEndian(table, (uint)(starts - 1) | (2UL << 24) | ((ulong)units << 32));
        BinaryPrimitives.WriteUInt64LittleEndian(table.AsSpan(8), (uint)imageBlocks | ((ulong)records << 24));
        for (int i = 0; i < starts; i++)
        {
            Span<byte> entry = table.AsSpan(sections.Starts + (i * StartSize), StartSize);
            BinaryPrimitives.WriteUInt32LittleEndian(entry, (uint)plan.Starts[i]);
            entry[4] = (byte)(plan.Starts[i] >> 32);
            entry[5] = plan.IsUnused(i) ? UnusedMark : (byte)0;
        }

        // The first record of every unit. Units behind the last block have the number of the last record.
        int[] first = new int[((units / UnitsPerGroup) + 1) * UnitsPerGroup];
        Array.Fill(first, records + 1);
        int record = 0, unit = 0;
        long end = 0;
        foreach (ProsperoInnerBlock block in plan.Blocks)
        {
            if (block.HasPosition)
                PutPosition(end, block.Offset / BlockSize, block.Offset / UnitSize);
            for (; (long)unit * UnitSize <= block.Start; unit++)
                first[unit] = record;
            Put(((ulong)block.Offset & UnitMask) | (((ulong)block.Start & UnitMask) << 20)
                | ((ulong)(block.FirstPackedSize - 1) << 38)
                | (KindBits(block.FirstKind) << 55) | (KindBits(block.SecondKind) << 58));
            end = block.Offset + block.PackedSize;
        }
        PutPosition(end, 0, end / UnitSize);
        Put(((ulong)end & UnitMask) | (1UL << 19) | (((ulong)plan.End & UnitMask) << 20));

        for (int group = 0; group < first.Length / UnitsPerGroup; group++)
        {
            Span<byte> entry = table.AsSpan(sections.Index + (group * GroupSize), GroupSize);
            int start = first[group * UnitsPerGroup];
            entry[0] = (byte)start;
            entry[1] = (byte)(start >> 8);
            entry[2] = (byte)(start >> 16);
            for (int i = 1; i < UnitsPerGroup; i++)
                entry[2 + i] = checked((byte)(first[(group * UnitsPerGroup) + i] - start));
        }
        return table;

        void Put(ulong bits) => BinaryPrimitives.WriteUInt64LittleEndian(table.AsSpan(sections.Records + (record++ * RecordSize)), bits);

        void PutPosition(long previousEnd, long block, long place)
        {
            table[sections.Records + (record * RecordSize) + 8] = (byte)(place * 2 >> 15);
            Put(((ulong)previousEnd & UnitMask) | PositionBit | ((ulong)(block * 2) << 19) | ((ulong)(place * 2) << 49));
        }

        // The mark for stored halves is not written. It follows from the sizes.
        static ulong KindBits(ProsperoHalfKind kind) => (ulong)(kind & ~ProsperoHalfKind.Stored);
    }

    // ---- Reading ----

    /// <summary>A record of a block before its place in the unpacked image is known.</summary>
    private readonly record struct Record(long Offset, int PackedSize, ulong Bits, ProsperoPfsShufflePattern Pattern)
    {
        public ProsperoHalfKind FirstKind => (ProsperoHalfKind)((Bits >> 55) & 7);
        public ProsperoHalfKind SecondKind => (ProsperoHalfKind)((Bits >> 58) & 7);
        public int FirstPackedSize => (int)((Bits >> 38) & 0x1FFFF) + 1;
        public long PlaceInUnit => (long)((Bits >> 20) & UnitMask);

        public ProsperoNapsBlock At(long start, int size)
            => new(Offset, PackedSize, start, size, FirstPackedSize, FirstKind, SecondKind) { Pattern = Pattern };
    }

    /// <summary>Reads a table. Tables of older versions of this library are understood too.</summary>
    /// <exception cref="InvalidDataException">The table is damaged.</exception>
    public static ProsperoNapsTable Parse(ReadOnlySpan<byte> table)
    {
        if (table.Length < HeaderSize)
            throw Damaged("it is too short");
        ulong first = BinaryPrimitives.ReadUInt64LittleEndian(table), second = BinaryPrimitives.ReadUInt64LittleEndian(table[8..]);
        int starts = (int)(first & 0xFFFFFF) + 1, patterns = (int)(first >> 28) & 0xF, units = (int)(first >> 32) & 0xFFFFFF;
        int imageBlocks = (int)(second & 0xFFFFFF), records = (int)((second >> 24) & 0xFFFFFF) + 2;
        Sections sections = Sections.Of(imageBlocks + patterns, starts, units, records);
        if (starts < 2 || sections.Records > table.Length)
            throw Damaged("its header does not fit to its size");

        // The table of the starts gives the size of every part. Gaps have no blocks.
        var places = new long[starts];
        var isUnused = new bool[starts];
        for (int i = 0; i < starts; i++)
        {
            ReadOnlySpan<byte> entry = table.Slice(sections.Starts + (i * StartSize), StartSize);
            places[i] = BinaryPrimitives.ReadUInt32LittleEndian(entry) | ((long)entry[4] << 32);
            isUnused[i] = entry[5] == UnusedMark;
            if (i > 0 && places[i] < places[i - 1])
                throw Damaged("the starts of its files are not in order");
        }

        bool isOld = false;
        List<ProsperoNapsBlock>? blocks = null;
        if (ReadRecords(table, sections.Records, records) is { } exact)
            blocks = PlaceBlocks(exact, places, isUnused);
        if (blocks is null)
        {
            // Up to version 2.6.0 this library wrote six more bytes in front of the records and did not round up.
            isOld = true;
            int recordsAt = sections.Index + (((units / UnitsPerGroup) + 1) * GroupSize) + StartSize;
            if (ReadRecords(table, recordsAt, records) is { } old)
                blocks = PlaceOldBlocks(old, places);
        }
        foreach (ProsperoNapsBlock block in blocks ?? [])
        {
            if (block.Pattern != ProsperoPfsShufflePattern.None && !IsKnown(table, sections.Starts - (patterns * PatternSize), patterns, block.Pattern))
                throw Damaged($"it has blocks with the unknown pattern {(int)block.Pattern}");
        }
        return new ProsperoNapsTable
        {
            ImageBlocks = imageBlocks,
            Starts = places,
            Blocks = blocks ?? throw Damaged("its records do not fit to its files"),
            IsOld = isOld,
        };
    }

    private static InvalidDataException Damaged(string reason) => new($"The block table ({FileName}) cannot be read: {reason}.");

    /// <summary>Checks that a pattern is in the table and is the one the library knows by this number.</summary>
    private static bool IsKnown(ReadOnlySpan<byte> table, int at, int count, ProsperoPfsShufflePattern pattern)
    {
        int number = (int)pattern - 1;
        if (number >= count || pattern > ProsperoPfsShufflePattern.Shuffle2626)
            return false;
        ReadOnlySpan<byte> entry = table.Slice(at + (number * PatternSize), PatternSize);
        int[] fields = ProsperoPfsShuffle.Describe(pattern).Fields;
        for (int i = 0; i < entry.Length; i++)
        {
            if (entry[i] != (i < fields.Length ? fields[i] : 0))
                return false;
        }
        return true;
    }

    /// <summary>The records of all blocks, or null when there is no list of records at this place.</summary>
    private static List<Record>? ReadRecords(ReadOnlySpan<byte> table, int at, int count)
    {
        // The list starts with the position 0 and ends with a record that has only one bit besides two places.
        if (at + ((long)count * RecordSize) > table.Length
            || (Read(table, 0) & 0x7FFFFFFFFFFF) != PositionBit
            || ((Read(table, count - 1) >> 18) & 3) != 2)
            return null;

        var records = new List<Record>(count);
        long offset = 0;
        for (int i = 0; i < count - 1; i++)
        {
            ulong bits = Read(table, i), next = Read(table, i + 1);
            if ((bits & PositionBit) != 0)
            {
                // The position is a multiple of 64 KiB. The place inside of it is in the next record.
                offset = ((long)((bits >> 19) & 0xFFFFFFE) << 15) | (long)(next & 0xFFFF);
                continue;
            }
            int packedSize = (int)((next - bits) & UnitMask);
            if (packedSize == 0)
                packedSize = UnitSize;
            records.Add(new Record(offset, packedSize, bits, (ProsperoPfsShufflePattern)(table[at + (i * RecordSize) + 8] >> 4)));
            offset += packedSize;
        }
        return records;

        ulong Read(ReadOnlySpan<byte> data, int number) => BinaryPrimitives.ReadUInt64LittleEndian(data[(at + (number * RecordSize))..]);
    }

    /// <summary>Cuts every part of the image into blocks. Null when the records do not fit to them.</summary>
    private static List<ProsperoNapsBlock>? PlaceBlocks(List<Record> records, long[] places, bool[] isUnused)
    {
        var blocks = new List<ProsperoNapsBlock>(records.Count);
        for (int i = 0; i < places.Length - 1; i++)
        {
            if (isUnused[i])
                continue;
            for (long at = places[i]; at < places[i + 1]; at += UnitSize)
            {
                if (blocks.Count == records.Count)
                    return null;
                Record record = records[blocks.Count];
                int size = (int)Math.Min(UnitSize, places[i + 1] - at);
                if (record.PlaceInUnit != (at & (long)UnitMask) || record.PackedSize > size)
                    return null;
                blocks.Add(record.At(at, size));
            }
        }
        return blocks.Count == records.Count ? blocks : null;
    }

    /// <summary>
    /// The blocks of an old table. Modules have a record for every 256 KiB, all other files have only one. The
    /// blocks of larger files are only known when the next record shows that nothing in them is packed. They are
    /// left out otherwise.
    /// </summary>
    private static List<ProsperoNapsBlock>? PlaceOldBlocks(List<Record> records, long[] places)
    {
        long tables = places[^2], end = places[^1];
        int tableBlocks = (int)((end - tables + UnitSize - 1) / UnitSize), next = 0;
        if (tableBlocks <= 0 || records.Count < tableBlocks)
            return null;

        var blocks = new List<ProsperoNapsBlock>(records.Count);
        for (int i = 0; i < places.Length - 3; i++)
        {
            long at = places[i], size = places[i + 1] - at;
            if (size == 0)
            {
                // Empty files have a record here, too.
                next++;
                continue;
            }
            if (next + 1 >= records.Count)
                return null;
            Record record = records[next];
            bool isSplit = size > UnitSize && record.PackedSize == UnitSize && record.FirstKind == ProsperoHalfKind.Independent
                && record.SecondKind == ProsperoHalfKind.Independent;
            int count = isSplit ? (int)((size + UnitSize - 1) / UnitSize) : 1;
            if (next + count >= records.Count)
                return null;

            if (size <= UnitSize)
            {
                blocks.Add(record.At(at, (int)size) with { PackedSize = (int)Math.Min(record.PackedSize, size) });
            }
            else if (isSplit || records[next + 1].Offset - record.Offset >= size)
            {
                for (long done = 0; done < size; done += UnitSize)
                {
                    int part = (int)Math.Min(UnitSize, size - done);
                    blocks.Add(new ProsperoNapsBlock(record.Offset + done, part, at + done, part, Math.Min(part, ProsperoBlockCodec.HalfSize),
                        ProsperoHalfKind.Independent, part > ProsperoBlockCodec.HalfSize ? ProsperoHalfKind.Independent : ProsperoHalfKind.None));
                }
            }
            next += count;
        }

        // The tables are the last blocks. Between them and the files are only blocks of the empty area.
        for (int i = 0; i < tableBlocks; i++)
        {
            long at = tables + ((long)i * UnitSize);
            blocks.Add(records[records.Count - tableBlocks + i].At(at, (int)Math.Min(UnitSize, end - at)));
        }
        return blocks;
    }
}
