// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Writes PFS compression containers ('PFSC') of version 2 and 3. ProsperoCompressedPfsFile describes both forms.
// The containers are byte for byte the ones of the official packer at its usual level 7. An empty file has no
// container, it stays empty.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.IO;

namespace LibProsperoPkg.PFS.Compression;

/// <summary>Packs data into a PFS compression container. See the file header.</summary>
public static class ProsperoCompressedPfsFileWriter
{
    /// <summary>The usual size of a block, 256 KiB. It is also the largest one.</summary>
    public const int DefaultBlockSize = ProsperoBlockCodec.BlockSize;

    private const int SectionCount = 7;
    private const int SectionAlignment = 8;
    private const int DataAlignment = 0x400;
    private const uint HeaderConstant = 0x0802;

    /// <summary>The largest place the tables of version 3 can hold.</summary>
    private const long LargestPlace = 0xFFFFFFFFFFF;

    /// <summary>The first check sum of a block covers this many bytes.</summary>
    private const int CheckSumWindow = 0x10000;

    /// <summary>The version of the official packer these containers belong to.</summary>
    private static readonly byte[] Revision =
    [
        0x23, 0x98, 0x7d, 0x16, 0xc9, 0x20, 0x9a, 0xc7, 0x28, 0x37,
        0x19, 0x32, 0x7e, 0x0f, 0x50, 0x6b, 0xbc, 0xf4, 0x59, 0xf4,
    ];

    /// <summary>The fields of the first eight patterns for the order of bytes. The blocks written here have none.</summary>
    private static readonly byte[] Patterns =
    [
        0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x01, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x08, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x06, 0x02, 0x02, 0x04, 0x00, 0x00,
        0x01, 0x01, 0x06, 0x01, 0x01, 0x06, 0x00, 0x00, 0x04, 0x04, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00,
    ];

    /// <summary>Makes a container of version 3 whose blocks are not packed.</summary>
    /// <param name="payload">The data.</param>
    /// <param name="level">The level in the header. It has no effect on the data.</param>
    /// <param name="blockSize">The size of a block, at most <see cref="DefaultBlockSize"/>.</param>
    public static byte[] WriteStored(ReadOnlySpan<byte> payload, int level = 7, int blockSize = DefaultBlockSize)
        => Write(payload, (target, source) => WriteStored(target, source, source.Length, level, blockSize));

    /// <summary>Writes a container of version 3 whose blocks are not packed.</summary>
    /// <param name="destination">Gets the container at its current position.</param>
    /// <param name="payload">The data.</param>
    /// <param name="level">The level in the header. It has no effect on the data.</param>
    /// <param name="blockSize">The size of a block, at most <see cref="DefaultBlockSize"/>.</param>
    public static void WriteStored(Stream destination, ReadOnlySpan<byte> payload, int level = 7, int blockSize = DefaultBlockSize)
    {
        ArgumentNullException.ThrowIfNull(destination);
        destination.Write(WriteStored(payload, level, blockSize));
    }

    /// <summary>Writes a container of version 3 whose blocks are not packed. Only a few blocks are in memory at the same time.</summary>
    /// <param name="destination">Gets the container at its current position. It must be seekable.</param>
    /// <param name="source">The data, read once from its current position on.</param>
    /// <param name="sourceLength">The number of bytes to read.</param>
    /// <param name="level">The level in the header. It has no effect on the data.</param>
    /// <param name="blockSize">The size of a block, at most <see cref="DefaultBlockSize"/>.</param>
    public static void WriteStored(Stream destination, Stream source, long sourceLength, int level = 7, int blockSize = DefaultBlockSize)
        => Write(destination, source, sourceLength, level, blockSize, ProsperoPfsCompressionFormat.Version3, 1, ProsperoBlockCodec.Store);

    /// <summary>Packs data into a container. A block that does not get smaller is stored as it is.</summary>
    /// <param name="payload">The data.</param>
    /// <param name="level">The level in the header. The data is always packed as with level 7.</param>
    /// <param name="blockSize">The size of a block, at most <see cref="DefaultBlockSize"/>. Version 2 has only this size.</param>
    /// <param name="useHuffmanArrays">False to store literals and commands without coding them.</param>
    /// <param name="format">The version of the container.</param>
    public static byte[] WriteCompressed(ReadOnlySpan<byte> payload, int level = 7, int blockSize = DefaultBlockSize,
        bool useHuffmanArrays = true, ProsperoPfsCompressionFormat format = ProsperoPfsCompressionFormat.Version3)
        => Write(payload, (target, source) => WriteCompressed(target, source, source.Length, level, blockSize, useHuffmanArrays, format: format));

    /// <summary>Packs data into a container. Only a few blocks are in memory at the same time.</summary>
    /// <param name="destination">Gets the container at its current position. It must be seekable.</param>
    /// <param name="source">The data, read once from its current position on.</param>
    /// <param name="sourceLength">The number of bytes to read.</param>
    /// <param name="level">The level in the header. The data is always packed as with level 7.</param>
    /// <param name="blockSize">The size of a block, at most <see cref="DefaultBlockSize"/>. Version 2 has only this size.</param>
    /// <param name="useHuffmanArrays">False to store literals and commands without coding them.</param>
    /// <param name="maxDegreeOfParallelism">The number of threads, -1 for all. It has no effect on the container.</param>
    /// <param name="format">The version of the container.</param>
    public static void WriteCompressed(Stream destination, Stream source, long sourceLength, int level = 7, int blockSize = DefaultBlockSize,
        bool useHuffmanArrays = true, int maxDegreeOfParallelism = -1, ProsperoPfsCompressionFormat format = ProsperoPfsCompressionFormat.Version3)
        => Write(destination, source, sourceLength, level, blockSize, format, maxDegreeOfParallelism, data => ProsperoBlockCodec.Pack(data, useHuffmanArrays));

    private static byte[] Write(ReadOnlySpan<byte> payload, Action<Stream, Stream> write)
    {
        using var source = new MemoryStream(payload.ToArray(), writable: false);
        using var destination = new MemoryStream();
        write(destination, source);
        return destination.ToArray();
    }

    private static void Write(Stream destination, Stream source, long length, int level, int blockSize,
        ProsperoPfsCompressionFormat format, int threads, Func<byte[], ProsperoPackedBlock> pack)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(blockSize);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(blockSize, DefaultBlockSize);
        if (!destination.CanSeek || !destination.CanWrite)
            throw new ArgumentException("The target must be a file or another stream that can be written at every place.", nameof(destination));
        if (length == 0)
            return;

        var blocks = new Blocks(source, length, blockSize, threads > 0 ? threads : Environment.ProcessorCount, pack);
        long start = destination.Position;
        byte[] tables = format switch
        {
            ProsperoPfsCompressionFormat.Version3 => WriteNew(destination, blocks, level),
            ProsperoPfsCompressionFormat.Version2 when blockSize == DefaultBlockSize => WriteOld(destination, blocks, level),
            ProsperoPfsCompressionFormat.Version2 => throw new ArgumentException("The blocks of version 2 always have 256 KiB.", nameof(blockSize)),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Only version 2 and 3 can be written."),
        };

        // The tables in front of the blocks are known at the end.
        long end = destination.Position;
        destination.Position = start;
        destination.Write(tables);
        destination.Position = end;
    }

    // ---- Version 3 ----

    /// <summary>Writes the blocks and returns everything in front of them.</summary>
    private static byte[] WriteNew(Stream destination, Blocks blocks, int level)
    {
        (int Number, long Size)[] sizes =
        [
            (1, Revision.Length), (2, Patterns.Length), (3, (blocks.Count + 1L) * ProsperoCompressedPfsFile.EntrySize),
            (4, (long)blocks.Count * ProsperoPfsDigest.DigestLength), (5, (long)blocks.Count * ProsperoCompressedPfsFile.EntrySize), (6, 0),
        ];
        long[] places = new long[SectionCount];
        long place = ProsperoCompressedPfsFile.HeaderSize + (SectionCount * ProsperoCompressedPfsFile.EntrySize);
        for (int i = 0; i < sizes.Length; i++)
        {
            places[i] = place;
            place = Align(place + sizes[i].Size, SectionAlignment);
        }
        long dataStart = places[^1] = Align(place, DataAlignment);
        if (blocks.Length > LargestPlace - dataStart || dataStart > Array.MaxLength)
            throw new ArgumentOutOfRangeException(nameof(blocks), blocks.Length, "The data is too large for a compression container.");

        byte[] tables = new byte[dataStart];
        Revision.CopyTo(tables, places[0]);
        Patterns.CopyTo(tables, places[1]);
        int boundaries = (int)places[2], digests = (int)places[3], checkSums = (int)places[4];
        long packed = 0, unpacked = 0;
        destination.Seek(dataStart, SeekOrigin.Current);
        blocks.Pack((data, number) =>
        {
            ProsperoPfsDigest.ComputeBlockDigest(data, tables.AsSpan(digests + (number * ProsperoPfsDigest.DigestLength), ProsperoPfsDigest.DigestLength));
            WriteCheckSums(tables.AsSpan(checkSums + (number * ProsperoCompressedPfsFile.EntrySize)), data);
            return data;
        }, (block, number, size) =>
        {
            int flags = ProsperoBlockCodec.ToContainerFlags(block.First) | (ProsperoBlockCodec.ToContainerFlags(block.Second) << 4);
            Write(boundaries + (number * ProsperoCompressedPfsFile.EntrySize), (ulong)packed | ((ulong)flags << 48),
                (ulong)unpacked | ((ulong)(block.FirstSize - 1) << 44));
            destination.Write(block.Data);
            packed += block.Data.Length;
            unpacked += size;
        });
        Write(boundaries + (blocks.Count * ProsperoCompressedPfsFile.EntrySize), (ulong)packed, (ulong)unpacked);

        Span<byte> header = tables;
        BinaryPrimitives.WriteUInt32LittleEndian(header, ProsperoCompressedPfsFile.Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(header[0x04..], 3);
        BinaryPrimitives.WriteUInt16LittleEndian(header[0x06..], SectionCount);
        BinaryPrimitives.WriteInt32LittleEndian(header[0x08..], blocks.BlockSize);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x0C..], HeaderConstant);
        WriteParameters(header[0x10..], level);
        BinaryPrimitives.WriteInt64LittleEndian(header[0x18..], blocks.Length);
        BinaryPrimitives.WriteInt64LittleEndian(header[0x20..], dataStart + packed);
        for (int i = 0; i < SectionCount; i++)
        {
            Span<byte> entry = header[(ProsperoCompressedPfsFile.HeaderSize + (i * ProsperoCompressedPfsFile.EntrySize))..];
            BinaryPrimitives.WriteUInt16LittleEndian(entry, (ushort)(i + 1));
            WritePlace(entry[2..], places[i]);
            WritePlace(entry[10..], i < sizes.Length ? sizes[i].Size : packed);
        }
        ProsperoPfsDigest.ComputeFileDigest(
            header.Slice(0x08, ProsperoPfsDigest.FileDigestHeaderParamsLength),
            header.Slice((int)places[1], (int)sizes[1].Size),
            header.Slice(boundaries, (int)sizes[2].Size),
            header.Slice(digests, (int)sizes[3].Size)).CopyTo(header[0x28..]);
        return tables;

        void Write(int at, ulong first, ulong second)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(tables.AsSpan(at), first);
            BinaryPrimitives.WriteUInt64LittleEndian(tables.AsSpan(at + 8), second);
        }

        static void WritePlace(Span<byte> field, long value)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(field, (uint)value);
            BinaryPrimitives.WriteUInt16LittleEndian(field[4..], (ushort)(value >> 32));
        }
    }

    /// <summary>
    /// Two check sums of a block, each with the sum of its bytes and the sum of all sums on the way. The first one
    /// is for the first 64 KiB, filled up with zeros. The second one is for the whole block.
    /// </summary>
    private static void WriteCheckSums(Span<byte> target, ReadOnlySpan<byte> block)
    {
        ulong sum = 0, sums = 0;
        int window = Math.Min(block.Length, CheckSumWindow);
        for (int i = 0; i < window; i++)
            sums += sum += block[i];
        BinaryPrimitives.WriteUInt64LittleEndian(target, ((sums + (sum * (ulong)(CheckSumWindow - window))) << 25) ^ sum);
        for (int i = window; i < block.Length; i++)
            sums += sum += block[i];
        BinaryPrimitives.WriteUInt64LittleEndian(target[8..], ((sums + (ulong)block.Length) << 32) | (uint)sum);
    }

    // ---- Version 2 ----

    /// <summary>Writes the blocks and returns everything in front of them.</summary>
    private static byte[] WriteOld(Stream destination, Blocks blocks, int level)
    {
        const int Table = ProsperoCompressedPfsFile.OldTableOffset, Piece = ProsperoCompressedPfsFile.PieceSize;
        long count = (blocks.Length + Piece - 1) / Piece;
        long dataStart = Table + Align((count + 1) * sizeof(ulong), ProsperoCompressedPfsFile.OldTableAlignment);
        if (dataStart > Array.MaxLength)
            throw new ArgumentOutOfRangeException(nameof(blocks), blocks.Length, "The data is too large for a compression container.");

        byte[] tables = new byte[dataStart];
        long place = dataStart;
        bool isLastStored = false;
        destination.Seek(dataStart, SeekOrigin.Current);
        blocks.Pack((data, _) =>
        {
            // The last piece is packed together with the zeros behind it.
            Array.Resize(ref data, (int)Align(data.Length, Piece));
            return data;
        }, (block, number, size) =>
        {
            Write(number * 2, place, block.First);
            if (size > Piece)
                Write((number * 2) + 1, place + block.FirstSize, block.Second);
            isLastStored = ((size > Piece ? block.Second : block.First) & ProsperoHalfKind.Stored) != 0;
            destination.Write(block.Data);
            place += block.Data.Length;
        });
        Write((int)count, place, ProsperoHalfKind.None);

        Span<byte> header = tables;
        BinaryPrimitives.WriteUInt32LittleEndian(header, ProsperoCompressedPfsFile.Magic);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x04..], 2);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x08..], isLastStored ? 6u : 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x0C..], Piece);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x10..], ProsperoCompressedPfsFile.OldTableAlignment);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x14..], (uint)count);
        BinaryPrimitives.WriteInt64LittleEndian(header[0x18..], blocks.Length);
        BinaryPrimitives.WriteInt64LittleEndian(header[0x20..], place);
        WriteParameters(header[0x28..], level);
        BinaryPrimitives.WriteInt64LittleEndian(header[0x30..], Table);
        BinaryPrimitives.WriteInt64LittleEndian(header[0x40..], dataStart);
        Revision.AsSpan(0, ProsperoCompressedPfsFile.OldRevisionSize).CopyTo(header[ProsperoCompressedPfsFile.OldRevisionOffset..]);
        return tables;

        void Write(int number, long at, ProsperoHalfKind kind)
            => BinaryPrimitives.WriteUInt64LittleEndian(tables.AsSpan(Table + (number * sizeof(ulong))), (ulong)at | ((ulong)(ProsperoBlockCodec.ToContainerFlags(kind) & 7) << 61));
    }

    // ---- Both versions ----

    private static void WriteParameters(Span<byte> field, int level)
    {
        field[0] = (byte)ProsperoCompressionAlgorithm.Kraken;
        field[1] = (byte)level;
        field[2] = (byte)ProsperoPfsCompressionConstants.KrakenWindowBits;
    }

    private static long Align(long value, long alignment) => (value + alignment - 1) & ~(alignment - 1);

    /// <summary>The blocks of the data. They are read and written in their order and packed on several threads.</summary>
    private sealed class Blocks(Stream source, long length, int blockSize, int threads, Func<byte[], ProsperoPackedBlock> pack)
    {
        public long Length => length;

        public int BlockSize => blockSize;

        public int Count { get; } = checked((int)((length + blockSize - 1) / blockSize));

        /// <param name="prepare">Gets each block and its number, and returns the bytes to pack. Runs on several threads.</param>
        /// <param name="write">Gets each packed block, its number and its size before it was packed, one after the other.</param>
        public void Pack(Func<byte[], int, byte[]> prepare, Action<ProsperoPackedBlock, int, int> write)
        {
            var data = new byte[threads][];
            var packed = new ProsperoPackedBlock[threads];
            for (int first = 0; first < Count; first += threads)
            {
                int count = Math.Min(threads, Count - first);
                for (int i = 0; i < count; i++)
                {
                    data[i] = new byte[Math.Min(blockSize, length - ((long)(first + i) * blockSize))];
                    source.ReadExactly(data[i]);
                }
                ParallelWork.Run(count, threads, i => packed[i] = pack(prepare(data[i], first + i)));
                for (int i = 0; i < count; i++)
                    write(packed[i], first + i, data[i].Length);
            }
        }
    }
}
