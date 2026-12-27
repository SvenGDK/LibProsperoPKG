// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads the PFS compression container ('PFSC'). All numbers are little-endian. The zlib image of
// ProsperoPfsc starts with the same four letters, but it has 0 as its version.
//
// Version 3 has blocks of any size up to 256 KiB:
//   0x04  version (3)                          0x18  size of the unpacked data
//   0x06  number of sections (7)               0x20  size of the container
//   0x08  largest block                        0x28  SHA3-256 of the header, the patterns, the blocks and their digests
//   0x10  algorithm, level, window bits        0x48  sections: number, place (48 bits), 2 bytes 0, size (48 bits)
// Sections:
//   1  20 bytes with the version of the packer
//   2  patterns for the order of bytes, 8 bytes each; the longer table with 12 patterns has the number 0x102
//   3  one entry of 16 bytes for each block and one for the end:
//        bits 0-43 place in the data, 44-47 pattern, 48-51 first half, 52-55 second half (see ProsperoHalfKind);
//        then bits 0-43 place in the unpacked data, 44-60 packed size of the first half - 1
//   4  SHA3-256 of each unpacked block
//   5  two check sums for each block
//   6  regions with their own pattern: size and in the highest four bits the pattern
//   7  the packed blocks
//
// Version 2 has pieces of 128 KiB:
//   0x08  2, or 6 when the last piece is stored   0x28  algorithm, level, window bits
//   0x0C  size of a piece                         0x30  place of the table
//   0x14  number of pieces                        0x40  place of the data
//   0x18  size of the unpacked data               0x78  16 bytes with the version of the packer
//   0x20  size of the container
// The table has 8 bytes for each piece and for the end: the place in the container, and in the highest three
// bits whether the piece is independent, has matches, and has difference literals. Two pieces are a block.
// Zeros fill the last piece up to its full size. The table is filled up to 32 bytes, too.
#nullable enable
using LibProsperoPkg.PFS.Compression.Oodle;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;

namespace LibProsperoPkg.PFS.Compression;

/// <summary>One block of a <see cref="ProsperoCompressedPfsFile"/>.</summary>
public readonly struct PfsBlock
{
    /// <summary>The zero-based block index.</summary>
    public int Index { get; init; }

    /// <summary>The place of the packed block in the container.</summary>
    public long CompressedOffset { get; init; }

    /// <summary>The packed size.</summary>
    public int CompressedSize { get; init; }

    /// <summary>The place of the block in the unpacked data.</summary>
    public long UncompressedOffset { get; init; }

    /// <summary>The unpacked size.</summary>
    public int UncompressedSize { get; init; }

    /// <summary>The SHA3-256 digest of the unpacked block. Containers of version 2 have none.</summary>
    public ReadOnlyMemory<byte> Hash { get; init; }

    /// <summary>The packed block, a part of the container in memory.</summary>
    public ReadOnlyMemory<byte> CompressedData { get; init; }

    /// <summary>True when the block is not packed.</summary>
    public bool IsStored => CompressedSize == UncompressedSize && DecodedSize == UncompressedSize;

    /// <summary>True when the block has two halves, because it is larger than 128 KiB.</summary>
    public bool IsMultiChunk => DecodedSize > ProsperoBlockCodec.HalfSize;

    /// <summary>The packed size of the first half. The second one has all other bytes.</summary>
    public int FirstChunkCompressedSize { get; init; }

    /// <summary>How the first half is stored.</summary>
    public ProsperoHalfKind First => ProsperoBlockCodec.FromContainerFlags(Flags & 0xF);

    /// <summary>How the second half is stored, if there is one.</summary>
    public ProsperoHalfKind Second => ProsperoBlockCodec.FromContainerFlags(Flags >> 4);

    /// <summary>The kinds of both halves as they are in a container of version 3: four bits for each half.</summary>
    public int Flags { get; init; }

    /// <summary>The order the bytes were brought into before the block was packed.</summary>
    public ProsperoPfsShufflePattern ShufflePattern { get; init; }

    /// <summary>The size with the zeros at the end of a container of version 2.</summary>
    internal int DecodedSize { get; init; }

    /// <summary>Unpacks the block.</summary>
    /// <param name="packed">The packed bytes.</param>
    /// <exception cref="InvalidDataException">The block is damaged.</exception>
    internal byte[] Unpack(ReadOnlySpan<byte> packed)
    {
        if (packed.Length != CompressedSize)
            throw new InvalidDataException($"Block {Index} is not complete.");
        byte[] data = new byte[DecodedSize];
        if (IsStored)
            packed.CopyTo(data);
        else if (KrakenDecoder.DecodeBlock(packed, Flags, FirstChunkCompressedSize, data) is var status and not KrakenDecodeStatus.Success)
            throw new InvalidDataException($"Block {Index} is damaged ({status}).");
        if (ShufflePattern != ProsperoPfsShufflePattern.None)
            data = ProsperoPfsShuffle.Deshuffle(data, ShufflePattern);
        return data.Length == UncompressedSize ? data : data[..UncompressedSize];
    }
}

/// <summary>A PFS compression container of version 2 or 3. See the file header.</summary>
public sealed class ProsperoCompressedPfsFile
{
    /// <summary>The first four bytes, 'P','F','S','C'.</summary>
    public const uint Magic = 0x43534650;

    internal const int HeaderSize = 0x48;
    internal const int EntrySize = 16;

    // Containers of version 2.
    internal const int PieceSize = ProsperoBlockCodec.HalfSize;
    internal const int OldTableOffset = 0x400;
    internal const int OldTableAlignment = 0x20;
    internal const int OldRevisionOffset = 0x78;
    internal const int OldRevisionSize = 16;

    internal const int MinHeaderSize = HeaderSize + EntrySize;
    private const int SizeField = 0x18;
    private const int TotalSizeField = 0x20;

    private const int RevisionSection = 1;
    private const int PatternSection = 2;
    private const int BlockSection = 3;
    private const int DigestSection = 4;
    private const int DataSection = 7;

    private const ulong PlaceMask = 0xFFFFFFFFFFF;

    private readonly ReadOnlyMemory<byte> _buffer;
    private (int Offset, int Size) _patterns, _boundaries, _digests;

    private ProsperoCompressedPfsFile(ReadOnlyMemory<byte> buffer) => _buffer = buffer;

    /// <summary>The version of the container.</summary>
    public ProsperoPfsCompressionFormat Version { get; private init; }

    /// <summary>The algorithm, always <see cref="ProsperoCompressionAlgorithm.Kraken"/> for a PS5.</summary>
    public ProsperoCompressionAlgorithm Algorithm { get; private init; }

    /// <summary>The level the data was packed with, -4 to 9. The usual one is 7.</summary>
    public int CompressionLevel { get; private init; }

    /// <summary>The number of bits for the distance of matches, usually 18.</summary>
    public int WindowBits { get; private init; }

    /// <summary>The size of the largest block, 256 KiB. In containers with regions some blocks are smaller.</summary>
    public int BlockSize { get; private init; }

    /// <summary>The size of the unpacked data.</summary>
    public long UncompressedSize { get; private init; }

    /// <summary>The size of the container.</summary>
    public long TotalCompressedSize { get; private init; }

    /// <summary>The digest of the header and the tables. Containers of version 2 have none.</summary>
    public ReadOnlyMemory<byte> FileDigest { get; private init; }

    /// <summary>The version of the packer: 20 bytes, or 16 in containers of version 2.</summary>
    public ReadOnlyMemory<byte> GitHash { get; private init; }

    /// <summary>The place where the packed blocks start.</summary>
    public long DataOffset { get; private init; }

    /// <summary>All blocks in their order.</summary>
    public IReadOnlyList<PfsBlock> Blocks { get; private init; } = [];

    /// <summary>
    /// Compares the digest of the header and the tables. Containers of version 2 have no digest, so nothing
    /// can be wrong there and the result is true.
    /// </summary>
    public bool VerifyFileDigest()
    {
        if (Version == ProsperoPfsCompressionFormat.Version2)
            return true;
        ReadOnlySpan<byte> span = _buffer.Span;
        return ProsperoPfsDigest.VerifyFileDigest(
            span.Slice(0x08, ProsperoPfsDigest.FileDigestHeaderParamsLength),
            span.Slice(_patterns.Offset, _patterns.Size),
            span.Slice(_boundaries.Offset, _boundaries.Size),
            span.Slice(_digests.Offset, _digests.Size),
            FileDigest.Span);
    }

    /// <summary>Unpacks the whole container.</summary>
    /// <exception cref="InvalidDataException">A block is damaged.</exception>
    /// <exception cref="NotSupportedException">
    /// The data is too large for one array. <see cref="ProsperoCompressedPfsImage.UnpackFile"/> writes it to a file.
    /// </exception>
    public byte[] Decompress()
    {
        if (UncompressedSize > Array.MaxLength)
            throw new NotSupportedException($"The unpacked data has {UncompressedSize:N0} bytes, which is too much for one array.");
        byte[] output = new byte[UncompressedSize];
        ParallelWork.Run(Blocks.Count, -1, i => Blocks[i].Unpack(Blocks[i].CompressedData.Span).CopyTo(output, Blocks[i].UncompressedOffset));
        return output;
    }

    /// <summary>True when the data starts with a container of version 2 or 3.</summary>
    public static bool IsPfsCompressed(ReadOnlySpan<byte> data)
        => data.Length >= MinHeaderSize && BinaryPrimitives.ReadUInt32LittleEndian(data) == Magic
            && BinaryPrimitives.ReadUInt16LittleEndian(data[0x04..]) is 2 or 3;

    /// <summary>Reads a container.</summary>
    /// <exception cref="InvalidDataException">The data is not a valid container.</exception>
    public static ProsperoCompressedPfsFile Parse(byte[] buffer)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        return Parse(buffer.AsMemory());
    }

    /// <inheritdoc cref="Parse(byte[])"/>
    public static ProsperoCompressedPfsFile Parse(ReadOnlyMemory<byte> buffer) => Parse(buffer, buffer.Length);

    /// <summary>
    /// Reads the header and the tables only. <see cref="PfsBlock.CompressedData"/> is empty, the blocks have to
    /// be read from their place in the container.
    /// </summary>
    /// <param name="container">The container.</param>
    /// <param name="size">Its size.</param>
    /// <exception cref="InvalidDataException">The data is not a valid container.</exception>
    internal static ProsperoCompressedPfsFile ParseTables(IMemoryReader container, long size)
    {
        byte[] head = new byte[Math.Min(size, OldTableOffset)];
        container.Read(0, head, 0, head.Length);
        CheckHeader(head);
        long end = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(0x04)) == 2
            ? BinaryPrimitives.ReadInt64LittleEndian(head.AsSpan(0x40))
            : ReadSections(head).TryGetValue(DataSection, out var data) ? data.Offset : size;
        if (end < MinHeaderSize || end > Math.Min(size, Array.MaxLength))
            throw new InvalidDataException("The header of the compression container is damaged.");
        byte[] tables = new byte[end];
        container.Read(0, tables, 0, tables.Length);
        return Parse(tables, size);
    }

    /// <param name="buffer">The container, or its part in front of the packed blocks.</param>
    /// <param name="size">Size of the complete container.</param>
    private static ProsperoCompressedPfsFile Parse(ReadOnlyMemory<byte> buffer, long size)
    {
        ReadOnlySpan<byte> span = buffer.Span;
        CheckHeader(span);
        long unpacked = BinaryPrimitives.ReadInt64LittleEndian(span[SizeField..]);
        if (unpacked < 0)
            throw new InvalidDataException("The header of the compression container is damaged.");
        return BinaryPrimitives.ReadUInt16LittleEndian(span[0x04..]) == 2
            ? ParseOld(buffer, size, unpacked)
            : ParseNew(buffer, size, unpacked);
    }

    private static void CheckHeader(ReadOnlySpan<byte> data)
    {
        if (!IsPfsCompressed(data))
            throw new InvalidDataException("This is not a PFS compression container of version 2 or 3.");
    }

    // ---- Version 3 ----

    private static ProsperoCompressedPfsFile ParseNew(ReadOnlyMemory<byte> buffer, long size, long unpacked)
    {
        ReadOnlySpan<byte> span = buffer.Span;
        Dictionary<int, (long Offset, long Size)> sections = ReadSections(span);
        (int Offset, int Size) boundaries = Find(BlockSection, span.Length), digests = Find(DigestSection, span.Length), revision = Find(RevisionSection, span.Length);
        if (boundaries.Size < EntrySize || !sections.TryGetValue(DataSection, out var data))
            throw new InvalidDataException("The compression container has no block table.");

        return new ProsperoCompressedPfsFile(buffer)
        {
            Version = ProsperoPfsCompressionFormat.Version3,
            Algorithm = (ProsperoCompressionAlgorithm)span[0x10],
            CompressionLevel = (sbyte)span[0x11],
            WindowBits = span[0x12],
            BlockSize = ProsperoBlockCodec.BlockSize < BinaryPrimitives.ReadUInt32LittleEndian(span[0x08..])
                ? throw new InvalidDataException("The blocks of the compression container are too large.")
                : BinaryPrimitives.ReadInt32LittleEndian(span[0x08..]),
            UncompressedSize = unpacked,
            TotalCompressedSize = BinaryPrimitives.ReadInt64LittleEndian(span[TotalSizeField..]),
            FileDigest = buffer.Slice(0x28, ProsperoPfsDigest.DigestLength),
            GitHash = buffer.Slice(revision.Offset, revision.Size),
            DataOffset = data.Offset,
            Blocks = ReadBlocks(buffer, size, unpacked, boundaries, digests, data.Offset),
            _patterns = Find(PatternSection, span.Length),
            _boundaries = boundaries,
            _digests = digests,
        };

        (int Offset, int Size) Find(int number, int length)
            => sections.TryGetValue(number, out var section) && InRange(length, section.Offset, section.Size) ? ((int)section.Offset, (int)section.Size) : (0, 0);
    }

    /// <summary>The high byte of a section number is a version of its content and is left out here.</summary>
    private static Dictionary<int, (long Offset, long Size)> ReadSections(ReadOnlySpan<byte> span)
    {
        var sections = new Dictionary<int, (long, long)>();
        int count = BinaryPrimitives.ReadUInt16LittleEndian(span[0x06..]);
        for (int i = 0; i < count && HeaderSize + ((i + 1) * EntrySize) <= span.Length; i++)
        {
            ReadOnlySpan<byte> entry = span.Slice(HeaderSize + (i * EntrySize), EntrySize);
            sections[entry[0]] = (Place(entry[2..]), Place(entry[10..]));
        }
        return sections;

        static long Place(ReadOnlySpan<byte> field) => BinaryPrimitives.ReadUInt32LittleEndian(field) | ((long)BinaryPrimitives.ReadUInt16LittleEndian(field[4..]) << 32);
    }

    private static PfsBlock[] ReadBlocks(
        ReadOnlyMemory<byte> buffer, long size, long unpacked, (int Offset, int Size) table, (int Offset, int Size) digests, long dataOffset)
    {
        ReadOnlySpan<byte> entries = buffer.Span.Slice(table.Offset, table.Size);
        var blocks = new PfsBlock[(entries.Length / EntrySize) - 1];
        long end = 0;
        for (int i = 0; i < blocks.Length; i++)
        {
            ulong first = Read(entries, i * 2), second = Read(entries, (i * 2) + 1);
            long packedAt = (long)(first & PlaceMask), unpackedAt = (long)(second & PlaceMask);
            long packedSize = (long)(Read(entries, (i * 2) + 2) & PlaceMask) - packedAt, unpackedSize = (long)(Read(entries, (i * 2) + 3) & PlaceMask) - unpackedAt;
            var pattern = (ProsperoPfsShufflePattern)((first >> 44) & 0xF);
            if (unpackedAt != end || packedSize is < 0 or > ProsperoBlockCodec.BlockSize || unpackedSize is < 0 or > ProsperoBlockCodec.BlockSize
                || !InRange(size, dataOffset + packedAt, packedSize) || !Enum.IsDefined(pattern))
            {
                throw new InvalidDataException($"Block {i} in the table of the compression container is damaged.");
            }
            end += unpackedSize;
            blocks[i] = new PfsBlock
            {
                Index = i,
                CompressedOffset = dataOffset + packedAt,
                CompressedSize = (int)packedSize,
                UncompressedOffset = unpackedAt,
                UncompressedSize = (int)unpackedSize,
                DecodedSize = (int)unpackedSize,
                Hash = digests.Size >= (i + 1) * ProsperoPfsDigest.DigestLength
                    ? buffer.Slice(digests.Offset + (i * ProsperoPfsDigest.DigestLength), ProsperoPfsDigest.DigestLength) : default,
                CompressedData = InRange(buffer.Length, dataOffset + packedAt, packedSize) ? buffer.Slice((int)(dataOffset + packedAt), (int)packedSize) : default,
                FirstChunkCompressedSize = (int)((second >> 44) & 0x1FFFF) + 1,
                Flags = (int)(first >> 48) & 0xFF,
                ShufflePattern = pattern,
            };
        }
        return end == unpacked ? blocks : throw new InvalidDataException("The blocks of the compression container do not have all of its data.");
    }

    // ---- Version 2 ----

    private static ProsperoCompressedPfsFile ParseOld(ReadOnlyMemory<byte> buffer, long size, long unpacked)
    {
        ReadOnlySpan<byte> span = buffer.Span;
        long table = span.Length < OldTableOffset ? -1 : BinaryPrimitives.ReadInt64LittleEndian(span[0x30..]);
        long count = (unpacked + PieceSize - 1) / PieceSize;
        if (count != BinaryPrimitives.ReadUInt32LittleEndian(span[0x14..]) || BinaryPrimitives.ReadUInt32LittleEndian(span[0x0C..]) != PieceSize
            || !InRange(span.Length, table, (count + 1) * sizeof(ulong)))
        {
            throw new InvalidDataException("The header of the compression container is damaged.");
        }

        ReadOnlySpan<byte> entries = span.Slice((int)table, (int)(count + 1) * sizeof(ulong));
        var blocks = new PfsBlock[(count + 1) / 2];
        for (int i = 0; i < blocks.Length; i++)
        {
            int piece = i * 2, pieces = (int)Math.Min(2, count - piece);
            (long start, int flags) = ReadPiece(entries, piece);
            (long middle, int second) = ReadPiece(entries, piece + 1);
            long end = pieces == 2 ? ReadPiece(entries, piece + 2).Place : middle;
            if (middle < start || end < middle || end - start > ProsperoBlockCodec.BlockSize || !InRange(size, start, end - start))
                throw new InvalidDataException($"Block {i} in the table of the compression container is damaged.");

            // A piece that is not packed has its full size.
            const int Stored = (int)ProsperoHalfKind.Stored;
            if (middle - start == PieceSize)
                flags |= Stored;
            if (pieces == 2)
                flags |= (end - middle == PieceSize ? second | Stored : second) << 4;
            blocks[i] = new PfsBlock
            {
                Index = i,
                CompressedOffset = start,
                CompressedSize = (int)(end - start),
                UncompressedOffset = (long)i * ProsperoBlockCodec.BlockSize,
                UncompressedSize = (int)Math.Min(ProsperoBlockCodec.BlockSize, unpacked - ((long)i * ProsperoBlockCodec.BlockSize)),
                DecodedSize = pieces * PieceSize,
                CompressedData = InRange(buffer.Length, start, end - start) ? buffer.Slice((int)start, (int)(end - start)) : default,
                FirstChunkCompressedSize = (int)(middle - start),
                Flags = flags,
            };
        }
        return new ProsperoCompressedPfsFile(buffer)
        {
            Version = ProsperoPfsCompressionFormat.Version2,
            Algorithm = (ProsperoCompressionAlgorithm)span[0x28],
            CompressionLevel = (sbyte)span[0x29],
            WindowBits = span[0x2A],
            BlockSize = ProsperoBlockCodec.BlockSize,
            UncompressedSize = unpacked,
            TotalCompressedSize = BinaryPrimitives.ReadInt64LittleEndian(span[TotalSizeField..]),
            GitHash = buffer.Slice(OldRevisionOffset, OldRevisionSize),
            DataOffset = BinaryPrimitives.ReadInt64LittleEndian(span[0x40..]),
            Blocks = blocks,
        };
    }

    /// <summary>The place of a piece and its kind in the form of version 3.</summary>
    private static (long Place, int Flags) ReadPiece(ReadOnlySpan<byte> entries, int number)
    {
        ulong entry = Read(entries, number);
        return ((long)(entry & (ulong.MaxValue >> 3)), (int)(entry >> 61));
    }

    private static ulong Read(ReadOnlySpan<byte> entries, int number) => BinaryPrimitives.ReadUInt64LittleEndian(entries[(number * sizeof(ulong))..]);

    private static bool InRange(long length, long offset, long size) => offset >= 0 && size >= 0 && offset <= length && size <= length - offset;
}
