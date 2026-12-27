// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Writes PFSC containers with zlib blocks. Blocks that do not get smaller are stored as they are.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;

namespace LibProsperoPkg.PFS;

/// <summary>The settings for a container.</summary>
public sealed class ProsperoPfscEncoderOptions
{
    /// <summary>The size of a block: a power of two between 4 KiB and 2 MiB.</summary>
    public int BlockSize { get; set; } = 0x10000;

    /// <summary>The level of zlib.</summary>
    public CompressionLevel CompressionLevel { get; set; } = CompressionLevel.SmallestSize;

    /// <summary>A block is only packed when it gets smaller by so many percent.</summary>
    public int ThresholdGain { get; set; } = 0;

    /// <summary>Smaller files are not put into a container.</summary>
    public long MinCompressSize { get; set; } = 0;

    /// <summary>Checks the values.</summary>
    /// <exception cref="ArgumentException">A value is not allowed.</exception>
    public void Validate()
    {
        if (BlockSize < 0x1000 || BlockSize > 0x200000)
            throw new ArgumentOutOfRangeException(nameof(BlockSize), BlockSize, "The block size must be between 4096 and 2097152.");
        if ((BlockSize & (BlockSize - 1)) != 0)
            throw new ArgumentException("The block size must be a power of two.", nameof(BlockSize));
        if (ThresholdGain < 0 || ThresholdGain > 100)
            throw new ArgumentOutOfRangeException(nameof(ThresholdGain), ThresholdGain, "The percentage must be between 0 and 100.");
        if (MinCompressSize < 0)
            throw new ArgumentOutOfRangeException(nameof(MinCompressSize), MinCompressSize, "The smallest size cannot be negative.");
    }
}

/// <summary>What <see cref="ProsperoPfscEncoder"/> wrote.</summary>
public sealed class ProsperoPfscEncodeStats
{
    /// <summary>The size of the data before it was packed.</summary>
    public long RawSize { get; init; }
    /// <summary>The size of the container.</summary>
    public long EncodedSize { get; init; }
    /// <summary>The number of blocks.</summary>
    public long BlockCount { get; init; }
    /// <summary>The number of blocks that got smaller.</summary>
    public long CompressedBlocks { get; init; }
    /// <summary>True when the data is not in a container, because it would not get smaller.</summary>
    public bool StoredRaw { get; init; }
    /// <summary>The saved space in percent.</summary>
    public double GainPercent => RawSize == 0 ? 0.0 : (RawSize - EncodedSize) / (double)RawSize * 100.0;
}

/// <summary>Writes containers. <see cref="ProsperoPfscReader"/> reads them.</summary>
public static class ProsperoPfscEncoder
{
    /// <summary>The first four bytes.</summary>
    public const uint Magic = 0x43534650;

    // The header has a fixed size. Only a very long list of blocks makes it longer.
    private const int BlockOffsetsOffset = 0x400;
    private const int InitialDataOffset = 0x10000;
    private const int OffsetEntrySize = 8;
    private const int Unk8 = 6;

    /// <summary>The size of the header with the list of the blocks.</summary>
    public static long HeaderSize(long blockCount, int blockSize)
    {
        if (blockCount < 0) throw new ArgumentOutOfRangeException(nameof(blockCount));
        long pointerTable = (blockCount + 1) * (long)OffsetEntrySize;
        long capacity = InitialDataOffset - BlockOffsetsOffset;
        long extra = Math.Max(0, pointerTable - capacity);
        long extraBlocks = extra > 0 ? (extra + blockSize - 1) / blockSize : 0;
        return InitialDataOffset + extraBlocks * (long)blockSize;
    }

    /// <summary>Packs data in memory. Data that does not get smaller comes back as it is, see <see cref="ProsperoPfscEncodeStats.StoredRaw"/>.</summary>
    public static byte[] Encode(byte[] raw, ProsperoPfscEncoderOptions? options, out ProsperoPfscEncodeStats stats)
    {
        ArgumentNullException.ThrowIfNull(raw);
        using var input = new MemoryStream(raw, writable: false);
        using var output = new MemoryStream();
        stats = Encode(input, raw.Length, output, options);
        return stats.StoredRaw ? raw : output.ToArray();
    }

    /// <summary>Packs a stream. Only a few blocks are in memory at the same time.</summary>
    /// <param name="input">The data. It has to allow other places.</param>
    /// <param name="length">The number of bytes to read.</param>
    /// <param name="output">Gets the container. It has to allow other places, because the header is written at the end.</param>
    /// <param name="options">The settings, or null for the default ones.</param>
    /// <param name="progress">Gets the number of finished bytes.</param>
    public static ProsperoPfscEncodeStats Encode(Stream input, long length, Stream output, ProsperoPfscEncoderOptions? options = null, Action<long>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
        options ??= new ProsperoPfscEncoderOptions();
        options.Validate();
        if (!output.CanSeek)
            throw new ArgumentException("Output stream must be seekable.", nameof(output));

        int blockSize = options.BlockSize;

        // Small data is copied as it is.
        if (length == 0 || length < options.MinCompressSize)
        {
            CopyExact(input, output, length);
            return new ProsperoPfscEncodeStats
            {
                RawSize = length,
                EncodedSize = length,
                BlockCount = 0,
                CompressedBlocks = 0,
                StoredRaw = true,
            };
        }

        if (!input.CanSeek)
            throw new ArgumentException("Input stream must be seekable.", nameof(input));
        long blockCount = (length + blockSize - 1) / blockSize;
        long headerSize = HeaderSize(blockCount, blockSize);
        long outStart = output.Position, inStart = input.Position;

        var offsets = new long[blockCount + 1];
        offsets[0] = headerSize;

        output.Position = outStart + headerSize;

        // The blocks are read and written in their order and packed on all threads.
        int threads = Environment.ProcessorCount;
        var blocks = new byte[threads][];
        var packed = new byte[threads][];
        long compressedBlocks = 0;
        long produced = 0;
        for (long first = 0; first < blockCount; first += threads)
        {
            int count = (int)Math.Min(threads, blockCount - first);
            for (int i = 0; i < count; i++)
            {
                // The last block is filled up with zeros.
                blocks[i] = new byte[blockSize];
                input.ReadExactly(blocks[i], 0, (int)Math.Min(blockSize, length - ((first + i) * blockSize)));
            }
            ParallelWork.Run(count, threads, i => packed[i] = Deflate(blocks[i], options.CompressionLevel));
            for (int i = 0; i < count; i++)
            {
                double gain = (blockSize - packed[i].Length) / (double)blockSize * 100.0;
                bool isPacked = packed[i].Length < blockSize && gain >= options.ThresholdGain;
                byte[] block = isPacked ? packed[i] : blocks[i];
                output.Write(block);
                offsets[first + i + 1] = offsets[first + i] + block.Length;
                compressedBlocks += isPacked ? 1 : 0;
            }
            produced = Math.Min(length, (first + count) * blockSize);
            progress?.Invoke(produced);
        }

        long encodedSize = offsets[blockCount];

        // Without a gain the data is copied as it is.
        if (compressedBlocks == 0 || encodedSize >= length)
        {
            output.Position = outStart;
            output.SetLength(outStart);
            input.Position = inStart;
            CopyExact(input, output, length);
            return new ProsperoPfscEncodeStats
            {
                RawSize = length,
                EncodedSize = length,
                BlockCount = blockCount,
                CompressedBlocks = 0,
                StoredRaw = true,
            };
        }

        output.Position = outStart;
        WriteHeader(output, blockSize, headerSize, blockCount, offsets);
        output.Position = outStart + encodedSize;
        output.SetLength(outStart + encodedSize);

        return new ProsperoPfscEncodeStats
        {
            RawSize = length,
            EncodedSize = encodedSize,
            BlockCount = blockCount,
            CompressedBlocks = compressedBlocks,
            StoredRaw = false,
        };
    }

    private static void WriteHeader(Stream s, int blockSize, long headerSize, long blockCount, IReadOnlyList<long> offsets)
    {
        var start = s.Position;
        s.WriteUInt32LE(Magic);     // 0x00 : 'PFSC'
        s.WriteInt32LE(0);          // 0x04 : unk4 (always 0)
        s.WriteInt32LE(Unk8);       // 0x08 : unk8 (always 6)
        s.WriteInt32LE(blockSize);  // 0x0C : block size (32-bit)
        s.WriteInt64LE(blockSize);  // 0x10 : block size (64-bit)
        s.WriteInt64LE(BlockOffsetsOffset); // 0x18 : block offsets table pointer
        s.WriteInt64LE(headerSize); // 0x20 : data start offset
        s.WriteInt64LE(blockCount * (long)blockSize); // 0x28 : logical data length

        s.Position = start + BlockOffsetsOffset;
        for (long i = 0; i <= blockCount; i++)
            s.WriteInt64LE(offsets[(int)i]);
    }

    // A block is a zlib stream with its header of 2 bytes and its checksum.
    private static byte[] Deflate(byte[] data, CompressionLevel level)
    {
        using var ms = new MemoryStream(data.Length);
        using (var zs = new ZLibStream(ms, level, leaveOpen: true))
            zs.Write(data);
        return ms.ToArray();
    }

    private static int ReadUpTo(Stream s, byte[] buffer, int offset, int count)
    {
        int total = 0;
        while (total < count)
        {
            int n = s.Read(buffer, offset + total, count - total);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    private static void CopyExact(Stream input, Stream output, long count)
    {
        if (count <= 0) return;
        var buf = new byte[Math.Min(count, 1 << 20)];
        long remaining = count;
        while (remaining > 0)
        {
            int toRead = (int)Math.Min(remaining, buf.Length);
            int n = ReadUpTo(input, buf, 0, toRead);
            if (n == 0) throw new EndOfStreamException("The image is shorter than expected.");
            output.Write(buf, 0, n);
            remaining -= n;
        }
    }
}
