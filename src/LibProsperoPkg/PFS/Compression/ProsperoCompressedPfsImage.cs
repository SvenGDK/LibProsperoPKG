// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Packs complete files into PFS compression containers and unpacks them again. ProsperoCompressedPfsFile describes
// the containers. The zlib image of ProsperoPfsc starts with the same four letters but is another format.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.PFS.Compression;

/// <summary>What <see cref="ProsperoCompressedPfsImage"/> wrote.</summary>
public sealed class ProsperoCompressedPfsImageResult
{
    /// <summary>The path of the container, or null when it is in memory.</summary>
    public string? OutputPath { get; init; }

    /// <summary>The size of the data before it was packed.</summary>
    public required long RawSize { get; init; }

    /// <summary>The size of the container.</summary>
    public required long EncodedSize { get; init; }

    /// <summary>The size of a block before it was packed.</summary>
    public required int BlockSize { get; init; }

    /// <summary>The number of blocks.</summary>
    public required int BlockCount { get; init; }

    /// <summary>The number of blocks that got smaller. All others are stored as they are.</summary>
    public required int CompressedBlocks { get; init; }

    /// <summary>True when no block got smaller.</summary>
    public bool StoredRaw => CompressedBlocks == 0;

    /// <summary>The saved space in percent. It is negative when the container is larger than the data.</summary>
    public double GainPercent => RawSize == 0 ? 0.0 : (RawSize - EncodedSize) / (double)RawSize * 100.0;
}

/// <summary>Packs files into PFSC containers with Kraken blocks and unpacks them. <see cref="LibProsperoPkg.PFS.ProsperoPfsc"/> has the ones with zlib blocks.</summary>
public static class ProsperoCompressedPfsImage
{
    /// <summary>The usual size of a block, 256 KiB. It is also the largest one.</summary>
    public const int DefaultBlockSize = ProsperoCompressedPfsFileWriter.DefaultBlockSize;

    /// <summary>The usual level in the header.</summary>
    public const int DefaultLevel = 7;

    /// <summary>Packs a stream. Neither the data nor the container has to be in memory.</summary>
    /// <param name="destination">Gets the container at its current place. It has to allow other places.</param>
    /// <param name="source">The data. It is read once.</param>
    /// <param name="sourceLength">The number of bytes to read.</param>
    /// <param name="level">The level in the header. The result does not depend on it.</param>
    /// <param name="blockSize">The size of a block.</param>
    public static void PackTo(Stream destination, Stream source, long sourceLength,
        int level = DefaultLevel, int blockSize = DefaultBlockSize)
        => ProsperoCompressedPfsFileWriter.WriteCompressed(destination, source, sourceLength, level, blockSize);

    /// <summary>Packs data in memory.</summary>
    /// <param name="image">The data.</param>
    /// <param name="level">The level in the header. The result does not depend on it.</param>
    /// <param name="blockSize">The size of a block.</param>
    /// <returns>The container.</returns>
    public static byte[] Pack(ReadOnlySpan<byte> image, int level = DefaultLevel, int blockSize = DefaultBlockSize)
        => ProsperoCompressedPfsFileWriter.WriteCompressed(image, level, blockSize);

    /// <summary>Puts data into a container without packing it.</summary>
    /// <param name="image">The data.</param>
    /// <param name="level">The level in the header.</param>
    /// <param name="blockSize">The size of a block.</param>
    /// <returns>The container.</returns>
    public static byte[] PackStored(ReadOnlySpan<byte> image, int level = DefaultLevel, int blockSize = DefaultBlockSize)
        => ProsperoCompressedPfsFileWriter.WriteStored(image, level, blockSize);

    /// <summary>Packs a file.</summary>
    /// <param name="inputImagePath">The file.</param>
    /// <param name="outputPath">Path of the new container.</param>
    /// <param name="level">The level in the header. The result does not depend on it.</param>
    /// <param name="blockSize">The size of a block.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <returns>The sizes of the container.</returns>
    public static ProsperoCompressedPfsImageResult PackFile(
        string inputImagePath,
        string outputPath,
        int level = DefaultLevel,
        int blockSize = DefaultBlockSize,
        Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputImagePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(blockSize);
        if (!File.Exists(inputImagePath))
            throw new FileNotFoundException("The image does not exist.", inputImagePath);

        var log = logger ?? (_ => { });
        long length = InputFile.SizeOf(inputImagePath);

        OutputFile.ThrowIfSource(outputPath, inputImagePath);

        log($"Packing {Path.GetFileName(inputImagePath)} ({length:N0} bytes)...");

        ProsperoCompressedPfsFile? tables = null;
        using (var source = new FileStream(inputImagePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
        using (var destination = new OutputFile(outputPath))
        {
            ProsperoCompressedPfsFileWriter.WriteCompressed(destination.Stream, source, length, level, blockSize);
            if (length > 0)
                tables = ProsperoCompressedPfsFile.ParseTables(new Util.StreamReader(destination.Stream), destination.Stream.Length);
            destination.Commit();
        }

        var result = new ProsperoCompressedPfsImageResult
        {
            OutputPath = outputPath,
            RawSize = length,
            EncodedSize = new FileInfo(outputPath).Length,
            BlockSize = blockSize,
            BlockCount = tables?.Blocks.Count ?? 0,
            CompressedBlocks = tables?.Blocks.Count(block => !block.IsStored) ?? 0,
        };

        if (result.StoredRaw)
            log("The image did not get smaller, so it is stored as it is.");
        else
            log($"Done: {result.EncodedSize:N0} bytes, {result.GainPercent:F1} % saved.");

        return result;
    }

    /// <summary>Unpacks a container in memory.</summary>
    /// <param name="container">The container.</param>
    /// <returns>The data.</returns>
    public static byte[] Unpack(byte[] container)
    {
        ArgumentNullException.ThrowIfNull(container);
        return container.Length == 0 ? [] : ProsperoCompressedPfsFile.Parse(container).Decompress();
    }

    /// <summary>Unpacks a container into a file.</summary>
    /// <param name="inputPath">The container.</param>
    /// <param name="outputPath">Path of the new file.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <returns>The size of the new file.</returns>
    public static long UnpackFile(string inputPath, string outputPath, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        if (!File.Exists(inputPath))
            throw new FileNotFoundException("The container does not exist.", inputPath);

        var log = logger ?? (_ => { });
        OutputFile.ThrowIfSource(outputPath, inputPath);

        using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1);
        using var output = new OutputFile(outputPath);
        long size = 0;
        // An empty file has no container.
        if (input.Length > 0)
        {
            var container = new ProsperoCompressedPfsReader(new FileReader(input.SafeFileHandle, 0), input.Length);
            int threads = Environment.ProcessorCount;
            var blocks = new byte[threads][];
            for (int first = 0; first < container.Tables.Blocks.Count; first += threads)
            {
                int count = Math.Min(threads, container.Tables.Blocks.Count - first);
                ParallelWork.Run(count, threads, i => blocks[i] = container.Unpack(first + i));
                for (int i = 0; i < count; i++)
                    output.Stream.Write(blocks[i]);
            }
            size = container.Tables.UncompressedSize;
        }
        output.Commit();
        log($"Unpacked {size:N0} bytes to {Path.GetFileName(outputPath)}.");
        return size;
    }

    /// <summary>True when the data starts with a PFS compression container of version 2 or 3. The zlib PFSC has 0 as its version.</summary>
    public static bool IsPfsImage(ReadOnlySpan<byte> data) => ProsperoCompressedPfsFile.IsPfsCompressed(data);

    /// <summary>True when the file is a PFS compression container of version 2 or 3.</summary>
    public static bool IsPfsImageFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        using var file = File.OpenRead(path);
        Span<byte> head = stackalloc byte[ProsperoCompressedPfsFile.HeaderSize + ProsperoCompressedPfsFile.EntrySize];
        return IsPfsImage(head[..file.ReadAtLeast(head, head.Length, throwOnEndOfStream: false)]);
    }

    /// <summary>Packs data, unpacks it again and compares both.</summary>
    /// <param name="image">The data.</param>
    /// <param name="level">The level in the header.</param>
    /// <param name="blockSize">The size of a block.</param>
    /// <returns>True when nothing changed.</returns>
    public static bool ValidateRoundTrip(ReadOnlySpan<byte> image, int level = DefaultLevel, int blockSize = DefaultBlockSize)
    {
        return Unpack(Pack(image, level, blockSize)).AsSpan().SequenceEqual(image);
    }
}
