// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Packs files into PFSC containers with zlib blocks and unpacks them, see ProsperoPfscEncoder and ProsperoPfscReader.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.IO;
using System.IO.Compression;
using System.IO.MemoryMappedFiles;

namespace LibProsperoPkg.PFS;

/// <summary>The settings for a container.</summary>
public sealed class ProsperoPfscOptions
{
    /// <summary>The size of a block: a power of two between 4 KiB and 2 MiB.</summary>
    public int BlockSize { get; set; } = 0x10000;

    /// <summary>The level of zlib.</summary>
    public CompressionLevel CompressionLevel { get; set; } = CompressionLevel.SmallestSize;

    /// <summary>A block is only packed when it gets smaller by so many percent.</summary>
    public int ThresholdGain { get; set; } = 0;

    /// <summary>Smaller files are not put into a container.</summary>
    public long MinCompressSize { get; set; } = 0;

    internal ProsperoPfscEncoderOptions ToEncoderOptions() => new()
    {
        BlockSize = BlockSize,
        CompressionLevel = CompressionLevel,
        ThresholdGain = ThresholdGain,
        MinCompressSize = MinCompressSize,
    };
}

/// <summary>What <see cref="ProsperoPfsc"/> wrote.</summary>
public sealed class ProsperoPfscResult
{
    /// <summary>The path of the new file.</summary>
    public required string OutputPath { get; init; }

    /// <summary>The size of the data before it was packed.</summary>
    public required long RawSize { get; init; }

    /// <summary>The size of the new file.</summary>
    public required long EncodedSize { get; init; }

    /// <summary>True when the new file is only a copy, because the data would not get smaller.</summary>
    public required bool StoredRaw { get; init; }

    /// <summary>The saved space in percent.</summary>
    public double GainPercent => RawSize == 0 ? 0.0 : (RawSize - EncodedSize) / (double)RawSize * 100.0;
}

/// <summary>Packs and unpacks files. See the file header.</summary>
public static class ProsperoPfsc
{
    /// <summary>Packs a file.</summary>
    /// <param name="inputImagePath">The file.</param>
    /// <param name="outputPath">Path of the new container.</param>
    /// <param name="options">The settings, or null for the default ones.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <returns>The sizes of the container.</returns>
    public static ProsperoPfscResult PackFile(
        string inputImagePath, string outputPath, ProsperoPfscOptions? options = null, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputImagePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        if (!File.Exists(inputImagePath))
            throw new FileNotFoundException("The image does not exist.", inputImagePath);

        options ??= new ProsperoPfscOptions();
        var log = logger ?? (_ => { });
        long length = InputFile.SizeOf(inputImagePath);

        OutputFile.ThrowIfSource(outputPath, inputImagePath);

        log($"Packing {Path.GetFileName(inputImagePath)} ({length:N0} bytes)...");

        ProsperoPfscEncodeStats stats;
        using (var input = File.OpenRead(inputImagePath))
        using (var output = new OutputFile(outputPath))
        {
            long reported = -1;
            stats = ProsperoPfscEncoder.Encode(input, length, output.Stream, options.ToEncoderOptions(), produced =>
            {
                // One message for each percent.
                long pct = length == 0 ? 100 : produced * 100 / length;
                if (pct != reported) { reported = pct; log($"  {pct,3}%"); }
            });
            output.Commit();
        }

        if (stats.StoredRaw)
            log("The image did not get smaller, so it is stored as it is.");
        else
            log($"Done: {stats.EncodedSize:N0} bytes, {stats.GainPercent:F1} % saved.");

        return new ProsperoPfscResult
        {
            OutputPath = outputPath,
            RawSize = stats.RawSize,
            EncodedSize = stats.EncodedSize,
            StoredRaw = stats.StoredRaw,
        };
    }

    /// <summary>Unpacks a container.</summary>
    /// <param name="pfscPath">The container.</param>
    /// <param name="outputPath">Path of the new file.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <returns>The size of the new file.</returns>
    public static long Unpack(string pfscPath, string outputPath, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pfscPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        if (!File.Exists(pfscPath))
            throw new FileNotFoundException("The container does not exist.", pfscPath);
        if (!IsPfsc(pfscPath))
            throw new InvalidDataException("This is not a PFSC container.");

        var log = logger ?? (_ => { });
        OutputFile.ThrowIfSource(outputPath, pfscPath);

        long written = 0;
        using (var mmf = MemoryMappedFile.CreateFromFile(pfscPath, FileMode.Open, mapName: null, capacity: 0, MemoryMappedFileAccess.Read))
        using (var va = mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read))
        using (var reader = new ProsperoPfscReader(va))
        using (var output = new OutputFile(outputPath))
        {
            long total = reader.DataLength;
            var buf = new byte[reader.SectorSize];
            long pos = 0;
            while (pos < total)
            {
                int toRead = (int)Math.Min(buf.Length, total - pos);
                reader.Read(pos, buf, 0, toRead);
                output.Stream.Write(buf, 0, toRead);
                pos += toRead;
                written += toRead;
            }
            output.Commit();
        }

        log($"Unpacked {written:N0} bytes to {Path.GetFileName(outputPath)}.");
        return written;
    }

    /// <summary>True when the file is a container with zlib blocks.</summary>
    public static bool IsPfsc(string path)
    {
        using var s = File.OpenRead(path);
        Span<byte> start = stackalloc byte[8];
        // 'P','F','S','C' and 0. The other containers with this name have their version there.
        return s.ReadAtLeast(start, start.Length, throwOnEndOfStream: false) == start.Length && start.SequenceEqual("PFSC\0\0\0\0"u8);
    }
}
