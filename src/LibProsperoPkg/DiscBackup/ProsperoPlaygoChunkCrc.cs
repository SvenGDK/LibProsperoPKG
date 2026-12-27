// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads and checks app.crc of a disc backup and playgo-chunk.crc of a package: a CRC-32C for every 64 KiB. Both cover the
// first block, the image and the container. Installation data behind them has no checksums here.

using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.DiscBackup;

/// <summary>The checksums of a package, one for every 64 KiB.</summary>
public sealed class ProsperoPlaygoChunkCrc
{
    /// <summary>The size of the data for a checksum.</summary>
    public const int ChunkSize = 0x10000;

    /// <summary>The number of parts that are read at once.</summary>
    private const int ChunksAtOnce = 16;

    private readonly uint[] _crcs;

    private ProsperoPlaygoChunkCrc(uint[] crcs) => _crcs = crcs;

    /// <summary>The checksums.</summary>
    public IReadOnlyList<uint> ChunkCrcs => _crcs;

    /// <summary>The number of checksums.</summary>
    public int Count => _crcs.Length;

    /// <summary>A checksum by its number.</summary>
    public uint this[int index] => _crcs[index];

    /// <summary>Reads the checksums, 4 bytes each.</summary>
    /// <exception cref="InvalidDataException">The size is not a multiple of 4.</exception>
    public static ProsperoPlaygoChunkCrc Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length % sizeof(uint) != 0)
            throw new InvalidDataException("The file with the checksums is damaged. Its size is not a multiple of 4.");

        var crcs = new uint[data.Length / sizeof(uint)];
        for (int i = 0; i < crcs.Length; i++)
            crcs[i] = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i * sizeof(uint), sizeof(uint)));
        return new ProsperoPlaygoChunkCrc(crcs);
    }

    /// <summary>Reads a file with checksums.</summary>
    public static ProsperoPlaygoChunkCrc Read(string path) => Parse(File.ReadAllBytes(path));

    /// <summary>Compares a package with the checksums. It stops at the first wrong part.</summary>
    /// <param name="package">The package. It is read from its current place.</param>
    /// <param name="mismatchChunk">The number of the first wrong part, or -1.</param>
    /// <param name="progress">Gets the number of checked bytes.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>True when all checksums are right.</returns>
    public bool VerifyPackage(Stream package, out int mismatchChunk, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        mismatchChunk = FindMismatches(package, null, progress, cancellationToken).DefaultIfEmpty(-1).First();
        return mismatchChunk < 0;
    }

    /// <summary>Compares a package with the checksums and copies it on the way.</summary>
    /// <param name="package">The package. It is read from its current place.</param>
    /// <param name="copy">Gets everything in front of the first wrong part, or null.</param>
    /// <param name="progress">Gets the number of checked bytes.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>The numbers of the wrong parts. Parts that are missing are wrong.</returns>
    internal IEnumerable<int> FindMismatches(Stream package, Stream? copy, IProgress<long>? progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(package);
        byte[] buffer = new byte[ChunksAtOnce * ChunkSize];
        long done = 0;
        for (int first = 0; first < _crcs.Length; first += ChunksAtOnce)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count = Math.Min(ChunksAtOnce, _crcs.Length - first), size = package.ReadAtLeast(buffer.AsSpan(0, count * ChunkSize), count * ChunkSize, throwOnEndOfStream: false);
            for (int i = 0; i < count; i++)
            {
                ReadOnlyMemory<byte> part = buffer.AsMemory(Math.Min(i * ChunkSize, size)..Math.Min((i + 1) * ChunkSize, size));
                if (part.Length > 0 && ProsperoCrc32C.Compute(part.Span) == _crcs[first + i])
                {
                    copy?.Write(part.Span);
                    continue;
                }
                copy = null;
                yield return first + i;
            }
            progress?.Report(done += size);
        }
    }
}
