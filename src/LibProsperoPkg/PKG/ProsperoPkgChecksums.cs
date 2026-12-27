// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Compares a package with its own checksums to find damaged downloads and copies. They are at these places:
//
//   header of the container   0x140 hash of entry 0x01, 0x160 hash of all entries together, 0x440 hash of the superblock, 0x460 hash of
//                             the first block, 0xFE0 hash of the header itself
//   entry 0x01                a hash for every entry
//   imagedigs.dat             a hash for every 64 KiB of the image before it was encrypted, stored backwards
//   installation data         playgo-chunk.crc has a CRC-32C for every 64 KiB in front of the installation data
//
// All hashes are SHA3-256. Packages of the store have no installation data and an encrypted image, so nothing in them tells whether the
// image is right.
#nullable enable
using LibProsperoPkg.DiscBackup;
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.PKG;

/// <summary>Compares a package with its own checksums. See the file header.</summary>
internal sealed class ProsperoPkgChecksums
{
    private const int BlockSize = ProsperoPkgLayout.FihHeaderRegionSize, BlocksAtOnce = 64;
    private const int HashListHash = 0x140, BodyHash = 0x160, SuperblockHash = 0x440, FirstBlockHash = 0x460;

    private readonly Stream _file;
    private readonly ProsperoPkg _package;
    private readonly byte[] _header;

    /// <param name="file">The package.</param>
    /// <param name="package">Its headers. The container has to be complete.</param>
    public ProsperoPkgChecksums(Stream file, ProsperoPkg package) => (_file, _package, _header) = (file, package, ProsperoPkgReader.ReadContainerHeader(file, package));

    /// <summary>Checks everything.</summary>
    /// <param name="progress">Gets the number of checked bytes.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    public IEnumerable<ProsperoAcceptanceCheck> Check(IProgress<long>? progress, CancellationToken cancellationToken)
    {
        yield return CheckContainer();
        ProsperoPlaygoChunkCrc? checksums = null;
        if (_package.Type == ProsperoPkgType.FullDebug && _package.Length > _package.ContainerEnd)
            yield return CheckInstallationData(out checksums);
        if (_package.Fih is not null)
        {
            // The first block has the place of the image.
            ProsperoAcceptanceCheck first = CheckFirstBlock(checksums);
            yield return first;
            if (first.Status == ProsperoCheckStatus.Pass)
                yield return CheckImage(checksums, progress, cancellationToken);
        }
        progress?.Report(_package.Length);
    }

    private ProsperoAcceptanceCheck CheckContainer()
    {
        const string Name = "Entries of the container";
        if (!Matches(_header.AsSpan(..ProsperoImageDigests.PackageDigestOffset), ProsperoImageDigests.PackageDigestOffset))
            return Fail(Name, "The header of the container is damaged.");
        byte[] body = ProsperoPkgReader.ReadPart(_file, _package.ContainerOffset + (long)_package.Header!.BodyOffset, (long)_package.Header.BodySize);
        if (Matches(body, BodyHash))
            return Pass(Name, $"All {_package.Entries.Count} entries are right.");

        byte[] hashes = Read(_package.Entries.First(entry => entry.Id == ProsperoEntryId.Digests));
        if (!Matches(hashes, HashListHash) || hashes.Length < _package.Entries.Count * ProsperoSha3.DigestLength)
            return Fail(Name, "The list of the hashes is damaged.");
        string[] damaged =
        [
            .. _package.Entries.Where((entry, i) => entry.Id != ProsperoEntryId.Digests
                && !ProsperoSha3.Hash(Read(entry)).AsSpan().SequenceEqual(hashes.AsSpan(i * ProsperoSha3.DigestLength, ProsperoSha3.DigestLength)))
                .Select(entry => entry.Name ?? entry.Id.ToString()),
        ];
        return Fail(Name, damaged.Length == 0 ? "There is damaged data between the entries." : $"Damaged: {string.Join(", ", damaged)}.");

        // Encrypted entries are filled up to whole blocks of 16 bytes, and their hash covers all of them.
        byte[] Read(ProsperoPkgEntry entry) => ProsperoPkgReader.ReadPart(_file, _package.ContainerOffset + entry.DataOffset,
            entry.Encrypted ? (entry.DataSize + 15L) & ~15L : entry.DataSize);
    }

    /// <summary>Packages of version 2.6.0 of this library have another hash in the header, but the right checksum in the installation data.</summary>
    private ProsperoAcceptanceCheck CheckFirstBlock(ProsperoPlaygoChunkCrc? checksums)
    {
        byte[] block = ProsperoPkgReader.ReadPart(_file, 0, BlockSize);
        return Matches(block, FirstBlockHash) || (checksums?.Count > 0 && ProsperoCrc32C.Compute(block) == checksums[0]) ? Pass("First block", "The first 64 KiB of the package are right.")
            : Fail("First block", "The first 64 KiB of the package are damaged.");
    }

    /// <summary>The archive is not packed, so it has a checksum for each of its files.</summary>
    /// <param name="checksums">Gets the checksums of the package, or null when they are missing or damaged.</param>
    private ProsperoAcceptanceCheck CheckInstallationData(out ProsperoPlaygoChunkCrc? checksums)
    {
        const string Name = "Installation data";
        checksums = null;
        try
        {
            using var data = new ProsperoConcatStream([(_file, _package.ContainerEnd, _package.Length - _package.ContainerEnd)]);
            using var archive = new ZipArchive(data, ZipArchiveMode.Read);
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                byte[] file = new byte[Math.Min(entry.Length, data.Length)];
                using (Stream content = entry.Open())
                    content.ReadExactly(file);
                if (ProsperoSiArchive.Crc32(file) != entry.Crc32)
                    return Fail(Name, $"{entry.FullName} is damaged.");
                if (entry.Name == "playgo-chunk.crc")
                    checksums = ProsperoPlaygoChunkCrc.Parse(file);
            }
            return Pass(Name, $"All {archive.Entries.Count} files are right.");
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
        {
            return Fail(Name, "The data behind the container is damaged or not complete.");
        }
    }

    /// <summary>A block is right when one of the lists has its checksum.</summary>
    private ProsperoAcceptanceCheck CheckImage(ProsperoPlaygoChunkCrc? checksums, IProgress<long>? progress, CancellationToken cancellationToken)
    {
        const string Name = "Data of the image";
        int first = (int)(_package.Fih!.PfsImageOffset / BlockSize), count = (int)(_package.ContainerOffset / BlockSize) - first;
        byte[]? digests = ReadDigests(count);
        if (checksums?.Count < first + count)
            checksums = null;

        // Other tools can write lists that do not fit. The one of the superblock tells, because the header has its hash, too.
        byte[] data = new byte[BlocksAtOnce * BlockSize];
        int superblock = (int)(_package.Fih.SuperblockOffset / BlockSize) - first;
        ReadOnlyMemory<byte> known = superblock >= 0 && superblock < count ? ReadBlocks(superblock, 1) : default;
        if (known.Length > 0 && Matches(known.Span, SuperblockHash))
        {
            if (checksums is not null && !HasChecksum(known.Span, superblock))
                checksums = null;
            if (digests is not null && !ProsperoOuterImageReader.HasDigest(known.Span, digests, superblock))
                digests = null;
        }
        if (checksums is null && digests is null)
        {
            return new ProsperoAcceptanceCheck
            {
                Name = Name, Status = ProsperoCheckStatus.NotChecked,
                Detail = _package.Fih.IsOfficial ? "The image is encrypted for the store. Only a console can check it." : "The package has no checksums for its image.",
            };
        }

        var damaged = new List<int>();
        for (int start = 0; start < count; start += BlocksAtOnce)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int size = Math.Min(BlocksAtOnce, count - start);
            ReadOnlyMemory<byte> blocks = ReadBlocks(start, size);
            bool[] isRight = new bool[size];
            ParallelWork.Run(size, Environment.ProcessorCount, i =>
            {
                ReadOnlySpan<byte> block = blocks.Span.Slice(i * BlockSize, BlockSize);
                isRight[i] = HasChecksum(block, start + i) || (digests is not null && ProsperoOuterImageReader.HasDigest(block, digests, start + i));
            }, cancellationToken);
            damaged.AddRange(Enumerable.Range(0, size).Where(i => !isRight[i]).Select(i => start + i));
            progress?.Report((long)(first + start + size) * BlockSize);
        }
        return damaged.Count == 0 ? Pass(Name, $"All {count:N0} blocks are right.")
            : Fail(Name, $"{damaged.Count:N0} of {count:N0} blocks are damaged. The first one is at 0x{(long)(first + damaged[0]) * BlockSize:X}.");

        bool HasChecksum(ReadOnlySpan<byte> block, int number) => checksums is not null && ProsperoCrc32C.Compute(block) == checksums[first + number];

        ReadOnlyMemory<byte> ReadBlocks(int number, int blocks)
        {
            _file.Position = (long)(first + number) * BlockSize;
            _file.ReadExactly(data, 0, blocks * BlockSize);
            return data.AsMemory(0, blocks * BlockSize);
        }
    }

    /// <summary>The hashes of all blocks, or null when they cannot be compared because the image is encrypted.</summary>
    private byte[]? ReadDigests(int blocks)
        => _package.HasPlainImage && _package.Entries.FirstOrDefault(entry => entry.Id == ProsperoEntryId.Imagedigs) is { Encrypted: false } list
            && list.DataSize == (long)blocks * ProsperoSha3.DigestLength ? ProsperoPkgReader.ReadPart(_file, _package.ContainerOffset + list.DataOffset, list.DataSize) : null;

    /// <summary>Compares data with a hash in the header of the container.</summary>
    private bool Matches(ReadOnlySpan<byte> data, int place) => ProsperoSha3.Hash(data).AsSpan().SequenceEqual(_header.AsSpan(place, ProsperoSha3.DigestLength));

    private static ProsperoAcceptanceCheck Pass(string name, string detail) => new() { Name = name, Status = ProsperoCheckStatus.Pass, Detail = detail };

    private static ProsperoAcceptanceCheck Fail(string name, string detail) => new() { Name = name, Status = ProsperoCheckStatus.Fail, Detail = detail };
}
