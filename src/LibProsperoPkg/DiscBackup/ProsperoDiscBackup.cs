// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads the backup of a disc: a package in several pieces that are listed in app.json. The pieces are read as one
// file, checked and joined.
//
// The package of a disc ends with its container. It has no installation data. app.json and app.crc have these values:
//
//   packageDigest            the seal of the container, a SHA3-256 of its header. The header has the hashes of all entries.
//   playgoChunkCrcHashValue  the SHA-256 of app.crc
//   app.crc                  a CRC-32C for every 64 KiB of the package. Only this finds damage in the files of the application.

using LibProsperoPkg.PKG;
using LibProsperoPkg.Util;
using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;

namespace LibProsperoPkg.DiscBackup;

/// <summary>The backup of a disc. See the file header.</summary>
public sealed class ProsperoDiscBackup
{
    private const int CopyBufferSize = 1 << 20;

    private readonly (string Path, long Size)[] _pieces;

    private ProsperoDiscBackup(string directory, ProsperoDiscBackupManifest manifest, (string, long)[] pieces)
    {
        Directory = directory;
        Manifest = manifest;
        _pieces = pieces;
        PiecePaths = [.. _pieces.Select(piece => piece.Path)];
    }

    /// <summary>The folder with <c>app.json</c> and the pieces.</summary>
    public string Directory { get; }

    /// <summary>The content of <c>app.json</c>.</summary>
    public ProsperoDiscBackupManifest Manifest { get; }

    /// <summary>The files with the pieces, in the order of the package.</summary>
    public IReadOnlyList<string> PiecePaths { get; }

    /// <summary>The size of the joined package.</summary>
    public long OriginalFileSize => _pieces.Sum(piece => piece.Size);

    /// <summary>Opens a backup.</summary>
    /// <param name="path">Path of <c>app.json</c> or of its folder.</param>
    /// <exception cref="FileNotFoundException"><c>app.json</c> or a piece is missing.</exception>
    /// <exception cref="InvalidDataException"><c>app.json</c> is damaged, or a piece is not complete.</exception>
    public static ProsperoDiscBackup Open(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);

        string manifestPath = !System.IO.Directory.Exists(path) ? path : FindFile(path, "app.json") ?? Path.Combine(path, "app.json");
        if (!File.Exists(manifestPath))
            throw new FileNotFoundException("The backup has no app.json.", manifestPath);

        string directory = Path.GetDirectoryName(Path.GetFullPath(manifestPath)) ?? ".";
        ProsperoDiscBackupManifest manifest = ProsperoDiscBackupManifest.Read(manifestPath);
        if (manifest.Pieces.Count == 0)
            throw new InvalidDataException("app.json names no parts.");

        // The pieces must follow each other without a gap, and every file must have all of its bytes. Otherwise
        // the data behind it would be at the wrong place.
        var pieces = new List<(string, long)>(manifest.Pieces.Count);
        long offset = 0;
        foreach (ProsperoDiscBackupPiece piece in manifest.Pieces.OrderBy(p => p.FileOffset))
        {
            string piecePath = FindFile(directory, piece.Url) ?? throw Missing(piece, manifest, directory);
            long length = InputFile.SizeOf(piecePath), size = piece.FileSize > 0 ? piece.FileSize : length;
            if (length < size)
                throw new InvalidDataException($"{piece.Url} is not complete. It has {length:N0} of {size:N0} bytes.");
            if (piece.FileOffset != offset)
                throw new InvalidDataException($"The parts in app.json do not follow each other. {piece.Url} starts at {piece.FileOffset:N0} instead of {offset:N0}.");
            pieces.Add((piecePath, size));
            offset += size;
        }
        if (manifest.OriginalFileSize > 0 && offset != manifest.OriginalFileSize)
            throw new InvalidDataException($"All parts together have {offset:N0} bytes, but the package needs {manifest.OriginalFileSize:N0}. app.json is not complete.");

        return new ProsperoDiscBackup(directory, manifest, [.. pieces]);
    }

    /// <summary>
    /// Finds a file next to app.json. Some lists have the address the file came from instead of its name, and some copies of a disc have all
    /// names in capital letters.
    /// </summary>
    private static string? FindFile(string directory, string url)
    {
        string name = NameOf(url), path = Path.GetFullPath(Path.Combine(directory, url));
        if (name.Length == 0)
            return null;
        if (File.Exists(path) && path.StartsWith(Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            return path;
        path = Path.Combine(directory, name);
        return File.Exists(path) ? path : System.IO.Directory.EnumerateFiles(directory).FirstOrDefault(file => Path.GetFileName(file).Equals(name, StringComparison.OrdinalIgnoreCase));
    }

    private static string NameOf(string url) => url[(url.LastIndexOfAny(['/', '\\']) + 1)..];

    private static Exception Missing(ProsperoDiscBackupPiece piece, ProsperoDiscBackupManifest manifest, string directory)
    {
        string name = NameOf(piece.Url);
        if (name.Length == 0)
            return new InvalidDataException("A part in app.json has no name.");
        // The first disc has the number 0.
        string disc = manifest.Pieces.Any(other => other.DiscNumber != piece.DiscNumber) ? $" It is on disc {piece.DiscNumber + 1}." : "";
        return new FileNotFoundException($"{name} is missing.{disc}", Path.Combine(directory, name));
    }

    /// <summary>The path of <c>app.crc</c>, or null when the backup has none.</summary>
    public string? ChunkCrcPath => FindFile(Directory, Manifest.PlaygoChunkCrcUrl);

    /// <summary>Opens the pieces as one file. Nothing is copied. The pieces are closed with the stream.</summary>
    public ProsperoConcatStream OpenPackageStream()
    {
        var segments = new List<(Stream, long, long)>(_pieces.Length);
        var opened = new List<FileStream>(_pieces.Length);
        try
        {
            foreach (var (path, size) in _pieces)
            {
                var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                opened.Add(fs);
                segments.Add((fs, 0, size));
            }
            return new ProsperoConcatStream(segments, ownsSources: true);
        }
        catch
        {
            foreach (FileStream fs in opened)
                fs.Dispose();
            throw;
        }
    }

    /// <summary>Reads the headers of the package.</summary>
    public ProsperoPkg ReadPackage()
    {
        using ProsperoConcatStream stream = OpenPackageStream();
        return ProsperoPkgReader.Read(stream);
    }

    /// <summary>Reads the content ID, the types and the kind of the package. This needs all pieces.</summary>
    public NpDrm.ProsperoNpDrmContentInfo ReadContentInfo() =>
        NpDrm.ProsperoNpDrmContentInfo.FromPackage(ReadPackage());

    /// <summary>
    /// Calculates the digest of the package, as text with large letters. It is the SHA3-256 of the container header, which has the hashes of
    /// all entries. <see cref="FindDamagedChunks"/> checks the files of the application.
    /// </summary>
    /// <exception cref="InvalidDataException">The package has no container.</exception>
    public string ComputePackageDigest()
    {
        using ProsperoConcatStream stream = OpenPackageStream();
        return Convert.ToHexString(ProsperoImageDigests.PackageDigest(ProsperoPkgReader.ReadContainerHeader(stream, ProsperoPkgReader.Read(stream))));
    }

    /// <summary>True when the digest of the package is the one in <c>app.json</c>.</summary>
    public bool VerifyPackageDigest() => ComputePackageDigest().Equals(Manifest.PackageDigest, StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the SHA-256 of <c>app.crc</c> is the one in <c>app.json</c>.</summary>
    public bool VerifyChunkCrcHash()
    {
        if (ChunkCrcPath is not { } crcPath)
            return false;
        using var file = new FileStream(crcPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(file)).Equals(Manifest.PlaygoChunkCrcHashValue, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Reads <c>app.crc</c>.</summary>
    /// <exception cref="FileNotFoundException">The backup has no such file.</exception>
    /// <exception cref="InvalidDataException">The file is damaged, or it belongs to another package.</exception>
    public ProsperoPlaygoChunkCrc ReadChunkCrc()
    {
        string crcPath = ChunkCrcPath ?? throw new FileNotFoundException("The backup has no app.crc.");
        if (Manifest.PlaygoChunkCrcHashValue.Length > 0 && !VerifyChunkCrcHash())
            throw new InvalidDataException($"{Path.GetFileName(crcPath)} is damaged. Copy it from the disc again.");
        ProsperoPlaygoChunkCrc table = ProsperoPlaygoChunkCrc.Read(crcPath);
        long needed = (OriginalFileSize + ProsperoPlaygoChunkCrc.ChunkSize - 1) / ProsperoPlaygoChunkCrc.ChunkSize;
        return table.Count == needed ? table
            : throw new InvalidDataException($"{Path.GetFileName(crcPath)} belongs to another package. It has {table.Count:N0} checksums instead of {needed:N0}.");
    }

    /// <summary>Checks every 64 KiB of the joined package with <c>app.crc</c>. It stops at the first wrong part.</summary>
    /// <param name="mismatchChunk">The number of the first wrong part, or -1.</param>
    /// <param name="progress">Gets the number of checked bytes.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    public bool VerifyChunkCrcs(out int mismatchChunk, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ProsperoPlaygoChunkCrc table = ReadChunkCrc();
        using ProsperoConcatStream stream = OpenPackageStream();
        return table.VerifyPackage(stream, out mismatchChunk, progress, cancellationToken);
    }

    /// <summary>Checks every 64 KiB of the joined package with <c>app.crc</c>.</summary>
    /// <param name="progress">Gets the number of checked bytes.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>The numbers of all wrong parts. <see cref="LocateChunk"/> tells where they are.</returns>
    public IReadOnlyList<int> FindDamagedChunks(IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ProsperoPlaygoChunkCrc table = ReadChunkCrc();
        using ProsperoConcatStream stream = OpenPackageStream();
        return [.. table.FindMismatches(stream, null, progress, cancellationToken)];
    }

    /// <summary>The file with a part of 64 KiB, and the place of the part in this file.</summary>
    /// <param name="chunk">The number of the part in the joined package.</param>
    public (string Path, long Offset) LocateChunk(int chunk)
    {
        long offset = (long)chunk * ProsperoPlaygoChunkCrc.ChunkSize;
        ArgumentOutOfRangeException.ThrowIfNegative(chunk);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(offset, OriginalFileSize, nameof(chunk));
        int piece = 0;
        for (; offset >= _pieces[piece].Size; piece++)
            offset -= _pieces[piece].Size;
        return (_pieces[piece].Path, offset);
    }

    /// <summary>Writes the joined package into a stream. With an <c>app.crc</c> every part is checked on the way.</summary>
    /// <returns>The number of bytes.</returns>
    /// <exception cref="InvalidDataException">A piece is damaged. Everything in front of the damage was written.</exception>
    public long ReassembleTo(Stream output, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(output);
        ProsperoPlaygoChunkCrc? table = ChunkCrcPath is null ? null : ReadChunkCrc();
        using ProsperoConcatStream stream = OpenPackageStream();
        if (table is null)
            return Copy(stream, output, progress, cancellationToken);
        foreach (int chunk in table.FindMismatches(stream, output, progress, cancellationToken))
        {
            var (path, offset) = LocateChunk(chunk);
            throw new InvalidDataException($"{Path.GetFileName(path)} is damaged at 0x{offset:X}. Copy it from the disc again.");
        }
        return OriginalFileSize;
    }

    /// <summary>Writes the joined package into a file. The file only appears when it is complete and right.</summary>
    /// <returns>The number of bytes.</returns>
    /// <exception cref="ArgumentException">The path is the one of a piece.</exception>
    /// <exception cref="InvalidDataException">A piece is damaged.</exception>
    public long ReassembleTo(string path, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        OutputFile.ThrowIfSource(path, PiecePaths);
        using var output = new OutputFile(path);
        long size = ReassembleTo(output.Stream, progress, cancellationToken);
        output.Commit();
        return size;
    }

    /// <summary>The entry with the key of the image, or null. The one of a package from the store is encrypted.</summary>
    public static ProsperoPkgEntry? FindImageKeyEntry(ProsperoPkg package)
    {
        ArgumentNullException.ThrowIfNull(package);
        foreach (ProsperoPkgEntry entry in package.Entries)
        {
            if (entry.Id == ProsperoEntryId.ImageKey)
                return entry;
        }
        return null;
    }

    /// <summary>Reads an entry of the container as it is. Encrypted entries stay encrypted.</summary>
    public byte[] ExtractEntryBytes(ProsperoPkg package, ProsperoPkgEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        using var output = new MemoryStream(checked((int)entry.DataSize));
        ExtractEntry(package, entry, output);
        return output.ToArray();
    }

    /// <summary>Copies an entry of the container as it is.</summary>
    /// <returns>The number of bytes.</returns>
    public long ExtractEntry(ProsperoPkg package, ProsperoPkgEntry entry, Stream output)
    {
        ArgumentNullException.ThrowIfNull(package);
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(output);

        long cntBase = package.Fih is { } fih ? (long)fih.EmbeddedCntOffset : 0;
        long start = cntBase + entry.DataOffset;

        using ProsperoConcatStream stream = OpenPackageStream();
        if (start + entry.DataSize > stream.Length)
            throw new InvalidDataException($"{entry.Name ?? entry.Id.ToString()} is not completely in the package.");

        stream.Position = start;
        return CopyExact(stream, output, entry.DataSize);
    }

    private static long Copy(Stream source, Stream destination, IProgress<long>? progress, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
        try
        {
            long total = 0;
            int read;
            while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                destination.Write(buffer, 0, read);
                total += read;
                progress?.Report(total);
            }
            return total;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static long CopyExact(Stream source, Stream destination, long count)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
        try
        {
            long remaining = count;
            while (remaining > 0)
            {
                int want = (int)Math.Min(buffer.Length, remaining);
                int read = source.Read(buffer, 0, want);
                if (read == 0)
                    throw new EndOfStreamException("The package is not complete.");
                destination.Write(buffer, 0, read);
                remaining -= read;
            }
            return count;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
