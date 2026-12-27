// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Joins the parts of a split package. A large package is split into numbered parts (<name>_0.pkg to
// <name>_N.pkg) with the first block and the image, and one part (<name>_sc.pkg) with everything behind the
// image. The joined file has all parts one after the other.

using LibProsperoPkg.DiscBackup;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;

namespace LibProsperoPkg.PKG;

/// <summary>The result of the check before the parts are joined.</summary>
public sealed class ProsperoPkgMergeValidation
{
    /// <summary>True when the parts belong together and are complete.</summary>
    public required bool IsValid { get; init; }

    /// <summary>The kind of the package.</summary>
    public required ProsperoPkgType PackageType { get; init; }

    /// <summary>The version of the format.</summary>
    public required ushort FormatVersion { get; init; }

    /// <summary>The place of the image.</summary>
    public required long PfsImageOffset { get; init; }

    /// <summary>The size of the image.</summary>
    public required long PfsImageSize { get; init; }

    /// <summary>The place of the container.</summary>
    public required long EmbeddedCntOffset { get; init; }

    /// <summary>The size of all numbered parts together.</summary>
    public required long NumberedSize { get; init; }

    /// <summary>The size of the part with the container, or 0 when there is none.</summary>
    public long MetaSize { get; init; }

    /// <summary>The problems.</summary>
    public required IReadOnlyList<string> Errors { get; init; }
}

/// <summary>A joined package.</summary>
public sealed class ProsperoPkgMergeResult
{
    /// <summary>The path of the new package.</summary>
    public required string OutputPath { get; init; }

    /// <summary>The name that all parts have in common.</summary>
    public required string BaseName { get; init; }

    /// <summary>The numbered parts in their order.</summary>
    public required IReadOnlyList<string> NumberedPieces { get; init; }

    /// <summary>The part with the container, or null when there was none.</summary>
    public string? MetaPiece { get; init; }

    /// <summary>The size of the new package.</summary>
    public required long TotalSize { get; init; }

    /// <summary>The kind of the package.</summary>
    public required ProsperoPkgType PackageType { get; init; }

    /// <summary>The SHA-256 of the new package as text with small letters, or null when it was not wanted.</summary>
    public string? Sha256 { get; init; }
}

/// <summary>Joins the parts of packages. See the file header.</summary>
public static class ProsperoPkgMerger
{
    private const int CopyBufferSize = 1024 * 1024;
    private const string MetaToken = "sc";
    private const string MergedSuffix = "-merged.pkg";

    /// <summary>The size of the data in a container, big-endian. In front of it is the place where the data starts.</summary>
    private const int ContainerSizeField = 0x28;

    /// <summary>The parts of a package.</summary>
    private sealed class SplitSet
    {
        public required string BaseName { get; init; }
        public readonly SortedDictionary<int, string> Numbered = [];
        public string? Meta { get; set; }

        public IReadOnlyList<string> OrderedNumbered => [.. Numbered.Values];

        /// <summary>The name of the first part that is not there, or null.</summary>
        public string? FirstMissing
            => Enumerable.Range(0, Numbered.Count + 1).First(i => !Numbered.ContainsKey(i)) is var number && (number < Numbered.Count || number == 0) ? $"{BaseName}_{number}.pkg" : null;
    }

    /// <summary>Joins all packages in a folder. The new files have the name of the parts and <c>-merged.pkg</c>.</summary>
    /// <param name="inputDir">The folder with the parts.</param>
    /// <param name="outputDir">The folder for the new packages, or null for the same one.</param>
    /// <param name="computeDigest">True to calculate the SHA-256 of the new packages.</param>
    /// <param name="log">Gets messages about the progress.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <exception cref="InvalidDataException">Some packages could not be joined. All others are complete.</exception>
    public static IReadOnlyList<ProsperoPkgMergeResult> MergeDirectory(
        string inputDir,
        string? outputDir = null,
        bool computeDigest = false,
        Action<string>? log = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(inputDir);
        if (!Directory.Exists(inputDir))
            throw new DirectoryNotFoundException($"The folder {inputDir} does not exist.");

        outputDir = string.IsNullOrEmpty(outputDir) ? inputDir : outputDir;
        Folders.Create(outputDir);

        IReadOnlyList<SplitSet> sets = Discover(inputDir, log, cancellationToken);
        var results = new List<ProsperoPkgMergeResult>();
        var problems = new List<string>();

        foreach (SplitSet set in sets)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string? problem = set.FirstMissing is { } missing ? $"{missing} is missing." : null;
            if (problem is null)
            {
                string outputPath = Path.Combine(outputDir, set.BaseName + MergedSuffix);
                log?.Invoke($"Joining {set.BaseName} ({set.Numbered.Count + (set.Meta is null ? 0 : 1)} parts)...");
                try
                {
                    results.Add(Merge(set.OrderedNumbered, set.Meta, outputPath, computeDigest, log, cancellationToken));
                    continue;
                }
                catch (InvalidDataException ex)
                {
                    problem = ex.Message;
                }
            }
            problems.Add($"{set.BaseName}: {problem}");
            log?.Invoke(problems[^1]);
        }

        if (problems.Count > 0)
            throw new InvalidDataException(string.Join(Environment.NewLine, problems));
        log?.Invoke("Done.");
        return results;
    }

    /// <summary>Joins the parts of one package. They are checked first.</summary>
    /// <param name="numberedPieces">The numbered parts in their order.</param>
    /// <param name="metaPiece">The part with the container, or null when it is in the numbered parts.</param>
    /// <param name="outputPath">Path of the new package.</param>
    /// <param name="computeDigest">True to calculate the SHA-256 of the new package.</param>
    /// <param name="log">Gets messages about the progress.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <exception cref="InvalidDataException">The parts do not belong together, or one is missing.</exception>
    /// <exception cref="ArgumentException">The output path is one of the parts.</exception>
    public static ProsperoPkgMergeResult Merge(
        IReadOnlyList<string> numberedPieces,
        string? metaPiece,
        string outputPath,
        bool computeDigest = false,
        Action<string>? log = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(numberedPieces);
        ArgumentException.ThrowIfNullOrEmpty(outputPath);
        if (numberedPieces.Count == 0)
            throw new ArgumentException("At least one part is needed.", nameof(numberedPieces));

        ProsperoPkgMergeValidation validation = Validate(numberedPieces, metaPiece);
        if (!validation.IsValid)
            throw new InvalidDataException(string.Join(" ", validation.Errors));

        string[] pieces = metaPiece is null ? [.. numberedPieces] : [.. numberedPieces, metaPiece];
        OutputFile.ThrowIfSource(outputPath, pieces);
        string? digest = null;
        using ProsperoConcatStream source = Open(pieces);
        long total = source.Length;
        using (var output = new OutputFile(outputPath))
        {
            if (computeDigest)
            {
                using var sha = SHA256.Create();
                using (var crypto = new CryptoStream(output.Stream, sha, CryptoStreamMode.Write, leaveOpen: true))
                    CopyWithProgress(source, crypto, total, log, cancellationToken);
                digest = Convert.ToHexStringLower(sha.Hash!);
            }
            else
            {
                CopyWithProgress(source, output.Stream, total, log, cancellationToken);
            }
            output.Commit();
        }

        return new ProsperoPkgMergeResult
        {
            OutputPath = outputPath,
            BaseName = BaseNameOf(numberedPieces[0]),
            NumberedPieces = [.. numberedPieces],
            MetaPiece = metaPiece,
            TotalSize = total,
            PackageType = validation.PackageType,
            Sha256 = digest,
        };
    }

    /// <summary>
    /// Checks whether the parts belong together: the first one has the first block, the numbered ones reach up to the container, and
    /// the last one is the container. Without a last part the container has to be in the numbered ones. No byte of the package may
    /// be missing.
    /// </summary>
    public static ProsperoPkgMergeValidation Validate(IReadOnlyList<string> numberedPieces, string? metaPiece)
    {
        ArgumentNullException.ThrowIfNull(numberedPieces);
        if (numberedPieces.Count == 0)
            throw new ArgumentException("At least one part is needed.", nameof(numberedPieces));

        var errors = new List<string>();

        byte[] head = ReadHead(numberedPieces[0], 0x60);
        var type = ProsperoPkgType.FullRetail;
        ushort formatVersion = 0;
        long pfsOffset = 0, pfsSize = 0, cntOffset = 0;

        if (head.Length < 0x60 || !head.AsSpan(0, 4).SequenceEqual(ProsperoPkgLayout.FihMagic))
        {
            errors.Add("The first part is not the start of a package.");
        }
        else
        {
            byte signed = head[ProsperoPkgLayout.FihSignedByteOffset];
            type = signed == 0x80 ? ProsperoPkgType.FullRetail
                 : signed == 0x00 ? ProsperoPkgType.FullDebug
                 : ProsperoPkgType.FullRetail;
            if (signed is not (0x80 or 0x00))
                errors.Add($"The package has the unknown type 0x{signed:X2}.");

            formatVersion = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(ProsperoPkgLayout.FihFormatVersionField));
            if (formatVersion != ProsperoPkgLayout.FihRequiredFormatVersion)
                errors.Add($"The package has version {formatVersion}. Only version {ProsperoPkgLayout.FihRequiredFormatVersion} is known.");

            pfsOffset = ReadInt64(head, ProsperoPkgLayout.FihPfsImageOffsetField);
            pfsSize = ReadInt64(head, ProsperoPkgLayout.FihPfsImageSizeField);
            cntOffset = ReadInt64(head, ProsperoPkgLayout.FihEmbeddedCntOffsetField);

            if (pfsOffset <= 0 || pfsSize <= 0 || cntOffset <= 0 || cntOffset != pfsOffset + pfsSize)
                errors.Add("The first block of the package is damaged.");
        }

        long numberedSize = 0;
        foreach (string piece in numberedPieces)
        {
            if (File.Exists(piece))
                numberedSize += InputFile.SizeOf(piece);
            else
                errors.Add($"{Path.GetFileName(piece)} is missing.");
        }

        long metaSize = 0;
        if (metaPiece is not null)
        {
            if (File.Exists(metaPiece))
                metaSize = InputFile.SizeOf(metaPiece);
            else
                errors.Add($"{Path.GetFileName(metaPiece)} is missing.");
        }

        if (errors.Count == 0 && (metaPiece is null ? numberedSize <= cntOffset : numberedSize != cntOffset))
        {
            errors.Add(metaPiece is null && numberedSize == cntOffset
                ? "The last part (_sc.pkg) is missing."
                : $"The numbered parts have {numberedSize:N0} bytes, but the package needs {cntOffset:N0}. One of them is missing or not complete.");
        }
        if (errors.Count == 0)
        {
            using ProsperoConcatStream set = Open(metaPiece is null ? numberedPieces : [.. numberedPieces, metaPiece]);
            byte[] container = new byte[ContainerSizeField + sizeof(ulong)];
            set.Position = cntOffset;
            int read = set.ReadAtLeast(container, container.Length, throwOnEndOfStream: false);
            if (read < container.Length || !container.AsSpan(0, 4).SequenceEqual(ProsperoPkgLayout.CntMagic))
            {
                errors.Add("The last part (_sc.pkg) does not belong to the others.");
            }
            else
            {
                ulong size = BinaryPrimitives.ReadUInt64BigEndian(container.AsSpan(ContainerSizeField - sizeof(ulong)))
                    + BinaryPrimitives.ReadUInt64BigEndian(container.AsSpan(ContainerSizeField));
                if (size > (ulong)(set.Length - cntOffset))
                    errors.Add($"The last part is not complete. It has {set.Length - cntOffset:N0} of {size:N0} bytes.");
            }
        }

        return new ProsperoPkgMergeValidation
        {
            IsValid = errors.Count == 0,
            PackageType = type,
            FormatVersion = formatVersion,
            PfsImageOffset = pfsOffset,
            PfsImageSize = pfsSize,
            EmbeddedCntOffset = cntOffset,
            NumberedSize = numberedSize,
            MetaSize = metaSize,
            Errors = errors,
        };
    }

    // ---- Internals ----

    private static IReadOnlyList<SplitSet> Discover(string inputDir, Action<string>? log, CancellationToken cancellationToken)
    {
        var sets = new Dictionary<string, SplitSet>(StringComparer.Ordinal);

        foreach (string file in Directory.EnumerateFiles(inputDir))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string fileName = Path.GetFileName(file);

            if (!string.Equals(Path.GetExtension(fileName), ".pkg", StringComparison.OrdinalIgnoreCase))
                continue;
            if (fileName.EndsWith(MergedSuffix, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!TryParseName(fileName, out string baseName, out string token))
            {
                log?.Invoke($"{fileName} is not used. It does not have the name of a part.");
                continue;
            }

            if (!sets.TryGetValue(baseName, out SplitSet? set))
            {
                set = new SplitSet { BaseName = baseName };
                sets[baseName] = set;
            }

            if (string.Equals(token, MetaToken, StringComparison.OrdinalIgnoreCase))
                set.Meta = file;
            else
                set.Numbered[int.Parse(token, NumberStyles.None, CultureInfo.InvariantCulture)] = file;
        }

        return [.. sets.Values];
    }

    /// <summary>
    /// Splits the name of a part into the name of the package and what is behind the last <c>_</c>: a number or
    /// <c>sc</c>. A content id has a <c>_</c> too, so a package that is not split can look similar.
    /// </summary>
    private static bool TryParseName(string fileName, out string baseName, out string token)
    {
        string name = Path.GetFileNameWithoutExtension(fileName);
        int underscore = name.LastIndexOf('_');
        baseName = underscore > 0 ? name[..underscore] : "";
        token = name[(underscore + 1)..];
        return underscore > 0 && (token.Equals(MetaToken, StringComparison.OrdinalIgnoreCase)
            || (token.Length is > 0 and < 6 && token.All(char.IsAsciiDigit)));
    }

    private static string BaseNameOf(string path)
    {
        string fileName = Path.GetFileName(path);
        return TryParseName(fileName, out string baseName, out _) ? baseName : Path.GetFileNameWithoutExtension(fileName);
    }

    /// <summary>All parts as one stream.</summary>
    private static ProsperoConcatStream Open(IReadOnlyList<string> pieces)
    {
        var sources = new List<FileStream>(pieces.Count);
        try
        {
            foreach (string piece in pieces)
                sources.Add(File.OpenRead(piece));
            return new ProsperoConcatStream(sources.Select(s => ((Stream)s, 0L, s.Length)), ownsSources: true);
        }
        catch
        {
            foreach (FileStream source in sources)
                source.Dispose();
            throw;
        }
    }

    private static byte[] ReadHead(string path, int count)
    {
        using FileStream fs = File.OpenRead(path);
        byte[] buffer = new byte[count];
        int total = 0;
        int read;
        while (total < count && (read = fs.Read(buffer, total, count - total)) > 0)
            total += read;
        return total == count ? buffer : buffer[..total];
    }

    private static long ReadInt64(byte[] buffer, int offset) =>
        (long)BinaryPrimitives.ReadUInt64LittleEndian(buffer.AsSpan(offset));

    private static void CopyWithProgress(Stream source, Stream destination, long total, Action<string>? log, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[CopyBufferSize];
        long copied = 0;
        int nextPercent = 25;
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            destination.Write(buffer, 0, read);
            copied += read;

            if (log is not null && total > 0)
            {
                int percent = (int)(copied * 100 / total);
                while (nextPercent <= 100 && percent >= nextPercent)
                {
                    log($"Joined {nextPercent} %.");
                    nextPercent += 25;
                }
            }
        }
    }
}
