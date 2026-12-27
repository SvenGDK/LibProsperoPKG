// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Extracts complete packages: the files of the application and the ones of the container. ProsperoPackageReader opens them.
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.PKG;

/// <summary>Settings for the extraction of a package.</summary>
public sealed class ProsperoExtractionOptions
{
    /// <summary>
    /// Also writes the files of the container into <c>sce_sys</c>: <c>param.json</c>, pictures, trophies, PlayGo data and other
    /// system files. They are not in the image of the application. This is on by default.
    /// </summary>
    public bool ExtractSystemFiles { get; set; } = true;

    /// <summary>Also writes the files next to <c>pfs_image.dat</c> into <see cref="OuterMetadataSubdirectory"/>.</summary>
    public bool ExtractOuterMetadata { get; set; }

    /// <summary>The folder for these files, below the output folder.</summary>
    public string OuterMetadataSubdirectory { get; set; } = "_outer";

    /// <summary>With <see cref="ExtractOuterMetadata"/>, also writes <c>pfs_image.dat</c> as it is in the package.</summary>
    public bool IncludeNestedImageRaw { get; set; }
}

/// <summary>What the extraction of a package needs, see <see cref="ProsperoPackageExtractor.Inspect"/>.</summary>
public sealed class ProsperoPackageExtractionInfo
{
    /// <summary>The kind of the package.</summary>
    public required ProsperoPkgType PackageType { get; init; }

    /// <summary>True when the package comes from the store.</summary>
    public required bool IsRetail { get; init; }

    /// <summary>The content ID, or null when the package has none.</summary>
    public required string? ContentId { get; init; }

    /// <summary>The place of the image in the package.</summary>
    public required long PfsImageOffset { get; init; }

    /// <summary>The size of the image.</summary>
    public required long PfsImageSize { get; init; }

    /// <summary>True when the image is encrypted.</summary>
    public required bool OuterEncrypted { get; init; }

    /// <summary>True when the package needs the image key of its license. A passcode is not enough for packages from the store.</summary>
    public required bool RequiresSuppliedKey { get; init; }
}

/// <summary>The result of an extraction.</summary>
public sealed class ProsperoPackageManifest
{
    /// <summary>The kind of the package.</summary>
    public required ProsperoPkgType PackageType { get; init; }

    /// <summary>True when the package comes from the store.</summary>
    public required bool IsRetail { get; init; }

    /// <summary>The content ID, or null when the package has none.</summary>
    public required string? ContentId { get; init; }

    /// <summary>The first 4 bytes of the key as text, or null when the image is not encrypted.</summary>
    public required string? EkpfsFingerprint { get; init; }

    /// <summary>The output folder.</summary>
    public required string OutputDirectory { get; init; }

    /// <summary>Number of files in the outer image.</summary>
    public required int OuterFileCount { get; init; }

    /// <summary>True when <c>pfs_image.dat</c> is in a PFSC container.</summary>
    public required bool InnerImageCompressed { get; init; }

    /// <summary>The files of the application.</summary>
    public required IReadOnlyList<ProsperoExtractedEntry> Entries { get; init; }

    /// <summary>The files of the container, see <see cref="ProsperoExtractionOptions.ExtractSystemFiles"/>.</summary>
    public IReadOnlyList<ProsperoExtractedEntry> SystemEntries { get; init; } = [];

    /// <summary>Number of all written files.</summary>
    public required int ExtractedFileCount { get; init; }
}

/// <summary>
/// Extracts packages. Fake-signed packages need no key, other ones need their passcode, and packages from the store need the image
/// key of their license.
/// </summary>
public static class ProsperoPackageExtractor
{
    /// <summary>The entries in front of this number are the tables of the container.</summary>
    private const uint FirstFileId = 0x400;

    /// <summary>Tells what the extraction of a package needs. This works without a key.</summary>
    /// <param name="packagePath">The package.</param>
    public static ProsperoPackageExtractionInfo Inspect(string packagePath) => ProsperoPackageReader.Inspect(packagePath);

    /// <summary>Extracts a package with its passcode.</summary>
    /// <param name="packagePath">The package.</param>
    /// <param name="outputDirectory">The output folder. It is created when it does not exist.</param>
    /// <param name="passcode">The passcode with 32 characters.</param>
    /// <param name="logger">Gets a line for each file.</param>
    public static ProsperoPackageManifest Extract(
        string packagePath, string outputDirectory, string passcode, Action<string>? logger = null)
        => Extract(packagePath, outputDirectory, ProsperoExtractionKey.FromPasscode(passcode), null, logger);

    /// <summary>Extracts a package.</summary>
    /// <param name="packagePath">The package.</param>
    /// <param name="outputDirectory">The output folder. It is created when it does not exist.</param>
    /// <param name="key">The key or the passcode.</param>
    /// <param name="options">The settings, or null for the default ones.</param>
    /// <param name="logger">Gets a line for each file.</param>
    /// <param name="progress">Gets the number of written bytes of the application.</param>
    /// <param name="cancellationToken">Stops the work. Complete files stay.</param>
    /// <exception cref="ProsperoExtractionException">The key is wrong, or the package is damaged.</exception>
    public static ProsperoPackageManifest Extract(
        string packagePath, string outputDirectory, ProsperoExtractionKey key,
        ProsperoExtractionOptions? options = null, Action<string>? logger = null, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        options ??= new ProsperoExtractionOptions();
        Action<string> log = logger ?? (_ => { });

        using ProsperoPackageReader package = ProsperoPackageReader.Open(packagePath, key, log);
        Folders.Create(outputDirectory);
        List<ProsperoExtractedEntry> systemEntries = options.ExtractSystemFiles ? ExtractSystemFiles(package, outputDirectory, log) : [];
        int count = options.ExtractOuterMetadata && package.HasInnerImage
            ? ExtractOuterFiles(package.Outer, outputDirectory, options.OuterMetadataSubdirectory, options.IncludeNestedImageRaw, log) : 0;
        // The files of the application are the last ones, because some of them cannot be read in packages of old versions.
        IReadOnlyList<ProsperoExtractedEntry> entries = package.Extract(outputDirectory, null, logger, progress, cancellationToken);
        count += entries.Count + systemEntries.Count;
        log($"{count} files were extracted to {outputDirectory}.");
        return new ProsperoPackageManifest
        {
            PackageType = package.Package.Type,
            IsRetail = package.Package.Fih!.IsOfficial,
            ContentId = package.Package.Header?.ContentId,
            EkpfsFingerprint = package.Ekpfs is null ? null : Convert.ToHexString(package.Ekpfs.AsSpan(0, 4)),
            OutputDirectory = Path.GetFullPath(outputDirectory),
            OuterFileCount = package.Outer.GetAllFiles().Count(),
            InnerImageCompressed = package.IsCompressed,
            Entries = entries,
            SystemEntries = systemEntries,
            ExtractedFileCount = count,
        };
    }

    /// <summary>
    /// Lists the files of the application without writing them. The files of the container are in <see cref="ProsperoPkg.Entries"/>,
    /// see <see cref="ProsperoPkgReader"/>.
    /// </summary>
    public static IReadOnlyList<ProsperoExtractedEntry> ListFiles(
        string packagePath, ProsperoExtractionKey key, Action<string>? logger = null)
    {
        using ProsperoPackageReader package = ProsperoPackageReader.Open(packagePath, key, logger);
        return package.Files;
    }

    /// <summary>Writes the files of the container below <c>sce_sys</c>.</summary>
    private static List<ProsperoExtractedEntry> ExtractSystemFiles(ProsperoPackageReader package, string outputDirectory, Action<string> log)
    {
        var written = new List<ProsperoExtractedEntry>();
        foreach (ProsperoPkgEntry entry in package.Package.Entries.Where(e => e.RawId >= FirstFileId))
        {
            string name = entry.Name ?? ProsperoCntEntryNames.IdToName.GetValueOrDefault((ProsperoCntEntryId)entry.RawId) ?? $"0x{entry.RawId:x4}.bin";
            string path = $"sce_sys/{name}";
            byte[]? data;
            try { data = package.ReadEntry(entry); }
            catch (InvalidDataException ex) { throw new ProsperoExtractionException($"{path} is not completely in the package.", ex); }
            if (data is null)
            {
                log($"  {path} is encrypted and needs the passcode of the package.");
                continue;
            }
            ProsperoPackageReader.WriteFile(outputDirectory, path, data);
            written.Add(new ProsperoExtractedEntry { RelativePath = path, Size = data.Length, IsCompressed = false });
            log($"  {path} ({data.Length:N0} bytes)");
        }
        return written;
    }

    /// <summary>Writes the files next to the inner image.</summary>
    private static int ExtractOuterFiles(ProsperoPfsReader outer, string outputDirectory, string subdirectory, bool withImage, Action<string> log)
    {
        int count = 0;
        foreach (ProsperoPfsReader.File file in outer.GetAllFiles())
        {
            bool isImage = string.Equals(file.name, ProsperoOuterPfsTables.ImageName, StringComparison.OrdinalIgnoreCase);
            if (isImage && !withImage)
                continue;

            string path = ProsperoPfsExtractor.CombineInside(outputDirectory, $"{subdirectory}/{file.name}");
            Folders.Create(Path.GetDirectoryName(path)!);
            // The inner image is written as it is.
            file.Save(path, decompress: !isImage);
            count++;
            log($"  [outer] {file.name}");
        }
        return count;
    }
}
