// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Builds a fake-signed package from a prepared folder. The steps:
//
//   1. ProsperoModuleSigner       fake-signs the programs
//   2. ProsperoPackageSource      sorts the files: some belong into the container, all others into the image
//   3. ProsperoInnerImagePlan     arranges the files of the image
//   4. ProsperoInnerImageWriter   packs and writes the image in one go
//   5. ProsperoFihBuilder         builds the first block
//   6. ProsperoContainerBuilder   builds the container with all hashes and its signature
//   7. ProsperoSiArchive          builds the installation data
//
// The package is written to a temporary file next to its target, opened like every other package to compare
// its files, and only then moved to its place.
//
// A console with kstuff accepts the package because of three things: the programs have the type of fake-signed ones
// (ProsperoFself), the image is not encrypted and has a mark in its superblock (ProsperoPfsKeys.PlainImageSeed),
// and the license is a test license (ProsperoLicenseFiles). Everything else is as in the packages of the publishing tools.
#nullable enable
using LibProsperoPkg.Content;
using LibProsperoPkg.License;
using LibProsperoPkg.PFS;
using LibProsperoPkg.PlayGo;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.PKG;

/// <summary>The kind of a package. It is a number in the header of the container.</summary>
public enum ProsperoVolumeType
{
    /// <summary>A game or another application (0x20).</summary>
    Application,

    /// <summary>Additional content (0x21).</summary>
    AdditionalContentData,

    /// <summary>Additional content that has no data (0x22).</summary>
    AdditionalContentNoData,
}

/// <summary>What <see cref="ProsperoPkgBuilder"/> builds. <see cref="ProsperoPackageBuilder"/> has the settings for complete packages.</summary>
public sealed class ProsperoPkgBuildProperties
{
    /// <summary>The folder with the files of the application and <c>sce_sys/param.json</c>.</summary>
    public string SourceFolder { get; init; } = "";

    /// <summary>The content ID with 36 characters.</summary>
    public required string ContentId { get; init; }

    /// <summary>The passcode with 32 characters. The default one has only zeros.</summary>
    public string Passcode { get; init; } = new string('0', 32);

    /// <summary>The kind of the package.</summary>
    public ProsperoVolumeType VolumeType { get; init; } = ProsperoVolumeType.Application;

    /// <summary>The time of all files in the image.</summary>
    public DateTime TimeStamp { get; init; } = DateTime.UnixEpoch;

    /// <summary>Packs the files. Without it the build is faster and the package is larger.</summary>
    public bool Compress { get; init; } = true;

    /// <summary>The key of an add-on. The application needs the same one to read it. Without a key it is zero.</summary>
    public ProsperoEntitlementKey? EntitlementKey { get; init; }

    /// <summary>Versions and authority id for the programs, or <see langword="null"/> for the usual ones.</summary>
    public FselfOptions? FselfOptions { get; init; }

    /// <summary>
    /// The tests set the seed of a package of the publishing tools to build the same package: with this seed, an encrypted
    /// image, an unchanged param.json, and signed programs as they are. A retail console does not accept it.
    /// </summary>
    internal byte[]? Seed { get; init; }

    /// <summary>
    /// The files when some of them differ from the ones in the source folder. Afterwards they are as in the package,
    /// with signed programs.
    /// </summary>
    internal ProsperoSourceTree? Files { get; set; }

    /// <summary>Gets the finished part of the work, from 0 to 1.</summary>
    internal IProgress<double>? Progress { get; init; }

    /// <summary>Stops the work. Nothing is left of the package then.</summary>
    internal CancellationToken CancellationToken { get; init; }
}

/// <summary>Builds packages. See the file header.</summary>
public static class ProsperoPkgBuilder
{
    private const int BlockSize = ProsperoPkgLayout.FihHeaderRegionSize;

    /// <summary>The place of the image, a field in the header of the container.</summary>
    private const int PlaceOfImageField = 0x410;

    /// <summary>The number of a kind in the header of the container.</summary>
    public static uint ContentTypeFor(ProsperoVolumeType type) => type switch
    {
        ProsperoVolumeType.AdditionalContentData => 0x21,
        ProsperoVolumeType.AdditionalContentNoData => 0x22,
        _ => 0x20,
    };

    /// <summary>True for additional content.</summary>
    public static bool IsAdditionalContent(ProsperoVolumeType type) =>
        type is ProsperoVolumeType.AdditionalContentData or ProsperoVolumeType.AdditionalContentNoData;

    /// <summary>
    /// Builds a container with the image behind it, for tools. A console only installs complete packages, which
    /// <see cref="ProsperoPackageBuilder"/> builds.
    /// </summary>
    /// <param name="props">What to build.</param>
    /// <param name="outputPath">Path of the new file.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <returns>The path of the new file.</returns>
    /// <exception cref="ArgumentException">A value is missing or wrong.</exception>
    public static string Build(ProsperoPkgBuildProperties props, string outputPath, Action<string>? logger = null)
    {
        var log = logger ?? (_ => { });
        var warnings = new List<string>();
        Build(props, outputPath, ProsperoOutputFormat.MetadataContainer, warnings, log);
        foreach (string warning in warnings)
            log($"Warning: {warning}");
        return outputPath;
    }

    /// <summary>Builds a package.</summary>
    /// <param name="props">What to build.</param>
    /// <param name="outputPath">The finished package.</param>
    /// <param name="format">The form of the package.</param>
    /// <param name="warnings">Gets everything the user should know about the package.</param>
    /// <param name="log">Gets progress messages.</param>
    internal static void Build(
        ProsperoPkgBuildProperties props, string outputPath, ProsperoOutputFormat format, ICollection<string> warnings, Action<string> log)
    {
        ArgumentNullException.ThrowIfNull(props);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        if (props.Files is null && (string.IsNullOrWhiteSpace(props.SourceFolder) || !Directory.Exists(props.SourceFolder)))
            throw new ArgumentException("The source folder does not exist.", nameof(props));
        if (props.ContentId is not { Length: 36 })
            throw new ArgumentException("The content ID must have exactly 36 characters.", nameof(props));
        if (props.Passcode is not { Length: 32 })
            throw new ArgumentException("The passcode must have exactly 32 characters.", nameof(props));
        if (props.Seed is not (null or { Length: 16 }))
            throw new ArgumentException("The seed must be exactly 16 bytes.", nameof(props));

        outputPath = Path.GetFullPath(outputPath);
        string outputFolder = Path.GetDirectoryName(outputPath)!;
        Folders.Create(outputFolder);

        log("Reading the files...");
        bool isApplication = !IsAdditionalContent(props.VolumeType);
        ProsperoSourceTree files = ProsperoPackageSource.LeaveOutUnused(props.Files ?? ProsperoSourceTree.Read(props.SourceFolder), isApplication, log);
        ProsperoPackageParam param = ProsperoPackageSource.ReadParam(files, isApplication, isFakeSigned: props.Seed is null);
        if (param.ContentId is { Length: > 0 } id && id != props.ContentId)
            warnings.Add($"param.json has the content id {id}, but the package has {props.ContentId}. A console can refuse it.");
        if (isApplication && !param.HasLink && files.Find("eboot.bin") is null)
            warnings.Add("There is no eboot.bin. A console cannot start the application.");
        props.Files = files = ProsperoModuleSigner.Sign(files, props.FselfOptions, param.SdkVersionNumber, onlyElf: props.Seed is not null, warnings, log,
            props.CancellationToken);
        ProsperoPackageSource source = ProsperoPackageSource.Read(files, param, props, warnings);
        ProsperoImageTime time = TimeOf(props.TimeStamp);
        var plan = new ProsperoInnerImagePlan(source.ImageFiles, source.Folders, time);
        log($"{plan.Data.Count + plan.EmptyFiles.Count} file(s) for the image, {plan.Data.Sum(f => f.Size):N0} bytes.");

        string finalized = NameTemporaryFile(), metadata = NameTemporaryFile();
        try
        {
            ProsperoContainer container;
            using (var target = new FileStream(finalized, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1))
                container = Write(target, props, source, plan, time, log);
            props.CancellationToken.ThrowIfCancellationRequested();
            log("Checking the package...");
            Check(finalized, props, plan);

            bool isMetadata = format == ProsperoOutputFormat.MetadataContainer;
            if (isMetadata)
                WriteContainer(container, finalized, metadata);
            File.Move(isMetadata ? metadata : finalized, outputPath, overwrite: true);
        }
        finally
        {
            File.Delete(finalized);
            File.Delete(metadata);
        }
        props.Progress?.Report(1);
        log($"Done: {Path.GetFileName(outputPath)} ({new FileInfo(outputPath).Length:N0} bytes).");

        string NameTemporaryFile() => Path.Combine(outputFolder, $".{Guid.NewGuid():N}.tmp");
    }

    /// <summary>Writes all parts of a finalized package.</summary>
    private static ProsperoContainer Write(
        FileStream target, ProsperoPkgBuildProperties props, ProsperoPackageSource source, ProsperoInnerImagePlan plan, ProsperoImageTime time, Action<string> log)
    {
        byte[] seed = props.Seed ?? ProsperoPfsKeys.PlainImageSeed.ToArray();

        // The first block is written at the end, when everything is known.
        target.Write(new byte[BlockSize]);
        log("Packing the files...");
        ProsperoImageResult image;
        // The other parts and the check at the end need very little time.
        const double PartOfFiles = 0.98;
        IProgress<double>? progress = props.Progress is { } all ? new PartOfProgress(all, PartOfFiles) : null;
        using (var writer = new ProsperoInnerImageWriter(
            plan, target, ProsperoPfsKeys.DeriveEkpfs(props.ContentId, props.Passcode), seed, time, log, props.Compress, progress, props.CancellationToken))
            image = writer.Write();

        log("Writing the container and the installation data...");
        byte[] firstBlock = ProsperoFihBuilder.Build(plan, image, source.Param.PackedContentVersion);
        ProsperoContainer container = ProsperoContainerBuilder.Build(props.ContentId, props.Passcode, props.VolumeType,
            [.. source.ContainerFiles, .. CreateImageFiles(props, plan, image)], image, seed, firstBlock);
        target.Write(container.Data);

        uint[] checksums =
        [
            ProsperoCrc32C.Compute(firstBlock), .. image.Checksums,
            .. Enumerable.Range(0, container.Data.Length / BlockSize).Select(i => ProsperoCrc32C.Compute(container.Data.AsSpan(i * BlockSize, BlockSize))),
        ];
        target.Write(ProsperoSiArchive.Build(plan, image, container, source.Param, checksums));
        target.Position = 0;
        target.Write(firstBlock);
        return container;
    }

    /// <summary>Passes the progress of the first part of the work on.</summary>
    private sealed class PartOfProgress(IProgress<double> all, double part) : IProgress<double>
    {
        public void Report(double value) => all.Report(value * part);
    }

    /// <summary>The files of the container that describe the image.</summary>
    private static ProsperoContainerFile[] CreateImageFiles(ProsperoPkgBuildProperties props, ProsperoInnerImagePlan plan, ProsperoImageResult image)
    {
        // The hashes of all blocks are stored backwards.
        byte[] digests = image.Digests.ToArray();
        for (int i = 0; i < digests.Length; i += ProsperoImageDigests.DigestSize)
            Array.Reverse(digests, i, ProsperoImageDigests.DigestSize);

        ulong[] parts = [.. image.Parts.Select(size => (ulong)size)];
        string[] paths = [.. plan.Data.Concat(plan.EmptyFiles).Select(f => f.Path)];
        return
        [
            File(ProsperoCntEntryId.IMAGEDIGS_DAT, digests),
            File(ProsperoCntEntryId.PLAYGO_CHUNK_DAT,
                ProsperoPlayGo.BuildChunkDat(props.ContentId, parts[0], parts.ElementAtOrDefault(1), hasLabels: !IsAdditionalContent(props.VolumeType))),
            File(ProsperoCntEntryId.PLAYGO_HASH_TABLE_DAT, ProsperoPlayGo.BuildHashTable(paths)),
            File(ProsperoCntEntryId.PLAYGO_FICM_DAT, ProsperoPlayGo.BuildFicm((uint)paths.Length)),
        ];

        static ProsperoContainerFile File(ProsperoCntEntryId id, byte[] data) => new(id, ProsperoCntEntryNames.IdToName[id], data);
    }

    /// <summary>Opens the finished package like every other one and compares its files with the planned ones.</summary>
    private static void Check(string path, ProsperoPkgBuildProperties props, ProsperoInnerImagePlan plan)
    {
        IEnumerable<(string, long)> expected = plan.Data.Concat(plan.EmptyFiles).Select(f => (f.Path, f.Size)).OrderBy(f => f.Path, StringComparer.Ordinal);
        try
        {
            using ProsperoPackageReader package = ProsperoPackageReader.Open(path, ProsperoExtractionKey.FromPasscode(props.ContentId, props.Passcode));
            if (package.ImageFiles.Select(f => (f.Path, f.Size)).SequenceEqual(expected))
                return;
        }
        catch (ProsperoExtractionException ex)
        {
            throw new InvalidOperationException($"The new package cannot be read. {ex.Message}", ex);
        }
        throw new InvalidOperationException("The new package does not contain the files of the source folder.");
    }

    /// <summary>
    /// Writes the container and the image of a finalized package to a file that starts with the container. Its
    /// header then has the place of the image in this file. All hashes in it are made with the place in the
    /// finalized package.
    /// </summary>
    private static void WriteContainer(ProsperoContainer container, string finalized, string path)
    {
        byte[] data = [.. container.Data];
        BinaryPrimitives.WriteInt64BigEndian(data.AsSpan(PlaceOfImageField), data.Length);
        using var source = new FileStream(finalized, FileMode.Open, FileAccess.Read, FileShare.Read, 1);
        using var target = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1);
        target.Write(data);
        source.Position = BlockSize;
        byte[] part = new byte[0x100000];
        for (long rest = (long)container.Header.pfs_image_size; rest > 0;)
        {
            int length = (int)Math.Min(rest, part.Length);
            source.ReadExactly(part, 0, length);
            target.Write(part, 0, length);
            rest -= length;
        }
    }

    private static ProsperoImageTime TimeOf(DateTime time)
    {
        long ticks = (time.ToUniversalTime() - DateTime.UnixEpoch).Ticks;
        return new ProsperoImageTime(Math.DivRem(ticks, TimeSpan.TicksPerSecond, out long rest), (uint)(rest * TimeSpan.NanosecondsPerTick));
    }
}
