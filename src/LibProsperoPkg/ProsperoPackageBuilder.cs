// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Turns a prepared application folder into a complete, fake-signed PS5 package. The folder is only read: a missing
// param.json and the signed programs exist in memory until the package is written.

using LibProsperoPkg.Content;
using LibProsperoPkg.GP5;
using LibProsperoPkg.Keys;
using LibProsperoPkg.License;
using LibProsperoPkg.Metadata;
using LibProsperoPkg.PKG;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace LibProsperoPkg;

/// <summary>The kind of the new package.</summary>
public enum ProsperoPackageMode
{
    /// <summary>A game or another application.</summary>
    Application,

    /// <summary>A homebrew application.</summary>
    Homebrew,

    /// <summary>Additional content with data.</summary>
    AdditionalContentData,

    /// <summary>Additional content without data. The application checks whether the console has it.</summary>
    AdditionalContentNoData,
}

/// <summary>The form of an image that is not in a package.</summary>
public enum InnerImageForm
{
    /// <summary>The image as it is.</summary>
    Plaintext,

    /// <summary>An encrypted image (AES-XTS). Its superblock is not encrypted.</summary>
    Encrypted,

    /// <summary>The image in a PFSC container with zlib blocks.</summary>
    Compressed,

    /// <summary>The image in a PFSC container with Kraken blocks (version 3).</summary>
    KrakenCompressed,
}

/// <summary>The form of the new file.</summary>
public enum ProsperoOutputFormat
{
    /// <summary>
    /// The container of a package with the image behind it. Tools can read it, but a console cannot install it.
    /// </summary>
    MetadataContainer,

    /// <summary>A complete package for a console with fake packages or with debug settings. This is the default.</summary>
    DebugImage,
}

/// <summary>The settings for a new package.</summary>
public sealed class ProsperoBuildOptions
{
    /// <summary>The kind of the package.</summary>
    public ProsperoPackageMode Mode { get; set; } = ProsperoPackageMode.Application;

    /// <summary>The form of the new file. Only a <see cref="ProsperoOutputFormat.DebugImage"/> can be installed.</summary>
    public ProsperoOutputFormat OutputFormat { get; set; } = ProsperoOutputFormat.DebugImage;

    /// <summary>The folder with the files of the application and <c>sce_sys</c>. It is only read.</summary>
    public string SourceFolder { get; set; } = "";

    /// <summary>
    /// The files, when they are not all in one folder. <see cref="SourceFolder"/> is not needed then.
    /// <see cref="Gp5Project.ListFiles"/> has the ones of a project.
    /// </summary>
    public ProsperoSourceTree? Files { get; set; }

    /// <summary>The folder for the new package. The file gets a name from the content ID and the version.</summary>
    public string OutputFolder { get; set; } = "";

    /// <summary>The path of the new package, when it has to have a certain name. <see cref="OutputFolder"/> is not needed then.</summary>
    public string OutputPath { get; set; } = "";

    /// <summary>Packs the files. Without it the build is faster and the package is larger.</summary>
    public bool Compress { get; set; } = true;

    /// <summary>
    /// The content ID with 36 characters, for example <c>UP9000-PPSA00000_00-PROSPERO00000000</c>. When it is empty the one in
    /// <c>param.json</c> is used.
    /// </summary>
    public string ContentId { get; set; } = "";

    /// <summary>The passcode with 32 characters. The default one has only zeros.</summary>
    public string Passcode { get; set; } = new string('0', 32);

    /// <summary>The title for a new <c>param.json</c>.</summary>
    public string Title { get; set; } = "";

    /// <summary>The title ID with 9 characters, for example <c>PPSA00000</c>.</summary>
    public string TitleId { get; set; } = "";

    /// <summary>The version, for example <c>01.00</c>. When it is empty the one in <c>param.json</c> is used.</summary>
    public string Version { get; set; } = "";

    /// <summary>The package gets a small <c>param.json</c> when the source folder has none.</summary>
    public bool GenerateParamJsonIfMissing { get; set; } = true;

    /// <summary>
    /// The application type for a generated <c>param.json</c>. A package always has a license for the full version, so
    /// only a demo differs from all other types.
    /// </summary>
    public ProsperoApplicationType ApplicationType { get; set; } = ProsperoApplicationType.NotSpecified;

    /// <summary>The value <c>contentBadgeType</c> for a new <c>param.json</c>, or null to leave it out.</summary>
    public int? ContentBadgeType { get; set; }

    /// <summary>
    /// Versions and authority id for the programs, or <see langword="null"/> for the usual ones. All programs are always
    /// fake-signed on their way into the package. The files in the source folder are not changed.
    /// </summary>
    public FselfOptions? FselfOptions { get; set; }

    /// <summary>The key of an add-on. The application needs the same one to read it. Without a key it is zero.</summary>
    public ProsperoEntitlementKey? EntitlementKey { get; set; }

    /// <summary>
    /// The settings of a project (*.gp5): its files, its passcode, the kind of the package and the key of an add-on. The place for
    /// the new package is still missing.
    /// </summary>
    /// <param name="path">The project.</param>
    /// <exception cref="InvalidDataException">The file is not a project, or it has a value that cannot be used.</exception>
    /// <exception cref="IOException">A file or folder of the project does not exist.</exception>
    public static ProsperoBuildOptions FromProject(string path)
    {
        Gp5Project project = Gp5Project.ReadFrom(path);
        bool isAddOn = project.Volume.Type is Gp5VolumeType.prospero_ac or Gp5VolumeType.prospero_ac_nodata;
        ProsperoEntitlementKey? key = null;
        if (isAddOn && project.Volume.Package.EntitlementKey is { Length: > 0 } text)
        {
            try { key = ProsperoEntitlementKey.ParseHex(text); }
            catch (Exception ex) when (ex is ArgumentException or FormatException) { throw new InvalidDataException($"The entitlement key of the project cannot be used. {ex.Message}", ex); }
        }
        return new ProsperoBuildOptions
        {
            Mode = isAddOn ? ProsperoPackageMode.AdditionalContentData : ProsperoPackageMode.Application,
            Files = project.ListFiles(Path.GetDirectoryName(Path.GetFullPath(path))),
            Passcode = project.Volume.Package.Passcode is { Length: > 0 } passcode ? passcode : new string('0', 32),
            EntitlementKey = key,
            GenerateParamJsonIfMissing = false,
        };
    }
}

/// <summary>A new package.</summary>
public sealed class ProsperoBuildResult
{
    /// <summary>The path of the package.</summary>
    public required string OutputPath { get; init; }

    /// <summary>Everything the user should know about the package, for example a picture that cannot be read.</summary>
    public required IReadOnlyList<string> Warnings { get; init; }
}

/// <summary>Builds packages from a folder, from a project or from a list of files. See the file header.</summary>
public static class ProsperoPackageBuilder
{
    private static readonly Regex ContentIdRegex =
        new(@"^[A-Z]{2}[0-9]{4}-[A-Z]{4}[0-9]{5}_00-[A-Z0-9]{16}\z", RegexOptions.Compiled);

    private const string ParamName = "sce_sys/param.json";

    private static readonly Regex TitleIdRegex =
        new(@"^[A-Z]{4}[0-9]{5}\z", RegexOptions.Compiled);

    /// <summary>True when the library has its keys. This is always the case in a normal build.</summary>
    public static bool KeysAvailable => ProsperoKeys.IsAvailable;

    /// <summary>Encrypts an image that is not in a package. The key comes from the content ID and the passcode.</summary>
    /// <param name="pfsImagePath">The image. The file is changed.</param>
    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="passcode">The passcode with 32 characters.</param>
    /// <param name="seed">The 16 bytes for the superblock, or null for the ones of the image or random ones.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    public static LibProsperoPkg.PFS.ProsperoPfsImageResult EncryptPfsImage(
        string pfsImagePath, string contentId, string passcode, byte[]? seed = null, Action<string>? logger = null)
    {
        var ekpfs = ProsperoPkgSigner.ComputeEkpfs(contentId, passcode);
        var options = new LibProsperoPkg.PFS.ProsperoPfsImageOptions { Ekpfs = ekpfs, Seed = seed };
        return LibProsperoPkg.PFS.ProsperoPfsImage.EncryptInPlace(pfsImagePath, options, logger);
    }

    /// <summary>Makes an image from a folder. It is not encrypted and not packed, see <see cref="BuildInnerImage"/> for the other forms.</summary>
    /// <param name="sourceFolder">The folder.</param>
    /// <param name="outputPath">Path of the new image.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    public static LibProsperoPkg.PFS.ProsperoPfsLayoutResult BuildInnerPfsLayout(
        string sourceFolder, string outputPath, Action<string>? logger = null)
    {
        var options = new LibProsperoPkg.PFS.ProsperoPfsLayoutOptions();
        return LibProsperoPkg.PFS.ProsperoPfsLayout.BuildFromFolder(sourceFolder, outputPath, options, logger);
    }

    /// <summary>Makes an image from a folder in one of the forms of <see cref="InnerImageForm"/>.</summary>
    /// <param name="sourceFolder">The folder.</param>
    /// <param name="outputPath">Path of the new image.</param>
    /// <param name="contentId">The content ID with 36 characters. It is only needed for an encrypted image.</param>
    /// <param name="passcode">The passcode with 32 characters. It is only needed for an encrypted image.</param>
    /// <param name="form">The form of the image.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <returns>The path of the image.</returns>
    public static string BuildInnerImage(
        string sourceFolder, string outputPath, string contentId, string passcode,
        InnerImageForm form = InnerImageForm.Encrypted, Action<string>? logger = null)
    {
        var log = logger ?? (_ => { });

        BuildInnerPfsLayout(sourceFolder, outputPath, log);

        switch (form)
        {
            case InnerImageForm.Plaintext:
                break;

            case InnerImageForm.Encrypted:
                log("Encrypting the image...");
                EncryptPfsImage(outputPath, contentId, passcode, seed: null, log);
                break;

            case InnerImageForm.Compressed:
                log("Packing the image...");
                var tmp = outputPath + ".pfsc.tmp";
                var pfscOptions = new LibProsperoPkg.PFS.ProsperoPfscOptions
                {
                    BlockSize = 0x10000,
                };
                LibProsperoPkg.PFS.ProsperoPfsc.PackFile(outputPath, tmp, pfscOptions, log);
                File.Delete(outputPath);
                File.Move(tmp, outputPath);
                break;

            case InnerImageForm.KrakenCompressed:
                log("Packing the image...");
                var krakenTmp = outputPath + ".pfsc.tmp";
                LibProsperoPkg.PFS.Compression.ProsperoCompressedPfsImage.PackFile(outputPath, krakenTmp, logger: log);
                File.Delete(outputPath);
                File.Move(krakenTmp, outputPath);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(form), form, "The form of the image is unknown.");
        }

        return outputPath;
    }

    /// <summary>Returns true when <paramref name="contentId"/> is a well-formed 36-char content id.</summary>
    public static bool IsValidContentId(string? contentId) =>
        !string.IsNullOrEmpty(contentId) && ContentIdRegex.IsMatch(contentId);

    /// <summary>Returns true when <paramref name="titleId"/> looks like <c>PPSAxxxxx</c>.</summary>
    public static bool IsValidTitleId(string? titleId) =>
        !string.IsNullOrEmpty(titleId) && TitleIdRegex.IsMatch(titleId);

    /// <summary>
    /// Builds a content id from a publisher prefix, a title id and a 16-char label.
    /// Missing pieces are padded so the result is always 36 characters.
    /// </summary>
    public static string ComposeContentId(string? publisher, string? titleId, string? label)
    {
        publisher = (publisher ?? "UP9000").ToUpperInvariant();
        if (publisher.Length < 6) publisher = publisher.PadRight(6, '0');
        publisher = publisher[..6];

        titleId = (titleId ?? "PPSA00000").ToUpperInvariant();
        if (titleId.Length < 9) titleId = titleId.PadRight(9, '0');
        titleId = titleId[..9];

        label = (label ?? "").ToUpperInvariant();
        label = new string(label.Where(c => (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')).ToArray());
        if (label.Length < 16) label = label.PadRight(16, '0');
        label = label[..16];

        return $"{publisher}-{titleId}_00-{label}";
    }

    /// <summary>The Prospero volume type used for a given mode.</summary>
    public static Gp5VolumeType VolumeTypeForMode(ProsperoPackageMode mode) => mode switch
    {
        ProsperoPackageMode.AdditionalContentData => Gp5VolumeType.prospero_ac,
        ProsperoPackageMode.AdditionalContentNoData => Gp5VolumeType.prospero_ac_nodata,
        _ => Gp5VolumeType.prospero_app,
    };

    /// <summary>The PS5 PKG builder volume kind used for a given mode.</summary>
    public static LibProsperoPkg.PKG.ProsperoVolumeType ProsperoVolumeTypeForMode(ProsperoPackageMode mode) => mode switch
    {
        ProsperoPackageMode.AdditionalContentData => LibProsperoPkg.PKG.ProsperoVolumeType.AdditionalContentData,
        ProsperoPackageMode.AdditionalContentNoData => LibProsperoPkg.PKG.ProsperoVolumeType.AdditionalContentNoData,
        _ => LibProsperoPkg.PKG.ProsperoVolumeType.Application,
    };

    /// <summary>True when the mode produces additional-content (DLC) packages.</summary>
    public static bool IsDlcMode(ProsperoPackageMode mode) =>
        mode is ProsperoPackageMode.AdditionalContentData or ProsperoPackageMode.AdditionalContentNoData;

    /// <summary>The PS5 application category type written into a generated param.json.</summary>
    private static int CategoryTypeForMode(ProsperoPackageMode mode) => mode switch
    {
        // 0 = PS5 Game/App, the only category the generated param.json currently emits.
        _ => 0,
    };

    /// <summary>Builds a package.</summary>
    /// <param name="options">The settings.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <param name="progress">Gets the finished part of the work, from 0 to 1.</param>
    /// <param name="cancellationToken">Stops the work. Nothing is left of the package then.</param>
    /// <exception cref="ArgumentException">A setting is missing or wrong.</exception>
    /// <exception cref="InvalidDataException">A file cannot be used in a package.</exception>
    /// <exception cref="InvalidOperationException">The new package is not right.</exception>
    /// <exception cref="OperationCanceledException">The work was stopped.</exception>
    public static ProsperoBuildResult Build(ProsperoBuildOptions options, Action<string>? logger = null, IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Files is null && (string.IsNullOrWhiteSpace(options.SourceFolder) || !Directory.Exists(options.SourceFolder)))
            throw new ArgumentException("The source folder does not exist.", nameof(options));
        ProsperoSourceTree files = options.Files ?? ProsperoSourceTree.Read(options.SourceFolder);
        return Build(options, ref files, logger ?? (_ => { }), progress, cancellationToken);
    }

    /// <summary>Builds a package from files that are not all in one folder.</summary>
    /// <param name="options">The settings.</param>
    /// <param name="files">The files. Afterwards they are as in the package: with param.json and with signed programs.</param>
    /// <param name="log">Gets messages about the progress.</param>
    /// <param name="progress">Gets the finished part of the work, from 0 to 1.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    internal static ProsperoBuildResult Build(ProsperoBuildOptions options, ref ProsperoSourceTree files, Action<string> log, IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var warnings = new List<string>();

        if (string.IsNullOrWhiteSpace(options.OutputFolder) && string.IsNullOrWhiteSpace(options.OutputPath))
            throw new ArgumentException("The folder for the package is missing.", nameof(options));
        if (string.IsNullOrEmpty(options.Passcode) || options.Passcode.Length != 32)
            throw new ArgumentException("The passcode must have exactly 32 characters.", nameof(options));
        if (!options.Passcode.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new ArgumentException("The passcode can only have letters without accents, digits, - and _.", nameof(options));
        string outputFolder = Path.GetFullPath(string.IsNullOrWhiteSpace(options.OutputPath) ? options.OutputFolder : Path.GetDirectoryName(Path.GetFullPath(options.OutputPath))!);
        if (!string.IsNullOrWhiteSpace(options.SourceFolder))
            files = WithoutPackages(files, options.SourceFolder, outputFolder, log);
        ProsperoPackageParam? param = files.Find(ParamName) is { } paramFile ? ProsperoPackageParam.Read(paramFile.Read()) : null;
        if (param is null && !options.GenerateParamJsonIfMissing)
            throw new InvalidDataException("sce_sys/param.json is missing. Every package needs it.");
        string contentId = string.IsNullOrWhiteSpace(options.ContentId) ? param?.ContentId ?? "" : options.ContentId.Trim();
        string version = string.IsNullOrWhiteSpace(options.Version) ? param?.MasterVersion ?? "" : options.Version;
        if (contentId.Length == 0)
            throw new ArgumentException("The content ID is missing, and param.json has none.", nameof(options));
        if (!IsValidContentId(contentId))
            throw new ArgumentException($"The content ID {contentId} cannot be used. It has to look like UP9000-PPSA00000_00-PROSPERO00000000.", nameof(options));

        Folders.Create(outputFolder);
        if (!KeysAvailable)
            warnings.Add("The library was built without its keys. The package has no signature.");

        if (param is null)
        {
            log("There is no sce_sys/param.json. The package gets a small one with the title and the IDs.");
            files = files.With(new ProsperoSourceFile(ParamName, null, Encoding.UTF8.GetBytes(BuildMinimalParamJson(options, contentId, version))));
        }

        var props = new ProsperoPkgBuildProperties
        {
            SourceFolder = options.SourceFolder,
            ContentId = contentId,
            Passcode = options.Passcode,
            VolumeType = ProsperoVolumeTypeForMode(options.Mode),
            EntitlementKey = options.EntitlementKey,
            FselfOptions = options.FselfOptions,
            Compress = options.Compress,
            Files = files,
            Progress = progress,
            CancellationToken = cancellationToken,
        };
        string path = string.IsNullOrWhiteSpace(options.OutputPath) ? Path.Combine(outputFolder, ComposePkgFileName(contentId, version)) : Path.GetFullPath(options.OutputPath);
        ProsperoPkgBuilder.Build(props, path, options.OutputFormat, warnings, log);
        files = props.Files;
        foreach (string program in ProsperoLaunchReadiness.FindEncryptedPrograms(files))
            warnings.Add($"{program} is encrypted and cannot start. The package needs a readable copy of it.");

        // A container is only for tools and gets its signature as a file. A complete package has it in its header.
        if (options.OutputFormat == ProsperoOutputFormat.MetadataContainer)
            SignPackage(path, contentId, options.Passcode, log, warnings);
        return new ProsperoBuildResult { OutputPath = path, Warnings = warnings };
    }

    /// <summary>The output folder can be inside of the source folder. Packages that were built before do not belong into the new one.</summary>
    private static ProsperoSourceTree WithoutPackages(ProsperoSourceTree files, string sourceFolder, string outputFolder, Action<string> log)
    {
        string folder = Path.GetRelativePath(Path.GetFullPath(sourceFolder), Path.GetFullPath(outputFolder)).Replace('\\', '/');
        files = files.Change(file =>
        {
            if (file.File is null || Path.GetExtension(file.File).ToLowerInvariant() is not (".pkg" or ".metasig")
                || !string.Equals(Path.GetDirectoryName(file.File), Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputFolder)), StringComparison.OrdinalIgnoreCase))
            {
                return file;
            }
            log($"{file.Path} is not used. It is in the folder for the finished packages.");
            return null;
        });
        return files.Files.Any(f => ProsperoSourceTree.IsIn(f.Path, folder)) ? files : files.Without(folder);
    }

    /// <summary>
    /// Writes the signature of a container (RSA-3072 over the SHA-256 of everything in front of the first entry) into a file next
    /// to it, with the ending <c>.metasig</c>.
    /// </summary>
    private static void SignPackage(
        string pkgPath, string contentId, string passcode, Action<string> log, List<string> warnings)
    {
        if (!ProsperoPkgSigner.IsAvailable)
        {
            warnings.Add("PS5 PKG-metadata key unavailable; signature skipped.");
            return;
        }

        try
        {
            if (!ProsperoPkgSigner.VerifyKeyMaterial())
            {
                warnings.Add("PS5 PKG-metadata key self-check failed; signature skipped.");
                return;
            }

            var ekpfs = ProsperoPkgSigner.ComputeEkpfs(contentId, passcode);
            log($"Derived package EKPFS (fingerprint {Convert.ToHexString(ekpfs.AsSpan(0, 4))}).");

            var pkg = ProsperoPkgReader.Read(pkgPath);
            long fileLength = new FileInfo(pkgPath).Length;
            long metadataLength = (long)(pkg.Header?.BodyOffset ?? 0);
            if (metadataLength <= 0 || metadataLength > fileLength)
                metadataLength = Math.Min(0x1000, fileLength);

            byte[] digest;
            using (var fs = new FileStream(pkgPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha = SHA256.Create())
            {
                var region = new byte[metadataLength];
                int read = 0;
                while (read < region.Length)
                {
                    int n = fs.Read(region, read, region.Length - read);
                    if (n == 0) break;
                    read += n;
                }
                digest = sha.ComputeHash(region, 0, read);
            }

            byte[] signature = ProsperoPkgSigner.SignDigest(digest);
            bool verified = ProsperoPkgSigner.VerifyDigest(digest, signature);

            string sigPath = pkgPath + ".metasig";
            File.WriteAllBytes(sigPath, signature);
            log($"PKG-metadata signature written to {Path.GetFileName(sigPath)} " +
                $"({signature.Length} bytes, RSA-3072 PKCS#1 SHA-256), valid={verified}.");
            if (!verified)
                warnings.Add("PKG-metadata signature failed self-verification.");
        }
        catch (Exception ex)
        {
            warnings.Add("PKG-metadata signing failed: " + ex.Message);
        }
    }

    /// <summary>
    /// Compares two PS5 containers field-by-field (parsed header and entry table). Useful to verify
    /// that a candidate package matches a known-good baseline container.
    /// </summary>
    /// <returns>An empty list when the containers match; otherwise the differences found.</returns>
    public static IReadOnlyList<string> CompareContainers(string referencePkg, string candidatePkg)
    {
        var diffs = new List<string>();
        var a = ProsperoPkgReader.Read(referencePkg);
        var b = ProsperoPkgReader.Read(candidatePkg);

        if (a.Type != b.Type) diffs.Add($"Type: {a.Type} != {b.Type}");
        if (a.Header is { } ha && b.Header is { } hb)
        {
            if (ha.EntryCount != hb.EntryCount) diffs.Add($"EntryCount: {ha.EntryCount} != {hb.EntryCount}");
            if (ha.EntryTableOffset != hb.EntryTableOffset) diffs.Add($"EntryTableOffset: {ha.EntryTableOffset:X} != {hb.EntryTableOffset:X}");
            if (ha.ContentId != hb.ContentId) diffs.Add($"ContentId: {ha.ContentId} != {hb.ContentId}");
            if (ha.ContentType != hb.ContentType) diffs.Add($"ContentType: {ha.ContentType} != {hb.ContentType}");
        }

        int n = Math.Min(a.Entries.Count, b.Entries.Count);
        for (int i = 0; i < n; i++)
        {
            var ea = a.Entries[i];
            var eb = b.Entries[i];
            if (ea.RawId != eb.RawId || ea.DataSize != eb.DataSize || ea.Flags1 != eb.Flags1)
                diffs.Add($"Entry[{i}] {ea.Id}/{eb.Id}: id={ea.RawId:X}/{eb.RawId:X} size={ea.DataSize}/{eb.DataSize} flags={ea.Flags1:X}/{eb.Flags1:X}");
        }
        if (a.Entries.Count != b.Entries.Count)
            diffs.Add($"Entry count differs: {a.Entries.Count} vs {b.Entries.Count}");

        return diffs;
    }

    /// <summary>
    /// Fake-signs all plain ELF programs in a folder: the main program, PRX, SPRX and ELF files, and files with other names
    /// that have a program type of the console. Programs that other tools have fake-signed get the form a package needs.
    /// The files themselves are changed. A package does not need this, because its programs are always signed.
    /// </summary>
    /// <param name="sourceFolder">Folder searched recursively for modules.</param>
    /// <param name="options">Fake-self options (versions, authority-id override), or <see langword="null"/> for defaults.</param>
    /// <param name="log">Optional progress callback.</param>
    /// <returns>The number of modules converted.</returns>
    /// <exception cref="ArgumentException">A program cannot be signed. The programs before it are signed.</exception>
    public static int FakeSignModulesInPlace(string sourceFolder, FselfOptions? options = null, Action<string>? log = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(sourceFolder);
        if (!Directory.Exists(sourceFolder))
            throw new DirectoryNotFoundException($"The folder {sourceFolder} does not exist.");

        ProsperoSourceTree files = ProsperoSourceTree.Read(sourceFolder);
        ulong sdkVersion = (files.Find("eboot.bin") is { } main ? ProsperoFself.FindSdkVersion(main.Read()) : null) ?? 0;
        int converted = 0;
        foreach (ProsperoSourceFile file in files.Files)
        {
            long size = file.Size;
            byte[]? signed;
            try
            {
                signed = ProsperoModuleSigner.SignFile(file, options, sdkVersion);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
            {
                throw new ArgumentException($"{file.Path} could not be fake-signed. {ex.Message}", ex);
            }
            if (signed is null)
                continue;

            // The program is only replaced by a complete new one.
            string temporary = $"{file.File}.{Guid.NewGuid():N}.tmp";
            try
            {
                File.WriteAllBytes(temporary, signed);
                File.Move(temporary, file.File!, overwrite: true);
            }
            finally
            {
                File.Delete(temporary);
            }
            converted++;
            log?.Invoke($"Fake-signed {file.Path} ({size:N0} -> {signed.Length:N0} bytes).");
        }
        return converted;
    }

    private static string BuildMinimalParamJson(ProsperoBuildOptions options, string contentId, string packageVersion)
    {
        var titleId = IsValidTitleId(options.TitleId) ? options.TitleId : contentId.Substring(7, 9);
        var title = string.IsNullOrWhiteSpace(options.Title) ? titleId : options.Title;
        var version = NormalizeVersion(packageVersion);

        var param = new ProsperoParam
        {
            ApplicationCategoryType = CategoryTypeForMode(options.Mode),
            ApplicationDrmType = ProsperoApplicationTypes.ApplicationDrmType(options.ApplicationType),
            ContentId = contentId,
            // "01.02" is "01.002.000" in the longer form.
            ContentVersion = $"{version[..2]}.0{version[3..]}.000",
            MasterVersion = version,
            RequiredSystemSoftwareVersion = "0x0000000000000000",
            SdkVersion = "0x0000000000000000",
            TitleId = titleId,
        };
        param.DefaultLanguage = "en-US";
        param.SetTitleName("en-US", title);

        if (options.ContentBadgeType is int badge)
            param.ContentBadgeType = badge;

        return param.ToJson();
    }

    private static string ComposePkgFileName(string contentId, string version)
    {
        var v = NormalizeVersion(version).Replace(".", "");
        if (v.Length < 4) v = v.PadLeft(4, '0');
        return $"{contentId}-A{v[..4]}-V{v[..4]}.pkg";
    }

    private static string NormalizeVersion(string? version)
    {
        if (string.IsNullOrWhiteSpace(version)) return "01.00";
        version = version.Trim();
        return Regex.IsMatch(version, "^[0-9]{2}\\.[0-9]{2}$") ? version : "01.00";
    }
}
