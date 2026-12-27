// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Turns the backup of an application into a fake-signed package (fPKG). A backup often has its programs twice:
// encrypted ones at their place, and readable copies (plain ELF) in the folder "decrypted". The package gets the
// readable copies instead of the encrypted programs. Programs that are fake-signed already keep their code, because it
// can have patches of the user. ProsperoPackageBuilder signs all of them. The backup itself is only read.

using LibProsperoPkg.Content;
using LibProsperoPkg.PKG;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace LibProsperoPkg;

/// <summary>The settings for <see cref="ProsperoBackupConverter"/>. Only the two folders are needed.</summary>
public sealed class ProsperoBackupConversionOptions
{
    /// <summary>The folder of the backup, which has <c>sce_sys</c> in it.</summary>
    public string BackupFolder { get; set; } = "";

    /// <summary>The folder for the new package.</summary>
    public string OutputFolder { get; set; } = "";

    /// <summary>The name of the folder with the readable copies of the programs, below <see cref="BackupFolder"/>.</summary>
    public string DecryptedSubfolder { get; set; } = "decrypted";

    /// <summary>The content ID with 36 characters. When it is empty the one in <c>param.json</c> is used.</summary>
    public string ContentId { get; set; } = "";

    /// <summary>The passcode with 32 characters. The default one has only zeros.</summary>
    public string Passcode { get; set; } = new string('0', 32);

    /// <summary>The version, for example <c>01.00</c>. When it is empty the one in <c>param.json</c> is used.</summary>
    public string Version { get; set; } = "";

    /// <summary>Versions and authority ID for the programs, or null for the usual ones.</summary>
    public FselfOptions? FselfOptions { get; set; }
}

/// <summary>A package from a backup.</summary>
public sealed class ProsperoBackupConversionResult
{
    /// <summary>The path of the package.</summary>
    public required string OutputPath { get; init; }

    /// <summary>The encrypted programs that were replaced with their readable copies.</summary>
    public required IReadOnlyList<string> SubstitutedModules { get; init; }

    /// <summary>The programs that were readable at their place: plain ELF files, or fake-signed ones.</summary>
    public required IReadOnlyList<string> PlaintextModules { get; init; }

    /// <summary>The encrypted programs without a readable copy. They are in the package as they are and cannot start. Each one is a warning, too.</summary>
    public required IReadOnlyList<string> UnresolvedModules { get; init; }

    /// <summary>Everything the user should know about the backup and the package.</summary>
    public required IReadOnlyList<string> Warnings { get; init; }

    /// <summary>What a console can do with the programs in the package.</summary>
    public required ProsperoLaunchReadinessReport LaunchReadiness { get; init; }
}

/// <summary>Converts the backup of an application into a fake-signed package. See the file header.</summary>
public static class ProsperoBackupConverter
{
    /// <summary>The library in it is not used. Every package gets the one of the publishing tools.</summary>
    private const string AboutFolder = "sce_sys/about";

    /// <summary>Builds a package from a backup.</summary>
    /// <param name="options">The settings.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    /// <param name="progress">Gets the finished part of the work, from 0 to 1.</param>
    /// <param name="cancellationToken">Stops the work. Nothing is left of the package then.</param>
    /// <exception cref="ArgumentException">A setting is missing or wrong.</exception>
    public static ProsperoBackupConversionResult Convert(ProsperoBackupConversionOptions options, Action<string>? logger = null, IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var log = logger ?? (_ => { });
        var warnings = new List<string>();

        if (string.IsNullOrWhiteSpace(options.BackupFolder) || !Directory.Exists(options.BackupFolder))
            throw new ArgumentException("The folder of the backup does not exist.", nameof(options));
        if (string.IsNullOrWhiteSpace(options.OutputFolder))
            throw new ArgumentException("The folder for the package is missing.", nameof(options));
        string backup = Path.GetFullPath(options.BackupFolder);
        if (!Directory.Exists(Path.Combine(backup, ProsperoSourceTree.SystemFolder)))
            throw new ArgumentException("The backup has no folder sce_sys.", nameof(options));

        ProsperoSourceTree files = ProsperoSourceTree.Read(backup);
        List<string> substituted = [], plaintext = [], unresolved = [];
        files = ReplaceModules(files, options, substituted, plaintext, unresolved, warnings, log);

        ProsperoBuildResult result = ProsperoPackageBuilder.Build(new ProsperoBuildOptions
        {
            Mode = ProsperoPackageMode.Application,
            OutputFormat = ProsperoOutputFormat.DebugImage,
            SourceFolder = backup,
            OutputFolder = options.OutputFolder,
            ContentId = options.ContentId,
            Passcode = string.IsNullOrEmpty(options.Passcode) ? new string('0', 32) : options.Passcode,
            Version = options.Version,
            FselfOptions = options.FselfOptions,
        }, ref files, log, progress, cancellationToken);

        return new ProsperoBackupConversionResult
        {
            OutputPath = result.OutputPath,
            SubstitutedModules = substituted,
            PlaintextModules = plaintext,
            UnresolvedModules = unresolved,
            Warnings = [.. warnings, .. result.Warnings],
            // A param.sfo of the backup is not in the package.
            LaunchReadiness = ProsperoLaunchReadiness.InspectFiles(backup, files.Change(f => f.Path.Equals("sce_sys/param.sfo", StringComparison.OrdinalIgnoreCase) ? null : f)),
        };
    }

    /// <summary>Puts the readable copies in the place of the encrypted programs.</summary>
    private static ProsperoSourceTree ReplaceModules(
        ProsperoSourceTree files, ProsperoBackupConversionOptions options, List<string> substituted, List<string> plaintext, List<string> unresolved,
        List<string> warnings, Action<string> log)
    {
        string folder = (options.DecryptedSubfolder ?? "").Replace('\\', '/').Trim('/');
        var copies = new Dictionary<string, ProsperoSourceFile>(StringComparer.OrdinalIgnoreCase);
        if (folder.Length > 0)
        {
            foreach (ProsperoSourceFile file in files.Files)
            {
                if (file.Path.Length > folder.Length && ProsperoSourceTree.IsIn(file.Path, folder))
                    copies.TryAdd(file.Path[(folder.Length + 1)..], file);
            }
            files = files.Without(folder);
        }

        files = files.Change(file =>
        {
            if (!ProsperoModuleSigner.HasProgramName(file.Path) || ProsperoSourceTree.IsIn(file.Path, AboutFolder))
                return file;
            switch (ProsperoLaunchReadiness.InspectModule(file.Path, file.ReadStart(ProsperoLaunchReadiness.HeaderWindow)).Kind)
            {
                case ModuleAuthorityKind.NotExecutable:
                    return file;
                case ModuleAuthorityKind.RawElf or ModuleAuthorityKind.FakeAuthoritySelf:
                    plaintext.Add(file.Path);
                    return file;
            }
            if (copies.TryGetValue(file.Path, out ProsperoSourceFile? copy)
                && ProsperoLaunchReadiness.InspectModule(file.Path, copy.ReadStart(ProsperoLaunchReadiness.HeaderWindow)).Kind is ModuleAuthorityKind.RawElf or ModuleAuthorityKind.FakeAuthoritySelf)
            {
                substituted.Add(file.Path);
                log($"{file.Path} is encrypted. The package gets its readable copy.");
                return copy with { Path = file.Path };
            }
            unresolved.Add(file.Path);
            return file;
        });
        if (unresolved.Count > 0 && copies.Count == 0)
            warnings.Add($"The backup has no folder '{options.DecryptedSubfolder}' with readable copies of its programs.");
        return files;
    }
}
