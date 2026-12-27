// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Checks a package before it goes to a console. Validate only reads its headers and small files. VerifyChecksums reads the
// complete package. Signatures are not checked, because kstuff does not look at them.

#nullable enable
using LibProsperoPkg.License;
using LibProsperoPkg.NpDrm;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.PKG;

/// <summary>The result of a check.</summary>
public enum ProsperoCheckStatus
{
    /// <summary>Everything is right.</summary>
    Pass,

    /// <summary>This is unusual. Some consoles can use the package.</summary>
    Warning,

    /// <summary>A console refuses the package.</summary>
    Fail,

    /// <summary>Nothing in the package tells whether this is right.</summary>
    NotChecked,
}

/// <summary>A check and its result.</summary>
public sealed class ProsperoAcceptanceCheck
{
    /// <summary>A short name.</summary>
    public required string Name { get; init; }

    /// <summary>The result.</summary>
    public required ProsperoCheckStatus Status { get; init; }

    /// <summary>What was found.</summary>
    public required string Detail { get; init; }
}

/// <summary>The results of all checks.</summary>
public sealed class ProsperoAcceptanceReport
{
    /// <summary>The checks in their order.</summary>
    public required IReadOnlyList<ProsperoAcceptanceCheck> Checks { get; init; }

    /// <summary>True when no check failed. There can be warnings.</summary>
    public bool Accepted => Checks.All(check => check.Status != ProsperoCheckStatus.Fail);

    /// <summary>True when there is a warning.</summary>
    public bool HasWarnings => Checks.Any(check => check.Status == ProsperoCheckStatus.Warning);
}

/// <summary>Checks a package. See the file header.</summary>
public static class ProsperoPkgValidator
{
    /// <summary>Checks the headers of a package, its param.json and its license.</summary>
    /// <param name="path">The package.</param>
    /// <param name="expectedContentId">The content ID that the package must have, or null for any.</param>
    /// <exception cref="InvalidDataException">The file is not a PS5 package, or its headers are damaged.</exception>
    public static ProsperoAcceptanceReport Validate(string path, string? expectedContentId = null)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        ProsperoPkg package = ProsperoPkgReader.Read(file);
        ProsperoAcceptanceReport report = Validate(package, expectedContentId);
        return !IsComplete(package) ? report : new ProsperoAcceptanceReport { Checks = [.. report.Checks, .. CheckFiles(file, package)] };
    }

    /// <summary>Checks the headers of a package that was read before.</summary>
    /// <param name="package">The package.</param>
    /// <param name="expectedContentId">The content ID that the package must have, or null for any.</param>
    public static ProsperoAcceptanceReport Validate(ProsperoPkg package, string? expectedContentId = null)
    {
        ArgumentNullException.ThrowIfNull(package);
        var checks = new List<ProsperoAcceptanceCheck>();
        if (package.Fih is not { } first)
        {
            checks.Add(Fail("Complete package", "This is only the container of a package. A console cannot install it."));
        }
        else
        {
            checks.Add(IsComplete(package) ? Pass("Complete package", $"The package is complete and signed for {(first.IsOfficial ? "the store" : "debugging")} (0x{first.SignedByte:X2}).")
                : Fail("Complete package", package.Length <= package.ContainerOffset ? $"The file ends in front of its container. It is not complete, or it is the first part of a split package."
                    : $"The file is not complete. It has {package.Length:N0} of at least {package.ContainerEnd:N0} bytes."));
            checks.Add(Check("Format version", first.IsSupportedFormatVersion, ProsperoCheckStatus.Fail,
                $"Version {first.FormatVersion}. The console needs version {ProsperoPkgLayout.FihRequiredFormatVersion}."));
            checks.Add(Check("Place of the image", first.PfsImageOffset == ProsperoPkgLayout.FihHeaderRegionSize, ProsperoCheckStatus.Warning,
                $"0x{first.PfsImageOffset:X}. Other packages have it at 0x{ProsperoPkgLayout.FihHeaderRegionSize:X}."));
            checks.Add(Check("Image", first.PfsImageSize > 0, ProsperoCheckStatus.Fail, $"{first.PfsImageSize:N0} bytes."));
            // Packages of the store have keys that the console gets with the license.
            if (!first.IsOfficial)
            {
                checks.Add(Check("Fake-signed image", package.HasPlainImage, ProsperoCheckStatus.Warning, package.HasPlainImage
                    ? "The image is not encrypted, so kstuff can read it."
                    : "The image is encrypted. kstuff refuses the package. Only a console for developers can install it."));
            }
        }

        if (package.Header is not { } header)
        {
            checks.Add(Fail("Container", "The container of the package cannot be read."));
            return new ProsperoAcceptanceReport { Checks = checks };
        }
        checks.Add(Pass("Container", $"{package.Entries.Count} entries."));
        bool hasKey = package.Entries.Any(entry => entry.Id == ProsperoEntryId.ImageKey);
        checks.Add(Check("Image key", hasKey, ProsperoCheckStatus.Fail, hasKey ? "The container has the key of the image." : "The key of the image is missing."));
        bool isExpected = string.IsNullOrEmpty(expectedContentId) || header.ContentId == expectedContentId;
        checks.Add(Check("Content ID", header.ContentId.Length > 0 && isExpected, ProsperoCheckStatus.Fail,
            header.ContentId.Length == 0 ? "The package has no content ID." : isExpected ? header.ContentId : $"The package has {header.ContentId} instead of {expectedContentId}."));
        ProsperoNpDrmContentInfo info = ProsperoNpDrmContentInfo.FromPackage(package);
        checks.Add(Pass("Content",
            $"Title ID {info.TitleId}, license type 0x{info.DrmType:X}, content type 0x{info.ContentType:X}, flags 0x{info.ContentFlags:X8}, update: {info.PatchKind}."));
        return new ProsperoAcceptanceReport { Checks = checks };
    }

    /// <summary>Reads the complete package and compares it with its own checksums. This finds damaged downloads and copies.</summary>
    /// <param name="path">The package.</param>
    /// <param name="progress">Gets the number of checked bytes.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <remarks>The image of a package from the store is encrypted. Nothing in the package tells whether it is right.</remarks>
    /// <exception cref="InvalidDataException">The file is not a PS5 package, or its headers are damaged.</exception>
    public static ProsperoAcceptanceReport VerifyChecksums(string path, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        ProsperoPkg package = ProsperoPkgReader.Read(file);
        return !IsComplete(package) ? Validate(package) : new ProsperoAcceptanceReport { Checks = [.. new ProsperoPkgChecksums(file, package).Check(progress, cancellationToken)] };
    }

    private static bool IsComplete(ProsperoPkg package) => package.Header is not null && package.ContainerEnd > 0 && package.ContainerEnd <= package.Length;

    /// <summary>The files that a console reads before it installs a package.</summary>
    private static IEnumerable<ProsperoAcceptanceCheck> CheckFiles(Stream file, ProsperoPkg package)
    {
        if (package.Entries.FirstOrDefault(entry => entry.Id == ProsperoEntryId.ParamJson) is not { } param)
        {
            yield return Fail("param.json", "The package has no param.json.");
        }
        else
        {
            string? id = null, problem = null;
            try { id = ProsperoPackageParam.Read(ProsperoPkgReader.ReadEntry(file, package, param) ?? []).ContentId; }
            catch (InvalidDataException ex) { problem = ex.Message; }
            yield return problem is not null ? Fail("param.json", problem) : Check("param.json", id == package.Header!.ContentId, ProsperoCheckStatus.Warning,
                id == package.Header.ContentId ? "It has the content ID of the package." : id!.Length == 0 ? "It has no content ID." : $"It has another content ID: {id}.");
        }

        // kstuff only reads licenses that were made for it. All other packages need the license of the store.
        if (!package.HasPlainImage)
            yield break;
        if (package.Entries.FirstOrDefault(entry => entry.Id == ProsperoEntryId.LicenseDat) is not { } entry)
        {
            yield return Check("License", package.Header!.DrmType == 0, ProsperoCheckStatus.Fail,
                package.Header.DrmType == 0 ? "The package needs no license." : "The license is missing.");
        }
        else if (ProsperoPkgReader.ReadEntry(file, package, entry, new string('0', 32)) is not { } license)
        {
            yield return new ProsperoAcceptanceCheck { Name = "License", Status = ProsperoCheckStatus.NotChecked, Detail = "The license is encrypted with a passcode that is not known." };
        }
        else
        {
            bool isRight = ProsperoLicenseFiles.IsTestLicense(license, out string? error);
            yield return Check("License", isRight, ProsperoCheckStatus.Fail, isRight ? "kstuff accepts the license." : $"kstuff refuses the license. {error}");
        }
    }

    private static ProsperoAcceptanceCheck Check(string name, bool isRight, ProsperoCheckStatus otherwise, string detail)
        => new() { Name = name, Status = isRight ? ProsperoCheckStatus.Pass : otherwise, Detail = detail };

    private static ProsperoAcceptanceCheck Pass(string name, string detail) => Check(name, true, ProsperoCheckStatus.Pass, detail);

    private static ProsperoAcceptanceCheck Fail(string name, string detail) => Check(name, false, ProsperoCheckStatus.Fail, detail);
}
