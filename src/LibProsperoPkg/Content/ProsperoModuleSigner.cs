// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Signs the programs of an application for consoles with kstuff.
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.PKG;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.Content;

/// <summary>
/// Fake-signs the programs of an application, and brings programs of other tools into the form a package needs.
/// See <see cref="ProsperoFself"/>.
/// </summary>
internal static class ProsperoModuleSigner
{
    /// <summary>
    /// Libraries of a console in this folder are loaded in the place of its own ones. Tools for older systems make them, and
    /// they are not changed when they are signed.
    /// </summary>
    private const string ReplacedLibraries = "fakelib";

    private const string MainProgram = "eboot.bin";

    private static readonly string[] Endings = [".elf", ".prx", ".sprx"];

    /// <summary>True for the names programs have: eboot.bin and files that end with .elf, .prx or .sprx.</summary>
    public static bool HasProgramName(string path)
    {
        string name = Path.GetFileName(path);
        return name.Equals(MainProgram, StringComparison.OrdinalIgnoreCase) || Endings.Any(ending => name.EndsWith(ending, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>True for a library that takes the place of one of the console.</summary>
    public static bool IsReplacedLibrary(string path) => ProsperoSourceTree.IsIn(path, ReplacedLibraries);

    /// <summary>
    /// True for an ELF file with the name of a program, or with any name when its type is one of the console.
    /// Other ELF files are data of the application.
    /// </summary>
    /// <param name="path">The path or name of the file.</param>
    /// <param name="start">Its first bytes, at least the header.</param>
    public static bool NeedsSignature(string path, ReadOnlySpan<byte> start)
        => ProsperoFself.IsElf(start) && !ProsperoInnerFileClassifier.IsGraphicsProgram(start)
            && (HasProgramName(path) || (start[4] == (byte)ElfClass.Elf64 && start[0x11] == 0xFE));

    /// <summary>Signs all programs. The files on the disk stay as they are.</summary>
    /// <param name="files">The files of the application.</param>
    /// <param name="options">Versions and authority id, or <see langword="null"/> for the usual ones.</param>
    /// <param name="sdkVersion">The version of the SDK for programs that do not have it, or 0. The one of the main program counts more.</param>
    /// <param name="onlyElf">True to leave all signed programs as they are, like the publishing tools.</param>
    /// <param name="warnings">Gets the programs that could not be signed.</param>
    /// <param name="log">Gets progress messages.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    public static ProsperoSourceTree Sign(ProsperoSourceTree files, FselfOptions? options, ulong sdkVersion, bool onlyElf, ICollection<string> warnings,
        Action<string> log, CancellationToken cancellationToken = default)
    {
        if (files.Find(MainProgram) is { } main && ProsperoFself.FindSdkVersion(main.Read()) is { } version)
            sdkVersion = version;
        return files.Change(file =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (SignFile(file, options, sdkVersion, onlyElf) is not { } signed)
                    return file;
                log($"Fake-signed {file.Path} ({file.Size:N0} -> {signed.Length:N0} bytes).");
                return file with { Content = signed };
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
            {
                warnings.Add($"{file.Path} could not be fake-signed. {ex.Message}");
                return file;
            }
        });
    }

    /// <summary>Signs one file.</summary>
    /// <returns>The signed program, or null when the file stays as it is.</returns>
    /// <exception cref="ArgumentException">The ELF file cannot be signed.</exception>
    /// <exception cref="InvalidDataException">The signed program is damaged.</exception>
    public static byte[]? SignFile(ProsperoSourceFile file, FselfOptions? options, ulong sdkVersion, bool onlyElf = false)
    {
        ReadOnlySpan<byte> start = file.ReadStart(ProsperoElfHeader.HeaderSize);
        bool isElf = NeedsSignature(file.Path, start);
        if (!isElf && (onlyElf || !ProsperoFself.IsSelf(start) || IsReplacedLibrary(file.Path) || ProsperoFself.HasPackageForm(file.ReadStart(ProsperoLaunchReadiness.HeaderWindow))))
            return null;
        var all = new FselfOptions
        {
            AppVersion = options?.AppVersion ?? 0,
            FirmwareVersion = options?.FirmwareVersion ?? 0,
            AuthorityId = options?.AuthorityId,
            NormalizeHeader = options?.NormalizeHeader ?? true,
            VersionData = sdkVersion == 0 ? null : ProsperoFself.CreateVersion(Path.GetFileNameWithoutExtension(file.Path), sdkVersion),
        };
        return isElf ? ProsperoFself.MakeFself(file.Read(), all) : ProsperoFself.Renew(file.Read(), all);
    }
}
