// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Checks whether a console with kstuff can start an application. The console loads eboot.bin and its libraries, and
// it reads sce_sys/param.json. A program starts when it is readable and fake-signed. The package builder signs plain
// ELF files and renews older signatures, so both are only a problem in a finished package. Encrypted programs and the
// older param.sfo do not work. The files are only read.

#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.PKG;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.Content;

/// <summary>What a program or library is.</summary>
public enum ModuleAuthorityKind
{
    /// <summary>The file is no program.</summary>
    NotExecutable = 0,

    /// <summary>A plain ELF file. It starts after the package builder has signed it.</summary>
    RawElf = 1,

    /// <summary>A fake-signed program. It can start.</summary>
    FakeAuthoritySelf = 2,

    /// <summary>A readable program with another signature. It cannot start.</summary>
    GenuineAuthoritySelf = 3,

    /// <summary>A program whose header is damaged or not complete.</summary>
    UnknownAuthoritySelf = 4,

    /// <summary>An encrypted program. Only the console that it was made for can start it.</summary>
    SignedEncrypted = 5,
}

/// <summary>A program or library of an application.</summary>
/// <param name="Path">Its path in the folder of the application.</param>
/// <param name="Kind">What it is.</param>
/// <param name="AuthorityId">The authority ID in its signature, or 0 when it has none.</param>
/// <param name="WillRunOnDebugConsole">True when it can start: in a folder after the package builder has packed it, in a package as it is.</param>
/// <param name="Note">The same in one sentence.</param>
public sealed record ModuleLaunchReadiness(
    string Path,
    ModuleAuthorityKind Kind,
    ulong AuthorityId,
    bool WillRunOnDebugConsole,
    string Note);

/// <summary>The report about an application.</summary>
public sealed class ProsperoLaunchReadinessReport
{
    /// <summary>The folder of the application, or its package.</summary>
    public required string AppRoot { get; init; }

    /// <summary>All programs and libraries.</summary>
    public required IReadOnlyList<ModuleLaunchReadiness> Modules { get; init; }

    /// <summary>True when there is an <c>eboot.bin</c>.</summary>
    public required bool HasEboot { get; init; }

    /// <summary>True when there is a <c>sce_sys/param.json</c>.</summary>
    public required bool HasParamJson { get; init; }

    /// <summary>True when there is a <c>sce_sys/param.sfo</c>. The PS5 does not start applications with it.</summary>
    public required bool HasParamSfo { get; init; }

    /// <summary>True when there are fake-signed programs or plain ELF files. They need a console with kstuff.</summary>
    public required bool RequiresDebugConsole { get; init; }

    /// <summary>Everything that keeps the application from starting. Empty when it can start.</summary>
    public required IReadOnlyList<string> Issues { get; init; }

    /// <summary>True when the application can start.</summary>
    public bool IsLaunchReady => Issues.Count == 0;
}

/// <summary>Checks whether a console can start an application. See the file header.</summary>
public static class ProsperoLaunchReadiness
{
    // The header has its size in 16 bits.
    internal const int HeaderWindow = 0x10000;

    // eboot.bin is found by its name, libraries by their ending.
    private static readonly string[] ModuleExtensions = [".prx", ".sprx"];

    // The content type of a package with an application. Add-ons have others, and no program.
    private const uint ApplicationType = 0x20;

    // Every package has the encrypted right.sprx here. The console loads it with its own keys.
    private const string SystemModules = "sce_sys/about/";

    /// <summary>The programs that are still encrypted, for the warnings about a package.</summary>
    internal static IEnumerable<string> FindEncryptedPrograms(ProsperoSourceTree files)
        => files.Files.Where(f => ProsperoModuleSigner.HasProgramName(f.Path) && !f.Path.StartsWith(SystemModules, StringComparison.OrdinalIgnoreCase)
            && InspectModule(f.Path, f.ReadStart(HeaderWindow)).Kind == ModuleAuthorityKind.SignedEncrypted).Select(f => f.Path);

    /// <summary>Checks a program or library.</summary>
    /// <param name="path">Its path for the result.</param>
    /// <param name="data">Its content. The first 64 KiB are enough.</param>
    public static ModuleLaunchReadiness InspectModule(string path, ReadOnlySpan<byte> data)
    {
        if (ProsperoFself.IsElf(data))
            return new ModuleLaunchReadiness(path, ModuleAuthorityKind.RawElf, 0, true,
                "This is a plain ELF file. It starts after the package builder has signed it.");
        if (!ProsperoFself.IsSelf(data))
            return new ModuleLaunchReadiness(path, ModuleAuthorityKind.NotExecutable, 0, false, "This is not a program.");

        SelfImage image;
        try
        {
            image = ProsperoFself.Parse(data);
        }
        catch (InvalidDataException ex)
        {
            return new ModuleLaunchReadiness(path, ModuleAuthorityKind.UnknownAuthoritySelf, 0, false,
                $"The header of the program cannot be read. {ex.Message}");
        }

        ulong authority = image.ExtInfo?.AuthorityId ?? 0;
        if (image.Elf.Length == 0 || image.Segments.Any(segment => segment.Encrypted))
            return new ModuleLaunchReadiness(path, ModuleAuthorityKind.SignedEncrypted, authority, false,
                "The program is encrypted and cannot start.");
        if (image.ExtInfo is null)
            return new ModuleLaunchReadiness(path, ModuleAuthorityKind.UnknownAuthoritySelf, 0, false,
                "The signature of the program is not complete.");
        if (image.ExtInfo.ProgramType != ProsperoFself.FakeProgramType)
            return new ModuleLaunchReadiness(path, ModuleAuthorityKind.GenuineAuthoritySelf, authority, false,
                "The program has another signature and cannot start.");
        return image.Segments.Any(segment => segment.Compressed)
            ? new ModuleLaunchReadiness(path, ModuleAuthorityKind.FakeAuthoritySelf, authority, false,
                "The program is fake-signed, but its data is packed. kstuff cannot read it.")
            : new ModuleLaunchReadiness(path, ModuleAuthorityKind.FakeAuthoritySelf, authority, true,
                "The program is fake-signed and can start.");
    }

    /// <summary>In a finished package nothing signs the programs any more.</summary>
    private static ModuleLaunchReadiness InspectPackedModule(string path, ReadOnlySpan<byte> data)
    {
        ModuleLaunchReadiness module = InspectModule(path, data);
        if (!module.WillRunOnDebugConsole || (module.Kind == ModuleAuthorityKind.FakeAuthoritySelf && (ProsperoFself.HasPackageForm(data) || ProsperoModuleSigner.IsReplacedLibrary(path))))
            return module;
        return module with
        {
            WillRunOnDebugConsole = false,
            Note = module.Kind == ModuleAuthorityKind.RawElf ? "The program has no signature and cannot start."
                : ProsperoFself.IsForPs4(ProsperoFself.Parse(data).Elf) ? "The program is marked for the PS4, so kstuff gives it the rights of a PS4 program."
                : "The program has an older signature. It starts from a folder, but not from a package.",
        };
    }

    /// <summary>Checks an application.</summary>
    /// <param name="appRoot">Its folder with <c>eboot.bin</c> and <c>sce_sys</c>.</param>
    /// <exception cref="ArgumentException">The folder does not exist.</exception>
    public static ProsperoLaunchReadinessReport InspectAppRoot(string appRoot)
    {
        if (string.IsNullOrWhiteSpace(appRoot) || !Directory.Exists(appRoot))
            throw new ArgumentException("The folder of the application does not exist.", nameof(appRoot));

        string root = Path.GetFullPath(appRoot);
        return InspectFiles(root, ProsperoSourceTree.Read(root));
    }

    /// <summary>Checks the files of an application that are not all in one folder, for example the ones of a project.</summary>
    /// <param name="root">The folder or project for the report.</param>
    /// <param name="files">The files.</param>
    public static ProsperoLaunchReadinessReport InspectFiles(string root, ProsperoSourceTree files)
    {
        ArgumentNullException.ThrowIfNull(files);
        return Inspect(root, files, isPackage: false, needsProgram: true);
    }

    /// <summary>Checks the programs in a package. An add-on needs none.</summary>
    /// <param name="package">An open package.</param>
    /// <exception cref="ProsperoExtractionException">The package is damaged.</exception>
    public static ProsperoLaunchReadinessReport InspectPackage(ProsperoPackageReader package)
    {
        ArgumentNullException.ThrowIfNull(package);
        // The files of an application can be very large, so only the beginning of its programs is read.
        List<ProsperoSourceFile> files = [.. package.Files.Select(file => new ProsperoSourceFile(file.RelativePath, null,
            HasModuleName(file.RelativePath) ? package.ReadStart(file.RelativePath, HeaderWindow) : []))];
        if (package.Package.Entries.FirstOrDefault(entry => entry.Id == ProsperoEntryId.ParamJson) is { } param && package.ReadEntry(param) is { } data)
            files.Add(new ProsperoSourceFile("sce_sys/param.json", null, data));
        return Inspect(package.PackagePath, new ProsperoSourceTree([], files), isPackage: true, needsProgram: package.Package.Header?.ContentType == ApplicationType);
    }

    private static bool HasModuleName(string path) => path.Equals("eboot.bin", StringComparison.OrdinalIgnoreCase)
        || (ModuleExtensions.Contains(Path.GetExtension(path).ToLowerInvariant()) && !path.StartsWith(SystemModules, StringComparison.OrdinalIgnoreCase));

    private static ProsperoLaunchReadinessReport Inspect(string root, ProsperoSourceTree files, bool isPackage, bool needsProgram)
    {
        ProsperoSourceFile? eboot = files.Find("eboot.bin");
        bool hasEboot = eboot is not null;
        List<ModuleLaunchReadiness> modules =
        [
            .. files.Files.Where(f => HasModuleName(f.Path)).OrderBy(f => f != eboot).ThenBy(f => f.Path, StringComparer.OrdinalIgnoreCase)
                .Select(f => isPackage ? InspectPackedModule(f.Path, f.ReadStart(HeaderWindow)) : InspectModule(f.Path, f.ReadStart(HeaderWindow)))
                .Where(m => m.Kind != ModuleAuthorityKind.NotExecutable),
        ];
        var issues = new List<string>();
        ProsperoSourceFile? param = files.Find("sce_sys/param.json");
        bool hasParamSfo = files.Find("sce_sys/param.sfo") is not null;
        bool requiresDebugConsole = modules.Any(m =>
            m.Kind is ModuleAuthorityKind.FakeAuthoritySelf or ModuleAuthorityKind.RawElf);

        if (!hasEboot && needsProgram && !(param is not null && HasLink(param)))
            issues.Add("There is no eboot.bin.");

        ModuleLaunchReadiness? mainModule = modules.Find(m => m.Path == eboot?.Path);
        if (hasEboot && mainModule is null)
            issues.Add("eboot.bin is not a program.");
        else if (hasEboot && mainModule is not null && !mainModule.WillRunOnDebugConsole)
            issues.Add($"eboot.bin: {mainModule.Note}");

        issues.AddRange(modules.Where(m => !m.WillRunOnDebugConsole && m != mainModule).Select(m => $"{m.Path}: {m.Note}"));

        if (param is null)
            issues.Add("There is no sce_sys/param.json.");
        if (hasParamSfo)
            issues.Add("There is a sce_sys/param.sfo. The PS5 does not start applications with it.");

        return new ProsperoLaunchReadinessReport
        {
            AppRoot = root,
            Modules = modules,
            HasEboot = hasEboot,
            HasParamJson = param is not null,
            HasParamSfo = hasParamSfo,
            RequiresDebugConsole = requiresDebugConsole,
            Issues = issues,
        };
    }

    /// <summary>Shortcuts only open an address and need no program.</summary>
    private static bool HasLink(ProsperoSourceFile param)
    {
        try { return ProsperoPackageParam.Read(param.Read()).HasLink; }
        catch (InvalidDataException) { return false; }
    }
}
