// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Makes a project from the folder of an application.

using LibProsperoPkg.PKG;
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Enumeration;
using System.Linq;

namespace LibProsperoPkg.GP5;

/// <summary>Turns a prepared application folder into a <see cref="Gp5Project"/>.</summary>
public static class Gp5Creator
{
    private const string SystemFolder = "sce_sys";

    /// <summary>Files that never belong into a package: projects and copies of programs that other tools made.</summary>
    public const string DefaultFileExclude = "*.gp5;*.esbak";

    /// <summary>Tables of an extracted package. Every package gets its own, and the publishing tools refuse a project with this folder.</summary>
    public const string DefaultDirExclude = "sce_suppl";

    /// <summary>
    /// Files that are left out of <c>sce_sys</c>. The publishing tools make them for every package and refuse a project with them.
    /// </summary>
    public const string SystemFileExclude = DefaultFileExclude +
        ";*.dds;keystone;license.dat;license.info;imagedigs.dat;playgo-chunk.dat;playgo-ficm.dat;playgo-hash-table.dat;param.sfo;disc_info.dat;pfs-version.dat;ext_info.dat";

    /// <summary>The folder of <c>sce_sys</c> that the publishing tools make for every package.</summary>
    public const string SystemDirExclude = "about";

    /// <summary>
    /// Makes a project that takes everything from <paramref name="sourceFolder"/> when it is built, also files that are added later.
    /// </summary>
    /// <param name="sourceFolder">The prepared folder with <c>sce_sys/param.json</c>.</param>
    /// <param name="type">The kind of the package.</param>
    /// <param name="passcode">The passcode, 32 characters.</param>
    /// <param name="rootDirPathOverride">The place of the folder on the computer that builds the package, when it is another one.</param>
    public static Gp5Project FromFolder(
        string sourceFolder, Gp5VolumeType type = Gp5VolumeType.prospero_app, string passcode = "00000000000000000000000000000000", string? rootDirPathOverride = null)
    {
        CheckFolder(sourceFolder);
        string root = rootDirPathOverride ?? Path.GetFullPath(sourceFolder);
        var project = Gp5Project.Create(type, passcode);
        project.RootDir = new Gp5RootDir { SourcePath = root, FileExclude = DefaultFileExclude, DirExclude = DefaultDirExclude };

        // A folder that is written in the project takes the place of the one from the root, so sce_sys can have masks of its own.
        if (Directory.Exists(Path.Combine(sourceFolder, SystemFolder)))
        {
            char separator = root.Contains('\\') || !root.Contains('/') ? '\\' : '/';
            project.RootDir.Entries.Add(new Gp5Dir
            {
                DestinationPath = SystemFolder,
                SourcePath = root.TrimEnd('\\', '/') + separator + SystemFolder,
                FileExclude = SystemFileExclude,
                DirExclude = SystemDirExclude,
            });
        }
        return project;
    }

    /// <summary>Makes a project with a plain list of all files that are in <paramref name="sourceFolder"/> now.</summary>
    /// <param name="sourceFolder">The prepared folder with <c>sce_sys/param.json</c>.</param>
    /// <param name="type">The kind of the package.</param>
    /// <param name="passcode">The passcode, 32 characters.</param>
    public static Gp5Project FromFolderExplicit(
        string sourceFolder, Gp5VolumeType type = Gp5VolumeType.prospero_app, string passcode = "00000000000000000000000000000000")
    {
        CheckFolder(sourceFolder);
        var project = Gp5Project.Create(type, passcode);
        project.RootDir = null;
        string root = Path.GetFullPath(sourceFolder);
        Add(project, root, "", DefaultFileExclude, DefaultDirExclude, [ProsperoSourceTree.RealPath(root)]);
        return project;
    }

    private static void CheckFolder(string folder)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        if (!Directory.Exists(folder))
            throw new DirectoryNotFoundException($"The folder {folder} does not exist.");
    }

    /// <param name="project">Gets the files.</param>
    /// <param name="folder">The folder on this computer.</param>
    /// <param name="prefix">Its place in the package.</param>
    /// <param name="fileMasks">Files that are left out.</param>
    /// <param name="dirMasks">Folders that are left out.</param>
    /// <param name="way">The real paths of the folder and of all folders that lead to it.</param>
    private static void Add(Gp5Project project, string folder, string prefix, string fileMasks, string dirMasks, IReadOnlyList<string> way)
    {
        bool isEmpty = true;
        foreach (string path in Directory.EnumerateFiles(folder).Order(StringComparer.Ordinal))
        {
            string name = Path.GetFileName(path);
            if (Matches(fileMasks, name))
                continue;
            isEmpty = false;
            project.Files.Add(new Gp5File { DestinationPath = prefix + name, SourcePath = path });
        }
        foreach (string path in Directory.EnumerateDirectories(folder).Order(StringComparer.Ordinal))
        {
            string name = Path.GetFileName(path);
            if (Matches(dirMasks, name) || ProsperoSourceTree.FindRealPath(path, way) is not { } real)
                continue;
            isEmpty = false;
            if (prefix.Length == 0 && name.Equals(SystemFolder, StringComparison.OrdinalIgnoreCase))
                Add(project, path, SystemFolder + "/", SystemFileExclude, SystemDirExclude, [.. way, real]);
            else
                Add(project, path, $"{prefix}{name}/", fileMasks, dirMasks, [.. way, real]);
        }
        if (isEmpty && prefix.Length > 0)
            project.EmptyDirs.Add(new Gp5EmptyDir { DestinationPath = prefix.TrimEnd('/') });
    }

    private static bool Matches(string masks, string name) => masks.Split(';').Any(mask => FileSystemName.MatchesSimpleExpression(mask, name));
}
