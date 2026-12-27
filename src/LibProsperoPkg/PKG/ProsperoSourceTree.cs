// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The files a package is made of. The list begins with everything in a folder. Files can then get another
// content or be left out. The folder itself is never changed.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.PKG;

/// <summary>A file for a package.</summary>
/// <param name="Path">Its path in the package, with <c>/</c>.</param>
/// <param name="File">The file on the disk.</param>
/// <param name="Content">The content, when it is not the one of the file on the disk.</param>
public sealed record ProsperoSourceFile(string Path, string? File, byte[]? Content = null)
{
    /// <summary>The size in bytes.</summary>
    public long Size => Content?.LongLength ?? InputFile.SizeOf(File!);

    /// <summary>Reads the complete file.</summary>
    public byte[] Read() => Content ?? InputFile.Open(File!, System.IO.File.ReadAllBytes);

    /// <summary>Reads the first bytes, fewer when the file is shorter.</summary>
    public ReadOnlySpan<byte> ReadStart(int length)
    {
        if (Content is not null)
            return Content.AsSpan(0, Math.Min(length, Content.Length));
        using FileStream file = InputFile.Open(File!, path => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1));
        byte[] start = new byte[Math.Min(length, file.Length)];
        return start.AsSpan(0, file.ReadAtLeast(start, start.Length, throwOnEndOfStream: false));
    }
}

/// <summary>The files and folders for a package. See the file header.</summary>
/// <param name="Folders">All folders, also the ones without files.</param>
/// <param name="Files">All files.</param>
public sealed record ProsperoSourceTree(IReadOnlyList<string> Folders, IReadOnlyList<ProsperoSourceFile> Files)
{
    /// <summary>The folder with the files for the console.</summary>
    public const string SystemFolder = "sce_sys";

    private static readonly StringComparison PathComparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>Lists everything in a folder. Links to a folder above are left out, because they would never end.</summary>
    /// <param name="folder">The folder with the files of the application and <c>sce_sys</c>.</param>
    public static ProsperoSourceTree Read(string folder) => Read(folder, (_, _) => true, withFolders: true);

    /// <summary>Lists a part of the files in a folder.</summary>
    /// <param name="folder">The folder.</param>
    /// <param name="isUsed">Gets the name of a file or folder, and true for a folder. A folder that is not used is left out with everything in it.</param>
    /// <param name="withFolders">False to list only the files that are directly in the folder.</param>
    internal static ProsperoSourceTree Read(string folder, Func<string, bool, bool> isUsed, bool withFolders)
    {
        List<string> folders = [];
        List<ProsperoSourceFile> files = [];
        folder = Path.GetFullPath(folder);
        Add(folder, "", [RealPath(folder)]);
        return new ProsperoSourceTree(folders, files);

        void Add(string current, string prefix, List<string> way)
        {
            foreach (string path in withFolders ? Directory.GetDirectories(current).Order(StringComparer.Ordinal) : Enumerable.Empty<string>())
            {
                string name = prefix + Path.GetFileName(path);
                if (!isUsed(Path.GetFileName(path), true))
                    continue;
                if (name.Equals(SystemFolder, StringComparison.OrdinalIgnoreCase))
                    name = SystemFolder;
                if (FindRealPath(path, way) is not { } real)
                    continue;
                folders.Add(name);
                Add(path, name + "/", [.. way, real]);
            }
            foreach (string path in Directory.EnumerateFiles(current).Order(StringComparer.Ordinal))
            {
                if (isUsed(Path.GetFileName(path), false))
                    files.Add(new ProsperoSourceFile(prefix + Path.GetFileName(path), path));
            }
        }
    }

    /// <summary>The file with a path in upper or lower case, <see langword="null"/> when there is none.</summary>
    public ProsperoSourceFile? Find(string path) => Files.FirstOrDefault(f => f.Path.Equals(path, StringComparison.OrdinalIgnoreCase));

    /// <summary>The same files without a folder.</summary>
    public ProsperoSourceTree Without(string folder) => new(
        [.. Folders.Where(f => !IsIn(f, folder))],
        [.. Files.Where(f => !IsIn(f.Path, folder))]);

    /// <summary>Changes files. The function gets every file and returns the one that takes its place, or <see langword="null"/> to leave it out.</summary>
    public ProsperoSourceTree Change(Func<ProsperoSourceFile, ProsperoSourceFile?> change)
        => this with { Files = [.. Files.Select(change).OfType<ProsperoSourceFile>()] };

    /// <summary>The same files with one more. A file with the same path is replaced.</summary>
    public ProsperoSourceTree With(ProsperoSourceFile file)
        => this with { Files = [.. Files.Where(f => !f.Path.Equals(file.Path, StringComparison.OrdinalIgnoreCase)), file] };

    /// <summary>True for the folder itself and everything in it.</summary>
    public static bool IsIn(string path, string folder)
        => path.StartsWith(folder, StringComparison.OrdinalIgnoreCase) && (path.Length == folder.Length || path[folder.Length] == '/');

    /// <summary>
    /// The real path of a folder, or null when it is a link to one of the folders that lead to it. The list of its files would
    /// never end.
    /// </summary>
    /// <param name="path">The folder.</param>
    /// <param name="way">The real paths of all folders that lead to it.</param>
    /// <exception cref="DirectoryNotFoundException">The folder is a link that leads nowhere.</exception>
    internal static string? FindRealPath(string path, IReadOnlyList<string> way)
    {
        if (new DirectoryInfo(path).LinkTarget is null)
            return Path.Combine(way[^1], Path.GetFileName(path));
        string real = RealPath(path);
        return !Directory.Exists(real) ? throw new DirectoryNotFoundException($"{path} is a link to a folder that does not exist.")
            : way.Any(step => IsSameOrBelow(step, real)) ? null : real;
    }

    /// <summary>The path of a folder, or the one it leads to when it is a link.</summary>
    internal static string RealPath(string path)
        => Path.TrimEndingDirectorySeparator((new DirectoryInfo(path).ResolveLinkTarget(returnFinalTarget: true)?.FullName) ?? path);

    private static bool IsSameOrBelow(string path, string folder)
        => path.Equals(folder, PathComparison)
            || path.StartsWith(Path.EndsInDirectorySeparator(folder) ? folder : folder + Path.DirectorySeparatorChar, PathComparison);
}
