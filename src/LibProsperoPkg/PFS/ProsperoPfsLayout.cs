// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Puts a folder into a plain PFS image. The image is not encrypted and not packed. ProsperoPfsImage encrypts it, and
// ProsperoPfsc or ProsperoCompressedPfsImage pack it. The files of sce_sys that belong into the container of a package
// (param.json, pictures and others) are left out, because the image of a package does not have them.
#nullable enable
using LibProsperoPkg.PKG;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;

namespace LibProsperoPkg.PFS;

/// <summary>The settings for an image.</summary>
public sealed class ProsperoPfsLayoutOptions
{
    /// <summary>The size of a block.</summary>
    public uint BlockSize { get; set; } = 0x10000;

    /// <summary>The time of all files. Without a value it is always the same, so two images of a folder are the same, too.</summary>
    public DateTime TimeStamp { get; set; } = DateTime.UnixEpoch;

    /// <summary>Names of files that are left out of <c>sce_sys</c>. Upper and lower case are the same.</summary>
    public IReadOnlyCollection<string> ExcludeFileNames { get; set; } = DefaultExcludeFileNames;

    /// <summary>Files a console or a package creator makes for each application.</summary>
    public static IReadOnlyCollection<string> DefaultExcludeFileNames { get; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "keystone", "disc_info.dat", "pfs-version.dat", "ext_info.dat",
        };

    /// <summary>Endings of file names that are left out of all folders.</summary>
    public IReadOnlyCollection<string> ExcludeFileSuffixes { get; set; } = DefaultExcludeFileSuffixes;

    /// <summary>Projects and the copies of programs that other tools make.</summary>
    public static IReadOnlyCollection<string> DefaultExcludeFileSuffixes { get; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".gp4", ".gp5", ".esbak" };
}

/// <summary>A new image.</summary>
public sealed class ProsperoPfsLayoutResult
{
    /// <summary>The path of the image.</summary>
    public required string OutputPath { get; init; }

    /// <summary>The size of the image.</summary>
    public required long ImageSize { get; init; }

    /// <summary>The size of a block.</summary>
    public required uint BlockSize { get; init; }

    /// <summary>The version in the superblock.</summary>
    public required long Version { get; init; }

    /// <summary>The number of files.</summary>
    public required int FileCount { get; init; }

    /// <summary>The number of folders.</summary>
    public required int DirectoryCount { get; init; }
}

/// <summary>Makes an image from a folder. See the file header.</summary>
public static class ProsperoPfsLayout
{
    /// <summary>Makes an image. It is not encrypted and not packed.</summary>
    /// <param name="sourceFolder">The folder.</param>
    /// <param name="outputPath">Path of the new image.</param>
    /// <param name="options">The settings, or null for the default ones.</param>
    /// <param name="logger">Gets messages about the progress.</param>
    public static ProsperoPfsLayoutResult BuildFromFolder(
        string sourceFolder, string outputPath, ProsperoPfsLayoutOptions? options = null, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceFolder);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        if (!Directory.Exists(sourceFolder))
            throw new DirectoryNotFoundException($"The folder {sourceFolder} does not exist.");

        options ??= new ProsperoPfsLayoutOptions();
        if (options.BlockSize < 0x1000 || !uint.IsPow2(options.BlockSize))
            throw new ArgumentException("The block size must be a power of two and at least 4096.", nameof(options));
        var log = logger ?? (_ => { });

        long version = ProsperoPfsHeader.VersionPs5;
        log("Reading the folder...");
        List<ProsperoSourceFile> files = ListFiles(sourceFolder, options, out IReadOnlyList<string> folders);
        ProsperoFsDir root = BuildTree(files, folders);
        int fileCount = files.Count, dirCount = folders.Count;
        log($"{fileCount:N0} files in {dirCount:N0} folders.");

        var props = new ProsperoPfsProperties
        {
            root = root,
            BlockSize = options.BlockSize,
            Version = version,
            FileTime = ToUnixSeconds(options.TimeStamp),
        };

        var builder = new ProsperoPfsBuilder(props, log);
        long size = builder.CalculatePfsSize();
        using (var output = new OutputFile(outputPath))
        {
            builder.WriteImage(output.Stream);
            output.Commit();
        }
        log($"Done: {Path.GetFileName(outputPath)} ({size:N0} bytes).");

        return new ProsperoPfsLayoutResult
        {
            OutputPath = outputPath,
            ImageSize = size,
            BlockSize = options.BlockSize,
            Version = version,
            FileCount = fileCount,
            DirectoryCount = dirCount,
        };
    }

    /// <summary>Makes an image, reads it again and compares all files.</summary>
    public static bool VerifyRoundTrip(string sourceFolder, ProsperoPfsLayoutOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceFolder);
        options ??= new ProsperoPfsLayoutOptions();
        string image = Path.GetTempFileName();
        try
        {
            var result = BuildFromFolder(sourceFolder, image, options);

            using var mmf = MemoryMappedFile.CreateFromFile(image, FileMode.Open, mapName: null, capacity: 0, MemoryMappedFileAccess.Read);
            using var view = mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);
            var reader = new ProsperoPfsReader(view);
            if (reader.Header.Version != result.Version)
                return false;

            List<ProsperoSourceFile> files = ListFiles(sourceFolder, options, out _);
            return reader.GetAllFiles().Count() == files.Count
                && files.TrueForAll(file => reader.GetFile(file.Path) is { } node && FileMatchesNode(file.File!, node));
        }
        finally
        {
            TryDelete(image);
        }
    }

    /// <summary>Lists the files for the image.</summary>
    private static List<ProsperoSourceFile> ListFiles(string sourceFolder, ProsperoPfsLayoutOptions options, out IReadOnlyList<string> folders)
    {
        ProsperoSourceTree source = ProsperoSourceTree.Read(sourceFolder);
        folders = source.Folders;
        return [.. source.Files.Where(file => !IsExcluded(file.Path, options))];
    }

    private static bool IsExcluded(string path, ProsperoPfsLayoutOptions options)
    {
        if (options.ExcludeFileSuffixes.Any(suffix => path.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)))
            return true;
        const string SystemFolder = ProsperoSourceTree.SystemFolder + "/";
        return path.StartsWith(SystemFolder, StringComparison.Ordinal)
            && (options.ExcludeFileNames.Contains(Path.GetFileName(path)) || ProsperoCntEntryNames.NameToId.ContainsKey(path[SystemFolder.Length..].ToLowerInvariant()));
    }

    private static ProsperoFsDir BuildTree(List<ProsperoSourceFile> files, IReadOnlyList<string> folders)
    {
        var root = new ProsperoFsDir();
        var known = new Dictionary<string, ProsperoFsDir>(StringComparer.Ordinal) { [""] = root };
        foreach (string path in folders)
        {
            ProsperoFsDir parent = known[ParentOf(path)];
            parent.Dirs.Add(known[path] = new ProsperoFsDir { name = Path.GetFileName(path), Parent = parent });
        }
        foreach (ProsperoSourceFile file in files)
        {
            ProsperoFsDir parent = known[ParentOf(file.Path)];
            parent.Files.Add(new ProsperoFsFile(file.File) { name = Path.GetFileName(file.Path), Parent = parent });
        }
        return root;

        static string ParentOf(string path) => path.LastIndexOf('/') is var slash and >= 0 ? path[..slash] : "";
    }

    private static bool FileMatchesNode(string fullPath, ProsperoPfsReader.File node)
    {
        using var expected = File.OpenRead(fullPath);
        if (expected.Length != node.size)
            return false;

        var actual = node.GetView();
        var ba = new byte[1 << 16];
        var bb = new byte[1 << 16];
        long remaining = expected.Length;
        long pos = 0;
        while (remaining > 0)
        {
            int toRead = (int)Math.Min(ba.Length, remaining);
            ReadExact(expected, ba, toRead);
            actual.Read(pos, bb, 0, toRead);
            if (!ba.AsSpan(0, toRead).SequenceEqual(bb.AsSpan(0, toRead)))
                return false;
            pos += toRead;
            remaining -= toRead;
        }
        return true;
    }

    private static void ReadExact(Stream s, byte[] buffer, int count)
    {
        int read = 0;
        while (read < count)
        {
            int n = s.Read(buffer, read, count - read);
            if (n == 0) throw new EndOfStreamException("A file of the image is not complete.");
            read += n;
        }
    }

    private static long ToUnixSeconds(DateTime time) =>
        (long)time.ToUniversalTime().Subtract(DateTime.UnixEpoch).TotalSeconds;

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch { /* best-effort cleanup */ }
    }
}
