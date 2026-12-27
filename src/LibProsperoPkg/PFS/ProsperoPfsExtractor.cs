// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Writes the files of an opened image into a folder. Packages have two images, see ProsperoPackageExtractor.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.PFS;

/// <summary>A package or an image cannot be extracted: the key is wrong, the data is damaged, or a file name is not allowed.</summary>
public sealed class ProsperoExtractionException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public ProsperoExtractionException(string message) : base(message) { }

    /// <summary>Creates the exception with a message and its cause.</summary>
    public ProsperoExtractionException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>An extracted file.</summary>
public sealed class ProsperoExtractedEntry
{
    /// <summary>Its path below the output folder, with "/" between the folders.</summary>
    public required string RelativePath { get; init; }

    /// <summary>Its size on the disk.</summary>
    public required long Size { get; init; }

    /// <summary>True when the file was packed in the image.</summary>
    public required bool IsCompressed { get; init; }
}

/// <summary>Writes the files of a <see cref="ProsperoPfsReader"/> into a folder. Nothing is written outside of it.</summary>
public static class ProsperoPfsExtractor
{
    /// <summary>Writes all files and folders. Packed files are unpacked.</summary>
    /// <param name="reader">The opened image.</param>
    /// <param name="outputDirectory">The output folder. It is created when it does not exist.</param>
    /// <param name="logger">Gets a line for each file.</param>
    /// <returns>The files.</returns>
    /// <exception cref="ProsperoExtractionException">A file name is not allowed on this computer.</exception>
    public static IReadOnlyList<ProsperoExtractedEntry> Extract(ProsperoPfsReader reader, string outputDirectory, Action<string>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        Folders.Create(outputDirectory);
        foreach (ProsperoPfsReader.Dir folder in reader.GetURoot().GetAllFolders())
            Folders.Create(CombineInside(outputDirectory, PathOf(folder)));

        var written = new List<ProsperoExtractedEntry>();
        foreach (ProsperoPfsReader.File file in reader.GetAllFiles())
        {
            string path = CombineInside(outputDirectory, PathOf(file));
            file.Save(path, decompress: true);
            ProsperoExtractedEntry entry = EntryOf(file, InputFile.SizeOf(path));
            written.Add(entry);
            logger?.Invoke($"  {entry.RelativePath} ({entry.Size:N0} bytes{(entry.IsCompressed ? ", decompressed" : "")})");
        }
        return written;
    }

    /// <summary>Lists the files without writing them.</summary>
    /// <param name="reader">The opened image.</param>
    public static IReadOnlyList<ProsperoExtractedEntry> ListEntries(ProsperoPfsReader reader)
    {
        ArgumentNullException.ThrowIfNull(reader);
        return [.. reader.GetAllFiles().Select(file => EntryOf(file, file.flags.HasFlag(ProsperoInodeFlags.compressed) ? file.compressed_size : file.size))];
    }

    /// <summary>Lists the folders without files and other folders.</summary>
    internal static IReadOnlyList<string> ListEmptyFolders(ProsperoPfsReader reader)
        => [.. reader.GetURoot().GetAllFolders().Where(folder => folder.children.Count == 0).Select(PathOf).Order(StringComparer.Ordinal)];

    private static ProsperoExtractedEntry EntryOf(ProsperoPfsReader.File file, long size)
        => new() { RelativePath = PathOf(file), Size = size, IsCompressed = file.flags.HasFlag(ProsperoInodeFlags.compressed) };

    /// <summary>The path below the root folder of the application, which is a folder in the root of the image.</summary>
    private static string PathOf(ProsperoPfsReader.Node node)
        => node.parent?.parent?.parent is null ? node.name : PathOf(node.parent) + "/" + node.name;

    /// <summary>The full path of a file or folder below the output folder.</summary>
    /// <exception cref="ProsperoExtractionException">
    /// The path leads to another place, or the system does not allow the name. Windows would change names like "aux" or "a."
    /// without a message.
    /// </exception>
    internal static string CombineInside(string outputDirectory, string relativePath)
    {
        string root = Path.GetFullPath(outputDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string path = Path.GetFullPath(Path.Combine(root, relativePath));
        string expected = root + relativePath.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
        if (path != expected || (OperatingSystem.IsWindows() && relativePath.AsSpan().ContainsAny(":*?\"<>|")))
            throw new ProsperoExtractionException($"'{relativePath}' cannot be written to this computer. The name is not allowed.");
        return path;
    }
}
