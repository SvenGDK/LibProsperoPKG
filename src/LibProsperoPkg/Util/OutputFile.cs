// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.Util;

/// <summary>
/// A new file that only appears when it is complete. Until then it has another name in the same folder. After an
/// error it is deleted, and an older file with the same name stays as it is.
/// </summary>
internal sealed class OutputFile : IDisposable
{
    private readonly string _path;
    private readonly string _temporary;

    /// <param name="path">The place of the finished file. Its folder is created when it is missing.</param>
    public OutputFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = Path.GetFullPath(path);
        string folder = Path.GetDirectoryName(_path) ?? throw new ArgumentException($"'{path}' is not the path of a file.", nameof(path));
        Folders.Create(folder);
        _temporary = Path.Combine(folder, $".{Guid.NewGuid():N}.tmp");
        Stream = new FileStream(_temporary, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
    }

    public FileStream Stream { get; }

    /// <summary>Moves the complete file to its place.</summary>
    public void Commit()
    {
        Stream.Dispose();
        File.Move(_temporary, _path, overwrite: true);
    }

    public void Dispose()
    {
        Stream.Dispose();
        File.Delete(_temporary);
    }

    /// <summary>Writes a complete file.</summary>
    public static void Write(string path, ReadOnlySpan<byte> data)
    {
        using var output = new OutputFile(path);
        output.Stream.Write(data);
        output.Commit();
    }

    /// <summary>Makes sure that a new file does not take the place of one it is made from.</summary>
    /// <exception cref="ArgumentException">The output path is one of the sources.</exception>
    public static void ThrowIfSource(string path, params IEnumerable<string> sources)
    {
        if (sources.Any(source => Path.GetFullPath(source).Equals(Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException($"'{path}' is one of the files to read. Choose another name for the new file.", nameof(path));
    }
}
