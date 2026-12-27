// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
#nullable enable
using Microsoft.Win32.SafeHandles;
using System;
using System.IO;

namespace LibProsperoPkg.Util;

/// <summary>Files that are read. They can be links to another place, for example to a larger drive.</summary>
internal static class InputFile
{
    /// <summary>
    /// The size of a file, also when the path is a link to it. <see cref="FileInfo.Length"/> gives the size of the link itself:
    /// 0 on Windows, the length of its text on other systems. So a link is opened.
    /// </summary>
    /// <exception cref="FileNotFoundException">The file does not exist, or it is a link that leads nowhere.</exception>
    public static long SizeOf(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || !file.Attributes.HasFlag(FileAttributes.ReparsePoint))
            return file.Length;
        using SafeFileHandle content = Open(path, link => File.OpenHandle(link, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        return RandomAccess.GetLength(content);
    }

    /// <summary>Opens a file. The system only says that a file is missing, also when the path is a link and its target is missing.</summary>
    /// <param name="path">The file or a link to it.</param>
    /// <param name="open">Opens or reads the file.</param>
    /// <exception cref="FileNotFoundException">The file does not exist, or it is a link that leads nowhere.</exception>
    public static T Open<T>(string path, Func<string, T> open)
    {
        try
        {
            return open(path);
        }
        catch (IOException ex) when (ex is FileNotFoundException or DirectoryNotFoundException && new FileInfo(path).LinkTarget is not null)
        {
            throw new FileNotFoundException($"{path} is a link to a file that does not exist.", path, ex);
        }
    }
}
