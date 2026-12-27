// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
#nullable enable
using System.IO;

namespace LibProsperoPkg.Util;

/// <summary>Creates folders on every system.</summary>
internal static class Folders
{
    /// <summary>
    /// Creates a folder with all folders above it when it does not exist. FreeBSD runs .NET in its Linux layer, which denies the access to an
    /// existing folder like <c>/tmp</c> when it should be created again.
    /// </summary>
    public static void Create(string path)
    {
        if (!Directory.Exists(path))
            Directory.CreateDirectory(path);
    }
}
