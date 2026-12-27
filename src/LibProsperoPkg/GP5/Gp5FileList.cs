// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Finds the files of a project, with the rules of the publishing tools:
//
//   folders    A folder of the project can take everything from a folder on the disk. Its masks also work in all
//              folders below it. Folders stay in the package, even when the masks leave out all of their files.
//   entries    A file or folder that is written in the project takes the place of the one with the same name from the
//              disk. Nothing of a replaced folder is used, and the masks do not work on written entries.
//   masks      Several masks have a ; between them. * is any text and ? is one character. Upper and lower case are the
//              same. A name without a dot also counts with a dot at its end, so *. finds names without a dot.
//   exclusion  The masks of the element global_exclude work in all folders from the disk.
#nullable enable
using LibProsperoPkg.PKG;
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Enumeration;
using System.Linq;

namespace LibProsperoPkg.GP5;

/// <summary>Finds the files of a project. See the file header.</summary>
internal sealed class Gp5FileList
{
    private readonly Gp5Project _project;
    private readonly string _projectFolder;
    private readonly HashSet<string> _folders = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ProsperoSourceFile> _files = [];

    private Gp5FileList(Gp5Project project, string projectFolder) => (_project, _projectFolder) = (project, projectFolder);

    /// <param name="project">The project.</param>
    /// <param name="projectFolder">The folder of the project file. Paths in the project can be relative to it.</param>
    /// <exception cref="InvalidDataException">A path or mask cannot be used.</exception>
    /// <exception cref="IOException">A file or folder of the project does not exist.</exception>
    public static ProsperoSourceTree Read(Gp5Project project, string projectFolder)
    {
        var list = new Gp5FileList(project, projectFolder);
        foreach (Gp5File file in project.Files)
            list.AddFile(file, "");
        foreach (Gp5EmptyDir folder in project.EmptyDirs)
            list.AddFolders(NameOf(folder.DestinationPath));
        if (project.RootDir is { } root)
            list.AddContent(root, "");
        return new ProsperoSourceTree([.. list._folders.Order(StringComparer.Ordinal)], [.. list._files.OrderBy(file => file.Path, StringComparer.Ordinal)]);
    }

    private void AddContent(Gp5Folder folder, string prefix)
    {
        if (folder.SourcePath is { Length: > 0 } source)
        {
            string path = Resolve(source);
            if (!Directory.Exists(path))
                throw new DirectoryNotFoundException($"The folder {path} of the project does not exist.");
            string[] taken = Masks(folder.FileInclude), left = [.. Masks(folder.FileExclude), .. (_project.GlobalExclude?.Files ?? []).SelectMany(Masks)];
            string[] leftFolders = [.. Masks(folder.DirExclude), .. (_project.GlobalExclude?.Dirs ?? []).SelectMany(Masks)];
            ProsperoSourceTree walked = ProsperoSourceTree.Read(path,
                (name, isFolder) => isFolder ? !Matches(leftFolders, name) : (taken.Length == 0 || Matches(taken, name)) && !Matches(left, name), folder.Recurse != false);
            var replaced = folder.Entries.Select(EntryNameOf).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (string name in walked.Folders.Where(name => !IsReplaced(name)))
                _folders.Add(NameOf(prefix + name));
            _files.AddRange(walked.Files.Where(file => !IsReplaced(file.Path)).Select(file => file with { Path = prefix + file.Path }));

            // An entry also replaces everything below it.
            bool IsReplaced(string name)
            {
                for (int end = name.Length; end > 0; end = name.LastIndexOf('/', end - 1))
                {
                    if (replaced.Contains(name[..end]))
                        return true;
                }
                return false;
            }
        }

        foreach (Gp5Entry entry in folder.Entries)
        {
            if (entry is Gp5File file)
            {
                AddFile(file, prefix);
            }
            else if (entry is Gp5Dir child)
            {
                string name = NameOf(prefix + child.DestinationPath);
                AddFolders(name);
                AddContent(child, name + "/");
            }
        }
    }

    private void AddFile(Gp5File file, string prefix)
    {
        string name = NameOf(prefix + file.DestinationPath), path = Resolve(file.SourcePath ?? "");
        if (!File.Exists(path))
            throw new FileNotFoundException($"The file {path} does not exist. The project needs it for {name}.", path);
        if (name.LastIndexOf('/') is > 0 and int end)
            AddFolders(name[..end]);
        _files.Add(new ProsperoSourceFile(name, path));
    }

    /// <summary>Adds a folder and all folders above it.</summary>
    private void AddFolders(string name)
    {
        for (int end = name.Length; end > 0; end = name.LastIndexOf('/', end - 1))
            _folders.Add(name[..end]);
    }

    private static string EntryNameOf(Gp5Entry entry) => NameOf(entry is Gp5File file ? file.DestinationPath : ((Gp5Dir)entry).DestinationPath);

    /// <summary>A path in the package: "/" between the folders, and the usual spelling of sce_sys.</summary>
    private static string NameOf(string path)
    {
        string[] parts = path.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts.Any(part => part is "." or ".."))
            throw new InvalidDataException($"The project has the path '{path}', which cannot be used in a package.");
        if (parts[0].Equals(ProsperoSourceTree.SystemFolder, StringComparison.OrdinalIgnoreCase))
            parts[0] = ProsperoSourceTree.SystemFolder;
        return string.Join('/', parts);
    }

    /// <summary>The publishing tools write a path that is relative to the project with a backslash at its start, for example "\..\files".</summary>
    private string Resolve(string source)
    {
        string path = source.Replace('\\', Path.DirectorySeparatorChar).Replace('/', Path.DirectorySeparatorChar);
        bool isFull = OperatingSystem.IsWindows() ? path.StartsWith(@"\\", StringComparison.Ordinal) || Path.IsPathFullyQualified(path) : source.StartsWith('/');
        return Path.GetFullPath(isFull ? path : Path.Combine(_projectFolder, path.TrimStart(Path.DirectorySeparatorChar)));
    }

    private static string[] Masks(string? text)
    {
        string[] masks = (text ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries);
        return masks.FirstOrDefault(mask => mask.AsSpan().ContainsAny('\\', '/')) is not { } wrong ? masks
            : throw new InvalidDataException($"The project has the mask '{wrong}'. Masks are only for names, not for paths.");
    }

    private static bool Matches(string[] masks, string name)
        => masks.Any(mask => FileSystemName.MatchesSimpleExpression(mask, name) || (!name.Contains('.') && FileSystemName.MatchesSimpleExpression(mask, name + ".")));
}
