// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Project of a PS5 package (*.gp5), the XML file the publishing tools build packages from:
//
//   psproject
//     volume           kind of the package, passcode, and the parts for PlayGo (chunk_info)
//     global_exclude   masks for files and folders that are left out everywhere
//     rootdir          tree of folders and files
//     files            plain list of files, in projects without a rootdir
//
// A folder with src_path takes all files from a folder of the computer. A folder with virtual="true" only has
// the entries that are written in it. An entry takes the place of a file or folder with the same name that
// comes from the folder around it.
//
// Settings without a property in these classes are kept. A project of the tools can be read, changed and
// written again, and nothing is lost.

using LibProsperoPkg.PKG;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace LibProsperoPkg.GP5;

/// <summary>The kinds of a package.</summary>
public enum Gp5VolumeType
{
    /// <summary>An application or game.</summary>
    prospero_app,

    /// <summary>An update. The publishing tools build it as an application with a higher version.</summary>
    prospero_patch,

    /// <summary>Additional content with files.</summary>
    prospero_ac,

    /// <summary>Additional content that only unlocks something. The publishing tools build it as additional content without files.</summary>
    prospero_ac_nodata,
}

/// <summary>The two ways a project can describe the content of a package.</summary>
public enum Gp5Layout
{
    /// <summary>A tree of folders and files (<see cref="Gp5Project.RootDir"/>).</summary>
    Normal,

    /// <summary>A plain list of files (<see cref="Gp5Project.Files"/>).</summary>
    Flat,
}

/// <summary>Settings of an element that have no property. They stay in the project.</summary>
public abstract class Gp5Element
{
    /// <summary>Other attributes, by name.</summary>
    public IDictionary<string, string> OtherAttributes { get; } = new Dictionary<string, string>();

    /// <summary>Other elements.</summary>
    public IList<XElement> OtherElements { get; } = [];
}

/// <summary>A <c>*.gp5</c> project. See the file header.</summary>
public sealed class Gp5Project : Gp5Element
{
    /// <summary>The format, always <c>gp5</c> for PS5 packages.</summary>
    public string Format { get; set; } = "gp5";

    /// <summary>The version of the format. Projects of newer tools have none.</summary>
    public string? Version { get; set; } = "1000";

    /// <summary>Kind, passcode and parts of the package.</summary>
    public Gp5Volume Volume { get; set; } = new();

    /// <summary>Masks for all folders. Entries that are written in the project are never left out.</summary>
    public Gp5GlobalExclude? GlobalExclude { get; set; }

    /// <summary>The root folder of the package, <see langword="null"/> in a project with a plain list of files.</summary>
    public Gp5RootDir? RootDir { get; set; } = new();

    /// <summary>The plain list of files. The destination paths have all folders in them.</summary>
    public List<Gp5File> Files { get; } = [];

    /// <summary>Folders without files that belong to the plain list.</summary>
    public List<Gp5EmptyDir> EmptyDirs { get; } = [];

    /// <summary>The way this project describes the content.</summary>
    public Gp5Layout Layout => RootDir is null ? Gp5Layout.Flat : Gp5Layout.Normal;

    /// <summary>Creates a project without content.</summary>
    /// <param name="type">The kind of the package.</param>
    /// <param name="passcode">The passcode, 32 characters.</param>
    public static Gp5Project Create(Gp5VolumeType type, string passcode = "00000000000000000000000000000000")
    {
        var project = new Gp5Project { RootDir = new Gp5RootDir { IsVirtual = true } };
        project.Volume.Type = type;
        project.Volume.Package.Passcode = passcode;

        // Additional content has no parts for PlayGo.
        if (type is Gp5VolumeType.prospero_app or Gp5VolumeType.prospero_patch)
        {
            project.Volume.ChunkInfo = new Gp5ChunkInfo { ChunkCount = 1, ScenarioCount = 1 };
            project.Volume.ChunkInfo.Chunks.Add(new Gp5Chunk { Id = 0, Label = "Chunk #0" });
            project.Volume.ChunkInfo.Scenarios.Items.Add(new Gp5Scenario { Id = 0, InitialChunkCount = 1, Label = "Scenario #0", Chunks = "0" });
        }
        return project;
    }

    /// <summary>Finds the files of the project on the disk. The rules are the ones of the publishing tools.</summary>
    /// <param name="projectFolder">The folder of the project file. Paths in the project can be relative to it. Null is the current folder.</param>
    /// <exception cref="InvalidDataException">A path or mask in the project cannot be used.</exception>
    /// <exception cref="IOException">A file or folder of the project does not exist.</exception>
    public ProsperoSourceTree ListFiles(string? projectFolder = null) => Gp5FileList.Read(this, projectFolder ?? Directory.GetCurrentDirectory());

    /// <summary>Writes a project.</summary>
    public static void WriteTo(Gp5Project project, Stream stream)
    {
        ArgumentNullException.ThrowIfNull(project);
        ArgumentNullException.ThrowIfNull(stream);

        var settings = new XmlWriterSettings { Indent = true, Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true) };
        using var writer = XmlWriter.Create(stream, settings);
        new XDocument(new XDeclaration("1.0", "utf-8", "yes"), Gp5Xml.Write(project)).Save(writer);
    }

    /// <summary>Writes a project to a file.</summary>
    public static void WriteTo(Gp5Project project, string path)
    {
        ArgumentNullException.ThrowIfNull(project);
        // The file is only touched when the project could be written completely.
        var data = new MemoryStream();
        WriteTo(project, data);
        File.WriteAllBytes(path, data.ToArray());
    }

    /// <summary>Reads a project.</summary>
    /// <exception cref="InvalidDataException">The data is not a GP5 project.</exception>
    public static Gp5Project ReadFrom(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        try
        {
            using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null });
            return Gp5Xml.ReadProject(XDocument.Load(reader).Root!);
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException($"This is not a GP5 project. {ex.Message}", ex);
        }
    }

    /// <summary>Reads a project from a file.</summary>
    /// <exception cref="InvalidDataException">The file is not a GP5 project.</exception>
    public static Gp5Project ReadFrom(string path)
    {
        using var file = File.OpenRead(path);
        return ReadFrom(file);
    }
}

/// <summary>The <c>volume</c> element.</summary>
public sealed class Gp5Volume : Gp5Element
{
    /// <summary>The kind of the package as it is written in the project.</summary>
    public string VolumeTypeName { get; set; } = nameof(Gp5VolumeType.prospero_app);

    /// <summary>The kind of the package. The publishing tools only know applications and additional content, so only these two are written.</summary>
    public Gp5VolumeType Type
    {
        get => Enum.TryParse(VolumeTypeName, out Gp5VolumeType type) ? type : Gp5VolumeType.prospero_app;
        set => VolumeTypeName = (value is Gp5VolumeType.prospero_ac or Gp5VolumeType.prospero_ac_nodata ? Gp5VolumeType.prospero_ac : Gp5VolumeType.prospero_app).ToString();
    }

    /// <summary>The name of the volume. PS5 projects have none.</summary>
    public string? VolumeId { get; set; }

    /// <summary>The time of the volume. PS5 projects have none.</summary>
    public string? VolumeTimestamp { get; set; }

    /// <summary>Passcode and other settings of the package.</summary>
    public Gp5Package Package { get; set; } = new();

    /// <summary>The parts for PlayGo, <see langword="null"/> in additional content.</summary>
    public Gp5ChunkInfo? ChunkInfo { get; set; }
}

/// <summary>The <c>package</c> element. The content id is in param.json, not here.</summary>
public sealed class Gp5Package : Gp5Element
{
    /// <summary>The passcode, 32 characters.</summary>
    public string? Passcode { get; set; } = "00000000000000000000000000000000";

    /// <summary>The time of the package, <c>YYYY-MM-DD</c> or <c>YYYY-MM-DD hh:mm:ss</c>.</summary>
    public string? CreationDate { get; set; }

    /// <summary>The entitlement key of additional content, 32 hexadecimal digits.</summary>
    public string? EntitlementKey { get; set; }

    /// <summary>A content id. PS5 projects have none.</summary>
    public string? ContentId { get; set; }

    /// <summary>The kind of the disc. PS5 projects have none.</summary>
    public string? StorageType { get; set; }

    /// <summary>The application package a patch belongs to.</summary>
    public string? AppPath { get; set; }
}

/// <summary>The masks for all folders. Several masks in one text are separated with <c>;</c>.</summary>
public sealed class Gp5GlobalExclude : Gp5Element
{
    /// <summary>Masks for files.</summary>
    public List<string> Files { get; } = [];

    /// <summary>Masks for folders.</summary>
    public List<string> Dirs { get; } = [];
}

/// <summary>The parts of an application for PlayGo.</summary>
public sealed class Gp5ChunkInfo : Gp5Element
{
    /// <summary>The number of chunks.</summary>
    public int ChunkCount { get; set; }

    /// <summary>The number of scenarios.</summary>
    public int ScenarioCount { get; set; }

    /// <summary>The languages of all chunks, separated with spaces.</summary>
    public string? SupportedLanguages { get; set; }

    /// <summary>The language that is used when no other fits.</summary>
    public string? DefaultLanguage { get; set; }

    /// <summary>The chunks.</summary>
    public List<Gp5Chunk> Chunks { get; } = [];

    /// <summary>The orders the chunks are downloaded in.</summary>
    public Gp5Scenarios Scenarios { get; set; } = new();
}

/// <summary>One chunk.</summary>
public sealed class Gp5Chunk : Gp5Element
{
    /// <summary>The number of the chunk.</summary>
    public int Id { get; set; }

    /// <summary>The languages the chunk is for, separated with spaces.</summary>
    public string? Languages { get; set; }

    /// <summary>The name of the chunk.</summary>
    public string? Label { get; set; }
}

/// <summary>The <c>scenarios</c> element.</summary>
public sealed class Gp5Scenarios : Gp5Element
{
    /// <summary>The number of the scenario that is used first.</summary>
    public int DefaultId { get; set; }

    /// <summary>The scenarios.</summary>
    public List<Gp5Scenario> Items { get; } = [];
}

/// <summary>One scenario.</summary>
public sealed class Gp5Scenario : Gp5Element
{
    /// <summary>The number of the scenario.</summary>
    public int Id { get; set; }

    /// <summary>The kind of the scenario.</summary>
    public string? Type { get; set; } = "playmode";

    /// <summary>The number of chunks that are needed before the application can start.</summary>
    public int InitialChunkCount { get; set; }

    /// <summary>The name of the scenario.</summary>
    public string? Label { get; set; }

    /// <summary>The order of the chunks, for example <c>0 2-4 1</c>.</summary>
    public string Chunks { get; set; } = "0";
}

/// <summary>A file or folder of a project.</summary>
public abstract class Gp5Entry : Gp5Element
{
    /// <summary>The place on the computer. Paths that start with one <c>\</c> begin at the folder of the project.</summary>
    public string? SourcePath { get; set; }

    /// <summary>The number of the chunk.</summary>
    public int? Chunk { get; set; }
}

/// <summary>A file.</summary>
public sealed class Gp5File : Gp5Entry
{
    /// <summary>The name in the package. Files of the plain list have the complete path here.</summary>
    public string DestinationPath { get; set; } = "";

    /// <summary>The regions or languages a file of <c>sce_sys</c> is for.</summary>
    public string? ContentConfigLabel { get; set; }
}

/// <summary>A folder with entries and masks. A mask can have <c>*</c> and <c>?</c>, and several masks are separated with <c>;</c>.</summary>
public abstract class Gp5Folder : Gp5Entry
{
    /// <summary>True for a folder that has no place on the computer.</summary>
    public bool? IsVirtual { get; set; }

    /// <summary>False when only the files of the folder itself are used and not the folders in it.</summary>
    public bool? Recurse { get; set; }

    /// <summary>Masks for the only files that are used.</summary>
    public string? FileInclude { get; set; }

    /// <summary>Masks for files that are left out.</summary>
    public string? FileExclude { get; set; }

    /// <summary>Masks for folders that are left out.</summary>
    public string? DirExclude { get; set; }

    /// <summary>The files and folders that are written in the project, in their order.</summary>
    public List<Gp5Entry> Entries { get; } = [];
}

/// <summary>The root folder of the package.</summary>
public sealed class Gp5RootDir : Gp5Folder;

/// <summary>A folder in another folder.</summary>
public sealed class Gp5Dir : Gp5Folder
{
    /// <summary>The name in the package.</summary>
    public string DestinationPath { get; set; } = "";

    /// <summary>The regions or languages a folder of <c>sce_sys</c> is for.</summary>
    public string? ContentConfigLabel { get; set; }
}

/// <summary>A folder without files in a plain list.</summary>
public sealed class Gp5EmptyDir : Gp5Element
{
    /// <summary>The complete path in the package.</summary>
    public string DestinationPath { get; set; } = "";
}

/// <summary>Reads and writes the XML of a project.</summary>
internal static class Gp5Xml
{
    public static Gp5Project ReadProject(XElement element)
    {
        if (element.Name != "psproject")
            throw new InvalidDataException("This is not a GP5 project.");
        var source = new Source(element);
        string format = source.Text("fmt") ?? "gp5";
        if (format != "gp5")
            throw new InvalidDataException($"This is a project for another console ({format}).");

        var project = new Gp5Project
        {
            Format = format,
            Version = source.Text("version"),
            Volume = source.Child("volume") is { } volume ? ReadVolume(volume) : new Gp5Volume(),
            GlobalExclude = source.Child("global_exclude") is { } masks ? ReadMasks(masks) : null,
            RootDir = source.Child("rootdir") is { } root ? ReadFolder(root, new Gp5RootDir()) : null,
        };
        if (source.Child("files") is { } files)
        {
            foreach (XElement entry in files.Elements())
            {
                if (entry.Name == "file")
                    project.Files.Add(ReadFile(entry));
                else if (entry.Name == "empty_dir")
                    project.EmptyDirs.Add(ReadEmptyDir(entry));
                else
                    throw new InvalidDataException($"The list of files has an unknown element ({entry.Name}).");
            }
        }
        return source.KeepRest(project);
    }

    private static Gp5Volume ReadVolume(XElement element)
    {
        var source = new Source(element);
        return source.KeepRest(new Gp5Volume
        {
            VolumeTypeName = source.Child("volume_type")?.Value.Trim() ?? nameof(Gp5VolumeType.prospero_app),
            VolumeId = source.Child("volume_id")?.Value,
            VolumeTimestamp = source.Child("volume_ts")?.Value,
            Package = source.Child("package") is { } package ? ReadPackage(package) : new Gp5Package { Passcode = null },
            ChunkInfo = source.Child("chunk_info") is { } info ? ReadChunkInfo(info) : null,
        });
    }

    private static Gp5Package ReadPackage(XElement element)
    {
        var source = new Source(element);
        return source.KeepRest(new Gp5Package
        {
            Passcode = source.Text("passcode"),
            CreationDate = source.Text("c_date"),
            EntitlementKey = source.Text("entitlement_key"),
            ContentId = source.Text("content_id"),
            StorageType = source.Text("storage_type"),
            AppPath = source.Text("app_path"),
        });
    }

    private static Gp5GlobalExclude ReadMasks(XElement element)
    {
        var source = new Source(element);
        var masks = new Gp5GlobalExclude();
        masks.Files.AddRange(source.Children("file_exclude").Select(e => (string?)e.Attribute("value") ?? ""));
        masks.Dirs.AddRange(source.Children("dir_exclude").Select(e => (string?)e.Attribute("value") ?? ""));
        return source.KeepRest(masks);
    }

    private static Gp5ChunkInfo ReadChunkInfo(XElement element)
    {
        var source = new Source(element);
        var info = new Gp5ChunkInfo { ChunkCount = source.Number("chunk_count") ?? 0, ScenarioCount = source.Number("scenario_count") ?? 0 };
        if (source.Child("chunks") is { } chunks)
        {
            info.SupportedLanguages = (string?)chunks.Attribute("supported_languages");
            info.DefaultLanguage = (string?)chunks.Attribute("default_language");
            info.Chunks.AddRange(chunks.Elements("chunk").Select(ReadChunk));
        }
        if (source.Child("scenarios") is { } scenarios)
        {
            var list = new Source(scenarios);
            info.Scenarios.DefaultId = list.Number("default_id") ?? 0;
            info.Scenarios.Items.AddRange(list.Children("scenario").Select(ReadScenario));
            list.KeepRest(info.Scenarios);
        }
        return source.KeepRest(info);
    }

    private static Gp5Chunk ReadChunk(XElement element)
    {
        var source = new Source(element);
        return source.KeepRest(new Gp5Chunk { Id = source.Number("id") ?? 0, Languages = source.Text("languages"), Label = source.Text("label") });
    }

    private static Gp5Scenario ReadScenario(XElement element)
    {
        var source = new Source(element);
        return source.KeepRest(new Gp5Scenario
        {
            Id = source.Number("id") ?? 0,
            Type = source.Text("type"),
            InitialChunkCount = source.Number("initial_chunk_count") ?? 0,
            Label = source.Text("label"),
            Chunks = element.Value.Trim(),
        });
    }

    private static Gp5File ReadFile(XElement element)
    {
        var source = new Source(element);
        return source.KeepRest(new Gp5File
        {
            DestinationPath = source.Text("dst_path") ?? "",
            ContentConfigLabel = source.Text("content_config_label"),
            SourcePath = source.Text("src_path"),
            Chunk = source.Number("chunk"),
        });
    }

    private static Gp5EmptyDir ReadEmptyDir(XElement element)
    {
        var source = new Source(element);
        return source.KeepRest(new Gp5EmptyDir { DestinationPath = source.Text("dst_path") ?? "" });
    }

    private static T ReadFolder<T>(XElement element, T folder) where T : Gp5Folder
    {
        var source = new Source(element);
        if (folder is Gp5Dir dir)
        {
            dir.DestinationPath = source.Text("dst_path") ?? "";
            dir.ContentConfigLabel = source.Text("content_config_label");
        }
        folder.IsVirtual = source.Flag("virtual");
        folder.SourcePath = source.Text("src_path");
        folder.Recurse = source.Flag("recurse");
        folder.FileInclude = source.Text("file_include");
        folder.FileExclude = source.Text("file_exclude");
        folder.DirExclude = source.Text("dir_exclude");
        folder.Chunk = source.Number("chunk");
        folder.Entries.AddRange(source.Children("file", "dir").Select(e => e.Name == "file" ? ReadFile(e) : (Gp5Entry)ReadFolder(e, new Gp5Dir())));
        return source.KeepRest(folder);
    }

    public static XElement Write(Gp5Project project)
    {
        Gp5Volume volume = project.Volume;
        Gp5Package package = volume.Package;
        return Write("psproject", project, [("fmt", project.Format), ("version", project.Version)],
        [
            Write("volume", volume, [],
            [
                new XElement("volume_type", volume.VolumeTypeName),
                volume.VolumeId is null ? null : new XElement("volume_id", volume.VolumeId),
                volume.VolumeTimestamp is null ? null : new XElement("volume_ts", volume.VolumeTimestamp),
                Write("package", package,
                [
                    ("content_id", package.ContentId), ("passcode", package.Passcode), ("c_date", package.CreationDate), ("entitlement_key", package.EntitlementKey),
                    ("storage_type", package.StorageType), ("app_path", package.AppPath),
                ], []),
                volume.ChunkInfo is { } info ? Write(info) : null,
            ]),
            project.GlobalExclude is { } masks ? Write("global_exclude", masks, [],
            [
                .. masks.Files.Select(mask => new XElement("file_exclude", new XAttribute("value", mask))),
                .. masks.Dirs.Select(mask => new XElement("dir_exclude", new XAttribute("value", mask))),
            ]) : null,
            project.RootDir is { } root ? Write("rootdir", root) : null,
            project.RootDir is null || project.Files.Count > 0 || project.EmptyDirs.Count > 0
                ? new XElement("files", project.Files.Select(Write), project.EmptyDirs.Select(d => Write("empty_dir", d, [("dst_path", d.DestinationPath)], [])))
                : null,
        ]);
    }

    private static XElement Write(Gp5ChunkInfo info) => Write("chunk_info", info, [("chunk_count", Text(info.ChunkCount)), ("scenario_count", Text(info.ScenarioCount))],
    [
        new XElement("chunks",
            info.SupportedLanguages is null ? null : new XAttribute("supported_languages", info.SupportedLanguages),
            info.DefaultLanguage is null ? null : new XAttribute("default_language", info.DefaultLanguage),
            info.Chunks.Select(c => Write("chunk", c, [("id", Text(c.Id)), ("languages", c.Languages), ("label", c.Label)], []))),
        Write("scenarios", info.Scenarios, [("default_id", Text(info.Scenarios.DefaultId))],
        [
            .. info.Scenarios.Items.Select(s =>
            {
                XElement scenario = Write("scenario", s, [("id", Text(s.Id)), ("type", s.Type), ("initial_chunk_count", Text(s.InitialChunkCount)), ("label", s.Label)], []);
                scenario.Add(new XText(s.Chunks));
                return scenario;
            }),
        ]),
    ]);

    private static XElement Write(Gp5Entry entry) => entry switch
    {
        Gp5File file => Write("file", file,
            [("dst_path", file.DestinationPath), ("src_path", file.SourcePath), ("chunk", Text(file.Chunk)), ("content_config_label", file.ContentConfigLabel)], []),
        Gp5Dir dir => Write("dir", dir),
        _ => throw new InvalidDataException("A project can only have files and folders."),
    };

    private static XElement Write(string name, Gp5Folder folder) => Write(name, folder,
    [
        ("dst_path", (folder as Gp5Dir)?.DestinationPath), ("virtual", Text(folder.IsVirtual)), ("src_path", folder.SourcePath), ("recurse", Text(folder.Recurse)),
        ("chunk", Text(folder.Chunk)), ("file_include", folder.FileInclude), ("file_exclude", folder.FileExclude), ("dir_exclude", folder.DirExclude),
        ("content_config_label", (folder as Gp5Dir)?.ContentConfigLabel),
    ], [.. folder.Entries.Select(Write)]);

    private static XElement Write(string name, Gp5Element source, ReadOnlySpan<(string Name, string? Value)> attributes, IEnumerable<XElement?> elements)
    {
        var element = new XElement(name);
        foreach (var (attribute, value) in attributes)
            element.SetAttributeValue(attribute, value);
        foreach (var (attribute, value) in source.OtherAttributes)
            element.SetAttributeValue(attribute, value);
        element.Add(elements);
        element.Add(source.OtherElements);
        return element;
    }

    private static string? Text(int? number) => number?.ToString(CultureInfo.InvariantCulture);

    private static string? Text(bool? flag) => flag switch { true => "true", false => "false", null => null };

    /// <summary>Hands out the parts of an element and remembers which ones were asked for.</summary>
    private sealed class Source(XElement element)
    {
        private readonly HashSet<XName> _names = [];
        private readonly HashSet<XElement> _elements = [];

        public string? Text(string name)
        {
            _names.Add(name);
            return (string?)element.Attribute(name);
        }

        public int? Number(string name)
        {
            // A text that is no number stays with the other attributes.
            if (!int.TryParse((string?)element.Attribute(name), NumberStyles.None, CultureInfo.InvariantCulture, out int number))
                return null;
            _names.Add(name);
            return number;
        }

        public bool? Flag(string name)
        {
            if (!bool.TryParse((string?)element.Attribute(name), out bool flag))
                return null;
            _names.Add(name);
            return flag;
        }

        public XElement? Child(string name) => Children(name).FirstOrDefault();

        public List<XElement> Children(params string[] names)
        {
            List<XElement> found = [.. element.Elements().Where(e => names.Contains(e.Name.LocalName))];
            _elements.UnionWith(found);
            return found;
        }

        public T KeepRest<T>(T target) where T : Gp5Element
        {
            foreach (XAttribute attribute in element.Attributes().Where(a => !a.IsNamespaceDeclaration && !_names.Contains(a.Name)))
                target.OtherAttributes[attribute.Name.LocalName] = attribute.Value;
            foreach (XElement other in element.Elements().Where(e => !_elements.Contains(e)))
                target.OtherElements.Add(new XElement(other));
            return target;
        }
    }
}
