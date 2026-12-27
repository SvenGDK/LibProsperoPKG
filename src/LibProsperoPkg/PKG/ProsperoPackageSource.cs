// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Decides where each file of a package belongs:
//
//   container   param.json, pictures, sounds, trophies (trophy2/*.ucp), activities (uds/*.ucp), network files
//               and all others in sce_sys that have an entry number (ProsperoCntEntryNames), and a new license
//   image       everything else. Applications also have a keystone, which is created when the folder has none, and
//               the library about/right.sprx of the publishing tools
//   not used    licenses of the store, which only work on one console; files that describe the image of one certain
//               package (imagedigs.dat, the PlayGo files and the folder sce_suppl of extracted packages); files a
//               console writes next to an installed application (pfs-version.dat and others); projects and copies
//               of programs
#nullable enable
using LibProsperoPkg.Content;
using LibProsperoPkg.License;
using LibProsperoPkg.PFS;
using LibProsperoPkg.PlayGo;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.PKG;

/// <summary>The files of a package before it is built. See the file header.</summary>
internal sealed class ProsperoPackageSource
{
    private const string SystemFolder = ProsperoSourceTree.SystemFolder;
    private const string ParamName = "sce_sys/param.json";
    private const string ProgramName = "eboot.bin";
    private const string KeystoneName = "sce_sys/keystone";
    private const string AboutFolder = "sce_sys/about";
    private const string RightsModuleName = "right.sprx";

    /// <summary>The installation data of an extracted package. Every package gets its own.</summary>
    private const string InstallationFolder = "sce_suppl";

    /// <summary>Large pictures need much memory, and more threads do not read files faster.</summary>
    private const int Threads = 8;

    /// <summary>The numbers in front of this one belong to the tables of the container.</summary>
    private const uint FirstFileId = 0x400;

    private static readonly HashSet<ProsperoCntEntryId> CreatedFiles =
    [
        ProsperoCntEntryId.LICENSE_DAT, ProsperoCntEntryId.LICENSE_INFO,
        ProsperoCntEntryId.IMAGEDIGS_DAT, ProsperoCntEntryId.PLAYGO_CHUNK_DAT, ProsperoCntEntryId.PLAYGO_HASH_TABLE_DAT, ProsperoCntEntryId.PLAYGO_FICM_DAT,
    ];

    /// <summary>A console writes these files to sce_sys of an installed application. They are no part of a package.</summary>
    private static readonly string[] FilesOfTheConsole = ["disc_info.dat", "pfs-version.dat", "ext_info.dat"];

    /// <summary>Projects and the copies of programs that other tools make before they change them.</summary>
    private static readonly string[] OtherEndings = [".gp4", ".gp5", ".esbak"];

    private readonly Dictionary<ProsperoCntEntryId, ProsperoContainerFile> _containerFiles = [];
    private readonly List<ProsperoInnerSource> _imageFiles = [];
    private readonly List<string> _folders = [];
    private readonly ICollection<string> _warnings;
    private readonly CancellationToken _cancellationToken;

    private ProsperoPackageSource(ProsperoPackageParam param, ICollection<string> warnings, CancellationToken cancellationToken)
        => (Param, _warnings, _cancellationToken) = (param, warnings, cancellationToken);

    /// <summary>The values of param.json.</summary>
    public ProsperoPackageParam Param { get; }

    /// <summary>All files for the container except the created ones.</summary>
    public IReadOnlyCollection<ProsperoContainerFile> ContainerFiles => _containerFiles.Values;

    /// <summary>All files for the image.</summary>
    public IReadOnlyList<ProsperoInnerSource> ImageFiles => _imageFiles;

    /// <summary>All folders, also the empty ones.</summary>
    public IReadOnlyList<string> Folders => _folders;

    /// <summary>Sorts the files.</summary>
    /// <param name="files">The files, see <see cref="LeaveOutUnused"/>.</param>
    /// <param name="param">The values of param.json.</param>
    /// <param name="props">The passcode, the content ID and the kind of the package.</param>
    /// <param name="warnings">Gets everything the user should know about the files.</param>
    public static ProsperoPackageSource Read(
        ProsperoSourceTree files, ProsperoPackageParam param, ProsperoPkgBuildProperties props, ICollection<string> warnings)
    {
        var source = new ProsperoPackageSource(param, warnings, props.CancellationToken);
        source._folders.AddRange(files.Folders);
        foreach (ProsperoSourceFile file in files.Files)
            source.AddFile(file);
        source.AddDdsPictures();
        source.FindModules();
        bool isApplication = !ProsperoPkgBuilder.IsAdditionalContent(props.VolumeType);
        if (isApplication)
            source.AddApplicationFiles(props.Passcode);
        if (!isApplication || param.NeedsLicense)
            source.AddLicense(props);
        return source;
    }

    /// <summary>Leaves out all files that do not belong into a package. See the file header.</summary>
    /// <param name="files">The files of the source folder.</param>
    /// <param name="isApplication">False for an add-on.</param>
    /// <param name="log">Gets a message for each of them.</param>
    public static ProsperoSourceTree LeaveOutUnused(ProsperoSourceTree files, bool isApplication, Action<string> log)
    {
        if (files.Folders.Any(f => ProsperoSourceTree.IsIn(f, InstallationFolder)))
        {
            log($"{InstallationFolder} is not used. Every package gets its own.");
            files = files.Without(InstallationFolder);
        }
        return files.Change(file =>
        {
            string systemName = SystemNameOf(file.Path);
            string? reason = OtherEndings.Any(ending => file.Path.EndsWith(ending, StringComparison.OrdinalIgnoreCase)) ? ""
                : FilesOfTheConsole.Contains(systemName) ? " It belongs to an installed application."
                : systemName == ProsperoCntEntryNames.IdToName[ProsperoCntEntryId.PARAM_SFO] ? " PS5 packages have a param.json."
                : isApplication && ProsperoSourceTree.IsIn(file.Path, AboutFolder) ? " Every package gets the one of the publishing tools."
                : ProsperoCntEntryNames.NameToId.TryGetValue(systemName, out ProsperoCntEntryId id) && CreatedFiles.Contains(id) ? " Every package gets its own."
                : null;
            if (reason is null)
                return file;
            log($"{file.Path} is not used.{reason}");
            return null;
        });
    }

    /// <summary>The path below sce_sys in lower case, or nothing for a file in another folder.</summary>
    private static string SystemNameOf(string path)
        => path.StartsWith(SystemFolder + "/", StringComparison.Ordinal) ? path[(SystemFolder.Length + 1)..].ToLowerInvariant() : "";

    /// <summary>Reads param.json.</summary>
    /// <param name="files">The files of the package.</param>
    /// <param name="isApplication">False for an add-on.</param>
    /// <param name="isFakeSigned">See <see cref="ProsperoPackageParam.ReadForFakePackage"/>.</param>
    public static ProsperoPackageParam ReadParam(ProsperoSourceTree files, bool isApplication, bool isFakeSigned)
    {
        byte[] data = (files.Find(ParamName) ?? throw new FileNotFoundException("sce_sys/param.json is missing. Every package needs it.", ParamName)).Read();
        return isFakeSigned ? ProsperoPackageParam.ReadForFakePackage(data, isApplication, hasProgram: files.Find(ProgramName) is not null) : ProsperoPackageParam.Read(data);
    }

    private void AddFile(ProsperoSourceFile file)
    {
        string name = SystemNameOf(file.Path);
        if (ProsperoCntEntryNames.NameToId.TryGetValue(name, out ProsperoCntEntryId id) && (uint)id >= FirstFileId)
        {
            AddContainerFile(file, name, id);
            return;
        }
        _imageFiles.Add(new ProsperoInnerSource(
            file.Path.Equals(KeystoneName, StringComparison.OrdinalIgnoreCase) ? KeystoneName : file.Path, file.Size, file.Content is null ? file.File : null, file.Content));
    }

    private void AddContainerFile(ProsperoSourceFile file, string name, ProsperoCntEntryId id)
    {
        byte[] data = id == ProsperoCntEntryId.PARAM_JSON ? Param.Data : file.Read();
        if (!ProsperoSystemFiles.Validate(name, data, out string? error))
            throw new InvalidDataException($"sce_sys/{name}: {error}");
        // Trophies and activities have a digest of the complete file in them. It is refreshed, so that an
        // edited archive is still valid.
        if (name.EndsWith(".ucp", StringComparison.Ordinal) && ProsperoUcp.IsUcp(data) && !ProsperoUcp.VerifyDigest(data))
            data = ProsperoUcp.WithRepairedDigest(data);
        if (!_containerFiles.TryAdd(id, new ProsperoContainerFile(id, name, data)))
            throw new InvalidDataException($"sce_sys/{name} is there twice. Upper and lower case are the same in a package.");
    }

    /// <summary>The console shows the DDS versions of the pictures. The ones that are not in the folder are made here.</summary>
    private void AddDdsPictures()
    {
        List<(ProsperoContainerFile Picture, string Name, ProsperoCntEntryId Id)> missing = [];
        foreach (ProsperoContainerFile file in _containerFiles.Values.Where(f => f.Name.EndsWith(".png", StringComparison.Ordinal)))
        {
            string name = Path.ChangeExtension(file.Name, ".dds");
            if (ProsperoCntEntryNames.NameToId.TryGetValue(name, out ProsperoCntEntryId id) && !_containerFiles.ContainsKey(id))
                missing.Add((file, name, id));
        }

        var pictures = new byte[]?[missing.Count];
        ParallelWork.Run(missing.Count, Threads, i =>
        {
            // Projects can have files that only take the place of a picture.
            try { pictures[i] = ProsperoDdsEncoder.EncodePngToDds(missing[i].Picture.Data); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { }
        }, _cancellationToken);
        for (int i = 0; i < missing.Count; i++)
        {
            var (picture, name, id) = missing[i];
            if (pictures[i] is { } data)
                _containerFiles.Add(id, new ProsperoContainerFile(id, name, data));
            else
                _warnings.Add($"sce_sys/{picture.Name} is not a picture that can be read, so the package has no {name}.");
        }
    }

    /// <summary>
    /// Signed programs are stored without packing. Their first bytes tell what they are. An ELF file that is not
    /// signed here is data of the application.
    /// </summary>
    private void FindModules()
    {
        var isModule = new bool[_imageFiles.Count];
        ParallelWork.Run(_imageFiles.Count, Threads, i =>
        {
            ProsperoInnerSource file = _imageFiles[i];
            isModule[i] = ProsperoInnerFileClassifier.Classify(new ProsperoSourceFile(file.Path, file.File, file.Content).ReadStart(ProsperoInnerFileClassifier.HeaderLength))
                == ProsperoInnerFilePolicy.StoreVerbatim;
        }, _cancellationToken);
        for (int i = 0; i < isModule.Length; i++)
        {
            if (isModule[i])
                _imageFiles[i] = _imageFiles[i] with { IsModule = true };
        }
    }

    /// <summary>
    /// Adds the library right.sprx, and a keystone when the folder has none. Saved games belong to the keystone, so the one of
    /// the folder is kept.
    /// </summary>
    private void AddApplicationFiles(string passcode)
    {
        if (!_imageFiles.Exists(f => f.Path == KeystoneName))
        {
            byte[] keystone = Crypto.CreateKeystone(passcode);
            _imageFiles.Add(new ProsperoInnerSource(KeystoneName, keystone.Length, null, keystone));
        }

        // The folder can be there in another spelling.
        string about = _folders.Find(f => f.Equals(AboutFolder, StringComparison.OrdinalIgnoreCase)) ?? AboutFolder;
        string path = $"{about}/{RightsModuleName}";
        byte[] module = ProsperoPlayGo.GetRightSprx() ?? throw new InvalidOperationException("The library right.sprx is missing.");
        _imageFiles.Add(new ProsperoInnerSource(path, module.Length, null, module, IsModule: true));
    }

    /// <summary>The console starts an application and shows an add-on only with a license.</summary>
    private void AddLicense(ProsperoPkgBuildProperties props)
    {
        byte[] key = props.EntitlementKey?.Value ?? [];
        Add(ProsperoCntEntryId.LICENSE_DAT, ProsperoLicenseFiles.CreateLicense(props.ContentId, props.VolumeType, Param.ApplicationDrmType, key));
        Add(ProsperoCntEntryId.LICENSE_INFO, ProsperoLicenseFiles.CreateInfo(props.ContentId, props.VolumeType, key));

        void Add(ProsperoCntEntryId id, byte[] data) => _containerFiles.Add(id, new ProsperoContainerFile(id, ProsperoCntEntryNames.IdToName[id], data));
    }
}
