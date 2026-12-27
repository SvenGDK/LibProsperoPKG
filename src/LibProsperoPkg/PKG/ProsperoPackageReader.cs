// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Opens packages. The parts of a package and the way to its files:
//
//   first block     places of the other parts
//   outer image     has pfs_image.dat and its block table. It is encrypted, except in fake-signed packages.
//   pfs_image.dat   the inner image with the files of the application
//   container       param.json, pictures, trophies and other system files
//
// pfs_image.dat can have three forms. In the first one, which the publishing tools and this library write, the packed files
// follow each other, and naps_pkg_layout.dat has their places. The others are a complete image as it is, or in a PFSC container.
//
// Everything is read block by block, so large packages do not need much memory.
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.PFS.Compression;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace LibProsperoPkg.PKG;

/// <summary>
/// An open package. Its files can be listed, read and extracted. Fake-signed packages need no key, other ones need their passcode, and
/// packages from the store need the image key of their license.
/// </summary>
public sealed class ProsperoPackageReader : IDisposable
{
    private const int BlockSize = ProsperoOuterImageReader.BlockSize;
    private const int SuperblockPeekSize = 0x400;
    private const int WriteThreads = 8;

    private readonly FileStream _file;
    private readonly ProsperoExtractionKey _key;
    private readonly IDisposable? _decryption;

    /// <summary>The inner image when it has a block table.</summary>
    private ProsperoInnerImageReader? _image;

    /// <summary>The inner image in every other form.</summary>
    private ProsperoPfsReader? _inner;

    /// <summary>All files by their path.</summary>
    private readonly Dictionary<string, ProsperoExtractedEntry> _files = [];

    /// <summary>The files of <see cref="_image"/> by their path.</summary>
    private readonly Dictionary<string, ProsperoInnerFile> _imageFiles = [];

    private ProsperoPackageReader(FileStream file, ProsperoPkg package, ProsperoExtractionKey key, ProsperoPfsReader outer, byte[]? ekpfs = null, IDisposable? decryption = null)
        => (_file, Package, _key, Outer, Ekpfs, _decryption) = (file, package, key, outer, ekpfs, decryption);

    /// <summary>The full path of the package.</summary>
    public string PackagePath => _file.Name;

    /// <summary>The headers of the package and the entries of its container.</summary>
    public ProsperoPkg Package { get; }

    /// <summary>The files of the application, sorted by their paths.</summary>
    public IReadOnlyList<ProsperoExtractedEntry> Files { get; private set; } = [];

    /// <summary>The folders without files and other folders.</summary>
    public IReadOnlyList<string> EmptyFolders { get; private set; } = [];

    /// <summary>The key that decrypts the image, or null when it is not encrypted.</summary>
    internal byte[]? Ekpfs { get; }

    /// <summary>The outer image.</summary>
    internal ProsperoPfsReader Outer { get; }

    /// <summary>True when the package has an inner image. Without one the files are in the outer image.</summary>
    internal bool HasInnerImage => _image is not null || _inner is not null;

    /// <summary>The inner image is in a PFSC container.</summary>
    internal bool IsCompressed { get; private set; }

    /// <summary>The files of an image with a block table.</summary>
    internal IReadOnlyList<ProsperoInnerFile> ImageFiles => _image?.Files ?? throw new ProsperoExtractionException("The package has no image with a block table.");

    /// <summary>Opens a package.</summary>
    /// <param name="packagePath">The package.</param>
    /// <param name="key">The key or the passcode.</param>
    /// <param name="logger">Gets messages about the package.</param>
    /// <exception cref="ProsperoExtractionException">The key is wrong, or the package is damaged.</exception>
    public static ProsperoPackageReader Open(string packagePath, ProsperoExtractionKey key, Action<string>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        Action<string> log = logger ?? (_ => { });
        ProsperoPkg info = ReadPackage(packagePath);
        var file = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        ProsperoPackageReader? package = null;
        try
        {
            var (offset, size) = PlaceOfImage(info.Fih!, file.Length);
            if (info.Fih!.PfsImageSize > (ulong)size)
                throw new ProsperoExtractionException($"The package is incomplete. {info.Fih.PfsImageSize - (ulong)size:N0} bytes of its image are missing.");
            package = OpenOuter(file, info, new FileReader(file.SafeFileHandle, offset), offset, size, key, log);
            package.OpenInner(log);
            package.ListFiles();
            return package;
        }
        catch
        {
            package?.Dispose();
            file.Dispose();
            throw;
        }
    }

    /// <summary>Extracts files.</summary>
    /// <param name="outputDirectory">The output folder. It is created when it does not exist.</param>
    /// <param name="paths">The paths of the files, or null for all files and empty folders.</param>
    /// <param name="logger">Gets a line for each file.</param>
    /// <param name="progress">Gets the number of written bytes.</param>
    /// <param name="cancellationToken">Stops the work. Complete files stay.</param>
    /// <returns>The written files, sorted by their paths.</returns>
    /// <exception cref="ArgumentException">The package has no file with one of the paths.</exception>
    /// <exception cref="ProsperoExtractionException">
    /// The data is damaged, or a file name is not allowed. Packages of version 2.6.0 of this library can have files that cannot be read.
    /// Then this error comes after all other files were written.
    /// </exception>
    public IReadOnlyList<ProsperoExtractedEntry> Extract(string outputDirectory, IEnumerable<string>? paths = null, Action<string>? logger = null,
        IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        Folders.Create(outputDirectory);
        List<ProsperoExtractedEntry> wanted = paths is null ? [.. Files] : [.. paths.Distinct(StringComparer.Ordinal).Select(Find)];
        if (paths is null)
        {
            foreach (string folder in EmptyFolders)
                Folders.Create(ProsperoPfsExtractor.CombineInside(outputDirectory, folder));
        }

        var written = new List<ProsperoExtractedEntry>(wanted.Count);
        List<string> unreadable = [];
        long done = 0;
        if (_image is not null)
        {
            ExtractFromImage(outputDirectory, wanted, AddFile, unreadable, cancellationToken);
        }
        else
        {
            ProsperoPfsReader image = _inner ?? Outer;
            foreach (ProsperoExtractedEntry file in wanted)
            {
                cancellationToken.ThrowIfCancellationRequested();
                image.GetFile(file.RelativePath)!.Save(CreateFolder(outputDirectory, file.RelativePath), decompress: true);
                AddFile(file);
            }
        }
        written.Sort((a, b) => string.CompareOrdinal(a.RelativePath, b.RelativePath));

        // All other files are there. The caller still has to know that some are missing.
        if (unreadable.Count > 0)
        {
            throw new ProsperoExtractionException(
                $"{unreadable.Count} of {wanted.Count} files cannot be read. The package was built with an old version of LibProsperoPkg that did not store how " +
                $"they are packed. All other files were extracted. Missing: {string.Join(", ", unreadable)}");
        }
        return written;

        void AddFile(ProsperoExtractedEntry file)
        {
            written.Add(file);
            logger?.Invoke($"  {file.RelativePath} ({file.Size:N0} bytes{(file.IsCompressed ? ", decompressed" : "")})");
            progress?.Report(done += file.Size);
        }
    }

    /// <summary>Copies a file into a stream.</summary>
    /// <param name="path">The path of the file.</param>
    /// <param name="target">Gets the data.</param>
    /// <param name="progress">Gets the number of written bytes.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <exception cref="ArgumentException">The package has no file with this path.</exception>
    /// <exception cref="ProsperoExtractionException">The data is damaged.</exception>
    public void CopyTo(string path, Stream target, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ProsperoExtractedEntry file = Find(path);
        if (_image is null)
        {
            (_inner ?? Outer).GetFile(file.RelativePath)!.CopyTo(target, decompress: true);
            progress?.Report(file.Size);
            return;
        }

        long done = 0;
        try
        {
            foreach (var group in _image.Read([_imageFiles[file.RelativePath]]))
            {
                cancellationToken.ThrowIfCancellationRequested();
                foreach (var (_, data) in group)
                {
                    if (data.Length == 0)
                        throw Unreadable(file);
                    target.Write(data.Span);
                    done += data.Length;
                }
                progress?.Report(done);
            }
        }
        catch (InvalidDataException ex) { throw new ProsperoExtractionException(ex.Message, ex); }
        if (done != file.Size)
            throw Unreadable(file);
    }

    /// <summary>Reads the first bytes of a file, fewer when it is shorter.</summary>
    /// <param name="path">The path of the file.</param>
    /// <param name="length">The number of bytes.</param>
    /// <exception cref="ArgumentException">The package has no file with this path.</exception>
    /// <exception cref="ProsperoExtractionException">The data is damaged.</exception>
    public byte[] ReadStart(string path, int length)
    {
        ProsperoExtractedEntry file = Find(path);
        length = (int)Math.Min(length, file.Size);
        using var start = new MemoryStream();
        if (_image is null)
        {
            CopyTo(path, start);
            return start.ToArray()[..length];
        }
        ProsperoInnerFile stored = _imageFiles[file.RelativePath];
        try
        {
            for (int i = 0; i < stored.BlockCount && start.Length < length; i++)
            {
                ReadOnlyMemory<byte> data = _image.Read([stored with { FirstBlock = stored.FirstBlock + i, BlockCount = 1 }]).Single()[0].Data;
                start.Write(data.Length > 0 ? data.Span : throw Unreadable(file));
            }
        }
        catch (InvalidDataException ex) { throw new ProsperoExtractionException(ex.Message, ex); }
        return start.Length < length ? throw Unreadable(file) : start.ToArray()[..length];
    }

    /// <summary>Reads an entry of the container.</summary>
    /// <param name="entry">One of the entries in <see cref="Package"/>.</param>
    /// <returns>The data, or null when it is encrypted and the passcode is not known.</returns>
    /// <exception cref="ProsperoExtractionException">The package is not complete.</exception>
    public byte[]? ReadEntry(ProsperoPkgEntry entry)
        => ProsperoPkgReader.ReadEntry(_file, Package, entry, _key.Passcode, _key.ContentId);

    /// <inheritdoc/>
    public void Dispose()
    {
        _decryption?.Dispose();
        _file.Dispose();
    }

    // ---- Opening ----

    /// <summary>Tells what the extraction of a package needs.</summary>
    internal static ProsperoPackageExtractionInfo Inspect(string packagePath)
    {
        ProsperoPkg package = ReadPackage(packagePath);
        using var file = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var (offset, size) = PlaceOfImage(package.Fih!, file.Length);
        bool isRetail = package.Fih!.IsOfficial;
        var image = new FileReader(file.SafeFileHandle, offset);
        long superblock = PlaceOfSuperblock(package.Fih, offset, size);
        bool isEncrypted = superblock > 0 && ReadSeed(image, superblock) is { } seed ? !ProsperoPfsKeys.IsPlainImage(seed) : !IsPlainSuperblock(image);
        return new ProsperoPackageExtractionInfo
        {
            PackageType = package.Type,
            IsRetail = isRetail,
            ContentId = package.Header?.ContentId,
            PfsImageOffset = offset,
            PfsImageSize = size,
            OuterEncrypted = isEncrypted,
            RequiresSuppliedKey = isEncrypted && isRetail,
        };
    }

    /// <summary>Reads the first block and the container.</summary>
    private static ProsperoPkg ReadPackage(string packagePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        if (!File.Exists(packagePath))
            throw new FileNotFoundException("The package does not exist.", packagePath);

        ProsperoPkgType type = ProsperoPkgReader.DetectType(packagePath)
            ?? throw new ProsperoExtractionException("This is not a PS5 package.");
        if (type == ProsperoPkgType.Meta)
            throw new ProsperoExtractionException("This is only the container of a package. It has no files of the application.");
        using var stream = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        try { return ProsperoPkgReader.Read(stream); }
        catch (InvalidDataException)
        {
            // The application files do not need the container.
            return new ProsperoPkg { Type = type, Fih = ProsperoPkgReader.ReadFihHeader(stream) };
        }
    }

    /// <summary>
    /// Errors that a wrong key or damaged data can cause. All others, for example of the disk, have to reach
    /// the caller.
    /// </summary>
    private static bool IsDataError(Exception ex) => ex is not IOException || ex is EndOfStreamException;

    /// <summary>The place and size of the image. When the fields are empty or wrong, it is everything behind the first block.</summary>
    private static (long Offset, long Size) PlaceOfImage(ProsperoFihHeader header, long fileLength)
    {
        long offset = (long)header.PfsImageOffset, size = (long)header.PfsImageSize;
        if (offset <= 0 || offset >= fileLength)
            offset = ProsperoPkgLayout.FihHeaderRegionSize;
        if (size <= 0 || size > fileLength - offset)
            size = fileLength - offset;
        return (offset, size);
    }

    /// <summary>
    /// True when the image starts with the superblock of a file system that is not encrypted. Images with the
    /// superblock behind their files start with encrypted data.
    /// </summary>
    private static bool IsPlainSuperblock(IMemoryReader image)
    {
        byte[] head = new byte[SuperblockPeekSize];
        image.Read(0, head, 0, head.Length);
        try { return !ProsperoPfsHeader.ReadFromStream(new MemoryStream(head)).Mode.HasFlag(ProsperoPfsMode.Encrypted); }
        catch (Exception ex) when (IsDataError(ex)) { return false; }
    }

    private static ProsperoPackageReader OpenOuter(
        FileStream file, ProsperoPkg info, IMemoryReader image, long offset, long size, ProsperoExtractionKey key, Action<string> log)
    {
        // An image with its superblock behind the files starts with a file, which can look like a superblock.
        long superblock = PlaceOfSuperblock(info.Fih!, offset, size);
        if (superblock > 0 && ReadSeed(image, superblock) is { } seed)
        {
            if (ProsperoPfsKeys.IsPlainImage(seed))
            {
                log("Opening the image. It is not encrypted (fake-signed package).");
                return TryOpenDataFirst(file, info, image, size, superblock, key, null, null)
                    ?? throw new ProsperoExtractionException("The file system of the package is damaged.");
            }
        }
        else if (IsPlainSuperblock(image))
        {
            log("Opening the image. It is not encrypted.");
            return new ProsperoPackageReader(file, info, key, new ProsperoPfsReader(image));
        }

        bool isRetail = info.Fih!.IsOfficial;
        IReadOnlyList<byte[]> candidates = key.ResolveEkpfsCandidates(info.Header?.ContentId);
        if (candidates.Count == 0)
        {
            throw new ProsperoExtractionException(isRetail
                ? "The package comes from the store. It can only be extracted with the image key of its license."
                : "The package is encrypted. Its passcode or its image key is needed.");
        }

        log("Opening the image. It is encrypted.");
        foreach (byte[] ekpfs in candidates)
        {
            // Complete packages use the newer keys, some older ones the classic keys.
            foreach (bool newCrypt in (bool[])[true, false])
            {
                ProsperoPackageReader? package = superblock == 0 ? TryOpenSuperblockFirst(file, info, image, key, ekpfs, newCrypt)
                    : ReadSeed(image, superblock) is { } imageSeed
                        ? TryOpenDataFirst(file, info, image, size, superblock, key, ekpfs, Crypto.PfsGenEncKey(ekpfs, imageSeed, newCrypt).ToValueTuple())
                        : null;
                if (package is not null)
                    return package;
            }
        }
        throw new ProsperoExtractionException(isRetail
            ? "The key is wrong. A package from the store needs the image key of its license."
            : "The passcode or the key is wrong.");
    }

    /// <summary>
    /// The first block has the place of the superblock. It is behind the files in the packages of the publishing tools and of this
    /// library.
    /// </summary>
    /// <returns>The place in the image, or 0 when the image starts with its superblock.</returns>
    private static long PlaceOfSuperblock(ProsperoFihHeader header, long offset, long size)
    {
        long place = (long)header.SuperblockOffset - offset;
        return place > 0 && place < size && place % BlockSize == 0 && size % BlockSize == 0 ? place : 0;
    }

    /// <summary>A wrong key gives noise instead of nodes, so the file system cannot be opened with it.</summary>
    private static ProsperoPackageReader? TryOpenSuperblockFirst(
        FileStream file, ProsperoPkg info, IMemoryReader image, ProsperoExtractionKey key, byte[] ekpfs, bool newCrypt)
    {
        try
        {
            var reader = new ProsperoPfsReader(image, newCrypt ? 0x2000000000000000UL : 0UL, ekpfs);
            return reader.GetAllFiles().Any() ? new ProsperoPackageReader(file, info, key, reader, ekpfs) : null;
        }
        catch (Exception ex) when (IsDataError(ex)) { return null; }
    }

    /// <summary>The seed in the superblock, or null when there is no superblock at this place.</summary>
    private static byte[]? ReadSeed(IMemoryReader image, long superblock)
    {
        byte[] head = new byte[SuperblockPeekSize];
        try
        {
            image.Read(superblock, head, 0, head.Length);
            return ProsperoPfsHeader.ReadFromStream(new MemoryStream(head)).Seed;
        }
        catch (Exception ex) when (IsDataError(ex)) { return null; }
    }

    /// <summary>
    /// The digests of all blocks. They are only used when the one of the superblock is right, because packages of other tools can
    /// have different ones.
    /// </summary>
    private static byte[]? ReadDigests(FileStream file, ProsperoPkg info, IMemoryReader image, long size, long superblock)
    {
        ProsperoPkgEntry? entry = info.Entries.FirstOrDefault(e => e.RawId == (uint)ProsperoCntEntryId.IMAGEDIGS_DAT);
        if (entry is null || entry.Encrypted || entry.DataSize != size / BlockSize * ProsperoOuterPfsSignature.HashLength)
            return null;
        try
        {
            byte[] digests = new byte[entry.DataSize], block = new byte[BlockSize];
            new FileReader(file.SafeFileHandle, (long)info.Fih!.EmbeddedCntOffset).Read(entry.DataOffset, digests, 0, digests.Length);
            image.Read(superblock, block, 0, block.Length);
            return ProsperoOuterImageReader.HasDigest(block, digests, superblock / BlockSize) ? digests : null;
        }
        catch (EndOfStreamException) { return null; }
    }

    private static ProsperoPackageReader? TryOpenDataFirst(
        FileStream file, ProsperoPkg info, IMemoryReader image, long size, long superblock, ProsperoExtractionKey key, byte[]? ekpfs, (byte[] Tweak, byte[] Data)? keys)
    {
        ProsperoOuterImageReader? decryption = null;
        try
        {
            decryption = new ProsperoOuterImageReader(image, size, superblock / BlockSize, keys) { Digests = ReadDigests(file, info, image, size, superblock) };
            var reader = new ProsperoPfsReader(decryption, superblockByteOffset: superblock, skipDecryption: true);
            // The blocks of a file follow each other here. Older versions of this library wrote wrong lists for
            // large images, so the lists are not used.
            foreach (ProsperoPfsReader.File outerFile in reader.GetAllFiles())
                outerFile.blocks = null;
            if (FindFile(reader, ProsperoOuterPfsTables.ImageName) is { } inner)
                decryption.InnerImage = (inner.offset / BlockSize, (inner.offset + inner.size + BlockSize - 1) / BlockSize);
            if (reader.GetAllFiles().Any())
                return new ProsperoPackageReader(file, info, key, reader, ekpfs, decryption);
        }
        catch (Exception ex) when (IsDataError(ex)) { }
        decryption?.Dispose();
        return null;
    }

    private void OpenInner(Action<string> log)
    {
        if (FindFile(Outer, ProsperoOuterPfsTables.ImageName) is not { } file)
            return;

        IMemoryReader image = file.GetView();
        try
        {
            if (FindFile(Outer, ProsperoNapsLayout.FileName) is { } table)
            {
                log($"Reading the files with {ProsperoNapsLayout.FileName}.");
                byte[] layout = new byte[table.size];
                table.GetView().Read(0, layout, 0, layout.Length);
                _image = new ProsperoInnerImageReader(image, file.size, ProsperoNapsLayout.Parse(layout));
                return;
            }

            // The first versions of this library did not mark a Kraken container in its node, so the content counts.
            byte[] head = new byte[16];
            image.Read(0, head, 0, (int)Math.Min(head.Length, file.size));
            IsCompressed = BinaryPrimitives.ReadUInt32LittleEndian(head) == ProsperoCompressedPfsFile.Magic;
            log($"Opening the inner image ({(IsCompressed ? "in a PFSC container" : "not packed")}).");
            if (IsCompressed)
            {
                // Both containers have the same magic. The version is 0 for zlib and 2 or 3 for Kraken.
                image = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(4)) is 2 or 3
                    ? new ProsperoCompressedPfsReader(image, file.compressed_size > 0 ? file.compressed_size : file.size)
                    : new ProsperoPfscReader(image);
            }
            // This image has a superblock of its own. It tells whether the image is encrypted, too.
            _inner = new ProsperoPfsReader(image, 0, Ekpfs);
        }
        catch (Exception ex) when (IsDataError(ex))
        {
            throw new ProsperoExtractionException($"The inner image of the package cannot be opened. {ex.Message}", ex);
        }
    }

    private static ProsperoPfsReader.File? FindFile(ProsperoPfsReader reader, string name)
        => reader.GetFile(name) ?? reader.GetAllFiles().FirstOrDefault(f => string.Equals(f.name, name, StringComparison.OrdinalIgnoreCase));

    private void ListFiles()
    {
        ProsperoPfsReader image = _inner ?? Outer;
        IEnumerable<ProsperoExtractedEntry> files = _image is null ? ProsperoPfsExtractor.ListEntries(image)
            : _image.Files.Select(file => new ProsperoExtractedEntry { RelativePath = file.Path, Size = file.Size, IsCompressed = file.IsPacked });
        Files = [.. files.OrderBy(file => file.RelativePath, StringComparer.Ordinal)];
        EmptyFolders = _image is null ? ProsperoPfsExtractor.ListEmptyFolders(image) : _image.EmptyFolders;
        if (!Files.All(file => _files.TryAdd(file.RelativePath, file)))
            throw new ProsperoExtractionException("The file system of the package is damaged. It has two files with the same name.");
        foreach (ProsperoInnerFile file in _image?.Files ?? [])
            _imageFiles.Add(file.Path, file);
    }

    // ---- Writing the files ----

    private ProsperoExtractedEntry Find(string path)
        => _files.GetValueOrDefault(path) ?? throw new ArgumentException($"The package has no file '{path}'.", nameof(path));

    private static ProsperoExtractionException Unreadable(ProsperoExtractedEntry file) => new(
        $"{file.RelativePath} cannot be read. The package was built with an old version of LibProsperoPkg that did not store how its data is packed.");

    private void ExtractFromImage(string outputDirectory, List<ProsperoExtractedEntry> wanted, Action<ProsperoExtractedEntry> addFile, List<string> unreadable,
        CancellationToken cancellationToken)
    {
        var entries = wanted.ToDictionary(file => file.RelativePath, StringComparer.Ordinal);
        List<ProsperoInnerFile> files = [.. wanted.Select(file => _imageFiles[file.RelativePath])];
        unreadable.AddRange(files.Where(file => !file.IsReadable).Select(file => file.Path));
        foreach (ProsperoInnerFile file in files.Where(file => file.IsReadable && file.Size == 0))
        {
            WriteFile(outputDirectory, file.Path, []);
            addFile(entries[file.Path]);
        }

        // A file with more than one block is written part by part.
        FileStream? current = null;
        try
        {
            foreach (var group in _image!.Read(files.Where(file => file.BlockCount > 0)))
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Many games have thousands of tiny files. They are written at the same time.
                ParallelWork.Run(group.Length, WriteThreads, i =>
                {
                    if (group[i].File.BlockCount == 1 && group[i].Data.Length > 0)
                        WriteFile(outputDirectory, group[i].File.Path, group[i].Data.Span);
                });
                foreach (var (file, data) in group)
                {
                    if (data.Length == 0)
                    {
                        // Files with several blocks are never packed in old packages.
                        unreadable.Add(file.Path);
                        continue;
                    }
                    if (file.BlockCount > 1)
                    {
                        current ??= CreateFile(outputDirectory, file.Path);
                        current.Write(data.Span);
                        if (current.Length < file.Size)
                            continue;
                        current.Dispose();
                        current = null;
                    }
                    addFile(entries[file.Path]);
                }
            }
        }
        catch (InvalidDataException ex) { throw new ProsperoExtractionException(ex.Message, ex); }
        finally
        {
            // Nothing is left of a file that could not be completed.
            if (current is not null)
            {
                current.Dispose();
                File.Delete(current.Name);
            }
        }
    }

    private static string CreateFolder(string outputDirectory, string relativePath)
    {
        string path = ProsperoPfsExtractor.CombineInside(outputDirectory, relativePath);
        Folders.Create(Path.GetDirectoryName(path)!);
        return path;
    }

    private static FileStream CreateFile(string outputDirectory, string relativePath)
        => new(CreateFolder(outputDirectory, relativePath), FileMode.Create, FileAccess.Write, FileShare.None, 1);

    internal static void WriteFile(string outputDirectory, string relativePath, ReadOnlySpan<byte> data)
    {
        using FileStream file = CreateFile(outputDirectory, relativePath);
        file.Write(data);
    }
}
