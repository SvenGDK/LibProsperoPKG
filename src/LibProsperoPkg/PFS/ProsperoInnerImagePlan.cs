// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The arrangement of the inner image (pfs_image.dat): the order of the files, their places, the tables
// of the file system and the list of blocks. It follows the packages of the publishing tools.
//
// The image is written in one go. The order of the files and their blocks are known at the start. The
// places in the unpacked image depend a little on the ones in the package, so they are given after the last
// file was packed. The tables of the file system follow behind the files.
//
// Layout of the unpacked image:
//   files        sce_sys first, then all others in the order of their upper-case paths, folder by folder
//   empty area   up to the next multiple of 256 KiB, at least 3.75 MiB. Images without data have none
//   tables       superblock, nodes, list of the root, three tables, one list for every folder
#nullable enable
using LibProsperoPkg.PFS.Compression;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.PFS;

/// <summary>A file for the inner image.</summary>
/// <param name="Path">Path from the root of the application, for example <c>sce_sys/keystone</c>.</param>
/// <param name="Size">Size of the file.</param>
/// <param name="File">File on this computer, or null when <paramref name="Content"/> is used.</param>
/// <param name="Content">The bytes of a file that the library creates.</param>
/// <param name="IsModule">An executable module, which is never packed.</param>
internal sealed record ProsperoInnerSource(string Path, long Size, string? File, byte[]? Content = null, bool IsModule = false);

/// <summary>Time of all files in an image.</summary>
internal readonly record struct ProsperoImageTime(long Seconds, uint Nanoseconds)
{
    /// <summary>Writes the time to the four time fields of a node.</summary>
    public void ApplyTo(ProsperoInode node)
    {
        node.SetTime(Seconds);
        node.Time1_nsec = node.Time2_nsec = node.Time3_nsec = node.Time4_nsec = Nanoseconds;
    }
}

/// <summary>A file or folder of the inner image.</summary>
internal sealed class ProsperoInnerNode(string name, ProsperoInnerNode? parent, bool isFolder)
{
    public string Name => name;

    /// <summary>The folder above, or null for the root of the application and the tables beside it.</summary>
    public ProsperoInnerNode? Parent => parent;

    public bool IsFolder => isFolder;

    /// <summary>Path from the root of the application, empty for the root itself.</summary>
    public string Path { get; } = parent is null ? "" : parent.Path.Length == 0 ? name : $"{parent.Path}/{name}";

    public List<ProsperoInnerNode> Folders { get; } = [];
    public List<ProsperoInnerNode> Files { get; } = [];

    /// <summary>True for sce_sys and everything in it.</summary>
    public bool IsSystem => Path.StartsWith("sce_sys/", StringComparison.Ordinal) || Path == "sce_sys";

    /// <summary>An executable module. Modules are stored as they are, in areas of 64 KiB without other files.</summary>
    public bool IsModule { get; init; }

    public long Size { get; init; }

    /// <summary>File on this computer, or null when <see cref="Content"/> is used.</summary>
    public string? Source { get; init; }

    public byte[] Content { get; init; } = [];

    /// <summary>Number of the node.</summary>
    public int Number { get; set; }

    /// <summary>Number of the file in the order of the data.</summary>
    public int FileId { get; set; }

    /// <summary>Place in the unpacked image.</summary>
    public long Start { get; set; }

    /// <summary>Place of the entry in the list of the folder above.</summary>
    public int EntryOffset { get; set; }

    /// <summary>Size of the list of a folder or of a table.</summary>
    public int TableSize { get; set; }

    /// <summary>
    /// A folder is named by itself, by the folder above and by every folder in it. The root counts once more.
    /// </summary>
    public int Links => 2 + Folders.Count + (parent is null ? 1 : 0);

    public Stream Open() => Source is null
        ? new MemoryStream(Content, writable: false)
        : InputFile.Open(Source, path => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.SequentialScan));
}

/// <summary>What a block of the inner image contains.</summary>
internal enum ProsperoInnerBlockContent
{
    /// <summary>A file or a part of it.</summary>
    File,

    /// <summary>The unused area between the last file and the tables.</summary>
    Empty,

    /// <summary>The tables of the file system.</summary>
    Tables,
}

/// <summary>
/// A block of at most 256 KiB: its place in the unpacked image and, after packing, its place in the package.
/// </summary>
internal sealed class ProsperoInnerBlock(ProsperoInnerBlockContent content, ProsperoInnerNode? file, int size)
{
    public ProsperoInnerBlockContent Content => content;
    public ProsperoInnerNode? File => file;

    /// <summary>Size of the unpacked data.</summary>
    public int Size => size;

    /// <summary>The block belongs to an executable module.</summary>
    public bool IsModule => file is { IsModule: true };

    /// <summary>
    /// Modules, other files, the empty area and the tables have areas of their own. Each one starts at a
    /// multiple of 64 KiB in the package.
    /// </summary>
    public bool IsInAreaOf(ProsperoInnerBlock other) => content == other.Content && IsModule == other.IsModule;

    // Set by ProsperoInnerImagePlan.Arrange.

    /// <summary>Place in the unpacked image.</summary>
    public long Start { get; set; }

    /// <summary>The block table gets a record with the full place in front of this block.</summary>
    public bool HasPosition { get; set; }

    /// <summary>Number of records in the block table.</summary>
    public int Records => HasPosition ? 2 : 1;

    // Everything below is set when the block is packed.

    /// <summary>Place in the packed image.</summary>
    public long Offset { get; set; }

    /// <summary>
    /// The block does not directly follow the one in front of it, see <see cref="ProsperoPackedBlock.BytesInFront"/>.
    /// </summary>
    public bool IsMoved { get; set; }

    public int PackedSize { get; set; }

    /// <summary>Packed size of the first 128 KiB.</summary>
    public int FirstPackedSize { get; set; }

    public ProsperoHalfKind FirstKind { get; set; }
    public ProsperoHalfKind SecondKind { get; set; }

    /// <summary>SHA3-256 of the unpacked data.</summary>
    public byte[] Digest { get; set; } = [];

    /// <summary>Checksum of the unpacked data (<c>ihsh</c> in naps_meta_18.dat).</summary>
    public ulong Checksum { get; set; }

    /// <summary>Checksum of the first 64 KiB (<c>rhsh</c> in naps_meta_18.dat).</summary>
    public ulong ShortChecksum { get; set; }

    /// <summary>Takes the place of a block with the same data.</summary>
    public void ShareWith(ProsperoInnerBlock other)
    {
        (Offset, IsMoved, PackedSize, FirstPackedSize) = (other.Offset, other.IsMoved, other.PackedSize, other.FirstPackedSize);
        (FirstKind, SecondKind) = (other.FirstKind, other.SecondKind);
        (Digest, Checksum, ShortChecksum) = (other.Digest, other.Checksum, other.ShortChecksum);
    }
}

/// <summary>
/// The arrangement of the inner image. See the file header. First all blocks of the files and of the empty
/// area have to be packed, then <see cref="Arrange"/> gives them their places and adds the tables. At the end
/// <see cref="Complete"/> finishes the list of blocks.
/// </summary>
internal sealed class ProsperoInnerImagePlan
{
    /// <summary>The blocks of the image have at most this size. The block table counts in units of it.</summary>
    public const int UnitSize = ProsperoBlockCodec.BlockSize;

    /// <summary>Size of the blocks of the file system.</summary>
    public const int BlockSize = 0x10000;

    private const int NodeSize = 0xA8;
    private const int NodesPerBlock = BlockSize / NodeSize;

    /// <summary>The first nodes are the root of the image and its three tables.</summary>
    private const int FixedNodes = 4;

    /// <summary>The largest number of records for 256 KiB of the unpacked image.</summary>
    private const int RecordsPerUnit = 32;

    /// <summary>The first of so many records is always a full place.</summary>
    private const int RecordsPerGroup = 16;

    private const int EmptyAreaSize = 0x400000;
    private const string Keystone = "sce_sys/keystone";
    private const uint InternalFlag = 0x20000;

    private readonly ProsperoInnerNode _root = new("uroot", null, isFolder: true);
    private readonly List<ProsperoInnerNode> _folders = [];
    private readonly List<ProsperoInnerNode> _nodes = [];
    private readonly List<long> _starts = [];
    private readonly List<int> _owners = [];
    private readonly ProsperoImageTime _time;

    /// <param name="files">All files of the image. Their folders follow from the paths.</param>
    /// <param name="emptyFolders">Folders without files.</param>
    /// <param name="time">Time of all files.</param>
    public ProsperoInnerImagePlan(IEnumerable<ProsperoInnerSource> files, IEnumerable<string> emptyFolders, ProsperoImageTime time)
    {
        _time = time;
        // Two spellings of a folder are one folder. The first one is used.
        var known = new Dictionary<string, ProsperoInnerNode>(StringComparer.OrdinalIgnoreCase) { [""] = _root };
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (ProsperoInnerSource file in files)
        {
            CheckName(file.Path);
            int slash = file.Path.LastIndexOf('/');
            ProsperoInnerNode folder = FolderOf(slash < 0 ? "" : file.Path[..slash]);
            folder.Files.Add(new ProsperoInnerNode(file.Path[(slash + 1)..], folder, isFolder: false)
            {
                Size = file.Size,
                Source = file.File,
                Content = file.Content ?? [],
                IsModule = file.IsModule,
            });
        }
        foreach (string path in emptyFolders)
            FolderOf(path);

        NumberNodes();
        List<ProsperoInnerNode> all = _nodes.Skip(FixedNodes + _folders.Count).ToList();
        Data = InOrder(all.Where(f => f.Size > 0));
        EmptyFiles = InOrder(all.Where(f => f.Size == 0));
        CutFiles();
        AddEmptyArea();

        ProsperoInnerNode FolderOf(string path)
        {
            if (known.TryGetValue(path, out ProsperoInnerNode? folder))
                return folder;
            CheckName(path);
            int slash = path.LastIndexOf('/');
            ProsperoInnerNode parent = FolderOf(slash < 0 ? "" : path[..slash]);
            folder = new ProsperoInnerNode(path[(slash + 1)..], parent, isFolder: true);
            parent.Folders.Add(folder);
            return known[path] = folder;
        }

        // The file system ignores upper and lower case, and its names have one byte for every character.
        void CheckName(string path)
        {
            if (path.AsSpan().ContainsAnyExceptInRange(' ', '~'))
                throw new InvalidDataException($"'{path}' cannot be packed. The names in a package can only have printable ASCII characters.");
            if (!names.TryAdd(path, path))
                throw new InvalidDataException($"'{path}' and '{names[path]}' cannot be packed together. Upper and lower case are the same in a package.");
        }
    }

    /// <summary>
    /// The blocks in the order of their place: the files and the empty area, after <see cref="Arrange"/> also
    /// the tables.
    /// </summary>
    public List<ProsperoInnerBlock> Blocks { get; } = [];

    /// <summary>Number of the first block of the tables, after <see cref="Arrange"/>.</summary>
    public int FirstTable { get; private set; }

    /// <summary>All files with content, in the order of their place.</summary>
    public IReadOnlyList<ProsperoInnerNode> Data { get; }

    /// <summary>All files without content.</summary>
    public IReadOnlyList<ProsperoInnerNode> EmptyFiles { get; }

    /// <summary>All nodes by their number.</summary>
    public IReadOnlyList<ProsperoInnerNode> Nodes => _nodes;

    /// <summary>The root of the application.</summary>
    public ProsperoInnerNode Root => _root;

    /// <summary>The tables of the file system, whole blocks of 64 KiB.</summary>
    public byte[] Tables { get; private set; } = [];

    /// <summary>Place of the tables in the unpacked image.</summary>
    public long TablesStart { get; private set; }

    /// <summary>Size of the unpacked image.</summary>
    public long End => TablesStart + Tables.Length;

    /// <summary>Number of gaps between small files.</summary>
    public int Gaps { get; private set; }

    /// <summary>Start of every file, every gap, the empty area and the tables, and the end of the image.</summary>
    public IReadOnlyList<long> Starts => _starts;

    /// <summary>Number of blocks with the list of all nodes.</summary>
    public int NodeBlocks => (_nodes.Count + NodesPerBlock - 1) / NodesPerBlock;

    /// <summary>Number of records in the block table without the two at its end.</summary>
    public int Records { get; private set; }

    /// <summary>
    /// True for the starts that no block belongs to: gaps between files and the end of the image.
    /// </summary>
    public bool IsUnused(int start) => start == _starts.Count - 1 || (start < _starts.Count - 3 && _owners[start] < 0);

    // ---- Nodes ----

    /// <summary>
    /// Numbers 0 to 3 are the root of the image and its tables. All folders follow from the top, then the
    /// files, beginning with the ones in the deepest folder.
    /// </summary>
    private void NumberNodes()
    {
        CollectFolders(_root);
        _nodes.Add(new ProsperoInnerNode("", null, isFolder: true));
        _nodes.Add(new ProsperoInnerNode("inode_flat_path_table", null, isFolder: false));
        _nodes.Add(new ProsperoInnerNode("apr_flat_path_table", null, isFolder: false));
        _nodes.Add(new ProsperoInnerNode("afid_to_ino_table", null, isFolder: false));
        _nodes.AddRange(_folders);
        CollectFiles(_root);
        for (int i = 0; i < _nodes.Count; i++)
            _nodes[i].Number = i;

        void CollectFolders(ProsperoInnerNode folder)
        {
            folder.Folders.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
            folder.Files.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
            _folders.Add(folder);
            foreach (ProsperoInnerNode child in folder.Folders)
                CollectFolders(child);
        }

        void CollectFiles(ProsperoInnerNode folder)
        {
            foreach (ProsperoInnerNode child in folder.Folders)
                CollectFiles(child);
            _nodes.AddRange(folder.Files);
        }
    }

    /// <summary>
    /// The keystone is the first file, then the rest of sce_sys and all others by their upper-case path. The paths
    /// are compared folder by folder, so the content of "Resources" is in front of "resources.assets".
    /// </summary>
    private static List<ProsperoInnerNode> InOrder(IEnumerable<ProsperoInnerNode> files)
        => [.. files.OrderBy(f => f.Path == Keystone ? 0 : f.IsSystem ? 1 : 2)
                    .ThenBy(f => f.Path.ToUpperInvariant().Replace('/', '\0'), StringComparer.Ordinal)];

    private void CutFiles()
    {
        foreach (ProsperoInnerNode file in Data)
        {
            for (long done = 0; done < file.Size; done += UnitSize)
                Blocks.Add(new ProsperoInnerBlock(ProsperoInnerBlockContent.File, file, (int)Math.Min(UnitSize, file.Size - done)));
        }
    }

    /// <summary>
    /// The empty area ends at a multiple of 256 KiB. Gaps between the files are complete units, so its size is
    /// known without them.
    /// </summary>
    private void AddEmptyArea()
    {
        if (Data.Count == 0)
            return;
        for (long rest = EmptyAreaSize - (Data.Sum(f => f.Size) % UnitSize); rest > 0; rest -= UnitSize)
            Blocks.Add(new ProsperoInnerBlock(ProsperoInnerBlockContent.Empty, null, (int)Math.Min(UnitSize, rest)));
    }

    // ---- Places ----

    /// <summary>
    /// Gives every file its place in the unpacked image and adds the tables. All blocks have to be packed.
    /// </summary>
    public void Arrange()
    {
        for (int i = 0; i < Blocks.Count; i++)
            CountRecords(i, i > 0 && Blocks[i].Offset == Blocks[i - 1].Offset + Blocks[i - 1].PackedSize);
        PlaceFiles();
        Tables = BuildTables();
        _starts.Add(End);

        FirstTable = Blocks.Count;
        for (int done = 0; done < Tables.Length; done += UnitSize)
        {
            Blocks.Add(new ProsperoInnerBlock(ProsperoInnerBlockContent.Tables, null, Math.Min(UnitSize, Tables.Length - done))
            {
                Start = TablesStart + done,
            });
        }
    }

    /// <summary>Counts the records of the tables. All blocks have to be packed.</summary>
    public void Complete()
    {
        for (int i = FirstTable; i < Blocks.Count; i++)
            CountRecords(i, i > FirstTable && Blocks[i].Offset == Blocks[i - 1].Offset + Blocks[i - 1].PackedSize);
        // The block table ends with a full place.
        MakeRoom(Blocks.Count);
    }

    /// <summary>
    /// Files follow each other without gaps. Only when too many of them would start in the same 256 KiB,
    /// the next one goes to the same place of the following 256 KiB. The same is true for the empty area.
    /// </summary>
    private void PlaceFiles()
    {
        long position = 0, unit = 0;
        int unitRecords = 0, block = 0;
        foreach (ProsperoInnerNode file in Data)
        {
            LeaveGap();
            file.FileId = _starts.Count;
            file.Start = position;
            AddStart(file.Number);
            for (long end = position + file.Size; position < end; block++)
                Place();
        }

        long filesEnd = position;
        if (block < Blocks.Count)
        {
            LeaveGap();
            AddStart(owner: -1);
            for (; block < Blocks.Count; block++)
                Place();
        }
        TablesStart = position;
        AddStart(owner: -1);

        foreach (ProsperoInnerNode file in EmptyFiles)
        {
            file.Start = filesEnd;
            file.FileId = _owners.Count;
            _owners.Add(file.Number);
        }

        void LeaveGap()
        {
            if (position / UnitSize != unit || unitRecords + Blocks[block].Records <= RecordsPerUnit)
                return;
            AddStart(owner: -1);
            position += UnitSize;
            Gaps++;
        }

        void Place()
        {
            if (position / UnitSize != unit)
                (unit, unitRecords) = (position / UnitSize, 0);
            unitRecords += Blocks[block].Records;
            Blocks[block].Start = position;
            position += Blocks[block].Size;
        }

        void AddStart(int owner)
        {
            _starts.Add(position);
            _owners.Add(owner);
        }
    }

    /// <summary>
    /// Counts the records of a block. A block that does not directly follow the one in front of it needs a
    /// full place, and every 16th record is a full place, too.
    /// </summary>
    private void CountRecords(int block, bool isBehindPrevious)
    {
        if (!isBehindPrevious)
            MakeRoom(block);
        Blocks[block].HasPosition = !isBehindPrevious || Records % RecordsPerGroup == 0;
        Records += Blocks[block].Records;
    }

    /// <summary>
    /// Two full places never follow each other. When a block needs one at the last position of a group, an
    /// earlier block of the group gets one, so that everything behind it moves by one.
    /// </summary>
    private void MakeRoom(int block)
    {
        if (Records % RecordsPerGroup != RecordsPerGroup - 1)
            return;
        do block--;
        while (Blocks[block].HasPosition);
        Blocks[block].HasPosition = true;
        Records++;
    }

    // ---- Tables of the file system ----

    private byte[] BuildTables()
    {
        int filesStart = FixedNodes + _folders.Count;
        List<byte[]> lists = _folders.ConvertAll(BuildFolderList);

        // The table with all paths and the table with the sizes of the files outside of sce_sys.
        byte[] paths = ProsperoPs5FlatPathTable.ToBytes(_nodes.Skip(FixedNodes + 1).Select(n => new ProsperoPs5FlatPathTable.Entry(
            ProsperoPs5FlatPathTable.HashPath(n.Path),
            ProsperoPs5FlatPathTable.PackInodeEntry((uint)n.Number, n.IsFolder, n.IsSystem, (uint)n.FileId, isEmpty: !n.IsFolder && n.Size == 0))));
        byte[] sizes = ProsperoPs5FlatPathTable.ToBytes(_nodes.Skip(filesStart).Where(f => !f.IsSystem).Select(f => new ProsperoPs5FlatPathTable.Entry(
            ProsperoPs5FlatPathTable.HashPath(f.Path), ProsperoPs5FlatPathTable.PackAprEntry(f.Size, (uint)f.FileId))));

        // The node of every file by its number in the order of the data, -1 for gaps.
        byte[] owners = new byte[(_owners.Count + 1) * 4];
        BinaryPrimitives.WriteInt32LittleEndian(owners, _owners.Count);
        for (int i = 0; i < _owners.Count; i++)
            BinaryPrimitives.WriteInt32LittleEndian(owners.AsSpan((i + 1) * 4), _owners[i]);

        byte[] rootList = BuildList([(_nodes[1], _nodes[1].Name), (_nodes[2], _nodes[2].Name), (_nodes[3], _nodes[3].Name), (_root, _root.Name)]);
        byte[][] parts = [rootList, paths, sizes, owners, .. lists];

        // Each part has blocks of its own behind the superblock and the nodes. The number of blocks is even.
        int block = 1 + NodeBlocks;
        int[] offsets = new int[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            offsets[i] = checked(block * BlockSize);
            block += Math.Max(1, (parts[i].Length + BlockSize - 1) / BlockSize);
        }
        byte[] tables = new byte[checked((block + 1) / 2 * 2 * BlockSize)];
        for (int i = 0; i < parts.Length; i++)
        {
            parts[i].CopyTo(tables, offsets[i]);
            _nodes[i].Start = TablesStart + offsets[i];
            _nodes[i].TableSize = parts[i].Length;
        }

        BuildSuperblock(TablesStart + tables.Length).CopyTo(tables, 0);
        for (int i = 0; i < _nodes.Count; i++)
            WriteNode(tables.AsSpan(((1 + (i / NodesPerBlock)) * BlockSize) + (i % NodesPerBlock * NodeSize), NodeSize), _nodes[i]);
        return tables;
    }

    private static byte[] BuildFolderList(ProsperoInnerNode folder) => BuildList(
    [
        (folder, "."), (folder.Parent ?? folder, ".."),
        .. folder.Folders.Select(f => (f, f.Name)), .. folder.Files.Select(f => (f, f.Name)),
    ]);

    /// <summary>
    /// The list of a folder. An entry never reaches the border of a block. When it would, it moves to the next
    /// block, and the entry in front of it takes the rest of the old one.
    /// </summary>
    private static byte[] BuildList(IReadOnlyList<(ProsperoInnerNode Node, string Name)> entries)
    {
        var list = new List<(ProsperoPfsDirent Entry, int Offset)>(entries.Count);
        int end = 0;
        foreach (var (node, name) in entries)
        {
            var entry = new ProsperoPfsDirent
            {
                InodeNumber = (uint)node.Number,
                Type = name switch
                {
                    "." => ProsperoDirentType.Dot,
                    ".." => ProsperoDirentType.DotDot,
                    _ => node.IsFolder ? ProsperoDirentType.Directory : ProsperoDirentType.File,
                },
                Name = name,
            };
            int free = BlockSize - (end % BlockSize);
            if (entry.EntSize >= free)
            {
                list[^1].Entry.EntSize += free;
                end += free;
            }
            if (entry.Type is ProsperoDirentType.Directory or ProsperoDirentType.File)
                node.EntryOffset = end;
            list.Add((entry, end));
            end += entry.EntSize;
        }

        byte[] data = new byte[(end + BlockSize - 1) / BlockSize * BlockSize];
        using var stream = new MemoryStream(data);
        foreach (var (entry, offset) in list)
        {
            stream.Position = offset;
            entry.WriteToStream(stream);
        }
        return data;
    }

    private void WriteNode(Span<byte> target, ProsperoInnerNode node)
    {
        bool isFixed = node.Number < FixedNodes, isTable = isFixed || node.IsFolder, isRoot = node == _root;
        long size = isTable ? node.TableSize : node.Size;
        uint flags = (uint)ProsperoInodeFlags.@readonly
            | (isFixed || node.IsSystem ? InternalFlag : 0)
            | (isTable ? 0u : node.IsModule ? 0x40u : 0x20u);

        // Everything below sce_sys cannot be read by others.
        ushort mode = (ushort)((node.IsFolder ? 0x4000 : 0x8000) | (!isFixed && node.IsSystem ? 0x168 : 0x16D));
        BinaryPrimitives.WriteUInt16LittleEndian(target, mode);
        BinaryPrimitives.WriteUInt16LittleEndian(target[0x02..], (ushort)(node.IsFolder && !isFixed ? node.Links : 1));
        BinaryPrimitives.WriteUInt32LittleEndian(target[0x04..], flags);
        BinaryPrimitives.WriteInt64LittleEndian(target[0x08..], size);
        BinaryPrimitives.WriteInt64LittleEndian(target[0x10..], size);
        for (int i = 0; i < 4; i++)
        {
            BinaryPrimitives.WriteInt64LittleEndian(target[(0x18 + (i * 8))..], _time.Seconds);
            BinaryPrimitives.WriteUInt32LittleEndian(target[(0x38 + (i * 4))..], _time.Nanoseconds);
        }
        BinaryPrimitives.WriteInt64LittleEndian(target[0x60..], node.Start);
        BinaryPrimitives.WriteInt32LittleEndian(target[0x68..], isTable ? -1 : node.FileId);
        BinaryPrimitives.WriteInt32LittleEndian(target[0x6C..], isFixed || isRoot ? -1 : node.Parent!.Number);
        BinaryPrimitives.WriteInt32LittleEndian(target[0x70..], isFixed || isRoot ? -1 : node.EntryOffset);
    }

    private byte[] BuildSuperblock(long end)
    {
        // The node of the list of nodes. Only its first block is given, the others follow it.
        long listSize = (long)NodeBlocks * BlockSize;
        var list = new ProsperoDinodeS64
        {
            Mode = 0,
            Nlink = 1,
            Flags = ProsperoInodeFlags.@readonly,
            Size = listSize,
            SizeCompressed = listSize,
            Blocks = (uint)NodeBlocks,
        };
        _time.ApplyTo(list);
        list.db[0].block = (TablesStart / BlockSize) + 1;
        for (int i = 1; i < Math.Min(NodeBlocks, list.db.Length); i++)
            list.db[i].block = -1;

        using var stream = new MemoryStream();
        new ProsperoPfsHeader
        {
            ReadOnly = 1,
            Mode = (ProsperoPfsMode)0x18,
            BlockSize = BlockSize,
            NBlock = 1,
            DinodeCount = _nodes.Count,
            Ndblock = end / BlockSize,
            DinodeBlockCount = NodeBlocks,
            InodeBlockSig = list,
        }.WriteToStream(stream);
        return stream.ToArray();
    }
}
