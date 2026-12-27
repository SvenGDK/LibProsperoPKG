// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Builds a plain PFS image from a tree of files. It is not signed and not encrypted. All parts are whole blocks and
// follow each other:
//
//   superblock        size of a block, number of nodes and blocks
//   nodes             0xA8 bytes for each file and folder
//   super root        folder with the path table, the list of collisions and the root of the files (uroot)
//   path table        hash of every path and the number of its node
//   collisions        paths with the same hash. Without them there is an empty block
//   folders, files    beginning with the root
//
// The packages of a PS5 have another arrangement, see ProsperoInnerImagePlan.
#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.PFS;

/// <summary>Builds a plain PFS image. See the file header.</summary>
public class ProsperoPfsBuilder
{
    /// <summary>A node has the numbers of so many blocks.</summary>
    private const int DirectBlocks = 12;

    private readonly ProsperoPfsProperties properties;
    private readonly Action<string> logger;
    private readonly List<ProsperoInode> inodes = [];
    private readonly List<ProsperoFsNode> nodes = [];
    private readonly ProsperoPfsHeader header;
    private readonly ProsperoInode superRoot, pathTableNode, collisionNode;
    private readonly ProsperoFlatPathTable pathTable;
    private readonly ProsperoCollisionResolver collisions;

    /// <summary>Arranges the image.</summary>
    /// <param name="p">The files and the size of a block.</param>
    /// <param name="logger">Gets progress messages.</param>
    /// <exception cref="InvalidDataException">A name cannot be stored in an image.</exception>
    public ProsperoPfsBuilder(ProsperoPfsProperties p, Action<string> logger = null)
    {
        ArgumentNullException.ThrowIfNull(p);
        (properties, this.logger) = (p, logger);
        header = new ProsperoPfsHeader { Version = p.Version, BlockSize = p.BlockSize, ReadOnly = 1, Mode = ProsperoPfsMode.UnknownFlagAlwaysSet, UnknownIndex = 1 };

        Log("Arranging the files...");
        List<ProsperoFsNode> folders = [.. p.root.GetAllChildrenDirs().OrderBy(d => d.FullPath())], files = [.. p.root.GetAllChildrenFiles()];
        nodes.AddRange(folders);
        nodes.AddRange(files);
        CheckNames();
        bool hasCollision = ProsperoFlatPathTable.HasCollision(nodes);

                const ProsperoInodeFlags Internal = ProsperoInodeFlags.@internal | ProsperoInodeFlags.@readonly;
        superRoot = AddInode(ProsperoInodeMode.dir, Internal);
        pathTableNode = AddInode(ProsperoInodeMode.file, Internal);
        if (hasCollision)
            collisionNode = AddInode(ProsperoInodeMode.file, Internal);
        p.root.name = "uroot";
        p.root.ino = AddInode(ProsperoInodeMode.dir, ProsperoInodeFlags.@readonly, links: 3);
        p.root.Dirents = CreateDirents(p.root.ino, p.root.ino);
        foreach (ProsperoFsDir folder in folders.Cast<ProsperoFsDir>())
        {
            // One link for the entry in the parent folder and one for its own.
            folder.ino = AddInode(ProsperoInodeMode.dir, ProsperoInodeFlags.@readonly, links: 2);
            folder.Dirents = CreateDirents(folder.ino, folder.Parent.ino);
            folder.Parent.Dirents.Add(new ProsperoPfsDirent { Name = folder.name, InodeNumber = folder.ino.Number, Type = ProsperoDirentType.Directory });
            folder.Parent.ino.Nlink++;
        }
        foreach (ProsperoFsNode file in files.OrderBy(f => f.FullPath()))
        {
            file.ino = AddInode(ProsperoInodeMode.file, ProsperoInodeFlags.@readonly);
            file.Parent.Dirents.Add(new ProsperoPfsDirent { Name = file.name, InodeNumber = file.ino.Number, Type = ProsperoDirentType.File });
        }
        (pathTable, collisions) = ProsperoFlatPathTable.Create(nodes);

        nodes.Insert(0, p.root);
        Arrange();
    }

    /// <summary>The size of the image.</summary>
    public long CalculatePfsSize() => header.Ndblock * header.BlockSize;

    /// <summary>Writes the image.</summary>
    public void WriteImage(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        Log("Writing the image...");
        header.WriteToStream(stream);
        long perBlock = header.BlockSize / ProsperoDinodeD32.SizeOf;
        for (int i = 0; i < inodes.Count; i++)
        {
            stream.Position = (((i / perBlock) + 1) * header.BlockSize) + (i % perBlock * ProsperoDinodeD32.SizeOf);
            inodes[i].WriteToStream(stream);
        }

        List<ProsperoPfsDirent> entries = [new() { InodeNumber = pathTableNode.Number, Name = "flat_path_table", Type = ProsperoDirentType.File }];
        if (collisionNode is not null)
            entries.Add(new() { InodeNumber = collisionNode.Number, Name = "collision_resolver", Type = ProsperoDirentType.File });
        entries.Add(new() { InodeNumber = properties.root.ino.Number, Name = "uroot", Type = ProsperoDirentType.Directory });
        WriteDirents(stream, superRoot, entries);
        MoveTo(stream, pathTableNode);
        pathTable.WriteToStream(stream);
        if (collisionNode is not null)
        {
            MoveTo(stream, collisionNode);
            collisions.WriteToStream(stream);
        }

        foreach (ProsperoFsNode node in nodes)
        {
            if (node is ProsperoFsDir folder)
            {
                WriteDirents(stream, folder.ino, folder.Dirents);
                continue;
            }
            MoveTo(stream, node.ino);
            long end = stream.Position + node.Size;
            ((ProsperoFsFile)node).Write(stream);
            if (stream.Position != end)
                throw new IOException($"{node.FullPath()} was changed while the image was built.");
        }
        // The last block is complete too.
        if (stream.Length < CalculatePfsSize())
            stream.SetLength(CalculatePfsSize());
    }

    private void Log(string message) => logger?.Invoke(message);

    /// <summary>The file system ignores upper and lower case, and its names have one byte for every character.</summary>
    private void CheckNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (ProsperoFsNode node in nodes)
        {
            string path = node.FullPath();
            if (path.AsSpan().ContainsAnyExceptInRange(' ', '~'))
                throw new InvalidDataException($"'{path}' cannot be stored. The names in an image can only have printable ASCII characters.");
            if (!names.Add(path))
                throw new InvalidDataException($"'{path}' is there twice. Upper and lower case are the same in an image.");
        }
    }

    private ProsperoDinodeD32 AddInode(ProsperoInodeMode mode, ProsperoInodeFlags flags, ushort links = 1)
    {
        var inode = new ProsperoDinodeD32 { Mode = mode | ProsperoInode.RXOnly, Flags = flags, Nlink = links, Number = (uint)inodes.Count };
        inode.SetTime(properties.FileTime);
        inodes.Add(inode);
        return inode;
    }

    private static List<ProsperoPfsDirent> CreateDirents(ProsperoInode own, ProsperoInode parent) =>
    [
        new() { Name = ".", Type = ProsperoDirentType.Dot, InodeNumber = own.Number },
        new() { Name = "..", Type = ProsperoDirentType.DotDot, InodeNumber = parent.Number },
    ];

    /// <summary>Gives every node its blocks.</summary>
    private void Arrange()
    {
        long perBlock = header.BlockSize / ProsperoDinodeD32.SizeOf;
        header.DinodeCount = inodes.Count;
        header.DinodeBlockCount = BlocksFor(inodes.Count * ProsperoDinodeD32.SizeOf, perBlock * ProsperoDinodeD32.SizeOf);
        header.InodeBlockSig.Blocks = (uint)header.DinodeBlockCount;
        header.InodeBlockSig.Size = header.InodeBlockSig.SizeCompressed = header.DinodeBlockCount * header.BlockSize;
        header.InodeBlockSig.SetTime(properties.FileTime);
        long next = 1;
        SetBlocks(header.InodeBlockSig, header.DinodeBlockCount, isListed: false);

        SetSize(superRoot, header.BlockSize, 1, isListed: false);
        SetSize(pathTableNode, pathTable.Size, BlocksFor(pathTable.Size, header.BlockSize), isListed: true);
        if (collisionNode is null)
            next++;
        else
            SetSize(collisionNode, collisions.Size, BlocksFor(collisions.Size, header.BlockSize), isListed: true);
        foreach (ProsperoFsNode node in nodes)
        {
            long blocks = node is ProsperoFsDir folder ? BlocksFor(PlaceDirents(folder.Dirents)[^1], header.BlockSize) : BlocksFor(node.Size, header.BlockSize);
            SetSize(node.ino, node is ProsperoFsDir ? blocks * header.BlockSize : node.Size, blocks, isListed: false);
        }
        header.Ndblock = Math.Max(next, properties.MinBlocks);

        void SetSize(ProsperoInode inode, long size, long blocks, bool isListed)
        {
            inode.Size = inode.SizeCompressed = size;
            inode.Blocks = checked((uint)blocks);
            SetBlocks(inode, blocks, isListed);
        }

        // The blocks of a node follow each other. -1 says that, and only the tables have a list.
        void SetBlocks(ProsperoInode inode, long blocks, bool isListed)
        {
            inode.SetDirectBlock(0, checked((int)next));
            for (int i = 1; i < blocks && i < DirectBlocks; i++)
                inode.SetDirectBlock(i, isListed ? (int)next + i : -1);
            next += blocks;
        }
    }

    private static long BlocksFor(long size, long blockSize) => (size + blockSize - 1) / blockSize;

    /// <summary>
    /// The place of every entry of a folder and the end of the last one. An entry never goes across the end of a block:
    /// when less than the largest entry fits, the next one starts in a new block.
    /// </summary>
    private List<long> PlaceDirents(List<ProsperoPfsDirent> entries)
    {
        List<long> places = [];
        long place = 0;
        foreach (ProsperoPfsDirent entry in entries)
        {
            if (place % header.BlockSize > header.BlockSize - ProsperoPfsDirent.MaxSize)
                place = BlocksFor(place, header.BlockSize) * header.BlockSize;
            places.Add(place);
            place += entry.EntSize;
        }
        places.Add(place);
        return places;
    }

    private void WriteDirents(Stream stream, ProsperoInode inode, List<ProsperoPfsDirent> entries)
    {
        List<long> places = PlaceDirents(entries);
        for (int i = 0; i < entries.Count; i++)
        {
            MoveTo(stream, inode, places[i]);
            entries[i].WriteToStream(stream);
        }
    }

    private void MoveTo(Stream stream, ProsperoInode inode, long offset = 0) => stream.Position = ((long)inode.StartBlock * header.BlockSize) + offset;
}
