// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The tables of the outer file system. It has two files, the packed inner image and the table of its
// blocks, and keeps a hash of every block of 64 KiB.
//
// Order of the blocks: both files, superblock, nodes, list of the root, table of paths, lists of further
// blocks, list of the folder with the files.
//
// A node has room for the hashes and numbers of 12 blocks. The next 1,820 are in a list of their own, all
// others in lists that are found through one more list:
//   node     12 blocks, list, list of lists
//   list     1,820 entries of 36 bytes: hash (32) and number (4) of a block
#nullable enable
using LibProsperoPkg.PKG;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;

namespace LibProsperoPkg.PFS;

/// <summary>The blocks of the outer file system behind both files. See the file header.</summary>
internal sealed class ProsperoOuterPfsTables
{
    /// <summary>Size of a block.</summary>
    public const int BlockSize = 0x10000;

    /// <summary>Name of the packed inner image.</summary>
    public const string ImageName = "pfs_image.dat";

    private const int EntrySize = ProsperoOuterPfsSignature.HashLength + 4;
    private const int EntriesPerList = BlockSize / EntrySize;
    private const int DirectBlocks = 12;

    /// <summary>The largest file a node can describe.</summary>
    private const long MaxBlocks = DirectBlocks + EntriesPerList + ((long)EntriesPerList * EntriesPerList);

    // Fixed nodes and names.
    private const string PathTableName = "inode_flat_path_table";
    private const string FolderName = "uroot";
    private const int PathTableNode = 1, FolderNode = 2, ImageNode = 3, TableNode = 4, NodeCount = 5;

    private const ushort FolderMode = 0x416D;
    private const ushort FileMode = 0x816D;
    private const uint InternalFlags = 0x2000C;
    private const uint FolderFlags = 0x000C;
    private const uint FileFlags = 0x000D;

    private readonly ReadOnlyMemory<byte> _digests;
    private readonly List<byte[]> _lists = [];
    private readonly int _listsIndex;

    private ProsperoOuterPfsTables(ReadOnlyMemory<byte> digests, int superblockIndex)
    {
        _digests = digests;
        SuperblockIndex = superblockIndex;
        _listsIndex = superblockIndex + 4;
    }

    /// <summary>All blocks behind both files. The first one is the superblock, which is not encrypted.</summary>
    public IReadOnlyList<byte[]> Blocks { get; private set; } = [];

    /// <summary>Number of the superblock.</summary>
    public int SuperblockIndex { get; }

    /// <summary>Number of the block with the nodes.</summary>
    public int NodesIndex => SuperblockIndex + 1;

    /// <summary>Number of the block with the list of the root.</summary>
    public int RootIndex => SuperblockIndex + 2;

    /// <summary>Number of the block with the table of paths.</summary>
    public int PathTableIndex => SuperblockIndex + 3;

    /// <summary>Number of the block with the list of the folder that contains both files.</summary>
    public int FolderIndex => _listsIndex + _lists.Count;

    /// <summary>The hash of the superblock that is stored in the superblock itself.</summary>
    public byte[] SuperblockIcv => Blocks[0].AsSpan(ProsperoOuterPfsSignature.SuperblockIcvOffset, ProsperoOuterPfsSignature.HashLength).ToArray();

    /// <summary>Checks whether the packed inner image can have so many blocks.</summary>
    /// <exception cref="NotSupportedException">The image is too large for the format.</exception>
    public static void CheckSize(long imageBlocks)
    {
        if (imageBlocks > MaxBlocks)
            throw new NotSupportedException($"The files are too large for a package. The limit is {MaxBlocks * BlockSize / (1 << 30)} GiB.");
    }

    /// <summary>Builds the tables.</summary>
    /// <param name="digests">The hashes of all blocks of both files, 32 bytes each.</param>
    /// <param name="imageBlocks">Number of blocks of the packed inner image.</param>
    /// <param name="imageSize">Size of the packed inner image.</param>
    /// <param name="plainSize">Size of the unpacked inner image.</param>
    /// <param name="tableSize">Size of the table with the blocks of the image.</param>
    /// <param name="seed">The 16 bytes the keys of the image are derived from.</param>
    /// <param name="time">Time of all files.</param>
    public static ProsperoOuterPfsTables Build(
        ReadOnlyMemory<byte> digests, int imageBlocks, long imageSize, long plainSize, int tableSize, byte[] seed, ProsperoImageTime time)
    {
        CheckSize(imageBlocks);
        int fileBlocks = digests.Length / ProsperoOuterPfsSignature.HashLength;
        var tables = new ProsperoOuterPfsTables(digests, fileBlocks);

        ProsperoDinodeS32 image = MakeNode(FileMode, 1, FileFlags, imageSize, plainSize, time);
        ProsperoDinodeS32 table = MakeNode(FileMode, 1, FileFlags, tableSize, tableSize, time);
        tables.FillBlocks(image, 0, imageBlocks);
        tables.FillBlocks(table, imageBlocks, fileBlocks - imageBlocks);

        byte[] root = BuildList(
        [
            (PathTableNode, ProsperoDirentType.File, PathTableName),
            (FolderNode, ProsperoDirentType.Directory, FolderName),
        ]);
        byte[] folder = BuildList(
        [
            (FolderNode, ProsperoDirentType.Dot, "."),
            (FolderNode, ProsperoDirentType.DotDot, ".."),
            (ImageNode, ProsperoDirentType.File, ImageName),
            (TableNode, ProsperoDirentType.File, ProsperoNapsLayout.FileName),
        ]);
        byte[] pathTable = ProsperoPs5FlatPathTable.ToBytes(
        [
            new(ProsperoPs5FlatPathTable.HashPath(ImageName), ProsperoPs5FlatPathTable.PackInodeEntry(ImageNode, false, false, 0)),
            new(ProsperoPs5FlatPathTable.HashPath(ProsperoNapsLayout.FileName), ProsperoPs5FlatPathTable.PackInodeEntry(TableNode, false, false, 1)),
        ]);
        byte[] pathBlock = new byte[BlockSize];
        pathTable.CopyTo(pathBlock, 0);

        ProsperoDinodeS32[] nodes =
        [
            MakeNode(FolderMode, 1, InternalFlags, BlockSize, BlockSize, time, (root, tables.RootIndex)),
            MakeNode(FileMode, 1, InternalFlags, pathTable.Length, pathTable.Length, time, (pathBlock, tables.PathTableIndex)),
            MakeNode(FolderMode, 3, FolderFlags, BlockSize, BlockSize, time, (folder, tables.FolderIndex)),
            image,
            table,
        ];
        byte[] nodeBlock = new byte[BlockSize];
        using (var stream = new MemoryStream(nodeBlock))
        {
            foreach (ProsperoDinodeS32 node in nodes)
                node.WriteToStream(stream);
        }

        byte[] superblock = BuildSuperblock(tables, nodeBlock, seed, time);
        tables.Blocks = [superblock, nodeBlock, root, pathBlock, .. tables._lists, folder];
        return tables;
    }

    private static ProsperoDinodeS32 MakeNode(ushort mode, ushort links, uint flags, long size, long plainSize, ProsperoImageTime time,
        (byte[] Data, int Index)? block = null)
    {
        var node = new ProsperoDinodeS32
        {
            Mode = (ProsperoInodeMode)mode,
            Nlink = links,
            Flags = (ProsperoInodeFlags)flags,
            Size = size,
            SizeCompressed = plainSize,
        };
        time.ApplyTo(node);
        if (block is var (data, index))
        {
            node.Blocks = 1;
            node.db[0] = new ProsperoBlockSig { sig = ProsperoOuterPfsSignature.ComputeBlockHash(data), block = index };
        }
        return node;
    }

    /// <summary>Names all blocks of a file in its node and in as many lists as needed.</summary>
    private void FillBlocks(ProsperoDinodeS32 node, int first, int count)
    {
        node.Blocks = (uint)count;
        for (int i = 0; i < Math.Min(count, DirectBlocks); i++)
            node.db[i] = new ProsperoBlockSig { sig = DigestOf(first + i).ToArray(), block = first + i };

        int next = first + DirectBlocks, end = first + count;
        if (next >= end)
            return;
        node.ib[0] = AddList(ref next, end);
        if (next >= end)
            return;

        // The list of lists is in front of the lists it names.
        byte[] outer = new byte[BlockSize];
        int index = _listsIndex + _lists.Count;
        _lists.Add(outer);
        for (int at = 0; next < end; at += EntrySize)
        {
            ProsperoBlockSig list = AddList(ref next, end);
            WriteEntry(outer.AsSpan(at), list.sig, list.block);
        }
        node.ib[1] = new ProsperoBlockSig { sig = ProsperoOuterPfsSignature.ComputeBlockHash(outer), block = index };
    }

    /// <summary>Adds a list with as many of the next blocks as it can hold.</summary>
    private ProsperoBlockSig AddList(ref int next, int end)
    {
        byte[] list = new byte[BlockSize];
        for (int i = 0; i < EntriesPerList && next < end; i++, next++)
            WriteEntry(list.AsSpan(i * EntrySize), DigestOf(next), next);
        _lists.Add(list);
        return new ProsperoBlockSig { sig = ProsperoOuterPfsSignature.ComputeBlockHash(list), block = _listsIndex + _lists.Count - 1 };
    }

    private static void WriteEntry(Span<byte> target, ReadOnlySpan<byte> digest, int block)
    {
        digest.CopyTo(target);
        BinaryPrimitives.WriteInt32LittleEndian(target[ProsperoOuterPfsSignature.HashLength..], block);
    }

    private ReadOnlySpan<byte> DigestOf(int block)
        => _digests.Span.Slice(block * ProsperoOuterPfsSignature.HashLength, ProsperoOuterPfsSignature.HashLength);

    private static byte[] BuildList((int Node, ProsperoDirentType Type, string Name)[] entries)
    {
        byte[] block = new byte[BlockSize];
        using var stream = new MemoryStream(block);
        foreach (var (node, type, name) in entries)
            new ProsperoPfsDirent { InodeNumber = (uint)node, Type = type, Name = name }.WriteToStream(stream);
        return block;
    }

    private static byte[] BuildSuperblock(ProsperoOuterPfsTables tables, byte[] nodeBlock, byte[] seed, ProsperoImageTime time)
    {
        // The node of the block with all nodes.
        var list = new ProsperoDinodeS64
        {
            Mode = 0,
            Nlink = 1,
            Flags = 0,
            Size = BlockSize,
            SizeCompressed = BlockSize,
            Blocks = 1,
        };
        time.ApplyTo(list);
        list.db[0] = new ProsperoBlockSig64 { sig = ProsperoOuterPfsSignature.ComputeBlockHash(nodeBlock), block = tables.NodesIndex };

        byte[] block = new byte[BlockSize];
        using (var stream = new MemoryStream(block))
        {
            new ProsperoPfsHeader
            {
                ReadOnly = 1,
                Mode = (ProsperoPfsMode)0x0D,
                BlockSize = BlockSize,
                NBlock = 1,
                DinodeCount = NodeCount,
                Ndblock = tables.FolderIndex + 1,
                DinodeBlockCount = 1,
                InodeBlockSig = list,
                UnknownIndex = 1,
                Seed = seed,
            }.WriteToStream(stream);
        }
        ProsperoOuterPfsSignature.WriteSuperblockIcv(block);
        return block;
    }
}
