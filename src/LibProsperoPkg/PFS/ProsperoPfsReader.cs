// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads the files and folders of an image.
#nullable enable
using LibProsperoPkg.PFS.Compression;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;

namespace LibProsperoPkg.PFS;

/// <summary>Reads an image. Several threads can read its files at the same time.</summary>
public class ProsperoPfsReader
{
    /// <summary>A file or folder of the image.</summary>
    public abstract class Node
    {
        /// <summary>The folder with this node, or null for the root.</summary>
        public Dir? parent;

        /// <summary>The name.</summary>
        public string name = "";

        /// <summary>The place of a file in the image.</summary>
        public long offset;

        /// <summary>The size in the image.</summary>
        public long size;

        /// <summary>The size of a packed file after it was unpacked. Other files have the same value as in <see cref="size"/>.</summary>
        public long compressed_size;

        /// <summary>The number of the node.</summary>
        public uint ino;

        /// <summary>The path from the root of the image.</summary>
        public string FullName => parent != null ? parent.FullName + "/" + name : name;
    }

    /// <summary>A folder.</summary>
    public class Dir : Node
    {
        /// <summary>The files and folders in it.</summary>
        public List<Node> children = [];

        /// <summary>A file or folder in this folder, or null.</summary>
        public Node? Get(string name) => children.Find(x => x.name == name);

        /// <summary>A file or folder by its path from here, or null.</summary>
        public Node? GetPath(string name)
        {
            Node? node = this;
            foreach (string part in name.Split('/'))
                node = (node as Dir)?.Get(part);
            return node;
        }

        /// <summary>All files in this folder and the folders below it.</summary>
        public IEnumerable<File> GetAllFiles()
            => children.SelectMany(node => node switch { File file => [file], Dir folder => folder.GetAllFiles(), _ => Enumerable.Empty<File>() });

        /// <summary>All folders below this folder.</summary>
        public IEnumerable<Dir> GetAllFolders() => children.OfType<Dir>().SelectMany(folder => folder.GetAllFolders().Prepend(folder));
    }

    /// <summary>A file.</summary>
    /// <param name="image">The image.</param>
    public class File(IMemoryReader image) : Node
    {
        /// <summary>The flags of its node.</summary>
        public ProsperoInodeFlags flags;

        /// <summary>The size of a block of the image.</summary>
        public int blockSize;

        /// <summary>The numbers of its blocks, or null when they follow each other.</summary>
        public int[]? blocks;

        /// <summary>The data of the file as it is in the image.</summary>
        public IMemoryReader GetView() => blocks != null ? new ChunkedMemoryReader(image, blockSize, blocks) : new MemoryAccessor(image, offset);

        /// <summary>Writes the file to the disk.</summary>
        /// <param name="path">Path of the new file.</param>
        /// <param name="decompress">True to unpack a file that is in a PFSC container.</param>
        public void Save(string path, bool decompress = false)
        {
            using FileStream file = System.IO.File.Create(path);
            CopyTo(file, decompress);
        }

        /// <summary>Copies the file into a stream.</summary>
        /// <param name="target">Gets the data.</param>
        /// <param name="decompress">True to unpack a file that is in a PFSC container.</param>
        public void CopyTo(Stream target, bool decompress = false)
        {
            IMemoryReader view = GetView();
            long length = size;
            // Files in the outer image of a package have the flag for packed files, too. So the content counts.
            byte[] head = new byte[6];
            if (decompress && flags.HasFlag(ProsperoInodeFlags.compressed) && size >= ProsperoCompressedPfsFile.MinHeaderSize)
                view.Read(0, head, 0, head.Length);
            if (BinaryPrimitives.ReadUInt32LittleEndian(head) == ProsperoCompressedPfsFile.Magic)
            {
                // Version 0 has zlib blocks, the others have Kraken blocks.
                view = head[4] is 2 or 3 ? new ProsperoCompressedPfsReader(view, size) : new ProsperoPfscReader(view);
                length = compressed_size;
            }

            byte[] buffer = new byte[(int)Math.Min(length, 1 << 20)];
            for (long position = 0; position < length;)
            {
                int count = (int)Math.Min(length - position, buffer.Length);
                view.Read(position, buffer, 0, count);
                target.Write(buffer, 0, count);
                position += count;
            }
        }
    }

    /// <summary>The flag of packages whose image has the newer keys.</summary>
    private const ulong NewKeys = 0x2000000000000000;

    // An entry of a folder has 16 bytes and its name.
    private const int EntryHeaderSize = 16;

    // Folders of a damaged image can be endless.
    private const int MostLevels = 250;

    private readonly IMemoryReader _image;
    private readonly ProsperoInode[] _nodes;
    private readonly HashSet<uint> _folders = [];
    private readonly Dir _root;
    private readonly Dir _applicationRoot;

    /// <summary>Opens an image from a file that is mapped into memory.</summary>
    /// <inheritdoc cref="ProsperoPfsReader(IMemoryReader, ulong, byte[], byte[], byte[], long, bool)"/>
    public ProsperoPfsReader(MemoryMappedViewAccessor r, ulong pfs_flags = 0, byte[]? ekpfs = null, byte[]? tweak = null, byte[]? data = null)
        : this(new MemoryMappedViewAccessor_(r), pfs_flags, ekpfs, tweak, data)
    { }

    /// <summary>Opens an image.</summary>
    /// <param name="r">The image.</param>
    /// <param name="pfs_flags">The flags of the package. They tell how the keys are derived.</param>
    /// <param name="ekpfs">The key of an encrypted image.</param>
    /// <param name="tweak">The tweak key, when there is no <paramref name="ekpfs"/>.</param>
    /// <param name="data">The data key, when there is no <paramref name="ekpfs"/>.</param>
    /// <param name="superblockByteOffset">
    /// The place of the superblock. It is 0 for most images. The outer image of a package has it behind the files.
    /// </param>
    /// <param name="skipDecryption">True when the data was decrypted before. The superblock still says that it is encrypted.</param>
    /// <exception cref="ArgumentException">The image is encrypted and there is no key.</exception>
    /// <exception cref="InvalidDataException">The data is not an image, the key is wrong, or the image is damaged.</exception>
    public ProsperoPfsReader(IMemoryReader r, ulong pfs_flags = 0, byte[]? ekpfs = null, byte[]? tweak = null, byte[]? data = null,
        long superblockByteOffset = 0, bool skipDecryption = false)
    {
        _image = r;
        byte[] head = new byte[0x400];
        _image.Read(superblockByteOffset, head, 0, head.Length);
        Header = ProsperoPfsHeader.ReadFromStream(new MemoryStream(head));

        bool isSigned = Header.Mode.HasFlag(ProsperoPfsMode.Signed), is64 = Header.Mode.HasFlag(ProsperoPfsMode.Is64Bit);
        (int nodeSize, Func<Stream, ProsperoInode> readNode) = (isSigned, is64) switch
        {
            (false, _) => ((int)ProsperoDinodeD32.SizeOf, (Func<Stream, ProsperoInode>)ProsperoDinodeD32.ReadFromStream),
            (true, false) => ((int)ProsperoDinodeS32.SizeOf, ProsperoDinodeS32.ReadFromStream),
            _ => ((int)ProsperoDinodeS64.SizeOf, ProsperoDinodeS64.ReadFromStream),
        };
        if (Header.BlockSize < 0x1000 || Header.BlockSize > 0x1000000 || !uint.IsPow2(Header.BlockSize) || Header.DinodeCount < 1
            || Header.DinodeCount > int.MaxValue || (Header.DinodeCount - 1) / (Header.BlockSize / nodeSize) >= Header.DinodeBlockCount)
            throw new InvalidDataException("The superblock of the image is damaged.");

        if (!skipDecryption && Header.Mode.HasFlag(ProsperoPfsMode.Encrypted))
        {
            const int SectorSize = 0x1000;
            if (ekpfs != null)
                (tweak, data) = Crypto.PfsGenEncKey(ekpfs, Header.Seed, (pfs_flags & NewKeys) != 0);
            if (tweak == null || data == null)
                throw new ArgumentException("The image is encrypted. Its key is needed.");
            _image = new ProsperoXtsDecryptReader(_image, data, tweak, Header.BlockSize / SectorSize, SectorSize);
        }

        // The nodes are behind the superblock and its lists of blocks.
        var nodes = new List<ProsperoInode>();
        byte[] block = new byte[Header.BlockSize];
        long place = superblockByteOffset + (Header.BlockSize * (1L + Header.InodeBlockSig.IndirectBlocks.Count(number => number > 0)));
        for (; nodes.Count < Header.DinodeCount; place += Header.BlockSize)
        {
            _image.Read(place, block, 0, block.Length);
            var stream = new MemoryStream(block);
            for (int i = 0; i < block.Length / nodeSize && nodes.Count < Header.DinodeCount; i++)
                nodes.Add(readNode(stream));
        }
        _nodes = [.. nodes];
        _root = ReadFolder(0, null, "", 0);
        _applicationRoot = _root.Get("uroot") as Dir ?? throw new InvalidDataException("The image has no root folder.");
    }

    /// <summary>The superblock.</summary>
    public ProsperoPfsHeader Header { get; }

    /// <summary>A file by its path in the application, or null.</summary>
    public File? GetFile(string fullPath) => _applicationRoot.GetPath(fullPath) as File;

    /// <summary>All files of the application.</summary>
    public IEnumerable<File> GetAllFiles() => _applicationRoot.GetAllFiles();

    /// <summary>The root folder of the application.</summary>
    public Dir GetURoot() => _applicationRoot;

    /// <summary>The root of the image. It also has the tables of the file system.</summary>
    public Dir GetSuperRoot() => _root;

    private ProsperoInode NodeOf(uint number)
        => number < _nodes.Length ? _nodes[number] : throw new InvalidDataException($"The image is damaged. It has no node {number}.");

    private Dir ReadFolder(uint number, Dir? parent, string name, int level)
    {
        ProsperoInode node = NodeOf(number);
        if (node.Blocks < 1 || node.StartBlock < 1 || level > MostLevels || !_folders.Add(number))
            throw new InvalidDataException($"The image is damaged. The folder with the node {number} cannot be read.");

        var folder = new Dir { name = name, parent = parent, ino = number };
        var folders = new List<(uint Number, string Name)>();
        byte[] block = new byte[Header.BlockSize];
        for (long i = 0; i < node.Blocks; i++)
        {
            _image.Read((node.StartBlock + i) * Header.BlockSize, block, 0, block.Length);
            var stream = new MemoryStream(block);
            while (block.Length - stream.Position > EntryHeaderSize)
            {
                ProsperoPfsDirent entry = ProsperoPfsDirent.ReadFromStream(stream);
                if (entry.EntSize <= EntryHeaderSize)
                    break;
                if (entry.Type == ProsperoDirentType.File)
                    folder.children.Add(ReadFile(entry.InodeNumber, folder, entry.Name));
                else if (entry.Type == ProsperoDirentType.Directory)
                    folders.Add((entry.InodeNumber, entry.Name));
            }
        }
        foreach (var (child, childName) in folders)
            folder.children.Add(ReadFolder(child, folder, childName, level + 1));
        return folder;
    }

    private File ReadFile(uint number, Dir parent, string name)
    {
        ProsperoInode node = NodeOf(number);
        return new File(_image)
        {
            name = name,
            parent = parent,
            offset = node.StartBlock * (long)Header.BlockSize,
            size = node.Size,
            compressed_size = node.SizeCompressed,
            ino = number,
            blocks = ReadBlocks(node),
            flags = node.Flags,
            blockSize = (int)Header.BlockSize,
        };
    }

    /// <summary>
    /// The numbers of the blocks of a file, or null when they follow each other. Only images with signatures have a list. The first
    /// 12 numbers are in the node, the next ones in a list, and the rest in a list of lists. Each number is behind a signature
    /// with 32 bytes.
    /// </summary>
    private int[]? ReadBlocks(ProsperoInode node)
    {
        const int Direct = 12, EntrySize = 36, SignatureSize = 32;
        if (!Header.Mode.HasFlag(ProsperoPfsMode.Signed) || node.Blocks <= 1 || node.DirectBlocks[1] == -1)
            return null;

        long perList = Header.BlockSize / EntrySize;
        IList<int> direct = node.DirectBlocks, lists = node.IndirectBlocks;
        BufferedMemoryReader reader = new(_image, (int)Header.BlockSize), listsReader = new(_image, (int)Header.BlockSize);
        var blocks = new List<int>();
        for (long i = 0; i < node.Blocks; i++)
        {
            long place = i - Direct;
            blocks.Add(place < 0 ? direct[(int)i]
                : place < perList ? ReadNumber(reader, lists[0], place)
                : ReadNumber(reader, ReadNumber(listsReader, lists[1], (place / perList) - 1), place % perList));
        }
        return Enumerable.Range(1, blocks.Count - 1).All(i => blocks[i - 1] + 1 == blocks[i]) ? null : [.. blocks];

        int ReadNumber(BufferedMemoryReader from, long list, long index)
        {
            from.Read((list * Header.BlockSize) + (index * EntrySize) + SignatureSize, out int number);
            return number;
        }
    }
}
