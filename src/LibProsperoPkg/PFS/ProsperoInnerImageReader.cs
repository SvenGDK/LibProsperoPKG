// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads the inner image of a package (pfs_image.dat) with its block table (naps_pkg_layout.dat). The image
// has no table of its own: it begins with the packed files, and the tables of its file system are packed at
// its end. Only the blocks of the wanted files are read, and several of them are unpacked at the same time.
#nullable enable
using LibProsperoPkg.PFS.Compression;
using LibProsperoPkg.PFS.Compression.Oodle;
using LibProsperoPkg.PKG;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace LibProsperoPkg.PFS;

/// <summary>A file in the inner image.</summary>
/// <param name="Path">Path from the root of the application, for example <c>sce_sys/keystone</c>.</param>
/// <param name="Size">Size of the file.</param>
/// <param name="FirstBlock">Number of its first block.</param>
/// <param name="BlockCount">Count of its blocks.</param>
/// <param name="IsPacked">At least one of the blocks is packed.</param>
/// <param name="IsReadable">False when the block table has no blocks for it. Only old packages have such files.</param>
internal sealed record ProsperoInnerFile(string Path, long Size, int FirstBlock, int BlockCount, bool IsPacked, bool IsReadable);

/// <summary>Reads the inner image of a package. See the file header.</summary>
internal sealed class ProsperoInnerImageReader
{
    private const int BlockSize = ProsperoOuterImageReader.BlockSize;
    private const int NodeSize = 0xA8;
    private const int BlocksAtOnce = 96;

    // Folders of a damaged image can be endless.
    private const int MostPathLength = 4096;

    // Type of the entries in the list of a folder.
    private const uint FileEntry = 2, FolderEntry = 3;

    private readonly IMemoryReader _image;
    private readonly long _imageSize, _tablesStart;
    private readonly bool _isOld;
    private readonly ProsperoNapsBlock[] _blocks;

    /// <param name="image">The packed image. Several threads read it at the same time.</param>
    /// <param name="imageSize">Size of the packed image.</param>
    /// <param name="table">The block table.</param>
    /// <exception cref="InvalidDataException">The image is damaged.</exception>
    public ProsperoInnerImageReader(IMemoryReader image, long imageSize, ProsperoNapsTable table)
    {
        (_image, _imageSize, _tablesStart, _isOld, _blocks) = (image, imageSize, table.TablesStart, table.IsOld, [.. table.Blocks]);
        (Files, EmptyFolders) = ReadTree(table.TablesStart, table.ImageSize);
    }

    /// <summary>All files, sorted by their paths.</summary>
    public IReadOnlyList<ProsperoInnerFile> Files { get; }

    /// <summary>Folders without any content.</summary>
    public IReadOnlyList<string> EmptyFolders { get; }

    /// <summary>
    /// The content of files in the order of their place, in groups of parts of at most 256 KiB. The parts of a
    /// file follow each other. Files without content have no parts. A part of an old package has no data when
    /// it cannot be unpacked for certain.
    /// </summary>
    public IEnumerable<(ProsperoInnerFile File, ReadOnlyMemory<byte> Data)[]> Read(IEnumerable<ProsperoInnerFile> files)
    {
        IEnumerable<(ProsperoInnerFile File, int Block)> parts = files.OrderBy(f => f.FirstBlock)
            .SelectMany(f => Enumerable.Range(f.FirstBlock, f.BlockCount).Select(block => (f, block)));
        foreach ((ProsperoInnerFile File, int Block)[] group in parts.Chunk(BlocksAtOnce))
        {
            byte[]?[] data = Unpack([.. group.Select(part => part.Block)], i => $"'{group[i].File.Path}'");
            yield return [.. group.Select((part, i) => (part.File, (ReadOnlyMemory<byte>)data[i]))];
        }
    }

    // ---- Blocks ----

    /// <param name="blocks">The numbers of the blocks.</param>
    /// <param name="nameOf">What a block belongs to, for the message about damaged data.</param>
    /// <returns>The data of the blocks. Only blocks of old packages can have none, see <see cref="UnpackOld"/>.</returns>
    private byte[]?[] Unpack(int[] blocks, Func<int, string> nameOf)
    {
        // Small blocks share their 64 KiB of the packed image with others.
        var cache = new ConcurrentDictionary<long, Lazy<byte[]>>();
        var result = new byte[]?[blocks.Length];
        ParallelWork.Run(blocks.Length, Environment.ProcessorCount, i =>
        {
            ProsperoNapsBlock block = _blocks[blocks[i]];
            if (block.Offset + block.PackedSize > _imageSize)
                throw new InvalidDataException($"{nameOf(i)} is damaged. The block table points outside of the image.");
            byte[] packed = new byte[block.PackedSize];
            try
            {
                for (int done = 0; done < packed.Length;)
                {
                    long position = block.Offset + done;
                    byte[] part = cache.GetOrAdd(position / BlockSize, number => new Lazy<byte[]>(() => ReadPart(number))).Value;
                    int inside = (int)(position % BlockSize), length = Math.Min(packed.Length - done, BlockSize - inside);
                    part.AsSpan(inside, length).CopyTo(packed.AsSpan(done));
                    done += length;
                }
                result[i] = _isOld ? UnpackOld(block, packed)
                    : ProsperoBlockCodec.Unpack(packed, block.Size, block.FirstPackedSize, block.FirstKind, block.SecondKind);
                if (block.Pattern != ProsperoPfsShufflePattern.None && result[i] is { } data)
                    result[i] = ProsperoPfsShuffle.Deshuffle(data, block.Pattern);
            }
            catch (InvalidDataException ex)
            {
                throw new InvalidDataException($"{nameOf(i)} is damaged. {ex.Message}", ex);
            }
        });
        return result;

        byte[] ReadPart(long number)
        {
            byte[] part = new byte[(int)Math.Min(BlockSize, _imageSize - (number * BlockSize))];
            _image.Read(number * BlockSize, part, 0, part.Length);
            return part;
        }
    }

    /// <summary>
    /// Version 2.6.0 of this library did not mark in the table which halves have difference literals or no
    /// matches. Difference literals can only be ruled out when the literals are stored as they are.
    /// </summary>
    /// <returns>The data, or null when it is not certain.</returns>
    private byte[]? UnpackOld(ProsperoNapsBlock block, byte[] packed)
    {
        if (packed.Length == block.Size)
            return packed;
        int firstSize = Math.Min(block.Size, ProsperoBlockCodec.HalfSize), secondSize = block.Size - firstSize;
        int packedSize = secondSize > 0 ? block.FirstPackedSize : packed.Length;
        ProsperoHalfKind? first = KrakenDecoder.FindKind(packed.AsSpan(0, packedSize), firstSize, isFirst: true),
            second = secondSize > 0 ? KrakenDecoder.FindKind(packed.AsSpan(packedSize), secondSize, isFirst: false) : ProsperoHalfKind.None;

        // The file system has no difference literals. A wrong guess would be noticed when it is read.
        if (block.Start >= _tablesStart)
            (first, second) = (first ?? ProsperoHalfKind.Matches, second ?? ProsperoHalfKind.Matches);
        return first is { } firstKind && second is { } secondKind
            ? ProsperoBlockCodec.Unpack(packed, block.Size, packedSize, firstKind, secondKind)
            : null;
    }

    /// <summary>
    /// Some old tables have the packed size of the complete block in place of the one of its first half, so the
    /// place of the second half is not known.
    /// </summary>
    private bool IsReadable(ProsperoNapsBlock block)
        => !_isOld || block.PackedSize == block.Size || block.Size <= ProsperoBlockCodec.HalfSize || block.FirstPackedSize < block.PackedSize;

    // ---- File system ----

    /// <summary>
    /// Reads the tables at the end of the image: a superblock, the nodes, the lists of all folders. All numbers
    /// in them are places in the unpacked image.
    /// </summary>
    private (List<ProsperoInnerFile> Files, List<string> EmptyFolders) ReadTree(long tablesStart, long end)
    {
        int firstTable = FindBlock(tablesStart);
        if (firstTable < 0)
            throw Damaged();
        byte[] tables = new byte[checked((int)(end - tablesStart))];
        int[] parts = [.. Enumerable.Range(firstTable, _blocks.Length - firstTable)];
        byte[]?[] unpacked = Unpack(parts, _ => "The file system");
        for (int i = 0; i < parts.Length; i++)
        {
            if (unpacked[i] is not { } data)
                throw new InvalidDataException("The package was built with an old version of LibProsperoPkg that did not store how its data is packed.");
            data.CopyTo(tables, _blocks[parts[i]].Start - tablesStart);
        }

        ProsperoPfsHeader header;
        try { header = ProsperoPfsHeader.ReadFromStream(new MemoryStream(tables)); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { throw Damaged(ex); }
        int blockSize = (int)header.BlockSize;
        if (blockSize < NodeSize || header.DinodeCount is <= 0 or > int.MaxValue)
            throw Damaged();

        var files = new List<ProsperoInnerFile>();
        var emptyFolders = new List<string>();
        var seen = new HashSet<uint>();
        try { ReadFolder(0, null); }
        catch (Exception ex) when (ex is ArgumentException or OverflowException) { throw Damaged(ex); }
        files.Sort((a, b) => string.CompareOrdinal(a.Path, b.Path));
        emptyFolders.Sort(string.CompareOrdinal);
        return (files, emptyFolders);

        // Above the root of the application ("uroot") are only tables of the file system.
        void ReadFolder(uint number, string? path)
        {
            var (isFolder, size, start) = ReadNode(number);
            if (path?.Length > MostPathLength)
                throw Damaged();
            if (!isFolder || !seen.Add(number))
                return;
            bool isEmpty = true;
            for (long block = start - tablesStart; block < start - tablesStart + size; block += blockSize)
            {
                ReadOnlySpan<byte> list = tables.AsSpan(checked((int)block), blockSize);
                while (list.Length > 16)
                {
                    uint node = BinaryPrimitives.ReadUInt32LittleEndian(list), type = BinaryPrimitives.ReadUInt32LittleEndian(list[4..]);
                    int nameLength = BinaryPrimitives.ReadInt32LittleEndian(list[8..]), entrySize = BinaryPrimitives.ReadInt32LittleEndian(list[12..]);
                    if (entrySize <= 16)
                        break;
                    string name = Encoding.UTF8.GetString(list.Slice(16, nameLength));
                    list = list[entrySize..];
                    if (type is not (FileEntry or FolderEntry))
                        continue;
                    isEmpty = false;
                    if (path is null)
                    {
                        if (type == FolderEntry && name == "uroot")
                            ReadFolder(node, "");
                    }
                    else if (type == FolderEntry)
                    {
                        ReadFolder(node, path + name + "/");
                    }
                    else
                    {
                        var (_, fileSize, fileStart) = ReadNode(node);
                        files.Add(FindFile(path + name, fileSize, fileStart));
                    }
                }
            }
            if (isEmpty && path is { Length: > 0 })
                emptyFolders.Add(path[..^1]);
        }

        (bool IsFolder, long Size, long Start) ReadNode(uint number)
        {
            if (number >= header.DinodeCount)
                throw Damaged();
            int nodesPerBlock = blockSize / NodeSize;
            ReadOnlySpan<byte> node = tables.AsSpan(
                checked((int)(((1 + (number / nodesPerBlock)) * blockSize) + (number % nodesPerBlock * NodeSize))), NodeSize);
            return ((BinaryPrimitives.ReadUInt16LittleEndian(node) & 0x4000) != 0,
                BinaryPrimitives.ReadInt64LittleEndian(node[0x08..]), BinaryPrimitives.ReadInt64LittleEndian(node[0x60..]));
        }

        static InvalidDataException Damaged(Exception? cause = null) => new("The file system in the image is damaged.", cause);
    }

    /// <summary>Number of the block that begins at this place, or a negative number.</summary>
    private int FindBlock(long start)
    {
        int low = 0, high = _blocks.Length - 1;
        while (low <= high)
        {
            int middle = (low + high) / 2;
            if (_blocks[middle].Start == start)
                return middle;
            if (_blocks[middle].Start < start)
                low = middle + 1;
            else
                high = middle - 1;
        }
        return -1;
    }

    /// <summary>Every block belongs to one file only.</summary>
    private ProsperoInnerFile FindFile(string path, long size, long start)
    {
        if (size == 0)
            return new ProsperoInnerFile(path, 0, 0, 0, IsPacked: false, IsReadable: true);

        int first = FindBlock(start), next = first;
        long position = start;
        bool isPacked = false;
        for (; next >= 0 && next < _blocks.Length && position < start + size && _blocks[next].Start == position && IsReadable(_blocks[next]); next++)
        {
            isPacked |= _blocks[next].PackedSize < _blocks[next].Size;
            position += _blocks[next].Size;
        }
        return position == start + size
            ? new ProsperoInnerFile(path, size, first, next - first, isPacked, IsReadable: true)
            : new ProsperoInnerFile(path, size, 0, 0, IsPacked: true, IsReadable: false);
    }
}
