// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Writes the image of a package. The files are read once from front to back. Several blocks are packed at the
// same time and written at once, so the size of a package does not matter for the memory. Blocks with the same data
// are in the package only once. The image of a fake-signed package is not encrypted, see ProsperoPfsKeys.
#nullable enable
using LibProsperoPkg.PFS.Compression;
using LibProsperoPkg.PKG;
using LibProsperoPkg.Util;
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace LibProsperoPkg.PFS;

/// <summary>What the other parts of a package need to know about the finished image.</summary>
internal sealed class ProsperoImageResult
{
    /// <summary>SHA3-256 of every 64 KiB block before the encryption, 32 bytes each.</summary>
    public required ReadOnlyMemory<byte> Digests { get; init; }

    /// <summary>CRC-32C of every 64 KiB block as it is in the package.</summary>
    public required IReadOnlyList<uint> Checksums { get; init; }

    /// <summary>Number of blocks of the packed inner image.</summary>
    public required int PackedBlocks { get; init; }

    /// <summary>Size of the packed inner image.</summary>
    public required long PackedSize { get; init; }

    /// <summary>Place of the tables of the file system in the packed inner image.</summary>
    public required long TablesOffset { get; init; }

    /// <summary>The content of naps_pkg_layout.dat.</summary>
    public required byte[] BlockTable { get; init; }

    /// <summary>The tables of the outer file system.</summary>
    public required ProsperoOuterPfsTables Outer { get; init; }

    /// <summary>Size of the encrypted image.</summary>
    public long ImageSize => (long)Checksums.Count * ProsperoOuterPfsTables.BlockSize;

    /// <summary>
    /// The sizes of the parts of the only PlayGo chunk, which is everything in front of the container. The first
    /// part ends with the first 64 KiB of the inner tables, even if these tables need more. An image without
    /// data has only one part.
    /// </summary>
    public IReadOnlyList<long> Parts
    {
        get
        {
            long first = TablesOffset + ProsperoOuterPfsTables.BlockSize, total = ProsperoOuterPfsTables.BlockSize + ImageSize;
            return TablesOffset > 0 ? [first, total - first] : [total];
        }
    }

    /// <summary>Hash of the complete superblock.</summary>
    public ReadOnlySpan<byte> SuperblockDigest => DigestOf(Outer.SuperblockIndex);

    /// <summary>Hash of a block.</summary>
    public ReadOnlySpan<byte> DigestOf(int block)
        => Digests.Span.Slice(block * ProsperoOuterPfsSignature.HashLength, ProsperoOuterPfsSignature.HashLength);
}

/// <summary>Writes the encrypted image of a package. See the file header.</summary>
internal sealed class ProsperoInnerImageWriter : IDisposable
{
    private const int BlockSize = ProsperoOuterPfsTables.BlockSize;

    /// <summary>The packer needs much memory for every block, and more threads than this are hardly faster.</summary>
    private static readonly int Threads = Math.Clamp(Environment.ProcessorCount, 1, 16);

    private readonly ProsperoInnerImagePlan _plan;
    private readonly Stream _target;
    private readonly byte[] _seed;
    private readonly bool _isEncrypted;
    private readonly ProsperoImageTime _time;
    private readonly Action<string> _log;
    private readonly bool _isPacked;
    private readonly IProgress<double>? _progress;
    private readonly CancellationToken _cancellationToken;
    private readonly (byte[] Tweak, byte[] Data) _keys;
    private readonly ConcurrentBag<XtsBlockTransform> _ciphers = [];
    private readonly List<byte> _digests = [];
    private readonly List<uint> _checksums = [];

    /// <summary>The first block with some data, by the hash of the data.</summary>
    private readonly Dictionary<(UInt128, UInt128), ProsperoInnerBlock> _known = [];

    /// <summary>The last block that was added to the image.</summary>
    private ProsperoInnerBlock? _last;

    // Blocks of 64 KiB that are not written yet. Only the last one can be incomplete.
    private readonly List<byte[]> _waiting = [];
    private int _used;

    private Task? _reading;
    private Stream? _source;
    private ProsperoInnerNode? _sourceFile;

    /// <param name="plan">The arrangement of the image.</param>
    /// <param name="target">The package. The image is written at its current position.</param>
    /// <param name="ekpfs">The key of the image.</param>
    /// <param name="seed">The 16 bytes the keys for the encryption are derived from, or <see cref="ProsperoPfsKeys.PlainImageSeed"/>.</param>
    /// <param name="time">Time of all files.</param>
    /// <param name="log">Gets a message for every tenth of the data.</param>
    /// <param name="isPacked">False to store all files as they are.</param>
    /// <param name="progress">Gets the finished part of the files, from 0 to 1.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    public ProsperoInnerImageWriter(ProsperoInnerImagePlan plan, Stream target, byte[] ekpfs, byte[] seed, ProsperoImageTime time, Action<string> log,
        bool isPacked = true, IProgress<double>? progress = null, CancellationToken cancellationToken = default)
    {
        (_plan, _target, _seed, _time, _log) = (plan, target, seed, time, log);
        (_isPacked, _progress, _cancellationToken) = (isPacked, progress, cancellationToken);
        _isEncrypted = !ProsperoPfsKeys.IsPlainImage(seed);
        _keys = ProsperoPfsKeys.DeriveImageEncryptionKeys(ekpfs, seed);
    }

    /// <summary>End of the data that was added to the image.</summary>
    private long Position => ((long)(_checksums.Count + _waiting.Count) * BlockSize) - (_waiting.Count == 0 ? 0 : BlockSize - _used);

    /// <summary>Writes the complete image and gives the plan its places.</summary>
    public ProsperoImageResult Write()
    {
        WriteFiles();
        _plan.Arrange();
        foreach (ProsperoInnerBlock block in _plan.Blocks.Skip(_plan.FirstTable))
            Place(block, Pack(block, _plan.Tables.AsSpan((int)(block.Start - _plan.TablesStart), block.Size).ToArray()));
        _plan.Complete();
        long packedSize = Position;
        Flush(isTable: false, isLast: true);

        int packedBlocks = _checksums.Count;
        byte[] blockTable = ProsperoNapsLayout.Build(_plan, packedBlocks);
        Append(blockTable);
        Flush(isTable: true, isLast: true);

        ProsperoOuterPfsTables outer = ProsperoOuterPfsTables.Build(
            _digests.ToArray(), packedBlocks, packedSize, _plan.End, blockTable.Length, _seed, _time);
        for (int i = 0; i < outer.Blocks.Count; i++)
        {
            Append(outer.Blocks[i]);
            Flush(isTable: true, isLast: true, isPlain: i == 0);
        }
        return new ProsperoImageResult
        {
            Digests = _digests.ToArray(),
            Checksums = _checksums,
            PackedBlocks = packedBlocks,
            PackedSize = packedSize,
            TablesOffset = _plan.Blocks[_plan.FirstTable].Offset,
            BlockTable = blockTable,
            Outer = outer,
        };
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        // After an error the next files can still be read.
        try { _reading?.Wait(); }
        catch (AggregateException) { }
        _source?.Dispose();
        foreach (XtsBlockTransform cipher in _ciphers)
            cipher.Dispose();
        _ciphers.Clear();
    }

    // ---- Packing ----

    /// <summary>
    /// Packs all files and the empty area. The next blocks are read while the ones in front of them are packed.
    /// </summary>
    private void WriteFiles()
    {
        int count = _plan.Blocks.Count, atOnce = Threads * 4, tenth = 1;
        long total = 0, done = 0;
        foreach (ProsperoInnerNode file in _plan.Data)
            total += file.Size;

        Task<byte[][]> next = ReadAsync(0, atOnce);
        for (int first = 0; first < count; first += atOnce)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            byte[][] data = next.GetAwaiter().GetResult();
            next = ReadAsync(first + atOnce, atOnce);

            var packed = new ProsperoPackedBlock?[data.Length];
            int start = first;
            ParallelWork.Run(data.Length, Threads, i => packed[i] = Pack(_plan.Blocks[start + i], data[i]));
            for (int i = 0; i < packed.Length; i++)
            {
                Place(_plan.Blocks[first + i], packed[i]);
                done += _plan.Blocks[first + i].Size;
            }
            Flush(isTable: false, isLast: false);
            _progress?.Report(Math.Min(1, (double)done / Math.Max(1, total)));
            for (; tenth < 10 && done * 10 >= total * tenth; tenth++)
                _log($"Packed {tenth * 10} % of the files.");
        }
        next.GetAwaiter().GetResult();
    }

    /// <summary>Packs a block and notes what the tables need to know about its data.</summary>
    /// <returns>The packed block, or null when a block in front of it has the same data.</returns>
    private ProsperoPackedBlock? Pack(ProsperoInnerBlock block, byte[] data)
    {
        block.Digest = ProsperoSha3.Hash(data);
        if (CanBeShared(block) && _known.ContainsKey(KeyOf(block)))
            return null;

        // Modules stay as they are, because the console maps them into memory. The empty area is always packed.
        bool isStored = block.IsModule || (!_isPacked && block.File is not null);
        ProsperoPackedBlock packed = isStored ? ProsperoBlockCodec.Store(data) : ProsperoBlockCodec.PackChecked(data);
        (block.PackedSize, block.FirstPackedSize) = (packed.Data.Length, packed.FirstSize);
        (block.FirstKind, block.SecondKind) = (packed.First, packed.Second);
        (block.Checksum, block.ShortChecksum) = ProsperoNapsMeta.ChecksumsOf(data);
        return packed;
    }

    /// <summary>
    /// Gives a block its place behind the last one, or the place of an earlier block with the same data.
    /// </summary>
    private void Place(ProsperoInnerBlock block, ProsperoPackedBlock? packed)
    {
        if (CanBeShared(block) && !_known.TryAdd(KeyOf(block), block))
        {
            block.ShareWith(_known[KeyOf(block)]);
            return;
        }
        ProsperoPackedBlock data = packed!.Value;
        if (_last is not null && !block.IsInAreaOf(_last))
            FillBlock();
        _last = block;
        int free = data.BytesInFront(Position);
        block.IsMoved = free > 0;
        Append(new byte[free]);
        block.Offset = Position;
        Append(data.Data);
    }

    private static bool CanBeShared(ProsperoInnerBlock block) => !block.IsModule && block.Content != ProsperoInnerBlockContent.Tables;

    private static (UInt128, UInt128) KeyOf(ProsperoInnerBlock block)
        => (BinaryPrimitives.ReadUInt128LittleEndian(block.Digest), BinaryPrimitives.ReadUInt128LittleEndian(block.Digest.AsSpan(16)));

    private Task<byte[][]> ReadAsync(int first, int count)
    {
        Task<byte[][]> task = Task.Run(() => Read(first, count));
        _reading = task;
        return task;
    }

    private byte[][] Read(int first, int count)
    {
        var data = new byte[Math.Clamp(_plan.Blocks.Count - first, 0, count)][];
        for (int i = 0; i < data.Length; i++)
        {
            ProsperoInnerBlock block = _plan.Blocks[first + i];
            data[i] = new byte[block.Size];
            if (block.File is not { } file)
                continue;
            if (_source is null || _sourceFile != file)
            {
                _source?.Dispose();
                _source = null;
                _source = file.Open();
                _sourceFile = file;
            }
            try { _source.ReadExactly(data[i]); }
            catch (EndOfStreamException ex)
            {
                throw new IOException($"'{file.Source ?? file.Path}' got smaller during the build.", ex);
            }
        }
        return data;
    }

    // ---- Writing ----

    private void Append(ReadOnlySpan<byte> data)
    {
        while (data.Length > 0)
        {
            if (_waiting.Count == 0 || _used == BlockSize)
            {
                _waiting.Add(ArrayPool<byte>.Shared.Rent(BlockSize));
                _used = 0;
            }
            int length = Math.Min(data.Length, BlockSize - _used);
            data[..length].CopyTo(_waiting[^1].AsSpan(_used));
            _used += length;
            data = data[length..];
        }
    }

    /// <summary>Fills the rest of the last block with zeros.</summary>
    private void FillBlock()
    {
        if (_waiting.Count == 0)
            return;
        _waiting[^1].AsSpan(_used, BlockSize - _used).Clear();
        _used = BlockSize;
    }

    /// <summary>Writes all complete blocks.</summary>
    /// <param name="isTable">True for everything that does not belong to the packed inner image.</param>
    /// <param name="isLast">The last block is written too, with zeros at its end.</param>
    /// <param name="isPlain">The blocks are never encrypted.</param>
    private void Flush(bool isTable, bool isLast, bool isPlain = false)
    {
        if (isLast)
            FillBlock();
        int count = _waiting.Count - (_waiting.Count > 0 && _used < BlockSize ? 1 : 0), firstNumber = _checksums.Count;
        var digests = new byte[count * ProsperoOuterPfsSignature.HashLength];
        var checksums = new uint[count];
        ParallelWork.Run(count, Threads, i =>
        {
            Span<byte> block = _waiting[i].AsSpan(0, BlockSize);
            ProsperoSha3.Hash(block, digests.AsSpan(i * ProsperoOuterPfsSignature.HashLength, ProsperoOuterPfsSignature.HashLength));
            if (_isEncrypted && !isPlain)
            {
                if (!_ciphers.TryTake(out XtsBlockTransform? cipher))
                    cipher = new XtsBlockTransform(_keys.Data, _keys.Tweak);
                cipher.CryptSector(block, ProsperoOuterPfsSignature.BlockSector(firstNumber + i, isTable), encrypt: true);
                _ciphers.Add(cipher);
            }
            checksums[i] = ProsperoCrc32C.Compute(block);
        });

        for (int i = 0; i < count; i++)
        {
            _target.Write(_waiting[i], 0, BlockSize);
            ArrayPool<byte>.Shared.Return(_waiting[i]);
        }
        _waiting.RemoveRange(0, count);
        if (_waiting.Count == 0)
            _used = 0;
        _digests.AddRange(digests);
        _checksums.AddRange(checksums);
        if (!isTable)
            ProsperoOuterPfsTables.CheckSize(_checksums.Count);
    }
}
